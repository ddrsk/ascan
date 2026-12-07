package portscan

import "sync"

// taskIterator 以 O(1) 内存流式生成 host×port 扫描任务。
//
// P14-L1 背景：makeBatches 会把全部 host×port 任务一次性物化为 [][]scanTask，
// 10 个 C 段全端口约 1.66 亿任务（仅任务结构即达数 GB），扫描未开始即可能 OOM。
// 迭代器按需生成任务，内存占用与任务总数无关。
//
// 任务顺序采用端口喷洒（port spray）：先遍历所有主机的同一端口，再进入下一端口。
// 该顺序同时服务 P14-L2（高价值端口优先由排序后的 ports 列表决定，见 sortPortsByPriority）。
type taskIterator struct {
	hosts []string
	ports []int // 已排除 excluded 端口

	hostIdx int
	portIdx int

	total int64 // len(hosts) * len(ports)，构造时计算

	mu sync.Mutex
}

// newTaskIterator 创建流式任务迭代器。
// hosts 与 ports 必须由调用方完成去重与排除端口过滤；ports 顺序即任务生成顺序
// （调用方可传入按高价值优先排序的端口列表，实现 P14-L2）。
func newTaskIterator(hosts []string, ports []int) *taskIterator {
	usuablePorts := make([]int, 0, len(ports))
	seen := make(map[int]struct{}, len(ports))
	for _, p := range ports {
		if p < 1 || p > 65535 {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		usuablePorts = append(usuablePorts, p)
	}

	uniqueHosts := make([]string, 0, len(hosts))
	seenHosts := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		if h == "" {
			continue
		}
		if _, dup := seenHosts[h]; dup {
			continue
		}
		seenHosts[h] = struct{}{}
		uniqueHosts = append(uniqueHosts, h)
	}

	return &taskIterator{
		hosts: uniqueHosts,
		ports: usuablePorts,
		total: int64(len(uniqueHosts)) * int64(len(usuablePorts)),
	}
}

// Total 返回任务总数（用于进度条与进度落库，乘法计算，不依赖物化列表）。
func (it *taskIterator) Total() int64 { return it.total }

// Len 返回 usable ports 数量（日志展示用）。
func (it *taskIterator) Len() int { return len(it.ports) }

// Next 返回下一个 host:port 任务，ok=false 表示迭代结束。
//
// 端口喷洒顺序：同一端口扫完所有主机，再切换下一端口。
// 并发安全：调度循环为单协程，加锁仅为防御未来多处调用。
func (it *taskIterator) Next() (host string, port int, ok bool) {
	it.mu.Lock()
	defer it.mu.Unlock()

	if it.hostIdx >= len(it.hosts) || it.portIdx >= len(it.ports) {
		return "", 0, false
	}

	host = it.hosts[it.hostIdx]
	port = it.ports[it.portIdx]

	// 端口喷洒：先遍历所有主机的同一端口，再换端口
	it.hostIdx++
	if it.hostIdx >= len(it.hosts) {
		it.hostIdx = 0
		it.portIdx++
	}
	return host, port, true
}

// Position 返回当前迭代坐标（hostIdx, portIdx），用于 checkpoint 记录。
// 语义：下一次 Next() 将从 hosts[hostIdx] × ports[portIdx] 开始（若存在）。
func (it *taskIterator) Position() (hostIdx, portIdx int) {
	it.mu.Lock()
	defer it.mu.Unlock()
	return it.hostIdx, it.portIdx
}

// Seek 恢复迭代坐标（来自 checkpoint 的恢复语义：不重扫、不漏扫）。
// 坐标超界时收敛到结束位置，Next() 将直接返回 false。
func (it *taskIterator) Seek(hostIdx, portIdx int) {
	it.mu.Lock()
	defer it.mu.Unlock()

	if hostIdx > len(it.hosts) {
		hostIdx = len(it.hosts)
	}
	if hostIdx < 0 {
		hostIdx = 0
	}
	if portIdx > len(it.ports) {
		portIdx = len(it.ports)
	}
	if portIdx < 0 {
		portIdx = 0
	}

	// hostIdx == len(hosts) 表示当前端口已扫完，应推进到下一端口，
	// 与 Next() 的推进语义保持一致。
	if hostIdx >= len(it.hosts) && portIdx < len(it.ports) {
		hostIdx = 0
		portIdx++
	}

	it.hostIdx = hostIdx
	it.portIdx = portIdx
}

// remaining 计算剩余任务数（进度/断点展示用，O(1)）。
func (it *taskIterator) remaining() int64 {
	hostIdx, portIdx := it.Position()
	if it.Total() == 0 || portIdx >= len(it.ports) {
		return 0
	}
	if hostIdx >= len(it.hosts) {
		// 不会出现：Seek 已收敛；防御性处理
		return int64(len(it.ports)-portIdx-1) * int64(len(it.hosts))
	}
	return int64(len(it.ports)-portIdx-1)*int64(len(it.hosts)) + int64(len(it.hosts)-hostIdx)
}

// taskBatchScanner 以固定容量缓冲流式产出批次。
//
// 与 makeBatches 的区别：批次在消费时才生成，任意时刻内存中只有
// batchSize 个 scanTask（约 batchSize × 24 字节），与任务总数无关。
// 全量消费完成后，批次结构与 makeBatches 逐批完全一致（等价替换）。
type taskBatchScanner struct {
	iter      *taskIterator
	batchSize int
}

const defaultTaskBatchScannerSize = defaultBatchSize

// newTaskBatchScanner 创建流式批次扫描器。
func newTaskBatchScanner(iter *taskIterator, batchSize int) *taskBatchScanner {
	if batchSize <= 0 {
		batchSize = defaultTaskBatchScannerSize
	}
	return &taskBatchScanner{iter: iter, batchSize: batchSize}
}

// Next 返回下一批任务；迭代结束后返回 ok=false。
// 每次调用最多物化 batchSize 个任务。
func (s *taskBatchScanner) Next() ([]scanTask, bool) {
	batch := make([]scanTask, 0, s.batchSize)
	for len(batch) < s.batchSize {
		host, port, ok := s.iter.Next()
		if !ok {
			break
		}
		batch = append(batch, scanTask{host: host, port: port})
	}
	if len(batch) == 0 {
		return nil, false
	}
	return batch, true
}

// filterExcludedPorts 返回排除指定端口后的新端口列表。
// 供调用方在构造迭代器前使用，替代 makeBatches 内联排除逻辑。
func filterExcludedPorts(ports []int, excludeSet map[int]struct{}) []int {
	if len(excludeSet) == 0 {
		return ports
	}
	out := make([]int, 0, len(ports))
	for _, p := range ports {
		if _, excluded := excludeSet[p]; excluded {
			continue
		}
		out = append(out, p)
	}
	return out
}
