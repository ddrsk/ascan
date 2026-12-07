package portscan

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"net"
	"os"
	"strconv"
	"testing"
)

// TestHostPortMerge 验证显式 host:port 目标会被解析并**实际验证**：
// 只有真正可连接的端点进入 OpenPorts，关闭端口不得报开放。
func TestHostPortMerge(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-out-*.txt")
	tmp.Close()
	defer os.Remove(tmp.Name())

	col, err := result.NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer col.Close()

	// 一个真实监听端点 + 一个已释放（必然拒绝）端点。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	openAddr := ln.Addr().String()

	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen closed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	cfg := config.DefaultConfig()
	cfg.HostPorts = []string{openAddr, closedAddr, "bad-line", "5.6.7.8:99999"}
	cfg.Ports = nil // 不做实际端口扫描，仅验证显式端点

	ctx := &pipeline.Context{
		Config:     cfg,
		Logger:     log.New("ERROR", true, true, os.Stdout),
		Collector:  col,
		AliveHosts: []string{"127.0.0.1"},
	}

	st := NewStage()
	if err := st.Run(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	if len(ctx.OpenPorts) != 1 {
		t.Fatalf("OpenPorts = %+v, want exactly the listening endpoint %s", ctx.OpenPorts, openAddr)
	}
	wantHost, wantPortStr, _ := net.SplitHostPort(openAddr)
	wantPort, _ := strconv.Atoi(wantPortStr)
	if ctx.OpenPorts[0].Host != wantHost || ctx.OpenPorts[0].Port != wantPort {
		t.Fatalf("OpenPorts[0] = %s:%d, want %s", ctx.OpenPorts[0].Host, ctx.OpenPorts[0].Port, openAddr)
	}
}

func TestNormalizeThreads(t *testing.T) {
	tests := []struct {
		name      string
		threads   int
		totalTask int64
		want      int
	}{
		{name: "default when zero", threads: 0, totalTask: 1000, want: 600},
		{name: "default when negative", threads: -5, totalTask: 1000, want: 600},
		{name: "cap to total tasks", threads: 600, totalTask: 5, want: 5},
		{name: "keep requested", threads: 20, totalTask: 100, want: 20},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := normalizeThreads(tt.threads, tt.totalTask); got != tt.want {
				t.Fatalf("normalizeThreads(%d, %d) = %d, want %d", tt.threads, tt.totalTask, got, tt.want)
			}
		})
	}
}

func TestCountPortTasksHonorsExcludePorts(t *testing.T) {
	got := countBatches(
		countUsablePorts(
			[]int{22, 80, 443},
			map[int]struct{}{80: {}},
		),
		defaultBatchSize,
	)
	if got != 1 {
		t.Fatalf("countBatches = %d, want 1", got)
	}
}

// TestTaskBatchScannerEquivalence 验证流式批次与旧 makeBatches 的任务集合与批次数等价
// （P14-L1 等价替换保证：任务集合一致、批次数一致、无重复、无遗漏；
// 顺序差异是有意的——端口喷洒顺序见 TestTaskIteratorPortSpray）。
func TestTaskBatchScannerEquivalence(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	ports := []int{22, 80, 443, 3389}
	exclude := map[int]struct{}{80: {}}

	// 旧 makeBatches 参考实现（host 外层、port 内层、排除端口、按 batchSize 切批）
	makeBatchesRef := func(hosts []string, ports []int, excludeSet map[int]struct{}, batchSize int) [][]scanTask {
		var batches [][]scanTask
		current := make([]scanTask, 0, batchSize)
		for _, host := range hosts {
			for _, port := range ports {
				if _, excluded := excludeSet[port]; excluded {
					continue
				}
				current = append(current, scanTask{host: host, port: port})
				if len(current) >= batchSize {
					batches = append(batches, current)
					current = make([]scanTask, 0, batchSize)
				}
			}
		}
		if len(current) > 0 {
			batches = append(batches, current)
		}
		return batches
	}

	want := makeBatchesRef(hosts, ports, exclude, 3)

	usable := filterExcludedPorts(ports, exclude)
	iter := newTaskIterator(hosts, usable)
	scanner := newTaskBatchScanner(iter, 3)

	var got [][]scanTask
	for {
		batch, ok := scanner.Next()
		if !ok {
			break
		}
		got = append(got, batch)
	}

	// 批次数必须与参考实现一致
	if len(got) != len(want) {
		t.Fatalf("batch count = %d, want %d", len(got), len(want))
	}

	// 任务集合必须与参考实现一致（顺序可以不同：端口喷洒是有意变更）
	wantSet := map[scanTask]int{}
	var wantOrder []scanTask
	for _, batch := range want {
		for _, task := range batch {
			wantSet[task]++
			wantOrder = append(wantOrder, task)
		}
	}
	gotSet := map[scanTask]int{}
	for _, batch := range got {
		for _, task := range batch {
			gotSet[task]++
		}
	}
	if len(gotSet) != len(wantSet) {
		t.Fatalf("unique task count = %d, want %d", len(gotSet), len(wantSet))
	}
	for task, wantCount := range wantSet {
		if gotSet[task] != wantCount {
			t.Fatalf("task %+v count = %d, want %d", task, gotSet[task], wantCount)
		}
	}
	_ = wantOrder
}

// TestTaskIteratorPortSpray 验证端口喷洒顺序：同一端口扫完所有主机再换端口。
func TestTaskIteratorPortSpray(t *testing.T) {
	iter := newTaskIterator(
		[]string{"10.0.0.1", "10.0.0.2"},
		[]int{22, 80},
	)

	type pos struct {
		host string
		port int
	}
	var got []pos
	for {
		host, port, ok := iter.Next()
		if !ok {
			break
		}
		got = append(got, pos{host, port})
	}

	want := []pos{
		{"10.0.0.1", 22}, {"10.0.0.2", 22},
		{"10.0.0.1", 80}, {"10.0.0.2", 80},
	}
	if len(got) != len(want) {
		t.Fatalf("tasks = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("task %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestTaskIteratorDedupAndInvalid 验证迭代器去重主机/端口并跳过非法端口。
func TestTaskIteratorDedupAndInvalid(t *testing.T) {
	iter := newTaskIterator(
		[]string{"10.0.0.1", "10.0.0.1", "", "10.0.0.2"},
		[]int{22, 22, 0, 70000, 80},
	)
	if iter.Total() != 4 {
		t.Fatalf("Total = %d, want 4 (2 hosts x 2 ports)", iter.Total())
	}

	count := 0
	seen := map[string]bool{}
	for {
		host, port, ok := iter.Next()
		if !ok {
			break
		}
		count++
		key := host + ":" + strconv.Itoa(port)
		if seen[key] {
			t.Fatalf("duplicate task %s", key)
		}
		seen[key] = true
		if port <= 0 || port > 65535 {
			t.Fatalf("invalid port %d", port)
		}
	}
	if count != 4 {
		t.Fatalf("consumed %d tasks, want 4", count)
	}
}

// TestTaskIteratorSeekReplay 验证 checkpoint 坐标恢复语义：不重扫、不漏扫。
func TestTaskIteratorSeekReplay(t *testing.T) {
	hosts := []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	ports := []int{22, 80, 443}

	// 全量顺序
	full := newTaskIterator(hosts, ports)
	var all []string
	for {
		h, p, ok := full.Next()
		if !ok {
			break
		}
		all = append(all, h+":"+strconv.Itoa(p))
	}

	// 模拟中断：消费 5 个任务后保存坐标
	part := newTaskIterator(hosts, ports)
	for i := 0; i < 5; i++ {
		if _, _, ok := part.Next(); !ok {
			t.Fatalf("Next() = false at %d, want true", i)
		}
	}
	hostIdx, portIdx := part.Position()

	// 从坐标恢复，继续消费
	resumed := newTaskIterator(hosts, ports)
	resumed.Seek(hostIdx, portIdx)
	var rest []string
	for {
		h, p, ok := resumed.Next()
		if !ok {
			break
		}
		rest = append(rest, h+":"+strconv.Itoa(p))
	}

	// 前缀 + 恢复部分 == 全量，且无重复
	if len(all) != 9 {
		t.Fatalf("total tasks = %d, want 9", len(all))
	}
	if len(rest) != len(all)-5 {
		t.Fatalf("resumed %d tasks, want %d", len(rest), len(all)-5)
	}
	seen := map[string]bool{}
	for i, task := range all {
		if seen[task] {
			t.Fatalf("duplicate in full sequence: %s", task)
		}
		seen[task] = true
		if i >= 5 && i-5 < len(rest) && rest[i-5] != task {
			t.Fatalf("resumed sequence mismatch at %d: got %s, want %s", i-5, rest[i-5], task)
		}
	}
}

// TestTaskIteratorSeekBounds 验证越界坐标收敛语义。
func TestTaskIteratorSeekBounds(t *testing.T) {
	iter := newTaskIterator([]string{"10.0.0.1"}, []int{22})
	iter.Seek(5, 5)
	if _, _, ok := iter.Next(); ok {
		t.Fatal("Next() after out-of-bounds seek = true, want false")
	}

	// hostIdx == len(hosts) 时应推进到下一端口（与 Next 推进语义一致）
	iter2 := newTaskIterator([]string{"10.0.0.1", "10.0.0.2"}, []int{22, 80})
	iter2.Seek(2, 0)
	h, p, ok := iter2.Next()
	if !ok || p != 80 {
		t.Fatalf("Next() after seek(2,0) = %s:%d (ok=%v), want port 80", h, p, ok)
	}
}

// TestLargeScanThreadCap 验证大规模扫描线程上限仅在未显式指定线程时生效。
func TestLargeScanThreadCap(t *testing.T) {
	// 用户未显式指定线程：任务量超过阈值时应收敛到 largeScanMaxThreads
	cfg := config.DefaultConfig()
	cfg.Threads = 600
	cfg.ThreadsExplicit = false
	ctx := &pipeline.Context{Config: cfg, Logger: log.New("ERROR", true, true, os.Stdout)}
	got := normalizeThreadsForLargeScan(ctx, 600, 2000000)
	if got != largeScanMaxThreads {
		t.Fatalf("implicit threads: workers = %d, want %d", got, largeScanMaxThreads)
	}

	// 用户显式指定线程：不应被收敛
	cfg2 := config.DefaultConfig()
	cfg2.Threads = 2000
	cfg2.ThreadsExplicit = true
	ctx2 := &pipeline.Context{Config: cfg2, Logger: log.New("ERROR", true, true, os.Stdout)}
	got2 := normalizeThreadsForLargeScan(ctx2, 2000, 2000000)
	if got2 != 2000 {
		t.Fatalf("explicit threads: workers = %d, want 2000", got2)
	}

	// 任务量低于阈值：不收敛
	got3 := normalizeThreadsForLargeScan(ctx, 600, 50000)
	if got3 != 600 {
		t.Fatalf("below threshold: workers = %d, want 600", got3)
	}
}
