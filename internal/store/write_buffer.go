package store

import (
	"sync"
	"sync/atomic"
	"time"
)

// WriteBuffer 写入缓冲队列 - 解决高并发写入锁等待问题
// 当 SQLite 锁等待超过阈值时，自动降级跳过写入
type WriteBuffer struct {
	db         *DB
	vulnCh     chan *VulnBatchItem
	hostCh     chan *HostBatchItem
	flushTimer *time.Ticker
	done       chan struct{}
	wg         sync.WaitGroup

	// 降级策略
	lockWaitCount atomic.Int64 // 锁等待次数
	dropCount     atomic.Int64 // 丢弃次数
	maxLockWait   int64        // 最大锁等待次数，超过后降级
	flushInterval time.Duration
	bufferSize    int
}

// WriteBufferConfig 写入缓冲配置
type WriteBufferConfig struct {
	FlushInterval time.Duration // 刷新间隔，默认 5s
	BufferSize    int           // 缓冲区大小，默认 1000
	MaxLockWait   int64         // 最大锁等待次数，超过后降级，默认 100
}

// DefaultWriteBufferConfig 默认配置
func DefaultWriteBufferConfig() *WriteBufferConfig {
	return &WriteBufferConfig{
		FlushInterval: 5 * time.Second,
		BufferSize:    1000,
		MaxLockWait:   100,
	}
}

// NewWriteBuffer 创建写入缓冲
func NewWriteBuffer(db *DB, cfg *WriteBufferConfig) *WriteBuffer {
	if cfg == nil {
		cfg = DefaultWriteBufferConfig()
	}

	wb := &WriteBuffer{
		db:            db,
		vulnCh:        make(chan *VulnBatchItem, cfg.BufferSize),
		hostCh:        make(chan *HostBatchItem, cfg.BufferSize),
		flushTimer:    time.NewTicker(cfg.FlushInterval),
		done:          make(chan struct{}),
		maxLockWait:   cfg.MaxLockWait,
		flushInterval: cfg.FlushInterval,
		bufferSize:    cfg.BufferSize,
	}

	wb.wg.Add(1)
	go wb.flushLoop()

	return wb
}

// AddVuln 添加漏洞到缓冲队列（非阻塞）
func (wb *WriteBuffer) AddVuln(v *VulnBatchItem) {
	select {
	case wb.vulnCh <- v:
	default:
		// 缓冲区满，丢弃并计数
		wb.dropCount.Add(1)
	}
}

// AddHost 添加主机到缓冲队列（非阻塞）
func (wb *WriteBuffer) AddHost(h *HostBatchItem) {
	select {
	case wb.hostCh <- h:
	default:
		// 缓冲区满，丢弃并计数
		wb.dropCount.Add(1)
	}
}

// flushLoop 定时刷新缓冲区
func (wb *WriteBuffer) flushLoop() {
	defer wb.wg.Done()

	for {
		select {
		case <-wb.done:
			// 最后一次刷新
			wb.flush()
			return
		case <-wb.flushTimer.C:
			wb.flush()
		}
	}
}

// flush 将缓冲区数据写入数据库
func (wb *WriteBuffer) flush() {
	// 检查是否需要降级
	if wb.lockWaitCount.Load() > wb.maxLockWait {
		// 降级：清空缓冲区，不写入
		wb.drainChannels()
		return
	}

	// 收集缓冲区数据
	var hosts []*HostBatchItem
	var vulns []*VulnBatchItem

	// 非阻塞收集
loop:
	for {
		select {
		case h := <-wb.hostCh:
			hosts = append(hosts, h)
		case v := <-wb.vulnCh:
			vulns = append(vulns, v)
		default:
			break loop
		}
	}

	if len(hosts) == 0 && len(vulns) == 0 {
		return
	}

	// 写入数据库
	if err := wb.db.SaveReport(0, hosts, vulns); err != nil {
		// 写入失败，增加锁等待计数
		wb.lockWaitCount.Add(1)
		// 将数据放回缓冲区（如果空间足够）
		wb.returnToBuffer(hosts, vulns)
	} else {
		// 写入成功，重置锁等待计数
		wb.lockWaitCount.Store(0)
	}
}

// drainChannels 清空通道（降级时使用）
func (wb *WriteBuffer) drainChannels() {
	for {
		select {
		case <-wb.hostCh:
			wb.dropCount.Add(1)
		case <-wb.vulnCh:
			wb.dropCount.Add(1)
		default:
			return
		}
	}
}

// returnToBuffer 将数据放回缓冲区
func (wb *WriteBuffer) returnToBuffer(hosts []*HostBatchItem, vulns []*VulnBatchItem) {
	for _, h := range hosts {
		select {
		case wb.hostCh <- h:
		default:
			wb.dropCount.Add(1)
		}
	}
	for _, v := range vulns {
		select {
		case wb.vulnCh <- v:
		default:
			wb.dropCount.Add(1)
		}
	}
}

// Stats 返回缓冲区统计信息
type WriteBufferStats struct {
	VulnQueueSize  int   `json:"vuln_queue_size"`
	HostQueueSize  int   `json:"host_queue_size"`
	LockWaitCount  int64 `json:"lock_wait_count"`
	DropCount      int64 `json:"drop_count"`
	MaxLockWait    int64 `json:"max_lock_wait"`
	IsDegraded     bool  `json:"is_degraded"`
}

// Stats 获取缓冲区统计
func (wb *WriteBuffer) Stats() WriteBufferStats {
	lockWait := wb.lockWaitCount.Load()
	return WriteBufferStats{
		VulnQueueSize: len(wb.vulnCh),
		HostQueueSize: len(wb.hostCh),
		LockWaitCount: lockWait,
		DropCount:     wb.dropCount.Load(),
		MaxLockWait:   wb.maxLockWait,
		IsDegraded:    lockWait > wb.maxLockWait,
	}
}

// Close 关闭缓冲区，刷新剩余数据
func (wb *WriteBuffer) Close() {
	wb.flushTimer.Stop()
	close(wb.done)
	wb.wg.Wait()
}

// FlushSync 同步刷新缓冲区（用于扫描结束时）
func (wb *WriteBuffer) FlushSync() {
	wb.flush()
}
