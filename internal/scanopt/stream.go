package scanopt

/*
stream.go - 流式输出与断点续扫

解决的问题：
- 长时间扫描时结果丢失（崩溃/断电）
- 所有结果完成后才输出，用户体验差
- 中断后无法恢复扫描

设计原则：
- 实时写入：每个结果产生后立即写入文件
- 增量保存：扫描状态定期持久化
- 断点续扫：从上次中断位置继续
- 并发安全：写操作串行化
*/

import (
	"encoding/json"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// StreamWriter 流式结果写入器
type StreamWriter struct {
	mu       sync.Mutex
	file     *os.File
	encoder  *json.Encoder
	flushCh  chan struct{}
	stopCh   chan struct{}
	stats    StreamStats
}

// StreamStats 流式写入统计
type StreamStats struct {
	Written   int64 // 已写入结果数
	Flushed   int64 // 已刷新次数
	Bytes     int64 // 已写入字节数
	Errors    int64 // 写入错误数
}

// StreamResult 流式结果条目
type StreamResult struct {
	Time      time.Time      `json:"time"`
	Type      string         `json:"type"`
	Host      string         `json:"host"`
	Port      int            `json:"port,omitempty"`
	Status    string         `json:"status"`
	Details   map[string]any `json:"details,omitempty"`
	ScanID    int64          `json:"scan_id,omitempty"`
	BatchNo   int            `json:"batch_no,omitempty"`
}

// NewStreamWriter 创建流式写入器
func NewStreamWriter(filePath string) (*StreamWriter, error) {
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, err
	}

	sw := &StreamWriter{
		file:    f,
		encoder: json.NewEncoder(f),
		flushCh: make(chan struct{}, 1),
		stopCh:  make(chan struct{}),
	}

	// 启动后台刷新协程
	go sw.flushLoop()

	return sw, nil
}

// Write 写入单条结果（实时写入）
func (sw *StreamWriter) Write(result StreamResult) error {
	sw.mu.Lock()
	defer sw.mu.Unlock()

	if err := sw.encoder.Encode(result); err != nil {
		atomic.AddInt64(&sw.stats.Errors, 1)
		return err
	}

	atomic.AddInt64(&sw.stats.Written, 1)

	// 非阻塞通知刷新
	select {
	case sw.flushCh <- struct{}{}:
	default:
	}

	return nil
}

// flushLoop 后台定期刷新
func (sw *StreamWriter) flushLoop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-sw.stopCh:
			sw.flush()
			return
		case <-ticker.C:
			sw.flush()
		case <-sw.flushCh:
			sw.flush()
		}
	}
}

func (sw *StreamWriter) flush() {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.file.Sync()
	atomic.AddInt64(&sw.stats.Flushed, 1)
}

// Close 关闭写入器
func (sw *StreamWriter) Close() {
	close(sw.stopCh)
	sw.mu.Lock()
	defer sw.mu.Unlock()
	sw.file.Sync()
	sw.file.Close()
}

// Stats 返回统计信息
func (sw *StreamWriter) Stats() StreamStats {
	return StreamStats{
		Written: atomic.LoadInt64(&sw.stats.Written),
		Flushed: atomic.LoadInt64(&sw.stats.Flushed),
		Bytes:   atomic.LoadInt64(&sw.stats.Bytes),
		Errors:  atomic.LoadInt64(&sw.stats.Errors),
	}
}

// =============================================================================
// 断点续扫
// =============================================================================

// ScanCheckpoint 扫描检查点
type ScanCheckpoint struct {
	ScanID      int64     `json:"scan_id"`
	Stage       string    `json:"stage"`
	Completed   int64     `json:"completed"`
	Total       int64     `json:"total"`
	OpenPorts   int       `json:"open_ports"`
	Workers     int       `json:"workers"`
	LastBatch   int       `json:"last_batch"`
	TotalBatch  int       `json:"total_batch"`
	UpdatedAt   time.Time `json:"updated_at"`
	PausedAt    time.Time `json:"paused_at,omitempty"`
}

// CheckpointManager 检查点管理器
type CheckpointManager struct {
	mu          sync.RWMutex
	filePath    string
	checkpoints map[int64]*ScanCheckpoint // scanID -> checkpoint
}

// NewCheckpointManager 创建检查点管理器
func NewCheckpointManager(filePath string) *CheckpointManager {
	cm := &CheckpointManager{
		filePath:    filePath,
		checkpoints: make(map[int64]*ScanCheckpoint),
	}
	cm.load()
	return cm
}

// Save 保存检查点
func (cm *CheckpointManager) Save(cp ScanCheckpoint) error {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	cp.UpdatedAt = time.Now()
	cm.checkpoints[cp.ScanID] = &cp

	return cm.persist()
}

// Load 加载检查点
func (cm *CheckpointManager) Load(scanID int64) (*ScanCheckpoint, bool) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	cp, ok := cm.checkpoints[scanID]
	return cp, ok
}

// ResumeFrom 恢复扫描（返回应从哪个 batch 开始）
func (cm *CheckpointManager) ResumeFrom(scanID int64) (lastBatch int, ok bool) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()
	cp, exists := cm.checkpoints[scanID]
	if !exists {
		return 0, false
	}
	return cp.LastBatch, true
}

// MarkPaused 标记为暂停
func (cm *CheckpointManager) MarkPaused(scanID int64) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	if cp, ok := cm.checkpoints[scanID]; ok {
		cp.PausedAt = time.Now()
		cm.persist()
	}
}

// MarkCompleted 标记为完成
func (cm *CheckpointManager) MarkCompleted(scanID int64) {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	delete(cm.checkpoints, scanID)
	cm.persist()
}

// persist 持久化到文件
func (cm *CheckpointManager) persist() error {
	data, err := json.MarshalIndent(cm.checkpoints, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cm.filePath, data, 0644)
}

// load 从文件加载
func (cm *CheckpointManager) load() {
	data, err := os.ReadFile(cm.filePath)
	if err != nil {
		return
	}
	json.Unmarshal(data, &cm.checkpoints)
}
