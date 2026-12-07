package portscan

import (
	"fmt"
	"sync"
	"time"

	"ascan/internal/pipeline"
)

// blackholeThreshold 连续超时达到该次数时，将主机标记为疑似黑洞。
// 标记仅用于诊断，不放大所有剩余端口的超时，也不跳过任务。
const blackholeThreshold = 8

// blackholeTracker 主机级黑洞退避跟踪器。
// 记录每台主机的连续超时序列：非超时结果（开放/拒绝/错误）立即重置序列。
type blackholeTracker struct {
	mu       sync.Mutex
	streaks  map[string]int
	marked   map[string]bool
	reported bool
}

func newBlackholeTracker() *blackholeTracker {
	return &blackholeTracker{
		streaks: make(map[string]int),
		marked:  make(map[string]bool),
	}
}

// timeoutFor preserves the stage timeout, including any explicitly enabled RTT adjustment.
func (t *blackholeTracker) timeoutFor(host string, base time.Duration) time.Duration {
	return base
}

// record 记录一次扫描结果，维护主机级连续超时序列。
// 首次跨过阈值时打标（blackhole_suspected）。
func (t *blackholeTracker) record(host string, outcome scanOutcome) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if outcome == outcomeTimeout {
		t.streaks[host]++
		if t.streaks[host] >= blackholeThreshold && !t.marked[host] {
			t.marked[host] = true
		}
		return
	}
	if outcome == outcomeOpen || outcome == outcomeClosed {
		delete(t.streaks, host)
		delete(t.marked, host)
	}
}

// Count 返回被标记为疑似黑洞的主机数。
func (t *blackholeTracker) Count() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.marked)
}

// Report 阶段末输出黑洞退避统计（报告可显示被退避目标数量）。
func (t *blackholeTracker) Report(ctx *pipeline.Context) {
	if t == nil || ctx == nil {
		return
	}
	t.mu.Lock()
	n := len(t.marked)
	t.reported = true
	t.mu.Unlock()
	if n > 0 {
		logScan(ctx, "WARN", "PortScan", fmt.Sprintf(
			"blackhole diagnostics: %d host(s) marked blackhole_suspected after >=%d consecutive timeouts; normal per-port timeout retained, no targets or requested ports dropped",
			n, blackholeThreshold))
	}
}
