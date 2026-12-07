package portscan

import (
	"os"
	"testing"
	"time"

	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
)

// newBlackholeTestContext 构造黑洞退避测试用的 pipeline 上下文。
func newBlackholeTestContext(t *testing.T) *pipeline.Context {
	t.Helper()
	tmp, err := os.CreateTemp("", "ascan-bh-*.txt")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	t.Cleanup(func() { os.Remove(tmp.Name()) })
	_ = tmp.Close()

	cfg := config.DefaultConfig()
	return &pipeline.Context{
		Config: cfg,
		Logger: log.New("ERROR", true, true, os.Stdout),
	}
}

// Filtered hosts must not double the cost of every remaining port.
func TestBlackholeMarkAndSlowLane(t *testing.T) {
	bh := newBlackholeTracker()

	host := "10.0.0.1"
	base := 3 * time.Second

	// 阈值以下：不打标，不放大。
	for i := 0; i < blackholeThreshold-1; i++ {
		bh.record(host, outcomeTimeout)
	}
	if bh.Count() != 0 {
		t.Fatalf("marked before threshold: count = %d, want 0", bh.Count())
	}
	if got := bh.timeoutFor(host, base); got != base {
		t.Fatalf("timeout before threshold = %v, want %v", got, base)
	}

	// 达到阈值：打标 + slow lane。
	bh.record(host, outcomeTimeout)
	if bh.Count() != 1 {
		t.Fatalf("marked at threshold: count = %d, want 1", bh.Count())
	}
	if got := bh.timeoutFor(host, base); got != base {
		t.Fatalf("timeout after mark = %v, want %v", got, base)
	}

	// 其他主机不受影响。
	if got := bh.timeoutFor("10.0.0.2", base); got != base {
		t.Fatalf("unrelated host timeout = %v, want %v", got, base)
	}
}

// TestBlackholeResetOnReachable：非超时结果（开放/拒绝/错误）立即重置连续超时序列。
func TestBlackholeResetOnReachable(t *testing.T) {
	bh := newBlackholeTracker()
	host := "10.0.0.3"

	for i := 0; i < blackholeThreshold-1; i++ {
		bh.record(host, outcomeTimeout)
	}
	// 任意非超时结果重置序列。
	bh.record(host, outcomeOpen)
	bh.record(host, outcomeTimeout)
	if bh.Count() != 0 {
		t.Fatalf("streak not reset by open: count = %d, want 0", bh.Count())
	}

	// 重置后累积到阈值-1（含重置后的那 1 次）不打标。
	for i := 0; i < blackholeThreshold-2; i++ {
		bh.record(host, outcomeTimeout)
	}
	if bh.Count() != 0 {
		t.Fatalf("marked before full re-streak: count = %d, want 0", bh.Count())
	}
	bh.record(host, outcomeRefusedUnused())
	if bh.Count() != 0 {
		t.Fatalf("refused should also reset: count = %d, want 0", bh.Count())
	}
	bh.record(host, outcomeTimeout)
	for i := 0; i < blackholeThreshold-1; i++ {
		bh.record(host, outcomeTimeout)
	}
	if bh.Count() != 1 {
		t.Fatalf("expected mark after fresh streak: count = %d, want 1", bh.Count())
	}
}

// outcomeRefusedUnused 辅助：显式使用 outcomeClosed 语义（端口关闭=主机可达）。
func outcomeRefusedUnused() scanOutcome { return outcomeClosed }

// TestBlackholeReportOnlyWhenMarked：无标记时 Report 不输出，有标记时输出统计。
func TestBlackholeReportOnlyWhenMarked(t *testing.T) {
	pc := newBlackholeTestContext(t)

	// 无标记：不 panic、不输出。
	bh := newBlackholeTracker()
	bh.Report(pc)

	// 有标记：输出（走 logScan，只验证不 panic 与计数）。
	for i := 0; i < blackholeThreshold; i++ {
		bh.record("10.0.0.9", outcomeTimeout)
	}
	if bh.Count() != 1 {
		t.Fatalf("count = %d, want 1", bh.Count())
	}
	bh.Report(pc)
}

func TestBlackholeMarkClearsAfterPositiveResponse(t *testing.T) {
	bh := newBlackholeTracker()
	for i := 0; i < blackholeThreshold; i++ {
		bh.record("host", outcomeTimeout)
	}
	bh.record("host", outcomeError)
	if bh.Count() != 1 {
		t.Fatal("generic error incorrectly proved reachability")
	}
	bh.record("host", outcomeClosed)
	if bh.Count() != 0 {
		t.Fatal("reachable host retained permanent blackhole mark")
	}
}
