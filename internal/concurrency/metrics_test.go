package concurrency

import (
	"testing"
	"time"
)

func TestScanMetricsRecordConnect(t *testing.T) {
	m := NewScanMetrics()
	m.RecordConnect(10 * time.Millisecond)

	if m.Connects() != 1 {
		t.Errorf("Connects = %d, want 1", m.Connects())
	}
	if m.Total() != 1 {
		t.Errorf("Total = %d, want 1", m.Total())
	}
}

func TestScanMetricsRecordRefused(t *testing.T) {
	m := NewScanMetrics()
	m.RecordRefused(5 * time.Millisecond)

	if m.Refused() != 1 {
		t.Errorf("Refused = %d, want 1", m.Refused())
	}
}

func TestScanMetricsRecordTimeout(t *testing.T) {
	m := NewScanMetrics()
	m.RecordTimeout()

	if m.Timeouts() != 1 {
		t.Errorf("Timeouts = %d, want 1", m.Timeouts())
	}
}

func TestScanMetricsRecordExhausted(t *testing.T) {
	m := NewScanMetrics()
	m.RecordExhausted()

	if m.Exhausted() != 1 {
		t.Errorf("Exhausted = %d, want 1", m.Exhausted())
	}
}

func TestScanMetricsRTTRatio(t *testing.T) {
	m := NewScanMetrics()

	// 样本不足时返回 1.0
	if r := m.RTTRatio(); r != 1.0 {
		t.Errorf("RTTRatio() with few samples = %f, want 1.0", r)
	}

	// 添加足够的样本（相同 RTT）
	for i := 0; i < 30; i++ {
		m.RecordConnect(10 * time.Millisecond)
	}

	// 稳定状态下 RTTRatio 应接近 1.0
	ratio := m.RTTRatio()
	if ratio < 0.9 || ratio > 1.1 {
		t.Errorf("stable RTTRatio = %f, want ~1.0", ratio)
	}
}

func TestScanMetricsRTTRatioIncrease(t *testing.T) {
	m := NewScanMetrics()

	// 先建立基线
	for i := 0; i < 30; i++ {
		m.RecordConnect(10 * time.Millisecond)
	}

	// 模拟 RTT 突增
	for i := 0; i < 20; i++ {
		m.RecordConnect(100 * time.Millisecond)
	}

	ratio := m.RTTRatio()
	if ratio < 1.5 {
		t.Errorf("RTT increase RTTRatio = %f, want > 1.5", ratio)
	}
}

func TestScanMetricsSnapshot(t *testing.T) {
	m := NewScanMetrics()
	m.RecordConnect(10 * time.Millisecond)
	m.RecordRefused(5 * time.Millisecond)
	m.RecordTimeout()

	snap := m.Snapshot()
	if snap.Connects != 1 {
		t.Errorf("Snapshot.Connects = %d, want 1", snap.Connects)
	}
	if snap.Refused != 1 {
		t.Errorf("Snapshot.Refused = %d, want 1", snap.Refused)
	}
	if snap.Timeouts != 1 {
		t.Errorf("Snapshot.Timeouts = %d, want 1", snap.Timeouts)
	}
	if snap.Total() != 3 {
		t.Errorf("Snapshot.Total() = %d, want 3", snap.Total())
	}
}
