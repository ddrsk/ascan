package aggregator

import (
	"testing"
	"time"
)

// 本测试锁定 ROADMAP 4.5 下沉后的 ApplyTimes 行为（原 cmd/ascan applyScanTimes）。

func TestReportApplyTimes(t *testing.T) {
	start := time.Date(2026, 9, 20, 10, 0, 0, 0, time.UTC)
	end := start.Add(2 * time.Hour)

	r := &Report{ScanTime: start}
	r.ApplyTimes(start, end)
	if !r.EndTime.Equal(end) {
		t.Fatalf("EndTime = %v, want %v", r.EndTime, end)
	}
	if r.Duration != 2*time.Hour {
		t.Fatalf("Duration = %v, want 2h", r.Duration)
	}
}

func TestReportApplyTimesZeroStart(t *testing.T) {
	existing := time.Date(2026, 9, 20, 8, 0, 0, 0, time.UTC)
	r := &Report{ScanTime: existing}
	r.ApplyTimes(time.Time{}, time.Time{})
	// 零值 startTime 保留原 ScanTime
	if !r.ScanTime.Equal(existing) {
		t.Fatalf("ScanTime = %v, want %v", r.ScanTime, existing)
	}
	// 零值 endTime 回退为当前时间
	if r.EndTime.IsZero() {
		t.Fatal("EndTime should fall back to now")
	}
	// 时区/系统时间可能导致回退时间早于 ScanTime，原逻辑仅在 EndTime 晚于
	// ScanTime 时才更新 Duration，此处只验证不 panic 且 EndTime 已设置。
}

func TestReportApplyTimesNilReceiver(t *testing.T) {
	var r *Report
	r.ApplyTimes(time.Now(), time.Now()) // 不应 panic
}
