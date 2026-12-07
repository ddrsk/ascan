package aggregator

import "time"

// ApplyTimes 设置报告起止时间并计算耗时（原 cmd/ascan applyScanTimes，ROADMAP 4.5 下沉）。
// startTime 为零值时保留报告原 ScanTime；endTime 为零值时取当前时间。
func (r *Report) ApplyTimes(startTime, endTime time.Time) {
	if r == nil {
		return
	}
	if !startTime.IsZero() {
		r.ScanTime = startTime
	}
	if endTime.IsZero() {
		endTime = time.Now()
	}
	r.EndTime = endTime
	if !r.ScanTime.IsZero() && r.EndTime.After(r.ScanTime) {
		r.Duration = r.EndTime.Sub(r.ScanTime)
	}
}
