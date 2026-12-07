package concurrency

import "fmt"

// FDLimitAdvice P14-L6: 启动时检查 fd 上限与线程配置的匹配度
// （原 cmd/ascan fdLimitAdvice，ROADMAP 4.5 下沉）。
// 返回告警文本（空串表示无风险）。
// 经验法则：每线程峰值约 2-3 个 socket fd，建议 fd 上限 ≥ 线程数 × 4。
func FDLimitAdvice(threads int) string {
	if threads <= 0 {
		threads = 600
	}
	monitor := NewFDMonitor()
	limitRaw := monitor.FDLimit()
	required := int64(threads) * 4
	if limitRaw >= required {
		return ""
	}
	return fmt.Sprintf("fd 上限 %d 低于建议值 %d (threads=%d x4): 大规模扫描建议提升 ulimit -n 或降低 -threads，避免扫描中途 fd 耗尽",
		limitRaw, required, threads)
}
