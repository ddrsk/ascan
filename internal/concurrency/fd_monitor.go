package concurrency

/*
fd_monitor.go - 文件描述符监控

解决的问题：
- 大规模扫描时可能耗尽文件描述符
- 导致扫描失败或系统不稳定

设计原则：
- 跨平台支持（Unix/Windows）
- 主动监控，接近限制时降低并发
- 非阻塞检查，不影响扫描性能
*/

import (
	"sync/atomic"
)

// FDMonitor 文件描述符监控器
type FDMonitor struct {
	limit    int64 // 文件描述符限制
	used     int64 // 当前使用量
	threshold float64 // 告警阈值（0.0-1.0）
}

// NewFDMonitor 创建文件描述符监控器
func NewFDMonitor() *FDMonitor {
	return &FDMonitor{
		limit:     getFDLimit(),
		threshold: 0.8, // 80% 时开始告警
	}
}

// CanAllocate 检查是否可以分配新的文件描述符
func (m *FDMonitor) CanAllocate(count int) bool {
	if m.limit <= 0 {
		return true // 无法获取限制时允许分配
	}
	used := atomic.LoadInt64(&m.used)
	return float64(used+int64(count))/float64(m.limit) < m.threshold
}

// Allocated 标记已分配文件描述符
func (m *FDMonitor) Allocated(count int) {
	atomic.AddInt64(&m.used, int64(count))
}

// Released 标记已释放文件描述符
func (m *FDMonitor) Released(count int) {
	newVal := atomic.AddInt64(&m.used, -int64(count))
	if newVal < 0 {
		atomic.StoreInt64(&m.used, 0)
	}
}

// UsageRatio 返回使用率 (0.0-1.0)
func (m *FDMonitor) UsageRatio() float64 {
	if m.limit <= 0 {
		return 0
	}
	return float64(atomic.LoadInt64(&m.used)) / float64(m.limit)
}

// Remaining 返回剩余可用数量
func (m *FDMonitor) Remaining() int64 {
	used := atomic.LoadInt64(&m.used)
	remaining := m.limit - int64(float64(m.limit)*m.threshold) - used
	if remaining < 0 {
		return 0
	}
	return remaining
}

// IsNearLimit 是否接近限制
func (m *FDMonitor) IsNearLimit() bool {
	return m.UsageRatio() > m.threshold
}

// FDLimit 返回平台 fd 上限原始值（P14-L6: 启动检查用）。
func (m *FDMonitor) FDLimit() int64 {
	return m.limit
}

// getFDLimit 获取文件描述符限制（平台相关实现见 fd_limit_unix.go / fd_limit_windows.go）。
func getFDLimit() int64 {
	// P14-L6: 各平台真实/估算 fd 上限，替代原硬编码假值
	return platformFDLimit()
}
