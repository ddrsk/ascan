package concurrency

/*
adaptive_timeout.go - 自适应超时调整

解决的问题：
- 固定超时不适应不同网络环境
- LAN 环境超时过长浪费时间
- Internet 环境超时过短导致漏检

设计原则：
- 根据网络环境自动调整超时
- 端口扫描和插件执行分别调整
- 平滑过渡，避免剧烈波动
*/

import (
	"sync"
	"sync/atomic"
	"time"
)

// AdaptiveTimeout 自适应超时控制器
type AdaptiveTimeout struct {
	mu sync.RWMutex

	// 基础超时
	baseTimeout time.Duration

	// 网络环境
	env NetworkEnv

	// RTT 统计
	rttMedian time.Duration
	rttP95    time.Duration

	// 当前超时
	currentTimeout time.Duration

	// 调整历史
	lastAdjust  time.Time
	adjustCount int64
}

// NewAdaptiveTimeout 创建自适应超时控制器
func NewAdaptiveTimeout(baseTimeout time.Duration, env NetworkEnv) *AdaptiveTimeout {
	return &AdaptiveTimeout{
		baseTimeout:    baseTimeout,
		env:            env,
		currentTimeout: baseTimeout,
		lastAdjust:     time.Now(),
	}
}

// GetTimeout 获取当前超时值
func (at *AdaptiveTimeout) GetTimeout() time.Duration {
	at.mu.RLock()
	defer at.mu.RUnlock()
	return at.currentTimeout
}

// GetPortScanTimeout 获取端口扫描超时
func (at *AdaptiveTimeout) GetPortScanTimeout() time.Duration {
	at.mu.RLock()
	defer at.mu.RUnlock()

	// 端口扫描使用较短的超时
	timeout := at.currentTimeout / 2
	if timeout < 500*time.Millisecond {
		timeout = 500 * time.Millisecond
	}
	// Response time, not the number of filtered ports, sets a useful LAN wait.
	// Keep a conservative margin; never exceed the configured connection timeout.
	if at.rttP95 > 0 {
		observed := at.rttP95 * 8
		if observed < 500*time.Millisecond {
			observed = 500 * time.Millisecond
		}
		if observed < timeout {
			timeout = observed
		}
	}
	if at.baseTimeout > 0 && timeout > at.baseTimeout {
		timeout = at.baseTimeout
	}
	return timeout
}

// GetPluginTimeout 获取插件执行超时
func (at *AdaptiveTimeout) GetPluginTimeout() time.Duration {
	at.mu.RLock()
	defer at.mu.RUnlock()

	// 插件执行使用较长的超时
	timeout := at.currentTimeout * 2
	if timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	return timeout
}

// UpdateRTT 更新 RTT 统计
func (at *AdaptiveTimeout) UpdateRTT(median, p95 time.Duration) {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.rttMedian = median
	at.rttP95 = p95

	// 根据 RTT 调整超时
	at.adjustByRTT()
}

// UpdateEnv 更新网络环境
func (at *AdaptiveTimeout) UpdateEnv(env NetworkEnv) {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.env = env
	at.adjustByEnv()
}

// adjustByRTT 根据 RTT 调整超时
func (at *AdaptiveTimeout) adjustByRTT() {
	if at.rttMedian <= 0 {
		return
	}

	// 基于 RTT 的超时调整
	// 超时 = 基础超时 * (1 + RTT/100ms)
	factor := 1.0 + float64(at.rttMedian.Milliseconds())/100.0
	newTimeout := time.Duration(float64(at.baseTimeout) * factor)

	// 限制范围
	if newTimeout < 1*time.Second {
		newTimeout = 1 * time.Second
	}
	if newTimeout > 30*time.Second {
		newTimeout = 30 * time.Second
	}

	// 平滑过渡
	if at.currentTimeout != newTimeout {
		at.currentTimeout = (at.currentTimeout*3 + newTimeout) / 4
		atomic.AddInt64(&at.adjustCount, 1)
		at.lastAdjust = time.Now()
	}
}

// adjustByEnv 根据网络环境调整超时
func (at *AdaptiveTimeout) adjustByEnv() {
	var factor float64

	switch at.env {
	case EnvLAN:
		factor = 0.5 // LAN 环境使用较短超时
	case EnvWAN:
		factor = 1.0 // WAN 环境使用基础超时
	case EnvInternet:
		factor = 1.5 // Internet 环境使用较长超时
	case EnvSlow:
		factor = 2.5 // 慢速网络使用更长超时
	default:
		factor = 1.0
	}

	newTimeout := time.Duration(float64(at.baseTimeout) * factor)

	// 平滑过渡
	if at.currentTimeout != newTimeout {
		at.currentTimeout = (at.currentTimeout*3 + newTimeout) / 4
		atomic.AddInt64(&at.adjustCount, 1)
		at.lastAdjust = time.Now()
	}
}

// Stats 返回统计信息
func (at *AdaptiveTimeout) Stats() TimeoutStats {
	at.mu.RLock()
	defer at.mu.RUnlock()

	return TimeoutStats{
		BaseTimeout: at.baseTimeout,
		Current:     at.currentTimeout,
		RTTMedian:   at.rttMedian,
		RTTP95:      at.rttP95,
		Env:         at.env,
		AdjustCount: atomic.LoadInt64(&at.adjustCount),
		LastAdjust:  at.lastAdjust,
	}
}

// TimeoutStats 超时统计
type TimeoutStats struct {
	BaseTimeout time.Duration
	Current     time.Duration
	RTTMedian   time.Duration
	RTTP95      time.Duration
	Env         NetworkEnv
	AdjustCount int64
	LastAdjust  time.Time
}
