package concurrency

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// HealthSignal 健康评估结果
type HealthSignal int

const (
	HealthUnknown   HealthSignal = iota // 样本不足，无法判断
	HealthGood                          // 一切正常，可以提速
	HealthOK                            // 正常，维持现状
	HealthStressed                      // 有压力信号，轻微降速
	HealthCongested                     // 明确拥塞，大幅降速
)

func (h HealthSignal) String() string {
	switch h {
	case HealthGood:
		return "good"
	case HealthOK:
		return "ok"
	case HealthStressed:
		return "stressed"
	case HealthCongested:
		return "congested"
	default:
		return "unknown"
	}
}

// NetworkEnv 网络环境分类
type NetworkEnv int

const (
	EnvLAN      NetworkEnv = iota // 内网: RTT < 5ms, 丢包 < 1%
	EnvWAN                        // 局域网/专线: RTT 5~50ms, 丢包 < 5%
	EnvInternet                   // 公网: RTT 50~200ms
	EnvSlow                       // 慢速/高丢包: RTT > 200ms 或 丢包 > 10%
)

func (e NetworkEnv) String() string {
	switch e {
	case EnvLAN:
		return "LAN"
	case EnvWAN:
		return "WAN"
	case EnvInternet:
		return "Internet"
	case EnvSlow:
		return "Slow"
	default:
		return "Unknown"
	}
}

// AdaptivePool 自适应并发池（AIMD + 慢启动）
//
// 三阶段工作模式：
//  1. 慢启动：从 target/4 起步，每个检查周期翻倍，直到达到 target 或检测到拥塞
//  2. 稳态 AIMD：健康时加性增（+5% target），拥塞时乘性减（×0.5）
//  3. 恢复上限受 ceiling 约束，不会无限增长
//
// 健康评估基于两个信号：
//   - 资源耗尽率（fd/端口不足）
//   - RTT 趋势（fast EMA / slow EMA）
type AdaptivePool struct {
	metrics *ScanMetrics

	// 网络环境（影响健康评估阈值）
	networkEnv NetworkEnv

	// 并发控制
	target      int32 // 探测推荐的目标值
	ceiling     int32 // 绝对上限（用户指定或探测推荐）
	currentSize int32
	inflight    atomic.Int32
	wake        chan struct{}

	// 慢启动
	inSlowStart bool
	ssThreshold int32 // 慢启动阈值（拥塞后降为当前值）

	// 检查定时
	checkInterval time.Duration
	lastCheck     atomic.Int64 // UnixNano

	// 增量计算
	mu           sync.Mutex
	prevSnapshot MetricsSnapshot

	// lastReason 最近一次调整决策的可解释描述（4.4：升速/降速都要能回答“为什么”）
	lastReason string
	adjustMu   sync.Mutex
	lastHealth HealthSignal
	fixed      atomic.Bool
}

// NewAdaptivePool 创建自适应线程池
// target: 目标并发数（来自 NetworkProfile.RecommendConcurrency）
// ceiling: 最大并发上限
// metrics: 共享的扫描度量
func NewAdaptivePool(target, ceiling int, metrics *ScanMetrics, env ...NetworkEnv) *AdaptivePool {
	if ceiling < 1 {
		ceiling = 1
	}
	if target < 1 {
		target = 1
	}
	if target > ceiling {
		target = ceiling
	}
	// 慢启动初始值：target 的 25%，但不低于 10
	initial := target / 4
	if initial < 10 {
		initial = 10
	}
	if initial > target {
		initial = target
	}

	netEnv := EnvWAN
	if len(env) > 0 {
		netEnv = env[0]
	}

	return &AdaptivePool{
		metrics:       metrics,
		networkEnv:    netEnv,
		target:        int32(target),
		ceiling:       int32(ceiling),
		currentSize:   int32(initial),
		inSlowStart:   true,
		ssThreshold:   int32(target),
		checkInterval: 500 * time.Millisecond,
		wake:          make(chan struct{}, 1),
	}
}

// Cap 返回当前池容量
func (ap *AdaptivePool) Cap() int { return int(atomic.LoadInt32(&ap.currentSize)) }

func (ap *AdaptivePool) Ceiling() int { return int(atomic.LoadInt32(&ap.ceiling)) }

// Acquire applies the live capacity to each task, not just the next batch.
func (ap *AdaptivePool) Acquire(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		active := ap.inflight.Load()
		if active < int32(ap.Cap()) && ap.inflight.CompareAndSwap(active, active+1) {
			return nil
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-ap.wake:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func (ap *AdaptivePool) Release() {
	ap.inflight.Add(-1)
	select {
	case ap.wake <- struct{}{}:
	default:
	}
}

func (ap *AdaptivePool) SetFixedCapacity(size int) {
	ap.SetCap(size)
	ap.fixed.Store(true)
}

// SetCap 手动设置并发数上限
func (ap *AdaptivePool) SetCap(cap int) {
	if cap < 1 {
		cap = 1
	}
	ceiling := int(atomic.LoadInt32(&ap.ceiling))
	if cap > ceiling {
		cap = ceiling
	}
	atomic.StoreInt32(&ap.currentSize, int32(cap))
}

// MaybeAdjust 周期性检查并调整并发数，返回当前推荐的并发数
func (ap *AdaptivePool) MaybeAdjust() int {
	if ap.fixed.Load() {
		return ap.Cap()
	}
	last := ap.lastCheck.Load()
	now := time.Now().UnixNano()
	if now-last < int64(ap.checkInterval) {
		return int(atomic.LoadInt32(&ap.currentSize))
	}
	if !ap.lastCheck.CompareAndSwap(last, now) {
		return int(atomic.LoadInt32(&ap.currentSize))
	}

	ap.adjust()
	return int(atomic.LoadInt32(&ap.currentSize))
}

func (ap *AdaptivePool) adjust() {
	ap.adjustMu.Lock()
	defer ap.adjustMu.Unlock()
	health := ap.assessHealth()
	ap.mu.Lock()
	ap.lastHealth = health
	ap.mu.Unlock()
	if health == HealthUnknown {
		ap.setReason("no adjust: insufficient samples")
		return
	}

	// RTT 漂移微调：fast EMA 远高于 slow EMA 说明延迟持续恶化
	// 压低 target 让 AIMD 的天花板跟着降，而不是只靠乘性减
	if health == HealthStressed || health == HealthCongested {
		ap.maybeReduceTarget()
	}

	current := int(atomic.LoadInt32(&ap.currentSize))
	target := int(atomic.LoadInt32(&ap.target))
	ceiling := int(atomic.LoadInt32(&ap.ceiling))

	var newSize int
	var action string

	if ap.inSlowStart {
		newSize = ap.adjustSlowStart(health, current, target)
		if health == HealthCongested || health == HealthStressed {
			action = "slow-start abort"
		} else {
			action = "slow-start scale-up"
		}
	} else {
		newSize = ap.adjustAIMD(health, current, target)
		switch health {
		case HealthGood:
			action = "aimd scale-up" // 4.4: 恢复期加性增，决策原因可解释
		case HealthCongested:
			action = "aimd scale-down (x0.5)"
		case HealthStressed:
			action = "aimd ease-down (x0.85)"
		default:
			action = "aimd steady"
		}
	}

	// 下限：ceiling 的 5%，但不低于 10
	minSize := ceiling / 20
	if minSize < 10 {
		minSize = 10
	}

	if newSize < minSize {
		newSize = minSize
	}
	if newSize > ceiling {
		newSize = ceiling
	}

	if newSize != current {
		atomic.StoreInt32(&ap.currentSize, int32(newSize))
		ap.setReason(fmt.Sprintf("%s: %d -> %d (health=%s)", action, current, newSize, health))
	} else {
		ap.setReason(fmt.Sprintf("steady: %d (health=%s)", current, health))
	}
}

func (ap *AdaptivePool) setReason(reason string) {
	ap.mu.Lock()
	ap.lastReason = reason
	ap.mu.Unlock()
}

// LastAdjustReason 返回最近一次并发调整决策的可解释描述，
// 格式如 "aimd scale-up: 12 -> 17 (health=good)"（4.4：升速路径可解释日志）。
func (ap *AdaptivePool) LastAdjustReason() string {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	return ap.lastReason
}

func (ap *AdaptivePool) adjustSlowStart(health HealthSignal, current, target int) int {
	switch health {
	case HealthCongested, HealthStressed:
		// 退出慢启动，设置阈值
		ap.ssThreshold = int32(current)
		ap.inSlowStart = false
		return int(float64(current) * 0.5)
	default:
		// 翻倍
		newSize := current * 2
		if newSize >= target {
			newSize = target
			ap.inSlowStart = false
		}
		return newSize
	}
}

func (ap *AdaptivePool) adjustAIMD(health HealthSignal, current, target int) int {
	switch health {
	case HealthCongested:
		// 乘性减：×0.5
		newSize := int(float64(current) * 0.5)
		ap.ssThreshold = int32(newSize)
		return newSize
	case HealthStressed:
		// 温和降低：×0.85
		return int(float64(current) * 0.85)
	case HealthGood:
		// 加性增：+5% of target，至少 +1
		inc := target / 20
		if inc < 1 {
			inc = 1
		}
		return current + inc
	default:
		return current
	}
}

// assessHealth 综合健康评估
func (ap *AdaptivePool) assessHealth() HealthSignal {
	snap := ap.metrics.Snapshot()

	ap.mu.Lock()
	defer ap.mu.Unlock()
	prev := ap.prevSnapshot

	// 计算本周期增量
	deltaTotal := snap.Total() - prev.Total()
	deltaExhausted := snap.Exhausted - prev.Exhausted

	// 样本不足
	if deltaTotal < 30 {
		return HealthUnknown
	}
	// Preserve small windows until enough operations have accumulated. Otherwise
	// ten workers at a 500ms timeout can never reach 30 samples per 500ms tick.
	ap.prevSnapshot = snap

	exhaustRate := float64(deltaExhausted) / float64(deltaTotal)
	rttRatio := 1.0
	if snap.Connects-prev.Connects+snap.Refused-prev.Refused >= 5 {
		rttRatio = ap.metrics.RTTRatio()
	}

	// 阈值根据网络环境调整：内网收紧，公网放宽
	var congestExhaust, stressExhaust, congestRTT, stressRTT, goodRTT float64
	switch ap.networkEnv {
	case EnvLAN:
		congestExhaust, stressExhaust = 0.08, 0.03
		congestRTT, stressRTT, goodRTT = 1.8, 1.4, 1.15
	case EnvWAN:
		congestExhaust, stressExhaust = 0.15, 0.05
		congestRTT, stressRTT, goodRTT = 2.5, 1.8, 1.3
	default: // Internet / Slow
		congestExhaust, stressExhaust = 0.25, 0.10
		congestRTT, stressRTT, goodRTT = 3.5, 2.5, 1.5
	}

	switch {
	case exhaustRate > congestExhaust:
		return HealthCongested
	case rttRatio > congestRTT:
		return HealthCongested
	case exhaustRate > stressExhaust:
		return HealthStressed
	case rttRatio > stressRTT:
		return HealthStressed
	case exhaustRate < 0.01 && rttRatio < goodRTT:
		return HealthGood
	default:
		return HealthOK
	}
}

// maybeReduceTarget 当 RTT 持续恶化时压低 target
// 不低于 ceiling 的 20%，避免过度收缩
func (ap *AdaptivePool) maybeReduceTarget() {
	rttRatio := ap.metrics.RTTRatio()
	if rttRatio <= 3.0 {
		return
	}

	target := atomic.LoadInt32(&ap.target)
	ceiling := atomic.LoadInt32(&ap.ceiling)
	minTarget := ceiling / 5
	if minTarget < 10 {
		minTarget = 10
	}

	// 压低 10%
	newTarget := int32(float64(target) * 0.9)
	if newTarget < minTarget {
		newTarget = minTarget
	}
	if newTarget < target {
		atomic.StoreInt32(&ap.target, newTarget)
	}
}

// GetHealth 获取当前健康状态（用于日志）
func (ap *AdaptivePool) GetHealth() HealthSignal {
	ap.mu.Lock()
	defer ap.mu.Unlock()
	return ap.lastHealth
}

func (ap *AdaptivePool) InFlight() int { return int(ap.inflight.Load()) }

// Stats 返回当前统计信息
func (ap *AdaptivePool) Stats() PoolStats {
	ap.adjustMu.Lock()
	defer ap.adjustMu.Unlock()
	snap := ap.metrics.Snapshot()
	return PoolStats{
		CurrentSize: int(atomic.LoadInt32(&ap.currentSize)),
		Target:      int(atomic.LoadInt32(&ap.target)),
		Ceiling:     int(atomic.LoadInt32(&ap.ceiling)),
		InSlowStart: ap.inSlowStart,
		RTTRatio:    ap.metrics.RTTRatio(),
		TotalTasks:  snap.Total(),
		Exhausted:   snap.Exhausted,
	}
}

// PoolStats 并发池统计信息
type PoolStats struct {
	CurrentSize int
	Target      int
	Ceiling     int
	InSlowStart bool
	RTTRatio    float64
	TotalTasks  int64
	Exhausted   int64
}
