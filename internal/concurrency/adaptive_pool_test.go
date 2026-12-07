package concurrency

import (
	"strings"
	"testing"
	"time"
)

func TestAdaptivePoolInitialState(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(100, 200, metrics, EnvLAN)

	stats := pool.Stats()
	if stats.Target != 100 {
		t.Errorf("Target = %d, want 100", stats.Target)
	}
	if stats.Ceiling != 200 {
		t.Errorf("Ceiling = %d, want 200", stats.Ceiling)
	}
	if !stats.InSlowStart {
		t.Error("should start in slow start mode")
	}
	// 初始值应该是 target/4 = 25
	if stats.CurrentSize != 25 {
		t.Errorf("Initial CurrentSize = %d, want 25", stats.CurrentSize)
	}
}

func TestAdaptivePoolSlowStart(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(100, 200, metrics, EnvLAN)

	// 模拟健康状态（无耗尽，RTT 稳定）
	// 慢启动应该翻倍
	for i := 0; i < 5; i++ {
		// 添加足够的样本让 health assessment 有效
		for j := 0; j < 50; j++ {
			metrics.RecordConnect(2 * time.Millisecond)
		}
		pool.MaybeAdjust()
	}

	stats := pool.Stats()
	// 慢启动应该已经翻倍多次
	if stats.CurrentSize < 50 {
		t.Errorf("slow start CurrentSize = %d, want >= 50", stats.CurrentSize)
	}
}

func TestAdaptivePoolCeiling(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(50, 100, metrics, EnvLAN)

	// 设置一个超过 ceiling 的值
	pool.SetCap(150)
	if pool.Cap() != 100 {
		t.Errorf("Cap after SetCap(150) = %d, want 100 (ceiling)", pool.Cap())
	}

	// 设置一个合理的值
	pool.SetCap(80)
	if pool.Cap() != 80 {
		t.Errorf("Cap after SetCap(80) = %d, want 80", pool.Cap())
	}
}

func TestAdaptivePoolMaybeAdjust(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(100, 200, metrics, EnvLAN)

	// 第一次调用应该返回初始值
	cap := pool.MaybeAdjust()
	if cap <= 0 {
		t.Errorf("MaybeAdjust() = %d, want > 0", cap)
	}
}

func TestNetworkEnvString(t *testing.T) {
	tests := []struct {
		env  NetworkEnv
		want string
	}{
		{EnvLAN, "LAN"},
		{EnvWAN, "WAN"},
		{EnvInternet, "Internet"},
		{EnvSlow, "Slow"},
		{NetworkEnv(99), "Unknown"},
	}

	for _, tt := range tests {
		if got := tt.env.String(); got != tt.want {
			t.Errorf("NetworkEnv(%d).String() = %q, want %q", tt.env, got, tt.want)
		}
	}
}

func TestHealthSignalString(t *testing.T) {
	tests := []struct {
		h    HealthSignal
		want string
	}{
		{HealthGood, "good"},
		{HealthOK, "ok"},
		{HealthStressed, "stressed"},
		{HealthCongested, "congested"},
		{HealthUnknown, "unknown"},
	}

	for _, tt := range tests {
		if got := tt.h.String(); got != tt.want {
			t.Errorf("HealthSignal(%d).String() = %q, want %q", tt.h, got, tt.want)
		}
	}
}

func TestRecommendConcurrency(t *testing.T) {
	tests := []struct {
		name     string
		profile  NetworkProfile
		threads  int
		explicit bool
		wantMin  int
		wantMax  int
	}{
		{
			name: "LAN explicit",
			profile: NetworkProfile{
				Env:       EnvLAN,
				RTTMedian: 1 * time.Millisecond,
				LossRate:  0,
			},
			threads:  600,
			explicit: true,
			wantMin:  600,
			wantMax:  900,
		},
		{
			name: "WAN auto",
			profile: NetworkProfile{
				Env:       EnvWAN,
				RTTMedian: 20 * time.Millisecond,
				LossRate:  0.01,
			},
			threads:  600,
			explicit: false,
			wantMin:  500,
			wantMax:  700,
		},
		{
			name: "Slow network",
			profile: NetworkProfile{
				Env:       EnvSlow,
				RTTMedian: 500 * time.Millisecond,
				LossRate:  0.2,
			},
			threads:  600,
			explicit: true,
			wantMin:  10,
			wantMax:  600,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			target, ceiling := tt.profile.RecommendConcurrency(tt.threads, tt.explicit)
			if target < 10 {
				t.Errorf("target = %d, want >= 10", target)
			}
			if tt.explicit && ceiling != tt.threads {
				t.Errorf("ceiling = %d, want %d (user value)", ceiling, tt.threads)
			}
			if target > ceiling {
				t.Errorf("target %d > ceiling %d", target, ceiling)
			}
		})
	}
}

// forceAdjust 绕过 checkInterval 节流，强制执行一次调整决策（仅测试用）。
func forceAdjust(pool *AdaptivePool) {
	pool.lastCheck.Store(0)
	pool.MaybeAdjust()
}

// TestAIMDScaleDownThenScaleUp 4.4 验收：拥塞时降速，错误率/耗尽率恢复后
// 自动升速（慢启动中止 → AIMD 加性增），且每次决策都有可解释原因。
func TestAIMDScaleDownThenScaleUp(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(100, 200, metrics, EnvLAN)

	// 阶段一：拥塞信号（50% 耗尽率）→ 降速。
	for i := 0; i < 60; i++ {
		metrics.RecordConnect(2 * time.Millisecond)
		metrics.RecordExhausted()
	}
	before := pool.Cap()
	forceAdjust(pool)
	after := pool.Cap()
	if after >= before {
		t.Fatalf("拥塞后应降速: %d -> %d", before, after)
	}
	downReason := pool.LastAdjustReason()
	if !strings.Contains(downReason, "scale-down") && !strings.Contains(downReason, "abort") {
		t.Fatalf("降速原因不可解释: %q", downReason)
	}

	// 阶段二：恢复正常（无耗尽、RTT 稳定）→ 升速（加性增或慢启动重启）。
	for i := 0; i < 200; i++ {
		metrics.RecordConnect(2 * time.Millisecond)
	}
	forceAdjust(pool)
	recovered := pool.Cap()
	if recovered <= after {
		t.Fatalf("恢复后应升速: %d -> %d", after, recovered)
	}
	upReason := pool.LastAdjustReason()
	if !strings.Contains(upReason, "scale-up") {
		t.Fatalf("升速原因不可解释: %q", upReason)
	}

	// 升速不应突破 ceiling。
	for i := 0; i < 100; i++ {
		metrics.RecordConnect(2 * time.Millisecond)
		forceAdjust(pool)
	}
	if got := pool.Cap(); got > 200 {
		t.Fatalf("升速突破 ceiling: %d > 200", got)
	}
}

// TestLastAdjustReasonSteady 4.4 验收：样本不足与稳态也给出可解释决策。
func TestLastAdjustReasonSteady(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(100, 200, metrics, EnvLAN)

	// 样本不足 → 明确说明。
	forceAdjust(pool)
	if r := pool.LastAdjustReason(); !strings.Contains(r, "insufficient samples") {
		t.Fatalf("样本不足原因: %q", r)
	}

	// 先用拥塞退出慢启动，进入稳态 AIMD 阶段。
	for i := 0; i < 60; i++ {
		metrics.RecordConnect(2 * time.Millisecond)
		metrics.RecordExhausted()
	}
	forceAdjust(pool)

	// 压力边缘（耗尽率约 2%）→ HealthOK → steady。
	for i := 0; i < 100; i++ {
		metrics.RecordConnect(2 * time.Millisecond)
	}
	metrics.RecordExhausted()
	metrics.RecordExhausted()
	forceAdjust(pool)
	if r := pool.LastAdjustReason(); !strings.Contains(r, "steady") {
		t.Fatalf("稳态原因: %q", r)
	}
}
