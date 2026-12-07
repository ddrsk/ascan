package portscan

import "testing"

// TestFailureRate 失败率计算。
func TestFailureRate(t *testing.T) {
	cases := []struct {
		name     string
		scanned  int64
		errs     int64
		timeouts int64
		want     float64
	}{
		{"no samples", 0, 10, 10, 0},
		{"clean scan", 1000, 0, 0, 0},
		{"5 percent", 1000, 30, 20, 5},
		{"20 percent", 1000, 100, 100, 20},
		{"all failed", 100, 60, 40, 100},
		{"only errors", 200, 50, 0, 25},
		{"only timeouts", 200, 0, 50, 25},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := failureRate(c.scanned, c.errs, c.timeouts)
			if got != c.want {
				t.Fatalf("failureRate(%d,%d,%d) = %.2f, want %.2f", c.scanned, c.errs, c.timeouts, got, c.want)
			}
		})
	}
}

// TestFailureAdvice 告警建议按失败构成区分。
func TestFailureAdvice(t *testing.T) {
	// 超时主导（黑洞/限速设备）
	adv := failureAdvice(10, 100)
	if want := "timeout-dominated"; !contains(adv, want) {
		t.Fatalf("advice for timeout-dominant = %q, want contains %q", adv, want)
	}
	// 错误主导（资源耗尽）
	adv = failureAdvice(100, 10)
	if want := "error-dominated"; !contains(adv, want) {
		t.Fatalf("advice for error-dominant = %q, want contains %q", adv, want)
	}
	// 混合
	adv = failureAdvice(50, 50)
	if want := "mixed"; !contains(adv, want) {
		t.Fatalf("advice for mixed = %q, want contains %q", adv, want)
	}
}

// TestFailureRateThresholds 阈值语义与 ROADMAP P14-L5 对齐（5% 提示 / 20% 严重）。
func TestFailureRateThresholds(t *testing.T) {
	if failureRateThresholdWarn != 5.0 {
		t.Fatalf("warn threshold = %.1f, want 5.0", failureRateThresholdWarn)
	}
	if failureRateThresholdCritical != 20.0 {
		t.Fatalf("critical threshold = %.1f, want 20.0", failureRateThresholdCritical)
	}

	// 边界值
	rate := failureRate(100, 5, 0) // 恰好 5%
	if rate != failureRateThresholdWarn {
		t.Fatalf("5/100 = %.1f, want exactly warn threshold", rate)
	}
	rate = failureRate(100, 10, 10) // 恰好 20%
	if rate != failureRateThresholdCritical {
		t.Fatalf("20/100 = %.1f, want exactly critical threshold", rate)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
