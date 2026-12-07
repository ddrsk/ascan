package concurrency

import (
	"testing"
	"time"
)

func TestLoggedSparseNetworkDoesNotRecommendElevenWorkers(t *testing.T) {
	rtts := []time.Duration{time.Millisecond, 2 * time.Millisecond, 3 * time.Millisecond, 4 * time.Millisecond, 5 * time.Millisecond,
		5096600 * time.Nanosecond, 6 * time.Millisecond, 7 * time.Millisecond, 8 * time.Millisecond, 700 * time.Millisecond}
	p := classifyNetwork(rtts, 70, 80)
	target, ceiling := p.RecommendConcurrency(300, true)
	if p.Env == EnvSlow || target < 150 || ceiling != 300 {
		t.Fatalf("fast sparse network classified as %s: target=%d ceiling=%d median=%s p95=%s unanswered=%.1f%%", p.Env, target, ceiling, p.RTTMedian, p.RTTP95, p.LossRate*100)
	}
	t.Logf("median=%s p95=%s unanswered=%.1f%% env=%s target=%d ceiling=%d", p.RTTMedian, p.RTTP95, p.LossRate*100, p.Env, target, ceiling)
}

func TestLowRateWindowsAccumulateInsteadOfStayingAtTen(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(300, 300, metrics, EnvWAN)
	pool.SetCap(10)
	for window := 1; window <= 18; window++ {
		for i := 0; i < 10; i++ {
			metrics.RecordTimeout()
		}
		forceAdjust(pool)
		if window == 3 && pool.Cap() <= 10 {
			t.Fatal("10 samples per window were discarded forever")
		}
	}
	if pool.Cap() < 150 || pool.Cap() > 300 {
		t.Fatalf("sparse recovery capacity=%d", pool.Cap())
	}
	t.Logf("18 low-rate windows: capacity=%d", pool.Cap())
}

func TestSparseResourceFailuresStillReduceCapacity(t *testing.T) {
	metrics := NewScanMetrics()
	pool := NewAdaptivePool(300, 300, metrics, EnvWAN)
	pool.SetCap(150)
	for window := 0; window < 3; window++ {
		for i := 0; i < 10; i++ {
			metrics.RecordExhausted()
		}
		forceAdjust(pool)
	}
	if pool.Cap() >= 150 {
		t.Fatal("resource failures failed to trigger backoff")
	}
}

func TestNoResponsesAreNotReportedAsZeroUnanswered(t *testing.T) {
	p := classifyNetwork(nil, 80, 80)
	if p.Samples != 0 || p.LossRate != 1 || p.RTTMedian != 0 {
		t.Fatalf("fabricated network samples: %+v", p)
	}
}

func TestActuallySlowResponsesRemainSlow(t *testing.T) {
	p := classifyNetwork([]time.Duration{400 * time.Millisecond, 500 * time.Millisecond, 600 * time.Millisecond}, 0, 3)
	if p.Env != EnvSlow {
		t.Fatalf("slow network became %s", p.Env)
	}
	target, _ := p.RecommendConcurrency(300, true)
	if target >= 300 {
		t.Fatal("slow response latency no longer affects initial concurrency")
	}
}
