package concurrency

import (
	"context"
	"testing"
	"time"
)

func TestAdaptiveCapacityTakesEffectDuringWork(t *testing.T) {
	pool := NewAdaptivePool(4, 4, NewScanMetrics())
	pool.SetCap(1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := pool.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	acquired := make(chan error, 1)
	go func() { acquired <- pool.Acquire(ctx) }()
	select {
	case <-acquired:
		t.Fatal("capacity limit ignored")
	case <-time.After(20 * time.Millisecond):
	}
	pool.SetCap(4)
	select {
	case err := <-acquired:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("growth did not affect pending work")
	}
	pool.Release()
	pool.Release()
}

func TestAdaptiveCapacityWaitIsCancelable(t *testing.T) {
	pool := NewAdaptivePool(1, 1, NewScanMetrics())
	if err := pool.Acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer pool.Release()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := pool.Acquire(ctx); err != context.Canceled {
		t.Fatalf("got %v", err)
	}
}

func TestFilteredLANDoesNotCollapseConcurrency(t *testing.T) {
	p := &NetworkProfile{Env: EnvSlow, RTTP95: 3 * time.Millisecond, RTTMedian: time.Millisecond, LossRate: 0.95, Samples: 4}
	target, ceiling := p.RecommendConcurrency(300, true)
	if target < 150 || target > 300 || ceiling != 300 {
		t.Fatalf("target=%d ceiling=%d", target, ceiling)
	}
}

func TestPortTimeoutUsesObservedLatencyAndHonorsUpperBound(t *testing.T) {
	a := NewAdaptiveTimeout(3*time.Second, EnvLAN)
	a.UpdateRTT(2*time.Millisecond, 5*time.Millisecond)
	if got := a.GetPortScanTimeout(); got != 500*time.Millisecond {
		t.Fatalf("LAN timeout=%s", got)
	}
	a = NewAdaptiveTimeout(100*time.Millisecond, EnvSlow)
	a.UpdateEnv(EnvSlow)
	if got := a.GetPortScanTimeout(); got > 100*time.Millisecond {
		t.Fatalf("configured bound exceeded: %s", got)
	}
}
