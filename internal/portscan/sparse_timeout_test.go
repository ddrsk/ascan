package portscan

import (
	"ascan/internal/concurrency"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type sparseTimeoutDialer struct{ calls, active, peak atomic.Int32 }

func (d *sparseTimeoutDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	call := d.calls.Add(1)
	active := d.active.Add(1)
	defer d.active.Add(-1)
	for old := d.peak.Load(); active > old; old = d.peak.Load() {
		if d.peak.CompareAndSwap(old, active) {
			break
		}
	}
	if call%32 == 0 {
		return nil, syscall.ECONNREFUSED
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, context.DeadlineExceeded
	}
}

func TestSparseTimeoutBatchEscapesTenWorkersWithoutManualGrowth(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	dialer := &sparseTimeoutDialer{}
	ctx := &pipeline.Context{Config: config.DefaultConfig(), Logger: log.New("ERROR", true, true, io.Discard), ProxyDialer: dialer}
	metrics := concurrency.NewScanMetrics()
	pool := concurrency.NewAdaptivePool(300, 300, metrics, concurrency.EnvWAN)
	pool.SetCap(10) // Historical startup, not a manual growth operation.
	batch := make([]scanTask, 80)
	for i := range batch {
		batch[i] = scanTask{host: "192.0.2.1", port: 10000 + i}
	}
	var mu sync.Mutex
	var open, scanned, errs, timeouts int64
	start := time.Now()
	runBatchAdaptive(parent, ctx, batch, pool, nil, time.Second, &mu, &open, &scanned, &errs, &timeouts, metrics, nil)
	if parent.Err() != nil {
		t.Fatal("sparse batch did not finish within its local-test budget")
	}
	if scanned != 80 || dialer.calls.Load() != 80 || errs != 0 || timeouts < 70 {
		t.Fatalf("scanned=%d calls=%d errors=%d timeouts=%d", scanned, dialer.calls.Load(), errs, timeouts)
	}
	if dialer.peak.Load() <= 10 || dialer.peak.Load() > 300 {
		t.Fatalf("controller failed to recover safely: peak=%d", dialer.peak.Load())
	}
	t.Logf("80 synthetic tasks, mostly 500ms timeouts: peak=%d final_capacity=%d elapsed=%s", dialer.peak.Load(), pool.Cap(), time.Since(start).Round(time.Millisecond))
}
