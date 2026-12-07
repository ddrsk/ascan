package portscan

import (
	"ascan/internal/concurrency"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type gatedBatchDialer struct {
	active       atomic.Int32
	peak         atomic.Int32
	calls        atomic.Int32
	initial      chan struct{}
	expanded     chan struct{}
	release      chan struct{}
	initialOnce  sync.Once
	expandedOnce sync.Once
}

func (d *gatedBatchDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	d.calls.Add(1)
	active := d.active.Add(1)
	defer d.active.Add(-1)
	for old := d.peak.Load(); active > old; old = d.peak.Load() {
		if d.peak.CompareAndSwap(old, active) {
			break
		}
	}
	if active >= 10 {
		d.initialOnce.Do(func() { close(d.initial) })
	}
	if active >= 30 {
		d.expandedOnce.Do(func() { close(d.expanded) })
	}
	select {
	case <-d.release:
		return nil, syscall.ECONNREFUSED
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func TestBatchUsesCapacityGrowthBeforeBatchCompletes(t *testing.T) {
	parent, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	d := &gatedBatchDialer{initial: make(chan struct{}), expanded: make(chan struct{}), release: make(chan struct{})}
	var release sync.Once
	defer release.Do(func() { close(d.release) })
	cfg := config.DefaultConfig()
	ctx := &pipeline.Context{Config: cfg, Logger: log.New("ERROR", true, true, io.Discard), ProxyDialer: d}
	metrics := concurrency.NewScanMetrics()
	pool := concurrency.NewAdaptivePool(40, 40, metrics)
	pool.SetCap(10)
	batch := make([]scanTask, 80)
	for i := range batch {
		batch[i] = scanTask{host: "192.0.2.1", port: 10000 + i}
	}
	var mu sync.Mutex
	var open, scanned, errs, timeouts int64
	done := make(chan struct{})
	go func() {
		runBatchAdaptive(parent, ctx, batch, pool, nil, 2*time.Second, &mu, &open, &scanned, &errs, &timeouts, metrics, nil)
		close(done)
	}()
	select {
	case <-d.initial:
	case <-parent.Done():
		t.Fatal("initial work did not start")
	}
	if d.peak.Load() > 10 {
		t.Fatal("initial concurrency ignored")
	}
	pool.SetCap(40)
	select {
	case <-d.expanded:
	case <-parent.Done():
		t.Fatal("in-batch concurrency stayed frozen at initial capacity")
	}
	release.Do(func() { close(d.release) })
	select {
	case <-done:
	case <-parent.Done():
		t.Fatal("batch failed to drain")
	}
	if scanned != 80 || d.calls.Load() != 80 || errs != 0 || timeouts != 0 {
		t.Fatalf("tasks=%d calls=%d errors=%d timeouts=%d", scanned, d.calls.Load(), errs, timeouts)
	}
}

func TestClosedLoopbackPortIsNotScanFailure(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if got := scanPort(context.Background(), "127.0.0.1", port, time.Second, nil, "", nil, nil); got != outcomeClosed {
		t.Fatalf("closed port reported outcome %d", got)
	}
}

func TestProxyDialRespectsPerPortTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	got := scanPort(ctx, "192.0.2.1", 12345, 40*time.Millisecond, nil, "", deadlineDialer{}, nil)
	if got != outcomeTimeout || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("outcome=%d elapsed=%s", got, time.Since(start))
	}
}

type deadlineDialer struct{}

func (deadlineDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestPortProgressShowsRateAndEstimate(t *testing.T) {
	if got := portScanPace(1000, 6000, 500, 5*time.Second); got != ", rate=100 tasks/s, eta~50s" {
		t.Fatal(got)
	}
}

func TestHundredHostsFullPortTaskSpaceStaysStreaming(t *testing.T) {
	hosts := make([]string, 100)
	for i := range hosts {
		hosts[i] = fmt.Sprintf("192.0.2.%d", i+1)
	}
	it := newTaskIterator(hosts, config.ParsePorts("all"))
	if it.Total() != 6553500 {
		t.Fatalf("task total=%d", it.Total())
	}
	scanner := newTaskBatchScanner(it, defaultBatchSize)
	batch, ok := scanner.Next()
	if !ok || len(batch) != defaultBatchSize {
		t.Fatal("first bounded batch missing")
	}
	it.Seek(99, 65534)
	host, port, ok := it.Next()
	if !ok || host != "192.0.2.100" || port != 65535 {
		t.Fatalf("last task=%s:%d", host, port)
	}
	if _, _, ok = it.Next(); ok {
		t.Fatal("iterator repeated its last task")
	}
}

type latencyDialer struct{ delay time.Duration }

func (d latencyDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	timer := time.NewTimer(d.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return nil, syscall.ECONNREFUSED
	}
}

// Synthetic scheduling only: not a real-network throughput claim.
func BenchmarkBatchConcurrency(b *testing.B) {
	for _, capacity := range []int{32, 128} {
		b.Run(fmt.Sprint(capacity), func(b *testing.B) {
			cfg := config.DefaultConfig()
			ctx := &pipeline.Context{Config: cfg, Logger: log.New("ERROR", true, true, io.Discard), ProxyDialer: latencyDialer{time.Millisecond}}
			batch := make([]scanTask, 512)
			for i := range batch {
				batch[i] = scanTask{host: "192.0.2.1", port: 10000 + i}
			}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				metrics := concurrency.NewScanMetrics()
				pool := concurrency.NewAdaptivePool(128, 128, metrics)
				pool.SetFixedCapacity(capacity)
				var mu sync.Mutex
				var open, scanned, errs, timeouts int64
				runBatchAdaptive(context.Background(), ctx, batch, pool, nil, time.Second, &mu, &open, &scanned, &errs, &timeouts, metrics, nil)
				if scanned != 512 || errs != 0 {
					b.Fatal("scheduling lost or misclassified tasks")
				}
			}
		})
	}
}
