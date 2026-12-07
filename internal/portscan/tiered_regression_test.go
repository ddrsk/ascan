package portscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"

	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
)

func TestIncrementalFullPortCoverage(t *testing.T) {
	ports := incrementalTierPorts(config.ParsePorts("all"), map[int]struct{}{21: {}, 80: {}})
	seen := make(map[int]bool, len(ports))
	for _, port := range ports {
		if seen[port] || port == 21 || port == 80 {
			t.Fatalf("repeated or excluded port: %d", port)
		}
		seen[port] = true
	}
	if len(seen) != 65533 || !seen[65535] {
		t.Fatalf("incomplete full-port plan: count=%d last=%t", len(seen), seen[65535])
	}
}

type countingClosedDialer struct {
	mu    sync.Mutex
	calls map[string]int
}

func (d *countingClosedDialer) DialContext(_ context.Context, _, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.calls[addr]++
	d.mu.Unlock()
	return nil, errors.New("connection refused")
}

func TestTieredScanDoesNotRepeatOrStopAfterEmptyTopPorts(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.EnableTieredScan = true
	cfg.DisablePing = true
	cfg.ProxyVerifyDisable = true
	cfg.Ports = []int{21, 22, 53, 3306, 54321, 3306}
	cfg.Threads = 8
	dialer := &countingClosedDialer{calls: make(map[string]int)}
	ctx := &pipeline.Context{
		Config: cfg, Logger: log.New("SUCCESS", true, false, io.Discard), ProxyDialer: dialer,
	}
	for i := 1; i <= 11; i++ {
		ctx.AliveHosts = append(ctx.AliveHosts, fmt.Sprintf("192.0.2.%d", i))
	}
	ctx.AliveHosts = append(ctx.AliveHosts, ctx.AliveHosts[0])
	if err := NewStage().Run(ctx); err != nil {
		t.Fatal(err)
	}
	// The injected dialer also receives the three reserved-address proxy control probes.
	for _, controlAddr := range controlProbeTargets {
		delete(dialer.calls, controlAddr)
	}
	if len(dialer.calls) != 55 {
		t.Fatalf("scanned %d unique tasks, want 11 hosts * 5 requested ports", len(dialer.calls))
	}
	for addr, count := range dialer.calls {
		if count != 1 {
			t.Fatalf("%s scanned %d times, want once", addr, count)
		}
	}
	if dialer.calls["192.0.2.11:54321"] != 1 {
		t.Fatal("empty top-port results skipped the uncommon requested port")
	}
}
