package pipeline

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
)

type testStage struct {
	name string
	run  func(ctx *Context) error
}

func TestConcurrentPipelineRunsFollowupsOnceAndPartitionsExplicitTargets(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Targets = []string{"192.0.2.1", "198.51.100.1", "192.0.2.1"}
	cfg.HostPorts = []string{"192.0.2.1:22", "203.0.113.1:3306"}
	ctx := &Context{Config: cfg, Logger: log.New("SUCCESS", true, false, io.Discard)}
	cp := NewConcurrentPipeline(ctx, 2)
	var mu sync.Mutex
	explicitCounts := make(map[string]int)
	cp.AddStage(testStage{name: "Discovery", run: func(ctx *Context) error {
		ctx.AliveHosts = ctx.Config.Targets
		return nil
	}})
	cp.AddStage(testStage{name: "PortScan", run: func(ctx *Context) error {
		mu.Lock()
		for _, hp := range ctx.Config.HostPorts {
			explicitCounts[hp]++
		}
		mu.Unlock()
		for _, host := range ctx.Config.Targets {
			ctx.OpenPorts = append(ctx.OpenPorts, PortResult{Host: host, Port: 80})
		}
		return nil
	}})
	var serviceRuns, vulnRuns int
	cp.AddStage(testStage{name: "ServiceScan", run: func(ctx *Context) error {
		serviceRuns++
		if len(ctx.OpenPorts) != 2 {
			t.Errorf("followup received %d ports, want merged 2", len(ctx.OpenPorts))
		}
		return nil
	}})
	cp.AddStage(testStage{name: "VulnScan", run: func(ctx *Context) error {
		vulnRuns++
		return nil
	}})
	if err := cp.Run(); err != nil {
		t.Fatal(err)
	}
	for _, hp := range cfg.HostPorts {
		if explicitCounts[hp] != 1 {
			t.Errorf("explicit target %s processed %d times", hp, explicitCounts[hp])
		}
	}
	if serviceRuns != 1 || vulnRuns != 1 {
		t.Fatalf("followups should run once: service=%d vuln=%d", serviceRuns, vulnRuns)
	}
}

func TestConcurrentPipelineKeepsPartialPortsOnFailure(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Targets = []string{"192.0.2.1", "198.51.100.1"}
	ctx := &Context{Config: cfg, Logger: log.New("SUCCESS", true, false, io.Discard)}
	cp := NewConcurrentPipeline(ctx, 2)
	cp.AddStage(testStage{name: "PortScan", run: func(ctx *Context) error {
		ctx.OpenPorts = []PortResult{{Host: ctx.Config.Targets[0], Port: 22}}
		return ErrStageTimeout
	}})
	if err := cp.Run(); !errors.Is(err, ErrStageTimeout) {
		t.Fatalf("error=%v, want stage timeout", err)
	}
	if len(ctx.OpenPorts) != 2 {
		t.Fatalf("partial ports lost: %+v", ctx.OpenPorts)
	}
}

func (s testStage) Name() string { return s.name }

func (s testStage) Run(ctx *Context) error {
	if s.run == nil {
		return nil
	}
	return s.run(ctx)
}

func TestConcurrentPipelineRunsDiscoveryBeforeSubnetStages(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Targets = []string{"10.0.1.1", "10.0.2.1"}

	ctx := &Context{
		Config: cfg,
		Logger: log.New("ERROR", true, true, io.Discard),
	}

	var discoveryRuns int64
	var portRuns int64

	cp := NewConcurrentPipeline(ctx, 2)
	cp.AddStage(testStage{
		name: "Discovery",
		run: func(ctx *Context) error {
			atomic.AddInt64(&discoveryRuns, 1)
			ctx.AliveHosts = append([]string(nil), ctx.Config.Targets...)
			return nil
		},
	})
	cp.AddStage(testStage{
		name: "PortScan",
		run: func(ctx *Context) error {
			atomic.AddInt64(&portRuns, 1)
			if len(ctx.AliveHosts) == 0 {
				t.Fatalf("PortScan received no alive hosts")
			}
			for _, host := range ctx.AliveHosts {
				ctx.OpenPorts = append(ctx.OpenPorts, PortResult{Host: host, Port: 80})
			}
			return nil
		},
	})

	if err := cp.Run(); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if discoveryRuns != 2 {
		t.Fatalf("discoveryRuns = %d, want 2", discoveryRuns)
	}
	if portRuns != 2 {
		t.Fatalf("portRuns = %d, want 2", portRuns)
	}
	if len(ctx.OpenPorts) != len(cfg.Targets) {
		t.Fatalf("merged open ports = %d, want %d", len(ctx.OpenPorts), len(cfg.Targets))
	}
}
