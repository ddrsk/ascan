package vuln

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// newScanCancelTestCtx 构造扫描级取消上下文测试环境（SQLite 状态查询不可用时
// ControlError 返回 nil，此时轮询不触发，仅验证信号/超时两层取消）。
func newScanCancelTestCtx(t *testing.T, globalTimeout time.Duration) *pipeline.Context {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.GlobalTimeout = globalTimeout
	return &pipeline.Context{
		Config: cfg,
		Logger: log.New("ERROR", true, true, os.Stdout),
	}
}

func TestVulnStageTimeoutDoesNotReportCompleted(t *testing.T) {
	oldRegistry := GlobalRegistry
	GlobalRegistry = &Registry{plugins: make(map[string]Plugin)}
	t.Cleanup(func() { GlobalRegistry = oldRegistry })
	Register("cancel-probe", &cancelProbePlugin{onRun: func(pc *PluginContext) {
		<-pc.Context.Done()
	}})
	var output strings.Builder
	cfg := config.DefaultConfig()
	cfg.ScanMode = "cancel-probe"
	cfg.GlobalTimeout = 90 * time.Millisecond
	cfg.Threads = 1
	ctx := &pipeline.Context{
		Config: cfg, Logger: log.New("SUCCESS", true, false, &output),
		Services: []pipeline.ServiceResult{
			{Host: "127.0.0.1", Port: 22, Service: "ssh"},
			{Host: "127.0.0.2", Port: 22, Service: "ssh"},
			{Host: "127.0.0.3", Port: 22, Service: "ssh"},
			{Host: "127.0.0.4", Port: 22, Service: "ssh"},
			{Host: "127.0.0.5", Port: 22, Service: "ssh"},
		},
	}
	if err := NewStage().Run(ctx); !errors.Is(err, pipeline.ErrStageTimeout) {
		t.Fatalf("error=%v, want ErrStageTimeout", err)
	}
	if strings.Contains(output.String(), "漏洞扫描完成") || !strings.Contains(output.String(), "检查未完成") {
		t.Fatalf("timeout reported as completed:\n%s", output.String())
	}
}

// TestScanCancelContextSignalCancel 验证底层 RunContext 取消（Ctrl+C 模拟）传播到扫描级上下文。
func TestScanCancelContextSignalCancel(t *testing.T) {
	ctx := newScanCancelTestCtx(t, 0)
	runCtx, cancelRun := context.WithCancel(context.Background())
	ctx.RunContext = runCtx

	s := &Stage{}
	scanCtx, cancelScan := s.newScanCancelContext(ctx)
	defer cancelScan()

	cancelRun()

	select {
	case <-scanCtx.Done():
		if scanCtx.Err() != context.Canceled {
			t.Fatalf("err = %v, want Canceled", scanCtx.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RunContext 取消未传播到扫描级上下文")
	}
}

// TestScanCancelContextGlobalTimeout 验证全局超时触发扫描级上下文取消。
func TestScanCancelContextGlobalTimeout(t *testing.T) {
	ctx := newScanCancelTestCtx(t, 80*time.Millisecond)

	s := &Stage{}
	scanCtx, cancelScan := s.newScanCancelContext(ctx)
	defer cancelScan()

	select {
	case <-scanCtx.Done():
		if scanCtx.Err() != context.DeadlineExceeded {
			t.Fatalf("err = %v, want DeadlineExceeded", scanCtx.Err())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("全局超时未触发扫描级上下文取消")
	}
}

// TestScanContextInjectionLifecycle 验证 Common.ScanContext 的注入/撤销语义：
// 注入前/撤销后为 context.Background()，注入期间插件可从它派生并收到取消。
func TestScanContextInjectionLifecycle(t *testing.T) {
	if Common.ScanContext() != context.Background() {
		t.Fatal("未注入时 ScanContext 应为 context.Background()")
	}

	scanCtx, cancel := context.WithCancel(context.Background())
	Common.SetScanContext(scanCtx)
	t.Cleanup(func() {
		cancel()
		Common.SetScanContext(nil)
	})

	derived, derivedCancel := context.WithTimeout(Common.ScanContext(), 5*time.Second)
	defer derivedCancel()
	select {
	case <-derived.Done():
		t.Fatal("派生上下文不应提前取消")
	default:
	}

	// 扫描取消 → 派生上下文立即取消（legacy 插件收到的取消信号路径）。
	cancel()
	select {
	case <-derived.Done():
	case <-time.After(time.Second):
		t.Fatal("扫描取消后派生上下文未取消")
	}

	Common.SetScanContext(nil)
	if Common.ScanContext() != context.Background() {
		t.Fatal("撤销后 ScanContext 应恢复为 context.Background()")
	}
}

// TestRunPluginTaskInheritsScanContext 验证 runPluginTask 构造的插件上下文
// 在扫描级上下文取消后能感知取消（legacy 插件桥依赖该语义）。
func TestRunPluginTaskInheritsScanContext(t *testing.T) {
	cfg := config.DefaultConfig()
	ctx := &pipeline.Context{
		Config: cfg,
		Logger: log.New("ERROR", true, true, os.Stdout),
	}

	scanCtx, cancelScan := context.WithCancel(context.Background())
	Common.SetScanContext(scanCtx)
	t.Cleanup(func() {
		cancelScan()
		Common.SetScanContext(nil)
	})

	var observedCanceled atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	p := &cancelProbePlugin{onRun: func(pc *PluginContext) {
		go func() {
			defer wg.Done()
			<-pc.Context.Done()
			observedCanceled.Store(true)
		}()
		// 保持插件运行直到插件 ctx 取消
		<-pc.Context.Done()
	}}

	// 插件超时 5s，但扫描级上下文 100ms 后取消 → 插件应更早结束。
	go cancelScan()
	done := make(chan struct{})
	go func() {
		runPluginTask(ctx, p, pipeline.ServiceResult{Host: "1.2.3.4", Port: 80}, 5*time.Second, nil)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runPluginTask 未随扫描级上下文取消提前结束")
	}
	wg.Wait()
	if !observedCanceled.Load() {
		t.Fatal("插件上下文未观察到取消")
	}
}

// cancelProbePlugin 测试用插件：记录 PluginContext 并在回调中观察取消。
type cancelProbePlugin struct {
	onRun func(*PluginContext)
}

func (p *cancelProbePlugin) Name() string        { return "cancel-probe" }
func (p *cancelProbePlugin) Ports() []int        { return nil }
func (p *cancelProbePlugin) Protocols() []string { return nil }
func (p *cancelProbePlugin) Types() []string     { return []string{TypeService} }
func (p *cancelProbePlugin) Run(pc *PluginContext) error {
	p.onRun(pc)
	return nil
}
