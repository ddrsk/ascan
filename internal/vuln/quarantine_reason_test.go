package vuln

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// TestQuarantineCanceledNotCounted 取消类失败不应累计连续失败，不应触发降级。
func TestQuarantineCanceledNotCounted(t *testing.T) {
	q := newPluginQuarantine()
	for i := 0; i < quarantineThreshold+2; i++ {
		if q.record("plug", true, failReasonCanceled) {
			t.Fatal("canceled 不应触发降级")
		}
	}
	if q.quarantined("plug") {
		t.Fatal("canceled 失败不应使插件进入降级")
	}
}

// TestQuarantineReasonClassification 超时/错误混合累计触发降级，panic 类也应累计。
func TestQuarantineReasonClassification(t *testing.T) {
	q := newPluginQuarantine()
	if q.record("plug", true, failReasonTimeout) {
		t.Fatal("第1次失败不应触发")
	}
	if q.record("plug", true, failReasonError) {
		t.Fatal("第2次失败不应触发")
	}
	if !q.record("plug", true, failReasonPanic) {
		t.Fatal("第3次失败（混合原因）应触发降级")
	}
	summary := q.reasonSummary("plug")
	if summary == "" {
		t.Fatal("应有原因分布")
	}
}

// TestQuarantineSuccessResets 成功重置连续失败计数。
func TestQuarantineSuccessResets(t *testing.T) {
	q := newPluginQuarantine()
	_ = q.record("plug", true, failReasonTimeout)
	_ = q.record("plug", true, failReasonTimeout)
	q.record("plug", false)
	if q.record("plug", true, failReasonTimeout) {
		t.Fatal("成功重置后第1次失败不应触发降级")
	}
}

// TestRunPluginTaskReasonCanceled 暂停/停止时插件任务上报 canceled 原因。
func TestRunPluginTaskReasonCanceled(t *testing.T) {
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

	p := &reasonProbePlugin{blockUntilCancel: true}
	var gotReason string
	done := make(chan struct{})
	go func() {
		defer close(done)
		runPluginTask(ctx, p, pipeline.ServiceResult{Host: "1.2.3.4", Port: 80}, 5*time.Second,
			func(name string, failed bool, reason string) {
				gotReason = reason
			})
	}()

	time.Sleep(50 * time.Millisecond)
	cancelScan()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runPluginTask 未在取消后及时返回")
	}
	if gotReason != failReasonCanceled {
		t.Fatalf("failReason = %q, want %q", gotReason, failReasonCanceled)
	}
}

// reasonProbePlugin 可控阻塞的测试插件：Run 阻塞直到插件 ctx 取消。
type reasonProbePlugin struct {
	blockUntilCancel bool
}

func (p *reasonProbePlugin) Name() string        { return "reason-probe" }
func (p *reasonProbePlugin) Ports() []int        { return nil }
func (p *reasonProbePlugin) Protocols() []string { return nil }
func (p *reasonProbePlugin) Types() []string     { return []string{TypeService} }
func (p *reasonProbePlugin) Run(pc *PluginContext) error {
	<-pc.Context.Done()
	return errors.New("interrupted by cancel: " + pc.Context.Err().Error())
}
