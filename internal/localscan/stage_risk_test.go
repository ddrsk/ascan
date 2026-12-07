package localscan

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/vuln"
	"context"
	"os"
	"testing"
)

// riskProbePlugin 带能力类型声明的测试插件。
type riskProbePlugin struct {
	name       string
	capability string
	ran        *bool
}

func (p *riskProbePlugin) Name() string        { return p.name }
func (p *riskProbePlugin) Ports() []int        { return nil }
func (p *riskProbePlugin) Protocols() []string { return nil }
func (p *riskProbePlugin) Types() []string     { return []string{vuln.TypeLocal} }
func (p *riskProbePlugin) Run(ctx *vuln.PluginContext) error {
	*p.ran = true
	return nil
}
func (p *riskProbePlugin) PluginCapability() string { return p.capability }

func newRiskTestCtx(t *testing.T, allowHighRisk bool) *pipeline.Context {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.LocalMode = true
	cfg.LocalAllowHighRisk = allowHighRisk
	return &pipeline.Context{
		RunContext: context.Background(),
		Config:     cfg,
		Logger:     log.New("ERROR", true, true, os.Stdout),
	}
}

// TestHighRiskLocalPluginBlockedWithoutConfirm credential 类插件默认被二级确认拦截。
func TestHighRiskLocalPluginBlockedWithoutConfirm(t *testing.T) {
	ctx := newRiskTestCtx(t, false)
	ran := false
	p := &riskProbePlugin{name: "fake-credential", capability: vuln.CapCredential, ran: &ran}

	err := runLocalPlugin(ctx, p)
	if err != nil {
		t.Fatalf("拦截不应视为错误, got %v", err)
	}
	if ran {
		t.Fatal("credential 类插件未确认时应被拦截不执行")
	}
}

// TestHighRiskLocalPluginRunsAfterConfirm 设置 allow_high_risk 后 credential 类插件放行。
func TestHighRiskLocalPluginRunsAfterConfirm(t *testing.T) {
	ctx := newRiskTestCtx(t, true)
	ran := false
	p := &riskProbePlugin{name: "fake-credential", capability: vuln.CapCredential, ran: &ran}

	if err := runLocalPlugin(ctx, p); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !ran {
		t.Fatal("二级确认后 credential 类插件应执行")
	}
}

// TestInfoLocalPluginRunsWithoutConfirm info 类插件不受二级确认影响。
func TestInfoLocalPluginRunsWithoutConfirm(t *testing.T) {
	ctx := newRiskTestCtx(t, false)
	ran := false
	p := &riskProbePlugin{name: "fake-info", capability: vuln.CapInfo, ran: &ran}

	if err := runLocalPlugin(ctx, p); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !ran {
		t.Fatal("info 类插件不应被二级确认拦截")
	}
}
