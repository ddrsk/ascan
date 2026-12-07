package vuln

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type nilAfterTimeoutPlugin struct{ fakeMetaPlugin }

func (p *nilAfterTimeoutPlugin) Run(pc *PluginContext) error {
	<-pc.Context.Done()
	return nil
}

func TestNilPluginErrorCannotHideExpiredCheck(t *testing.T) {
	Common.SetScanContext(nil)
	var output strings.Builder
	ctx := &pipeline.Context{Config: config.DefaultConfig(), Logger: log.New("SUCCESS", true, false, &output)}
	var failed bool
	var reason string
	runPluginTask(ctx, &nilAfterTimeoutPlugin{}, pipeline.ServiceResult{Host: "127.0.0.1", Port: 22}, 15*time.Millisecond,
		func(_ string, f bool, r string) { failed, reason = f, r })
	if !failed || reason != failReasonTimeout || atomic.LoadInt64(&ctx.IncompleteChecks) != 1 {
		t.Fatal("expired check was counted as successful")
	}
	if !strings.Contains(output.String(), "检查未完成") {
		t.Fatal("default log level hid incomplete-check warning")
	}
}

func TestCredentialPluginGetsDedicatedBudget(t *testing.T) {
	cfg := config.DefaultConfig()
	p := &fakeMetaPlugin{name: "credential"}
	if got := credentialPluginTimeout(cfg, p, 10*time.Second); got != 60*time.Second {
		t.Fatalf("budget = %s", got)
	}
	cfg.BruteTimeout = 2 * time.Minute
	if got := credentialPluginTimeout(cfg, p, 10*time.Second); got != 2*time.Minute {
		t.Fatalf("custom budget = %s", got)
	}
	if got := credentialPluginTimeout(cfg, &LegacyPlugin{}, 5*time.Second); got != 5*time.Second {
		t.Fatalf("non-credential budget changed: %s", got)
	}
}
