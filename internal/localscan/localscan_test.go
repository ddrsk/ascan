package localscan

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSelectedPluginNamesDefault(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.LocalMode = true
	cfg.ScanMode = "all"
	ctx := &pipeline.Context{Config: cfg}
	names := selectedPluginNames(ctx)
	if len(names) != 3 {
		t.Fatalf("默认应选择 3 个 info 插件, got %v", names)
	}
	for _, name := range names {
		p, ok := resolveByName(name)
		if !ok || !isLocalPlugin(p) {
			t.Fatalf("默认插件 %s 应注册且为本地类型", name)
		}
		if capabilityOf(p) != "info" {
			t.Fatalf("默认插件 %s 能力应为 info, got %s", name, capabilityOf(p))
		}
	}
}

func TestSelectedPluginNamesExplicit(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.LocalMode = true
	cfg.ScanMode = "systeminfo,redis,unknown,netinfo"
	names := selectedPluginNames(&pipeline.Context{Config: cfg})
	if len(names) != 2 {
		t.Fatalf("应只保留本地插件 systeminfo/netinfo, got %v", names)
	}
	if names[0] != "systeminfo" || names[1] != "netinfo" {
		t.Fatalf("顺序不符: %v", names)
	}
}

func TestLocalStageRunsDefaultInfoPlugins(t *testing.T) {
	collector, err := result.NewCollector(os.DevNull, "txt")
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()

	cfg := config.DefaultConfig()
	cfg.LocalMode = true
	cfg.ScanMode = "all"
	cfg.Silent = true

	logger := log.New("ALL", true, true, io.Discard)
	ctx := &pipeline.Context{
		Config:    cfg,
		Logger:    logger,
		Collector: collector,
	}

	if err := NewStage().Run(ctx); err != nil {
		t.Fatalf("LocalStage 执行失败: %v", err)
	}

	results := collector.Results()
	seen := map[string]bool{}
	for _, r := range results {
		if r == nil || r.Type != result.VULN {
			continue
		}
		if r.Details["source"] != "local" {
			t.Errorf("本地结果缺少 source=local: %+v", r.Details)
		}
		plugin, _ := r.Details["plugin"].(string)
		seen[plugin] = true
	}
	for _, want := range defaultInfoPlugins {
		if !seen[want] {
			t.Errorf("默认执行后应产出 %s 的本地结果, got %v", want, seen)
		}
	}
}

func TestAllLocalInfoMetadata(t *testing.T) {
	infos := AllLocalInfo()
	if len(infos) < 3 {
		t.Fatalf("应至少注册 3 个本地插件, got %d", len(infos))
	}
	known := map[string]bool{}
	for _, info := range infos {
		known[info.Name] = true
		if info.Name == "" || info.Capability == "" {
			t.Errorf("本地插件元数据不完整: %+v", info)
		}
	}
	for _, name := range defaultInfoPlugins {
		if !known[name] {
			t.Errorf("默认插件 %s 应在 AllLocalInfo 中", name)
		}
	}
	if !containsLocalCapability(infos, "credential") {
		t.Log("提示: credential 类本地插件需要显式指定才会执行（依赖 vuln/plugins 注册）")
	}
}

func containsLocalCapability(infos []LocalInfo, cap string) bool {
	for _, info := range infos {
		if info.Capability == cap {
			return true
		}
	}
	return false
}

func TestLocalDetailTruncation(t *testing.T) {
	text := strings.Repeat("x", 5000)
	if got := truncateDetail(text, 100); len(got) > 100 {
		t.Fatalf("详情应被截断, got %d", len(got))
	}
}
