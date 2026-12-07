package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// 本测试锁定 ROADMAP 4.5 下沉后的记录辅助逻辑（原 cmd/ascan scanTargetsForRecord/scanConfigJSON/validateInput）。

func TestRecordTargetsRawPriority(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RawTargets = "10.0.0.1, 10.0.0.2;10.0.0.3"
	cfg.RawURLs = "http://a.com"
	cfg.Targets = []string{"parsed-should-not-appear"}

	got := cfg.RecordTargets()
	want := "10.0.0.1,10.0.0.2,10.0.0.3,http://a.com"
	if got != want {
		t.Fatalf("RecordTargets = %q, want %q", got, want)
	}
}

func TestRecordTargetsFallback(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Targets = []string{"10.0.0.1", "10.0.0.2"}
	cfg.HostPorts = []string{"10.0.0.3:8080"}
	cfg.URLs = []string{"http://a.com"}

	got := cfg.RecordTargets()
	want := "10.0.0.1,10.0.0.2,10.0.0.3:8080,http://a.com"
	if got != want {
		t.Fatalf("RecordTargets = %q, want %q", got, want)
	}
}

func TestRecordTargetsLocalMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.LocalMode = true
	if got := cfg.RecordTargets(); got != "local" {
		t.Fatalf("RecordTargets local = %q, want local", got)
	}
}

func TestRecordJSONSnapshot(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Profile = "quick"
	cfg.Threads = 1234
	cfg.Targets = []string{"10.0.0.1"}

	raw := cfg.RecordJSON(nil)
	if raw == "" {
		t.Fatal("RecordJSON returned empty")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("RecordJSON not valid json: %v", err)
	}
	if m["profile"] != "quick" {
		t.Fatalf("profile = %v, want quick", m["profile"])
	}
	if m["threads"] != float64(1234) {
		t.Fatalf("threads = %v, want 1234", m["threads"])
	}

	// extra 覆盖同名键
	raw2 := cfg.RecordJSON(map[string]any{"profile": "override"})
	var m2 map[string]any
	_ = json.Unmarshal([]byte(raw2), &m2)
	if m2["profile"] != "override" {
		t.Fatalf("extra override failed: %v", m2["profile"])
	}
}

func TestValidateInput(t *testing.T) {
	// 空配置报错
	if err := ValidateInput(DefaultConfig()); err == nil || !strings.Contains(err.Error(), "请指定扫描目标") {
		t.Fatalf("empty config err = %v", err)
	}

	// 单一模式合法
	cfg := DefaultConfig()
	cfg.Targets = []string{"10.0.0.1"}
	if err := ValidateInput(cfg); err != nil {
		t.Fatalf("host mode err = %v", err)
	}

	// 模式冲突报错
	cfg2 := DefaultConfig()
	cfg2.Targets = []string{"10.0.0.1"}
	cfg2.URLs = []string{"http://a.com"}
	if err := ValidateInput(cfg2); err == nil || !strings.Contains(err.Error(), "扫描模式冲突") {
		t.Fatalf("conflict err = %v", err)
	}

	// 本地模式合法
	cfg3 := DefaultConfig()
	cfg3.LocalMode = true
	if err := ValidateInput(cfg3); err != nil {
		t.Fatalf("local mode err = %v", err)
	}

	// nil 配置报错
	if err := ValidateInput(nil); err == nil {
		t.Fatal("nil config should error")
	}
}
