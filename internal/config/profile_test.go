package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProfileQuickAppliesPracticalDefaults(t *testing.T) {
	r := &rawFlags{profile: "quick"}
	cfg := r.buildConfig(map[string]bool{"profile": true})

	if cfg.Profile != ProfileQuick {
		t.Fatalf("Profile = %q, want %q", cfg.Profile, ProfileQuick)
	}
	if !cfg.FastAlive {
		t.Fatal("quick profile should enable FastAlive")
	}
	if !cfg.DisablePoc || !cfg.DisableBrute {
		t.Fatal("quick profile should disable POC and brute force checks")
	}
	if cfg.Timeout != 2*time.Second {
		t.Fatalf("Timeout = %v, want 2s", cfg.Timeout)
	}
}

func TestAdaptiveDefaultsAndExplicitDisableAgreeWithHelp(t *testing.T) {
	cfg := (&rawFlags{}).buildConfig(map[string]bool{})
	if !cfg.AdaptivePool || !cfg.AdaptiveTimeout {
		t.Fatal("advertised adaptive defaults not applied")
	}
	cfg = (&rawFlags{adaptivePool: false, adaptiveTimeout: false}).buildConfig(map[string]bool{"adaptive": true, "adaptive-timeout": true})
	if cfg.AdaptivePool || cfg.AdaptiveTimeout {
		t.Fatal("explicit adaptive disable ignored")
	}
}

func TestWebProfileEnablesBudgetedActiveFingerprinting(t *testing.T) {
	r := &rawFlags{profile: "web"}
	cfg := r.buildConfig(map[string]bool{"profile": true})
	if !cfg.EnableActiveFingerprint {
		t.Fatal("web profile should enable active fingerprinting")
	}
	if cfg.FingerprintRequestBudget != 4 || cfg.FingerprintRequestConcurrency <= 0 || cfg.FingerprintRequestConcurrency > 16 || cfg.FingerprintRequestRate <= 0 {
		t.Fatalf("unexpected active fingerprint limits: budget=%d concurrency=%d rate=%d", cfg.FingerprintRequestBudget, cfg.FingerprintRequestConcurrency, cfg.FingerprintRequestRate)
	}
	plan := FormatScanPlan(cfg)
	if !strings.Contains(plan, "active=true") || !strings.Contains(plan, "budget=4") {
		t.Fatalf("scan plan missing active fingerprint settings: %s", plan)
	}
}

func TestConfigFileCanRunAndCLIOverridesIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scan.yaml")
	writeTestFile(t, path, `
profile: quick
project: baseline
target:
  hosts:
    - 192.168.1.1
port:
  ports: web
scan:
  threads: 200
  timeout: 2
output:
  file: from-config.txt
  plan: true
`)

	r := &rawFlags{
		configFile: path,
		host:       "192.168.1.2",
		ports:      "22",
		threads:    50,
	}
	cfg := r.buildConfig(map[string]bool{
		"config":  true,
		"target":  true,
		"ports":   true,
		"threads": true,
	})

	if cfg.ConfigPath != path {
		t.Fatalf("ConfigPath = %q, want %q", cfg.ConfigPath, path)
	}
	if cfg.Profile != ProfileQuick {
		t.Fatalf("Profile = %q, want quick", cfg.Profile)
	}
	if cfg.ProjectName != "baseline" {
		t.Fatalf("ProjectName = %q, want baseline", cfg.ProjectName)
	}
	if got := cfg.RawTargets; got != "192.168.1.2" {
		t.Fatalf("RawTargets = %q, want CLI override", got)
	}
	if len(cfg.Ports) != 1 || cfg.Ports[0] != 22 {
		t.Fatalf("Ports = %v, want [22]", cfg.Ports)
	}
	if cfg.Threads != 50 {
		t.Fatalf("Threads = %d, want CLI override 50", cfg.Threads)
	}
	if !cfg.ShowScanPlan {
		t.Fatal("ShowScanPlan should be loaded from config file")
	}
}

func TestConfigFileOverridesActiveFingerprintLimits(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web.yaml")
	writeTestFile(t, path, `
profile: default
target:
  hosts: [192.168.1.1]
web:
  active_fingerprint: true
  fingerprint_request_budget: 7
  fingerprint_concurrency: 3
  fingerprint_rate: 12
`)
	cfg := (&rawFlags{configFile: path}).buildConfig(map[string]bool{"config": true})
	if !cfg.EnableActiveFingerprint || cfg.FingerprintRequestBudget != 7 || cfg.FingerprintRequestConcurrency != 3 || cfg.FingerprintRequestRate != 12 {
		t.Fatalf("active fingerprint config not applied: enabled=%t budget=%d concurrency=%d rate=%d", cfg.EnableActiveFingerprint, cfg.FingerprintRequestBudget, cfg.FingerprintRequestConcurrency, cfg.FingerprintRequestRate)
	}
}

func TestConfigFileOverridesWebPocBudgets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "poc.yaml")
	writeTestFile(t, path, `
profile: default
target:
  hosts: [192.168.1.1]
poc:
  asset_request_budget: 40
  template_request_budget: 6
  batch_size: 32
  error_threshold: 0.75
  quarantine_threshold: 5
`)
	cfg := (&rawFlags{configFile: path}).buildConfig(map[string]bool{"config": true})
	if cfg.WebPocAssetRequestBudget != 40 || cfg.WebPocTemplateRequestBudget != 6 || cfg.WebPocBatchSize != 32 || cfg.WebPocErrorThreshold != 0.75 || cfg.WebPocQuarantineThreshold != 5 {
		t.Fatalf("WebPoc limits not applied: asset=%d template=%d batch=%d error=%.2f quarantine=%d",
			cfg.WebPocAssetRequestBudget, cfg.WebPocTemplateRequestBudget, cfg.WebPocBatchSize, cfg.WebPocErrorThreshold, cfg.WebPocQuarantineThreshold)
	}
	if plan := FormatScanPlan(cfg); !strings.Contains(plan, "asset_budget=40") || !strings.Contains(plan, "template_budget=6") {
		t.Fatalf("scan plan missing WebPoc limits: %s", plan)
	}
}

func TestFullPortsEnableTieredSafetyStrategy(t *testing.T) {
	r := &rawFlags{
		host:  "192.168.1.1",
		ports: "1-65535",
	}
	cfg := r.buildConfig(map[string]bool{"h": true, "p": true})

	if !cfg.EnableTieredScan {
		t.Fatal("full port scan should automatically enable tiered scan")
	}
	if len(cfg.ConfigWarnings) == 0 {
		t.Fatal("full port scan should emit a config warning")
	}
}

func TestLargeScanSuggestsGlobalTimeoutButExplicitWins(t *testing.T) {
	r := &rawFlags{host: "10.0.0.1", ports: "all"}
	cfg := r.buildConfig(map[string]bool{"h": true, "p": true})
	if cfg.GlobalTimeout <= 3*time.Minute {
		t.Fatalf("large scan timeout = %v, want automatic extension", cfg.GlobalTimeout)
	}

	r = &rawFlags{host: "10.0.0.1", ports: "all", globalTimeout: 90}
	cfg = r.buildConfig(map[string]bool{"h": true, "p": true, "gt": true})
	if cfg.GlobalTimeout != 90*time.Second || !cfg.GlobalTimeoutExplicit {
		t.Fatalf("explicit global timeout was changed: timeout=%v explicit=%t", cfg.GlobalTimeout, cfg.GlobalTimeoutExplicit)
	}
}

func TestDisableAliveWinsOverFastAlive(t *testing.T) {
	r := &rawFlags{
		fastAlive:   true,
		disablePing: true,
	}
	cfg := r.buildConfig(map[string]bool{"fast-alive": true, "no-alive": true})

	if cfg.FastAlive {
		t.Fatal("FastAlive should be disabled when no-alive is enabled")
	}
	if !cfg.DisablePing {
		t.Fatal("DisablePing should stay enabled")
	}
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write test file: %v", err)
	}
}
