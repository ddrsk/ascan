package config

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

func FormatScanPlan(cfg *ScanConfig) string {
	if cfg == nil {
		return ""
	}
	lines := []string{
		"扫描计划:",
		fmt.Sprintf("  Profile: %s", valueOrDash(cfg.Profile)),
		fmt.Sprintf("  Config: %s", valueOrDash(cfg.ConfigPath)),
		fmt.Sprintf("  Project: %s", valueOrDash(cfg.ProjectName)),
		fmt.Sprintf("  Targets: %s (%d hosts, %d host:port)", valueOrDash(cfg.RawTargets), len(cfg.Targets), len(cfg.HostPorts)),
		fmt.Sprintf("  URLs: %s (%d)", valueOrDash(cfg.RawURLs), len(cfg.URLs)),
		fmt.Sprintf("  Ports: %s (%d)", valueOrDash(cfg.RawPorts), len(cfg.Ports)),
		fmt.Sprintf("  ExcludePorts: %s (%d)", valueOrDash(cfg.RawExcludePorts), len(cfg.ExcludePorts)),
		fmt.Sprintf("  Mode: %s", valueOrDash(cfg.ScanMode)),
		fmt.Sprintf("  Threads: %d, ModuleThreads: %d", cfg.Threads, cfg.ModuleThreads),
		fmt.Sprintf("  Timeout: %ds, GlobalTimeout: %ds", int(cfg.Timeout.Seconds()), int(cfg.GlobalTimeout.Seconds())),
		fmt.Sprintf("  Alive: no_alive=%t, ping=%t, fast_alive=%t, fast_alive_ports=%s", cfg.DisablePing, cfg.UsePing, cfg.FastAlive, valueOrDash(cfg.RawFastAlivePorts)),
		fmt.Sprintf("  AliveEnhance: tcp_probe=%t (threshold=%.0f%%), icmp_rate=%d/s", cfg.TCPProbe, cfg.TCPProbeThreshold*100, cfg.ICMPRate),
		fmt.Sprintf("  PortStrategy: adaptive=%t, tiered=%t, syn=%t (experimental, not in main path), udp=%t (separate udp stage), rate=%d", cfg.AdaptivePool, cfg.EnableTieredScan, cfg.EnableSYNScan, cfg.EnableUDPScan, cfg.RateLimit),
		fmt.Sprintf("  PerfExpectation: scale via tiered scan + port-spray + subnet prefilter (streaming taskgen keeps memory O(1)); SYN is experimental-only (see README 性能预期)"),
		fmt.Sprintf("  ProxyTrust: proxy=%t, verify_force=%t, verify_budget=%d, verify_disable=%t (deep-verify protects against transparent-proxy fake-opens)",
			cfg.HTTPProxy != "" || cfg.Socks5Proxy != "", cfg.ProxyVerifyForce, cfg.ProxyVerifyBudget, cfg.ProxyVerifyDisable),
		fmt.Sprintf("  PortOrder: %s", portOrderPlan(cfg)),
		fmt.Sprintf("  Vuln: no_brute=%t, no_poc=%t, poc_full=%t, nuclei=%t", cfg.DisableBrute, cfg.DisablePoc, cfg.PocFull, cfg.EnableNuclei),
		fmt.Sprintf("  Auth: passwords=%d, per_service_budget=%s (受阶段预算约束；超时表示未完成，不代表无弱口令)", len(cfg.Passwords), cfg.CredentialTimeout()),
		fmt.Sprintf("  WebScan: enabled=%t, fingerprints=%s, active=%t (budget=%d concurrency=%d rate=%d/s), webpoc=%t (level=%s asset_budget=%d template_budget=%d batch=%d error_threshold=%.0f%%)", webEnabled(cfg), fingerprintSource(cfg), cfg.EnableActiveFingerprint, cfg.FingerprintRequestBudget, cfg.FingerprintRequestConcurrency, cfg.FingerprintRequestRate, webPocEnabled(cfg), webPocLevel(cfg), cfg.WebPocAssetRequestBudget, cfg.WebPocTemplateRequestBudget, cfg.WebPocBatchSize, cfg.WebPocErrorThreshold*100),
		fmt.Sprintf("  UDP: ports=%s (%d)", valueOrDash(strings.Join(intSliceToStr(cfg.UDPPorts), ",")), len(cfg.UDPPorts)),
		fmt.Sprintf("  LocalScan: local=%t, plugins=%s", cfg.LocalMode, localPluginsPlan(cfg)),
		fmt.Sprintf("  Exploit: %s", exploitPlan(cfg)),
		fmt.Sprintf("  Output: %s (%s), save=%t", valueOrDash(cfg.OutputPath), valueOrDash(cfg.OutputFormat), !cfg.DisableSave),
	}
	if cfg.EnableNuclei {
		lines = append(lines, fmt.Sprintf("  Nuclei: bin=%s, templates=%s", valueOrDash(cfg.NucleiBin), valueOrDash(cfg.NucleiTemplates)))
	}
	if len(cfg.ConfigSources) > 0 {
		lines = append(lines, "参数来源:")
		keys := make([]string, 0, len(cfg.ConfigSources))
		for key := range cfg.ConfigSources {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			lines = append(lines, fmt.Sprintf("  %s: %s", key, cfg.ConfigSources[key]))
		}
	}
	if len(cfg.ConfigWarnings) > 0 {
		lines = append(lines, "参数提示:")
		for _, warning := range cfg.ConfigWarnings {
			lines = append(lines, "  - "+warning)
		}
	}
	return strings.Join(lines, "\n")
}

// portOrderPlan 输出端口任务顺序策略（P14-L2：高价值端口优先 + 端口喷洒）。
// 有自定义优先级时展示端口优先级来源，否则展示默认高价值端口表。
func portOrderPlan(cfg *ScanConfig) string {
	if cfg == nil {
		return ""
	}
	if cfg.RawPortPriority != "" {
		// 只展示前 10 个，避免扫描计划过长
		parts := strings.Split(cfg.RawPortPriority, ",")
		preview := parts
		if len(parts) > 10 {
			preview = parts[:10]
		}
		if len(parts) > 10 {
			return fmt.Sprintf("custom priority (first %d: %s, ... total %d), port-spray scheduling", len(preview), strings.Join(preview, ","), len(parts))
		}
		return fmt.Sprintf("custom priority (%s), port-spray scheduling", strings.Join(preview, ","))
	}
	return "high-value-first (default table: 80,443,22,3389,445,3306,1433,6379,...), port-spray scheduling"
}

// webEnabled 判断 WebScan 是否会在本次扫描中执行
func webEnabled(cfg *ScanConfig) bool {
	if cfg == nil {
		return false
	}
	if cfg.LocalMode {
		return false
	}
	if len(cfg.URLs) > 0 {
		return true
	}
	// 目标为主机或 host:port 时，是否可能产生 Web 目标
	return len(cfg.Targets) > 0 || len(cfg.HostPorts) > 0 || webPortScanned(cfg)
}

func webPortScanned(cfg *ScanConfig) bool {
	for _, p := range cfg.Ports {
		switch p {
		case 80, 81, 82, 83, 84, 85, 88, 443, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9443:
			return true
		}
	}
	return false
}

func fingerprintSource(cfg *ScanConfig) string {
	if cfg == nil {
		return "-"
	}
	parts := []string{"builtin", "hub"}
	if strings.TrimSpace(cfg.FingerprintRules) != "" {
		parts = append(parts, "file("+cfg.FingerprintRules+")")
	}
	if cfg.EnableWappalyzer {
		parts = append(parts, "wappalyzer")
	}
	return strings.Join(parts, "+")
}

func webPocEnabled(cfg *ScanConfig) bool {
	if cfg == nil {
		return false
	}
	return cfg.EnableWebPoc && !cfg.DisablePoc && webEnabled(cfg)
}

func webPocLevel(cfg *ScanConfig) string {
	if cfg == nil {
		return "-"
	}
	if cfg.PocFull {
		return "deep(-full)"
	}
	return valueOrDash(cfg.WebPocLevel)
}

// localPluginsPlan 展示本地模式将执行的插件（-m 显式列表或默认 info 类）。
func localPluginsPlan(cfg *ScanConfig) string {
	if cfg == nil {
		return "-"
	}
	if !cfg.LocalMode {
		return "disabled"
	}
	if mode := strings.TrimSpace(cfg.ScanMode); mode != "" && mode != "all" {
		return mode
	}
	return "info(default): systeminfo,netinfo,procinfo"
}

// exploitPlan 展示受控利用能力启用情况。
func exploitPlan(cfg *ScanConfig) string {
	if cfg == nil || len(cfg.Exploits) == 0 {
		return "disabled (use -exploit to enable)"
	}
	return strings.Join(cfg.Exploits, ",")
}

func valueOrDash(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	return value
}

// intSliceToStr 端口列表转字符串（scan plan UDP 行展示用）。
func intSliceToStr(ports []int) []string {
	out := make([]string, 0, len(ports))
	for _, p := range ports {
		out = append(out, strconv.Itoa(p))
	}
	return out
}
