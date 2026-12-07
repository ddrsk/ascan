package config

import (
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	ProfileDefault = "default"
	ProfileQuick   = "quick"
	ProfileDeep    = "deep"
	ProfileFull    = "full"
	ProfileStealth = "stealth"
	ProfileWeb     = "web"
)

type configInputs struct {
	host           string
	excludeHosts   string
	hostsFile      string
	ports          string
	excludePorts   string
	addPorts       string
	portsFile      string
	targetURL      string
	urlsFile       string
	fastAlivePorts string
	udpPorts       string
	username       string
	password       string
	addUsers       string
	addPasswd      string
	usersFile      string
	passwdFile     string
	hashFile       string
	hashValue      string
}

func defaultConfigInputs() configInputs {
	return configInputs{
		fastAlivePorts: "80,443,22,445,3389,8080,8443",
		udpPorts:       "53,67,68,69,123,161,162,389,500,514,520,623,1900,5353,5355",
	}
}

func applyProfile(cfg *ScanConfig, in *configInputs, profile string) {
	if cfg == nil || in == nil {
		return
	}
	name := normalizeProfileName(profile)
	cfg.Profile = name

	switch name {
	case ProfileDefault:
		return
	case ProfileQuick:
		in.ports = MainPorts
		cfg.FastAlive = true
		cfg.DisablePoc = true
		cfg.EnableWebPoc = false
		cfg.DisableBrute = true
		cfg.Timeout = 2 * time.Second
		cfg.GlobalTimeout = 10 * time.Minute
		cfg.Threads = 900
		cfg.ModuleThreads = 8
	case ProfileDeep:
		in.ports = MainPorts + "," + WebPorts + ",1521,27017,5000,5432,5672,5900,6379,7001,8000,8081,8088,9000,9200,9300,11211,27018"
		cfg.EnableFinger = true
		cfg.EnableWebPoc = true
		cfg.WebPocLevel = "deep"
		cfg.EnableActiveFingerprint = true
		cfg.FingerprintRequestBudget = 4
		cfg.FingerprintRequestConcurrency = 6
		cfg.FingerprintRequestRate = 30
		cfg.PocFull = true
		cfg.WebPocAssetRequestBudget = 48
		cfg.WebPocTemplateRequestBudget = 8
		cfg.WebPocBatchSize = 32
		cfg.Timeout = 5 * time.Second
		cfg.GlobalTimeout = 30 * time.Minute
		cfg.Threads = 500
		cfg.ModuleThreads = 16
	case ProfileFull:
		in.ports = AllPorts
		cfg.FastAlive = true
		cfg.EnableTieredScan = true
		cfg.EnableWebPoc = true
		cfg.WebPocLevel = "default"
		cfg.WebPocAssetRequestBudget = 16
		cfg.WebPocTemplateRequestBudget = 4
		cfg.WebPocBatchSize = 64
		cfg.Timeout = 3 * time.Second
		cfg.GlobalTimeout = 2 * time.Hour
		cfg.Threads = 350
		cfg.ModuleThreads = 10
	case ProfileStealth:
		in.ports = MainPorts
		cfg.Threads = 120
		cfg.ModuleThreads = 4
		cfg.Timeout = 6 * time.Second
		cfg.GlobalTimeout = 45 * time.Minute
		cfg.RateLimit = 120
		cfg.DisableFingerPrint = false
	case ProfileWeb:
		in.ports = WebPorts
		cfg.EnableFinger = true
		cfg.EnableWebPoc = false
		cfg.EnableActiveFingerprint = true
		cfg.FingerprintRequestBudget = 4
		cfg.FingerprintRequestConcurrency = 8
		cfg.FingerprintRequestRate = 40
		cfg.DisableBrute = true
		cfg.Timeout = 4 * time.Second
		cfg.WebTimeout = 8 * time.Second
		cfg.GlobalTimeout = 30 * time.Minute
		cfg.Threads = 500
		cfg.ModuleThreads = 12
	default:
		addConfigWarning(cfg, fmt.Sprintf("未知 profile %q，已回退为 default", profile))
		cfg.Profile = ProfileDefault
	}
}

func normalizeProfileName(profile string) string {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" {
		return ProfileDefault
	}
	return profile
}

func isFullPortSpec(portSpec string) bool {
	spec := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(portSpec), " ", ""))
	if spec == "" {
		return false
	}
	if spec == "all" || spec == "1-65535" {
		return true
	}
	return strings.Contains(spec, ",1-65535") || strings.Contains(spec, "1-65535,")
}

func finalizeConfig(cfg *ScanConfig, in configInputs, tieredExplicit bool) {
	if cfg == nil {
		return
	}
	cfg.RawTargets = strings.TrimSpace(in.host)
	cfg.RawExcludePorts = strings.TrimSpace(in.excludePorts)
	cfg.RawURLs = strings.TrimSpace(in.targetURL)
	cfg.RawFastAlivePorts = strings.TrimSpace(in.fastAlivePorts)

	portsStr := strings.TrimSpace(in.ports)
	usingBuiltInDefaultPorts := portsStr == ""
	if usingBuiltInDefaultPorts {
		portsStr = MainPorts + "," + WebPorts
		cfg.RawPorts = "default(main+web)"
	} else {
		cfg.RawPorts = portsStr
	}
	if strings.TrimSpace(in.addPorts) != "" {
		portsStr += "," + strings.TrimSpace(in.addPorts)
	}
	if strings.TrimSpace(in.portsFile) != "" {
		if filePorts, err := readLines(in.portsFile); err == nil {
			portsStr += "," + strings.Join(filePorts, ",")
		} else {
			addConfigWarning(cfg, fmt.Sprintf("端口文件读取失败: %s", in.portsFile))
		}
	}

	cfg.Ports = ParsePorts(portsStr)
	cfg.ExcludePorts = ParsePorts(in.excludePorts)
	cfg.Targets, cfg.HostPorts = ParseTargets(in.host, in.hostsFile, in.excludeHosts, portsStr)
	cfg.URLs = parseURLList(in.targetURL, in.urlsFile)
	cfg.FastAlivePorts = ParsePorts(in.fastAlivePorts)
	cfg.UDPPorts = ParsePorts(in.udpPorts)

	// 未显式设置全局超时时，按任务量为默认 profile 计算合理的阶段预算。
	// 大网段扫描不能因为固定 180 秒在端口阶段提前退出，显式 -gt/配置文件仍保持原语义。
	if !cfg.GlobalTimeoutExplicit && cfg.Profile == ProfileDefault {
		if suggested := suggestGlobalTimeout(len(cfg.Targets)+len(cfg.HostPorts), len(cfg.Ports), cfg.Threads, cfg.Timeout); suggested > cfg.GlobalTimeout {
			cfg.GlobalTimeout = suggested
			addConfigWarning(cfg, fmt.Sprintf("目标规模较大，未显式设置全局超时，已自动调整为 %s；如需固定上限请使用 -gt", suggested.Round(time.Second)))
		}
	}

	var passwordErr error
	cfg.Passwords, passwordErr = parsePasswordListChecked(in.password, in.passwdFile)
	if passwordErr != nil {
		addConfigWarning(cfg, fmt.Sprintf("口令字典读取异常: %v；仅使用已成功读取的显式口令，不自动回退到内置字典", passwordErr))
	}
	if strings.TrimSpace(in.addPasswd) != "" {
		for _, p := range strings.Split(in.addPasswd, ",") {
			if p != "" {
				cfg.Passwords = append(cfg.Passwords, decodePassword(p))
			}
		}
		cfg.Passwords = dedupStrings(cfg.Passwords)
	}

	if strings.TrimSpace(in.username) != "" || strings.TrimSpace(in.usersFile) != "" {
		users := parseUserList(in.username, in.usersFile)
		for k := range cfg.Usernames {
			cfg.Usernames[k] = users
		}
	}
	if strings.TrimSpace(in.addUsers) != "" {
		extra := strings.Split(in.addUsers, ",")
		for i := range extra {
			extra[i] = strings.TrimSpace(extra[i])
		}
		for k := range cfg.Usernames {
			cfg.Usernames[k] = append(cfg.Usernames[k], extra...)
			cfg.Usernames[k] = dedupStrings(cfg.Usernames[k])
		}
	}

	cfg.Hashes = parseHashes(in.hashValue, in.hashFile)

	if cfg.Socks5Proxy != "" {
		cfg.DisablePing = true
		addConfigWarning(cfg, "已配置 SOCKS5 代理，自动禁用 ICMP/TCP 探活前置依赖")
	}
	if cfg.DisablePing && cfg.FastAlive {
		cfg.FastAlive = false
		addConfigWarning(cfg, "-np/-no-alive 与 -fast-alive 同时启用时，以跳过探活为准")
	}
	if cfg.EnableSYNScan {
		addConfigWarning(cfg, "SYN 半开扫描需要管理员/root 权限；权限不足时端口扫描会降级为普通 TCP 连接扫描")
	}
	if cfg.EnableUDPScan {
		addConfigWarning(cfg, "UDP 扫描将作为独立轻量阶段执行（默认常用 UDP 端口，-udp-ports 可配置），结果标记 protocol=udp，不混入 TCP 服务探测")
	}
	if isFullPortSpec(cfg.RawPorts) || (len(cfg.Ports) >= 60000 && !usingBuiltInDefaultPorts) {
		if !cfg.EnableTieredScan || !tieredExplicit {
			cfg.EnableTieredScan = true
			addConfigWarning(cfg, "检测到全端口扫描，已自动启用端口分级扫描以降低卡死风险")
		}
	}

	normalizeNucleiConfig(cfg)
	if cfg.EnableNuclei && cfg.NucleiTemplates != "" {
		if st, err := os.Stat(cfg.NucleiTemplates); err != nil || !st.IsDir() {
			addConfigWarning(cfg, fmt.Sprintf("nuclei templates 目录不可用: %s", cfg.NucleiTemplates))
		}
	}

	// P8: WebPocLevel 校验
	if strings.TrimSpace(cfg.WebPocLevel) != "" {
		switch strings.ToLower(strings.TrimSpace(cfg.WebPocLevel)) {
		case "safe", "safe-detect", "default", "default-check", "deep", "deep-check", "exploit", "exploit-check":
			cfg.WebPocLevel = strings.ToLower(strings.TrimSpace(cfg.WebPocLevel))
		default:
			addConfigWarning(cfg, fmt.Sprintf("未知 webpoc-level %q，已回退为 default", cfg.WebPocLevel))
			cfg.WebPocLevel = "default"
		}
	}

	if cfg.FingerprintRequestBudget < 0 {
		cfg.FingerprintRequestBudget = 0
		addConfigWarning(cfg, "主动 Web 指纹请求预算不能为负数，已回退为 0")
	}
	if cfg.FingerprintRequestBudget > 16 {
		cfg.FingerprintRequestBudget = 16
		addConfigWarning(cfg, "主动 Web 指纹单资产请求预算最大为 16，已自动收敛")
	}
	if cfg.FingerprintRequestConcurrency <= 0 {
		cfg.FingerprintRequestConcurrency = 4
	}
	if cfg.FingerprintRequestConcurrency > 16 {
		cfg.FingerprintRequestConcurrency = 16
		addConfigWarning(cfg, "主动 Web 指纹并发最大为 16，已自动收敛")
	}
	if cfg.FingerprintRequestRate < 0 {
		cfg.FingerprintRequestRate = 0
		addConfigWarning(cfg, "主动 Web 指纹速率不能为负数，已回退为不限速")
	}
	if cfg.EnableActiveFingerprint && cfg.FingerprintRequestBudget == 0 {
		cfg.EnableActiveFingerprint = false
		addConfigWarning(cfg, "主动 Web 指纹请求预算为 0，本次已关闭主动路径探测")
	}

	if cfg.WebPocAssetRequestBudget < 1 {
		cfg.WebPocAssetRequestBudget = 24
		addConfigWarning(cfg, "WebPoc 单资产请求预算必须大于 0，已回退为 24")
	}
	if cfg.WebPocAssetRequestBudget > 256 {
		cfg.WebPocAssetRequestBudget = 256
		addConfigWarning(cfg, "WebPoc 单资产请求预算最大为 256，已自动收敛")
	}
	if cfg.WebPocTemplateRequestBudget < 1 {
		cfg.WebPocTemplateRequestBudget = 4
		addConfigWarning(cfg, "WebPoc 单模板请求预算必须大于 0，已回退为 4")
	}
	if cfg.WebPocTemplateRequestBudget > 32 {
		cfg.WebPocTemplateRequestBudget = 32
		addConfigWarning(cfg, "WebPoc 单模板请求预算最大为 32，已自动收敛")
	}
	if cfg.WebPocBatchSize < 1 {
		cfg.WebPocBatchSize = 64
	}
	if cfg.WebPocBatchSize > 1024 {
		cfg.WebPocBatchSize = 1024
		addConfigWarning(cfg, "WebPoc 批次资产数最大为 1024，已自动收敛")
	}
	if cfg.WebPocErrorThreshold <= 0 || cfg.WebPocErrorThreshold > 1 {
		cfg.WebPocErrorThreshold = 0.60
		addConfigWarning(cfg, "WebPoc 错误率阈值应在 0-1 之间，已回退为 0.60")
	}
	if cfg.WebPocQuarantineThreshold < 1 {
		cfg.WebPocQuarantineThreshold = 3
	}
	if cfg.WebPocQuarantineThreshold > 20 {
		cfg.WebPocQuarantineThreshold = 20
		addConfigWarning(cfg, "WebPoc 模板隔离阈值最大为 20，已自动收敛")
	}

	// P10: 受控利用参数校验
	validateExploitParams(cfg)
}

func suggestGlobalTimeout(hosts, ports, workers int, perTask time.Duration) time.Duration {
	if hosts < 1 || ports < 1 {
		return 0
	}
	if workers < 1 {
		workers = 1
	}
	if perTask <= 0 {
		perTask = 3 * time.Second
	}
	tasks := int64(hosts) * int64(ports)
	if tasks <= int64(workers) {
		return 0
	}
	if tasks > 1000000 && workers > 300 {
		workers = 300
	}
	// 4 倍连接超时覆盖重试、黑洞退避和批次调度抖动；最低 15 分钟，最高 2 小时。
	seconds := (tasks + int64(workers) - 1) / int64(workers) * int64(perTask/time.Second) * 4
	suggested := time.Duration(seconds) * time.Second
	if suggested < 15*time.Minute {
		suggested = 15 * time.Minute
	}
	if suggested > 2*time.Hour {
		suggested = 2 * time.Hour
	}
	return suggested
}

func addConfigWarning(cfg *ScanConfig, msg string) {
	if cfg == nil || strings.TrimSpace(msg) == "" {
		return
	}
	for _, existing := range cfg.ConfigWarnings {
		if existing == msg {
			return
		}
	}
	cfg.ConfigWarnings = append(cfg.ConfigWarnings, msg)
}
