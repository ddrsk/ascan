package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type fileConfig struct {
	Profile     string `json:"profile" yaml:"profile"`
	Project     string `json:"project" yaml:"project"`
	ProjectName string `json:"project_name" yaml:"project_name"`

	Target struct {
		Hosts      []string `json:"hosts" yaml:"hosts"`
		Host       string   `json:"host" yaml:"host"`
		File       string   `json:"file" yaml:"file"`
		Exclude    []string `json:"exclude" yaml:"exclude"`
		ExcludeRaw string   `json:"exclude_raw" yaml:"exclude_raw"`
	} `json:"target" yaml:"target"`

	Port struct {
		Ports    string `json:"ports" yaml:"ports"`
		Add      string `json:"add" yaml:"add"`
		Exclude  string `json:"exclude" yaml:"exclude"`
		File     string `json:"file" yaml:"file"`
		Priority string `json:"priority" yaml:"priority"` // P14-L2: 有序高价值端口列表，覆盖默认优先级表
	} `json:"port" yaml:"port"`

	Scan struct {
		Mode           string `json:"mode" yaml:"mode"`
		Threads        int    `json:"threads" yaml:"threads"`
		ModuleThreads  int    `json:"module_threads" yaml:"module_threads"`
		Timeout        int64  `json:"timeout" yaml:"timeout"`
		GlobalTimeout  int64  `json:"global_timeout" yaml:"global_timeout"`
		DisablePing    *bool  `json:"disable_ping" yaml:"disable_ping"`
		NoAlive        *bool  `json:"no_alive" yaml:"no_alive"`
		UsePing        *bool  `json:"use_ping" yaml:"use_ping"`
		FastAlive      *bool  `json:"fast_alive" yaml:"fast_alive"`
		FastAlivePorts string `json:"fast_alive_ports" yaml:"fast_alive_ports"`
		EnableFinger   *bool  `json:"fingerprint" yaml:"fingerprint"`
		LocalMode      *bool  `json:"local" yaml:"local"`
		// P14 回归加固：本地插件二级风险确认（4.4），默认 false。
		LocalAllowHighRisk *bool    `json:"allow_high_risk" yaml:"allow_high_risk"`
		MaxRetries         int      `json:"retry" yaml:"retry"`
		AdaptivePool       *bool    `json:"adaptive" yaml:"adaptive"`
		TieredScan         *bool    `json:"tiered" yaml:"tiered"`
		EnableSYNScan      *bool    `json:"syn" yaml:"syn"`
		EnableUDPScan      *bool    `json:"udp" yaml:"udp"`
		UDPPorts           string   `json:"udp_ports" yaml:"udp_ports"`
		AdaptiveTimeout    *bool    `json:"adaptive_timeout" yaml:"adaptive_timeout"`
		RateLimit          int      `json:"rate" yaml:"rate"`
		Interface          string   `json:"iface" yaml:"iface"`
		DisableFingerprint *bool    `json:"no_fingerprint" yaml:"no_fingerprint"`
		Exploits           []string `json:"exploits" yaml:"exploits"`
		// P14-L9: 代理环境扫描可信度
		ProxyVerifyForce   *bool `json:"proxy_verify" yaml:"proxy_verify"`
		ProxyVerifyBudget  int   `json:"proxy_verify_budget" yaml:"proxy_verify_budget"`
		ProxyVerifyDisable *bool `json:"no_proxy_verify" yaml:"no_proxy_verify"`
	} `json:"scan" yaml:"scan"`

	Alive struct {
		FastAlive *bool  `json:"fast_alive" yaml:"fast_alive"`
		Ports     string `json:"ports" yaml:"ports"`
		NoAlive   *bool  `json:"no_alive" yaml:"no_alive"`
		Ping      *bool  `json:"ping" yaml:"ping"`
		// P14-L4: 探活增强
		TCPProbe          *bool    `json:"tcp_probe" yaml:"tcp_probe"`
		TCPProbeThreshold *float64 `json:"tcp_probe_threshold" yaml:"tcp_probe_threshold"`
		ICMPRate          int      `json:"icmp_rate" yaml:"icmp_rate"`
	} `json:"alive" yaml:"alive"`

	Auth struct {
		Timeout    int64  `json:"timeout" yaml:"timeout"`
		Username   string `json:"username" yaml:"username"`
		Password   string `json:"password" yaml:"password"`
		AddUsers   string `json:"add_users" yaml:"add_users"`
		AddPasswd  string `json:"add_passwords" yaml:"add_passwords"`
		UsersFile  string `json:"users_file" yaml:"users_file"`
		PasswdFile string `json:"passwords_file" yaml:"passwords_file"`
		HashFile   string `json:"hash_file" yaml:"hash_file"`
		HashValue  string `json:"hash" yaml:"hash"`
		Domain     string `json:"domain" yaml:"domain"`
		SSHKey     string `json:"ssh_key" yaml:"ssh_key"`
	} `json:"auth" yaml:"auth"`

	Web struct {
		URL                      string   `json:"url" yaml:"url"`
		URLs                     []string `json:"urls" yaml:"urls"`
		File                     string   `json:"file" yaml:"file"`
		Cookie                   string   `json:"cookie" yaml:"cookie"`
		Timeout                  int64    `json:"timeout" yaml:"timeout"`
		HTTPProxy                string   `json:"proxy" yaml:"proxy"`
		Socks5Proxy              string   `json:"socks5" yaml:"socks5"`
		FingerprintRules         string   `json:"fingerprint_rules" yaml:"fingerprint_rules"`
		Wappalyzer               *bool    `json:"wappalyzer" yaml:"wappalyzer"`
		ActiveFingerprint        *bool    `json:"active_fingerprint" yaml:"active_fingerprint"`
		FingerprintRequestBudget *int     `json:"fingerprint_request_budget" yaml:"fingerprint_request_budget"`
		FingerprintConcurrency   *int     `json:"fingerprint_concurrency" yaml:"fingerprint_concurrency"`
		FingerprintRate          *int     `json:"fingerprint_rate" yaml:"fingerprint_rate"`
		WebPoc                   *bool    `json:"webpoc" yaml:"webpoc"`
		WebPocLevel              string   `json:"webpoc_level" yaml:"webpoc_level"`
	} `json:"web" yaml:"web"`

	POC struct {
		Path                  string   `json:"path" yaml:"path"`
		Name                  string   `json:"name" yaml:"name"`
		Full                  *bool    `json:"full" yaml:"full"`
		DNSLog                *bool    `json:"dns" yaml:"dns"`
		Num                   int      `json:"num" yaml:"num"`
		NoPoc                 *bool    `json:"no_poc" yaml:"no_poc"`
		NoBrute               *bool    `json:"no_brute" yaml:"no_brute"`
		Nuclei                *bool    `json:"nuclei" yaml:"nuclei"`
		NucleiPath            string   `json:"nuclei_path" yaml:"nuclei_path"`
		NucleiBin             string   `json:"nuclei_bin" yaml:"nuclei_bin"`
		NucleiTemplates       string   `json:"nuclei_templates" yaml:"nuclei_templates"`
		AssetRequestBudget    *int     `json:"asset_request_budget" yaml:"asset_request_budget"`
		TemplateRequestBudget *int     `json:"template_request_budget" yaml:"template_request_budget"`
		BatchSize             *int     `json:"batch_size" yaml:"batch_size"`
		ErrorThreshold        *float64 `json:"error_threshold" yaml:"error_threshold"`
		QuarantineThreshold   *int     `json:"quarantine_threshold" yaml:"quarantine_threshold"`
	} `json:"poc" yaml:"poc"`

	Redis struct {
		File         string `json:"file" yaml:"file"`
		Shell        string `json:"shell" yaml:"shell"`
		NoRedis      *bool  `json:"no_redis" yaml:"no_redis"`
		WritePath    string `json:"write_path" yaml:"write_path"`
		WriteContent string `json:"write_content" yaml:"write_content"`
		WriteFile    string `json:"write_file" yaml:"write_file"`
	} `json:"redis" yaml:"redis"`

	Output struct {
		File     string `json:"file" yaml:"file"`
		Format   string `json:"format" yaml:"format"`
		NoSave   *bool  `json:"no_save" yaml:"no_save"`
		Silent   *bool  `json:"silent" yaml:"silent"`
		NoColor  *bool  `json:"no_color" yaml:"no_color"`
		Log      string `json:"log" yaml:"log"`
		Progress *bool  `json:"progress" yaml:"progress"`
		Plan     *bool  `json:"plan" yaml:"plan"`
		Slow     *bool  `json:"slow" yaml:"slow"`
		Language string `json:"lang" yaml:"lang"`
		DB       string `json:"db" yaml:"db"`
		Report   string `json:"report" yaml:"report"`
	} `json:"output" yaml:"output"`

	API struct {
		Addr      string `json:"addr" yaml:"addr"`
		SecretKey string `json:"secret" yaml:"secret"`
	} `json:"api" yaml:"api"`
}

func loadFileConfig(path string) (*fileConfig, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	var fc fileConfig
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		err = json.Unmarshal(data, &fc)
	default:
		err = yaml.Unmarshal(data, &fc)
	}
	if err != nil {
		return nil, fmt.Errorf("解析配置文件失败: %w", err)
	}
	return &fc, nil
}

func applyFileConfig(cfg *ScanConfig, in *configInputs, fc *fileConfig) {
	if cfg == nil || in == nil || fc == nil {
		return
	}
	cfg.ProjectName = firstNonEmpty(fc.ProjectName, fc.Project, cfg.ProjectName)

	if targetHost := strings.TrimSpace(fc.Target.Host); targetHost != "" {
		in.host = targetHost
	}
	if len(fc.Target.Hosts) > 0 {
		in.host = strings.Join(trimNonEmpty(fc.Target.Hosts), ",")
	}
	if fc.Target.File != "" {
		in.hostsFile = fc.Target.File
	}
	if fc.Target.ExcludeRaw != "" {
		in.excludeHosts = fc.Target.ExcludeRaw
	} else if len(fc.Target.Exclude) > 0 {
		in.excludeHosts = strings.Join(trimNonEmpty(fc.Target.Exclude), ",")
	}

	if fc.Port.Ports != "" {
		in.ports = fc.Port.Ports
	}
	if fc.Port.Add != "" {
		in.addPorts = fc.Port.Add
	}
	if fc.Port.Exclude != "" {
		in.excludePorts = fc.Port.Exclude
	}
	if fc.Port.File != "" {
		in.portsFile = fc.Port.File
	}
	if fc.Port.Priority != "" {
		cfg.RawPortPriority = fc.Port.Priority
	}

	if fc.Scan.Mode != "" {
		cfg.ScanMode = fc.Scan.Mode
	}
	if fc.Scan.Threads > 0 {
		cfg.Threads = fc.Scan.Threads
		cfg.ThreadsExplicit = true
	}
	if fc.Scan.ModuleThreads > 0 {
		cfg.ModuleThreads = fc.Scan.ModuleThreads
	}
	if fc.Scan.Timeout > 0 {
		cfg.Timeout = time.Duration(fc.Scan.Timeout) * time.Second
	}
	if fc.Scan.GlobalTimeout > 0 {
		cfg.GlobalTimeout = time.Duration(fc.Scan.GlobalTimeout) * time.Second
		cfg.GlobalTimeoutExplicit = true
	}
	if fc.Scan.DisablePing != nil {
		cfg.DisablePing = *fc.Scan.DisablePing
	}
	if fc.Scan.NoAlive != nil {
		cfg.DisablePing = *fc.Scan.NoAlive
	}
	if fc.Scan.UsePing != nil {
		cfg.UsePing = *fc.Scan.UsePing
	}
	if fc.Scan.FastAlive != nil {
		cfg.FastAlive = *fc.Scan.FastAlive
	}
	if fc.Scan.FastAlivePorts != "" {
		in.fastAlivePorts = fc.Scan.FastAlivePorts
	}
	if fc.Scan.EnableFinger != nil {
		cfg.EnableFinger = *fc.Scan.EnableFinger
	}
	if fc.Scan.LocalMode != nil {
		cfg.LocalMode = *fc.Scan.LocalMode
	}
	if fc.Scan.LocalAllowHighRisk != nil {
		cfg.LocalAllowHighRisk = *fc.Scan.LocalAllowHighRisk
	}
	if fc.Scan.MaxRetries > 0 {
		cfg.MaxRetries = fc.Scan.MaxRetries
	}
	if fc.Scan.AdaptivePool != nil {
		cfg.AdaptivePool = *fc.Scan.AdaptivePool
	}
	if fc.Scan.TieredScan != nil {
		cfg.EnableTieredScan = *fc.Scan.TieredScan
	}
	if fc.Scan.EnableSYNScan != nil {
		cfg.EnableSYNScan = *fc.Scan.EnableSYNScan
	}
	if fc.Scan.EnableUDPScan != nil {
		cfg.EnableUDPScan = *fc.Scan.EnableUDPScan
	}
	if fc.Scan.UDPPorts != "" {
		in.udpPorts = fc.Scan.UDPPorts
	}
	if fc.Scan.AdaptiveTimeout != nil {
		cfg.AdaptiveTimeout = *fc.Scan.AdaptiveTimeout
	}
	if fc.Scan.RateLimit > 0 {
		cfg.RateLimit = fc.Scan.RateLimit
	}
	if fc.Scan.Interface != "" {
		cfg.Interface = fc.Scan.Interface
	}
	if fc.Scan.DisableFingerprint != nil {
		cfg.DisableFingerPrint = *fc.Scan.DisableFingerprint
	}
	// P14-L9: 代理环境扫描可信度配置
	if fc.Scan.ProxyVerifyForce != nil {
		cfg.ProxyVerifyForce = *fc.Scan.ProxyVerifyForce
	}
	if fc.Scan.ProxyVerifyBudget > 0 {
		cfg.ProxyVerifyBudget = fc.Scan.ProxyVerifyBudget
	}
	if fc.Scan.ProxyVerifyDisable != nil {
		cfg.ProxyVerifyDisable = *fc.Scan.ProxyVerifyDisable
	}
	if len(fc.Scan.Exploits) > 0 {
		cfg.Exploits = parseExploitList(cfg, strings.Join(fc.Scan.Exploits, ","))
	}

	if fc.Alive.FastAlive != nil {
		cfg.FastAlive = *fc.Alive.FastAlive
	}
	if fc.Alive.Ports != "" {
		in.fastAlivePorts = fc.Alive.Ports
	}
	if fc.Alive.NoAlive != nil {
		cfg.DisablePing = *fc.Alive.NoAlive
	}
	if fc.Alive.Ping != nil {
		cfg.UsePing = *fc.Alive.Ping
	}
	// P14-L4: 探活增强配置
	if fc.Alive.TCPProbe != nil {
		cfg.TCPProbe = *fc.Alive.TCPProbe
	}
	if fc.Alive.TCPProbeThreshold != nil {
		cfg.TCPProbeThreshold = *fc.Alive.TCPProbeThreshold
	}
	if fc.Alive.ICMPRate > 0 {
		cfg.ICMPRate = fc.Alive.ICMPRate
	}

	if fc.Auth.Username != "" {
		in.username = fc.Auth.Username
	}
	if fc.Auth.Timeout > 0 {
		cfg.BruteTimeout = time.Duration(fc.Auth.Timeout) * time.Second
	}
	if fc.Auth.Password != "" {
		in.password = fc.Auth.Password
	}
	if fc.Auth.AddUsers != "" {
		in.addUsers = fc.Auth.AddUsers
	}
	if fc.Auth.AddPasswd != "" {
		in.addPasswd = fc.Auth.AddPasswd
	}
	if fc.Auth.UsersFile != "" {
		in.usersFile = fc.Auth.UsersFile
	}
	if fc.Auth.PasswdFile != "" {
		in.passwdFile = fc.Auth.PasswdFile
	}
	if fc.Auth.HashFile != "" {
		in.hashFile = fc.Auth.HashFile
	}
	if fc.Auth.HashValue != "" {
		in.hashValue = fc.Auth.HashValue
	}
	if fc.Auth.Domain != "" {
		cfg.Domain = fc.Auth.Domain
	}
	if fc.Auth.SSHKey != "" {
		cfg.SSHKeyPath = fc.Auth.SSHKey
	}

	if fc.Web.URL != "" {
		in.targetURL = fc.Web.URL
	}
	if len(fc.Web.URLs) > 0 {
		in.targetURL = strings.Join(trimNonEmpty(fc.Web.URLs), ",")
	}
	if fc.Web.File != "" {
		in.urlsFile = fc.Web.File
	}
	if fc.Web.Cookie != "" {
		cfg.Cookie = fc.Web.Cookie
	}
	if fc.Web.Timeout > 0 {
		cfg.WebTimeout = time.Duration(fc.Web.Timeout) * time.Second
	}
	if fc.Web.HTTPProxy != "" {
		cfg.HTTPProxy = fc.Web.HTTPProxy
	}
	if fc.Web.Socks5Proxy != "" {
		cfg.Socks5Proxy = fc.Web.Socks5Proxy
	}
	if fc.Web.FingerprintRules != "" {
		cfg.FingerprintRules = fc.Web.FingerprintRules
	}
	if fc.Web.Wappalyzer != nil {
		cfg.EnableWappalyzer = *fc.Web.Wappalyzer
	}
	if fc.Web.ActiveFingerprint != nil {
		cfg.EnableActiveFingerprint = *fc.Web.ActiveFingerprint
	}
	if fc.Web.FingerprintRequestBudget != nil {
		cfg.FingerprintRequestBudget = *fc.Web.FingerprintRequestBudget
	}
	if fc.Web.FingerprintConcurrency != nil {
		cfg.FingerprintRequestConcurrency = *fc.Web.FingerprintConcurrency
	}
	if fc.Web.FingerprintRate != nil {
		cfg.FingerprintRequestRate = *fc.Web.FingerprintRate
	}
	if fc.Web.WebPoc != nil {
		cfg.EnableWebPoc = *fc.Web.WebPoc
	}
	if fc.Web.WebPocLevel != "" {
		cfg.WebPocLevel = fc.Web.WebPocLevel
	}

	if fc.POC.Path != "" {
		cfg.PocPath = fc.POC.Path
	}
	if fc.POC.Name != "" {
		cfg.PocName = fc.POC.Name
	}
	if fc.POC.Full != nil {
		cfg.PocFull = *fc.POC.Full
	}
	if fc.POC.DNSLog != nil {
		cfg.DnsLog = *fc.POC.DNSLog
	}
	if fc.POC.Num > 0 {
		cfg.PocNum = fc.POC.Num
	}
	if fc.POC.NoPoc != nil {
		cfg.DisablePoc = *fc.POC.NoPoc
	}
	if fc.POC.NoBrute != nil {
		cfg.DisableBrute = *fc.POC.NoBrute
	}
	if fc.POC.Nuclei != nil {
		cfg.EnableNuclei = *fc.POC.Nuclei
	}
	if fc.POC.NucleiPath != "" {
		cfg.NucleiPath = strings.TrimSpace(fc.POC.NucleiPath)
	}
	if fc.POC.NucleiBin != "" {
		cfg.NucleiBin = strings.TrimSpace(fc.POC.NucleiBin)
	}
	if fc.POC.NucleiTemplates != "" {
		cfg.NucleiTemplates = strings.TrimSpace(fc.POC.NucleiTemplates)
	}
	if fc.POC.AssetRequestBudget != nil {
		cfg.WebPocAssetRequestBudget = *fc.POC.AssetRequestBudget
	}
	if fc.POC.TemplateRequestBudget != nil {
		cfg.WebPocTemplateRequestBudget = *fc.POC.TemplateRequestBudget
	}
	if fc.POC.BatchSize != nil {
		cfg.WebPocBatchSize = *fc.POC.BatchSize
	}
	if fc.POC.ErrorThreshold != nil {
		cfg.WebPocErrorThreshold = *fc.POC.ErrorThreshold
	}
	if fc.POC.QuarantineThreshold != nil {
		cfg.WebPocQuarantineThreshold = *fc.POC.QuarantineThreshold
	}

	if fc.Redis.File != "" {
		cfg.RedisFile = fc.Redis.File
	}
	if fc.Redis.Shell != "" {
		cfg.RedisShell = fc.Redis.Shell
	}
	if fc.Redis.NoRedis != nil {
		cfg.DisableRedis = *fc.Redis.NoRedis
	}
	if fc.Redis.WritePath != "" {
		cfg.RedisWritePath = fc.Redis.WritePath
	}
	if fc.Redis.WriteContent != "" {
		cfg.RedisWriteContent = fc.Redis.WriteContent
	}
	if fc.Redis.WriteFile != "" {
		cfg.RedisWriteFile = fc.Redis.WriteFile
	}

	if fc.Output.File != "" {
		cfg.OutputPath = fc.Output.File
	}
	if fc.Output.Format != "" {
		cfg.OutputFormat = fc.Output.Format
	}
	if fc.Output.NoSave != nil {
		cfg.DisableSave = *fc.Output.NoSave
	}
	if fc.Output.Silent != nil {
		cfg.Silent = *fc.Output.Silent
	}
	if fc.Output.NoColor != nil {
		cfg.NoColor = *fc.Output.NoColor
	}
	if fc.Output.Log != "" {
		cfg.LogLevel = fc.Output.Log
	}
	if fc.Output.Progress != nil {
		cfg.ShowProgress = *fc.Output.Progress
	}
	if fc.Output.Plan != nil {
		cfg.ShowScanPlan = *fc.Output.Plan
	}
	if fc.Output.Slow != nil {
		cfg.SlowLog = *fc.Output.Slow
	}
	if fc.Output.Language != "" {
		cfg.Language = fc.Output.Language
	}
	if fc.Output.DB != "" {
		cfg.DBPath = fc.Output.DB
	}
	if fc.Output.Report != "" {
		cfg.HTMLReport = fc.Output.Report
	}

	if fc.API.Addr != "" {
		cfg.APIAddr = fc.API.Addr
	}
	if fc.API.SecretKey != "" {
		cfg.SecretKey = fc.API.SecretKey
	}
}

func trimNonEmpty(items []string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func firstNonEmpty(items ...string) string {
	for _, item := range items {
		if strings.TrimSpace(item) != "" {
			return strings.TrimSpace(item)
		}
	}
	return ""
}
