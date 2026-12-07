package config

func setConfigSource(cfg *ScanConfig, key, value string) {
	if cfg == nil || key == "" || value == "" {
		return
	}
	if cfg.ConfigSources == nil {
		cfg.ConfigSources = make(map[string]string)
	}
	cfg.ConfigSources[key] = value
}

func summarizeConfigSources(cfg *ScanConfig, fc *fileConfig, explicit map[string]bool, profileSource string) {
	if cfg == nil {
		return
	}
	setConfigSource(cfg, "defaults", "built-in")
	setConfigSource(cfg, "profile", profileSource)
	if fc != nil {
		setConfigSource(cfg, "config", cfg.ConfigPath)
	}
	sourceByGroup := []struct {
		key     string
		config  bool
		cliArgs []string
	}{
		{"target", fileHasTarget(fc), []string{"h", "target", "hf", "eh", "project"}},
		{"ports", fileHasPorts(fc), []string{"p", "ports", "pa", "ep", "pf"}},
		{"scan", fileHasScan(fc), []string{"m", "t", "threads", "mt", "module-threads", "time", "timeout", "gt", "global-timeout", "retry", "tiered", "syn", "udp", "udp-ports", "adaptive", "adaptive-timeout", "rate", "iface"}},
		{"alive", fileHasAlive(fc), []string{"np", "no-alive", "ping", "fast-alive", "fast-alive-ports"}},
		{"auth", fileHasAuth(fc), []string{"user", "pwd", "usera", "pwda", "userf", "pwdf", "hash", "hashf", "domain", "sshkey"}},
		{"web", fileHasWeb(fc), []string{"u", "uf", "cookie", "wt", "proxy", "socks5", "fp-rules", "wappalyzer", "webpoc", "webpoc-level"}},
		{"vuln", fileHasVuln(fc), []string{"nopoc", "no-poc", "nobr", "no-brute", "full", "dns", "num", "pocpath", "pocname", "nuclei", "nuclei-path", "nuclei-bin", "nuclei-templates"}},
		{"output", fileHasOutput(fc), []string{"o", "f", "no", "silent", "nocolor", "log", "pg", "sp", "slow", "lang", "db", "report", "resume"}},
	}
	for _, item := range sourceByGroup {
		source := "defaults/profile"
		if item.config {
			source = "config"
		}
		if flagSet(explicit, item.cliArgs...) {
			source = "cli"
		}
		setConfigSource(cfg, item.key, source)
	}
}

func fileHasTarget(fc *fileConfig) bool {
	return fc != nil && (fc.Project != "" || fc.ProjectName != "" || fc.Target.Host != "" || len(fc.Target.Hosts) > 0 || fc.Target.File != "" || len(fc.Target.Exclude) > 0 || fc.Target.ExcludeRaw != "")
}

func fileHasPorts(fc *fileConfig) bool {
	return fc != nil && (fc.Port.Ports != "" || fc.Port.Add != "" || fc.Port.Exclude != "" || fc.Port.File != "")
}

func fileHasScan(fc *fileConfig) bool {
	return fc != nil && (fc.Scan.Mode != "" || fc.Scan.Threads > 0 || fc.Scan.ModuleThreads > 0 || fc.Scan.Timeout > 0 || fc.Scan.GlobalTimeout > 0 || fc.Scan.DisablePing != nil || fc.Scan.NoAlive != nil || fc.Scan.UsePing != nil || fc.Scan.FastAlive != nil || fc.Scan.EnableFinger != nil || fc.Scan.LocalMode != nil || fc.Scan.MaxRetries > 0 || fc.Scan.AdaptivePool != nil || fc.Scan.TieredScan != nil || fc.Scan.EnableSYNScan != nil || fc.Scan.EnableUDPScan != nil || fc.Scan.UDPPorts != "" || fc.Scan.AdaptiveTimeout != nil || fc.Scan.RateLimit > 0 || fc.Scan.Interface != "" || fc.Scan.DisableFingerprint != nil)
}

func fileHasAlive(fc *fileConfig) bool {
	return fc != nil && (fc.Alive.FastAlive != nil || fc.Alive.Ports != "" || fc.Alive.NoAlive != nil || fc.Alive.Ping != nil)
}

func fileHasAuth(fc *fileConfig) bool {
	if fc != nil && fc.Auth.Timeout > 0 {
		return true
	}
	return fc != nil && (fc.Auth.Username != "" || fc.Auth.Password != "" || fc.Auth.AddUsers != "" || fc.Auth.AddPasswd != "" || fc.Auth.UsersFile != "" || fc.Auth.PasswdFile != "" || fc.Auth.HashFile != "" || fc.Auth.HashValue != "" || fc.Auth.Domain != "" || fc.Auth.SSHKey != "")
}

func fileHasWeb(fc *fileConfig) bool {
	return fc != nil && (fc.Web.URL != "" || len(fc.Web.URLs) > 0 || fc.Web.File != "" || fc.Web.Cookie != "" || fc.Web.Timeout > 0 || fc.Web.HTTPProxy != "" || fc.Web.Socks5Proxy != "" || fc.Web.FingerprintRules != "" || fc.Web.Wappalyzer != nil || fc.Web.ActiveFingerprint != nil || fc.Web.FingerprintRequestBudget != nil || fc.Web.FingerprintConcurrency != nil || fc.Web.FingerprintRate != nil || fc.Web.WebPoc != nil || fc.Web.WebPocLevel != "")
}

func fileHasVuln(fc *fileConfig) bool {
	return fc != nil && (fc.POC.Path != "" || fc.POC.Name != "" || fc.POC.Full != nil || fc.POC.DNSLog != nil || fc.POC.Num > 0 || fc.POC.NoPoc != nil || fc.POC.NoBrute != nil || fc.POC.Nuclei != nil || fc.POC.NucleiPath != "" || fc.POC.NucleiBin != "" || fc.POC.NucleiTemplates != "" || fc.POC.AssetRequestBudget != nil || fc.POC.TemplateRequestBudget != nil || fc.POC.BatchSize != nil || fc.POC.ErrorThreshold != nil || fc.POC.QuarantineThreshold != nil)
}

func fileHasOutput(fc *fileConfig) bool {
	return fc != nil && (fc.Output.File != "" || fc.Output.Format != "" || fc.Output.NoSave != nil || fc.Output.Silent != nil || fc.Output.NoColor != nil || fc.Output.Log != "" || fc.Output.Progress != nil || fc.Output.Plan != nil || fc.Output.Slow != nil || fc.Output.Language != "" || fc.Output.DB != "" || fc.Output.Report != "" || fc.API.Addr != "" || fc.API.SecretKey != "")
}
