package config

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fatih/color"
)

// version 程序版本：构建时可用 -ldflags "-X ascan/internal/config.version=x.y.z" 覆盖，
// 规范值以仓库根 VERSION 文件为准。
var version = "2.3.0"

func Banner() {
	colors := []color.Attribute{color.FgGreen, color.FgHiGreen}
	// ANSI Shadow 字体拼写 ASCAN（每行 42 个显示列）。
	lines := []string{
		" █████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗",
		"██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║",
		"███████║███████╗██║     ███████║██╔██╗ ██║",
		"██╔══██║╚════██║██║     ██╔══██║██║╚██╗██║",
		"██║  ██║███████║╚██████╗██║  ██║██║ ╚████║",
		"╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝",
	}

	// 字符画含多字节 Box-Drawing 字符，宽度必须按 rune（即显示列）计算，
	// 用字节长度 len() 会导致右侧边框错位。
	maxLen := 0
	for _, l := range lines {
		if w := utf8.RuneCountInString(l); w > maxLen {
			maxLen = w
		}
	}

	fmt.Println("┌" + strings.Repeat("─", maxLen+2) + "┐")
	for i, l := range lines {
		fmt.Print("│ ")
		color.New(colors[i%2]).Print(l)
		fmt.Printf("%s │\n", strings.Repeat(" ", maxLen-utf8.RuneCountInString(l)))
	}
	fmt.Println("└" + strings.Repeat("─", maxLen+2) + "┘")
	metadata := []string{
		fmt.Sprintf("ASCAN v%s  |  Author: Acl0", version),
		"GitHub: https://github.com/ddrsk/ascan",
	}
	for _, line := range metadata {
		padding := max(0, (maxLen+4-utf8.RuneCountInString(line))/2)
		color.New(color.FgHiGreen).Printf("%s%s\n", strings.Repeat(" ", padding), line)
	}
	fmt.Println()
	fmt.Println("常用参数:")
	fmt.Println("  -target, -h <目标>        目标 IP / CIDR / 范围，多个目标用逗号分隔")
	fmt.Println("  -profile <预设>           quick / default / deep / full / stealth / web")
	fmt.Println("  -ports, -p <端口>         main / web / db / service / all / 22,80,443")
	fmt.Println("  -threads, -t <并发>       端口扫描并发；-timeout/-time 设置单连接超时")
	fmt.Println("  -config <文件>            读取 YAML/JSON 配置；-sp 显示最终扫描计划")
	fmt.Println("  更多帮助: ascan --help / ascan --help examples / ascan --help advanced")
	fmt.Println()
}

type rawFlags struct {
	profile    string
	configFile string

	host         string
	projectName  string
	excludeHosts string
	ports        string
	excludePorts string
	addPorts     string
	hostsFile    string
	portsFile    string

	scanMode       string
	threads        int
	moduleThreads  int
	timeout        int64
	globalTimeout  int64
	liveTop        int
	disablePing    bool
	usePing        bool
	enableFinger   bool
	localMode      bool
	maxRetries     int
	fastAlive      bool
	fastAlivePorts string
	adaptivePool   bool
	tieredScan     bool

	// Phase 10: 扫描引擎增强
	enableSYNScan      bool
	enableUDPScan      bool
	udpPorts           string
	adaptiveTimeout    bool
	rateLimit          int
	iface              string
	disableFingerPrint bool

	username   string
	password   string
	addUsers   string
	addPasswd  string
	usersFile  string
	passwdFile string
	hashFile   string
	hashValue  string
	domain     string
	sshKey     string

	targetURL   string
	urlsFile    string
	cookie      string
	webTimeout  int64
	httpProxy   string
	socks5Proxy string
	fpRules     string
	wappalyzer  bool
	webPoc      bool
	webPocLevel string

	pocPath         string
	pocName         string
	pocFull         bool
	dnsLog          bool
	pocNum          int
	noPoc           bool
	nuclei          bool
	nucleiPath      string
	nucleiBin       string
	nucleiTemplates string

	redisFile  string
	redisShell string
	noRedis    bool
	rwPath     string
	rwContent  string
	rwFile     string

	noBrute   bool
	shellcode string
	exploit   string

	outputFile   string
	outputFormat string
	noSave       bool
	silent       bool
	noColor      bool
	logLevel     string
	showProgress bool
	showPlan     bool
	slowLog      bool
	language     string

	apiAddr   string
	secretKey string

	// 持久化与报告
	dbPath     string
	htmlReport string
	resumeID   int64
}

func ParseFlags() *ScanConfig {
	if handleHelpArgs(os.Args[1:]) {
		os.Exit(0)
	}
	// 接管 flag 包默认 usage：未知参数/解析错误时输出分组帮助正文（Banner 已在上方打印，
	// 不重复输出），替代 Go 默认的 "Usage of <exe>:" + 全量 flag dump。
	flag.Usage = printCommonHelpBody
	Banner()

	r := &rawFlags{}

	flag.StringVar(&r.profile, "profile", "", "扫描预设: quick/default/deep/full/stealth/web")
	flag.StringVar(&r.configFile, "config", "", "YAML/JSON 配置文件")
	flag.StringVar(&r.host, "h", "", "目标主机 (IP/CIDR/范围)")
	flag.StringVar(&r.host, "target", "", "目标主机 (IP/CIDR/范围)")
	flag.StringVar(&r.projectName, "project", "", "项目名称")
	flag.StringVar(&r.excludeHosts, "eh", "", "排除主机")
	flag.StringVar(&r.ports, "p", MainPorts, "端口列表")
	flag.StringVar(&r.ports, "ports", MainPorts, "端口列表")
	flag.StringVar(&r.excludePorts, "ep", "", "排除端口")
	flag.StringVar(&r.addPorts, "pa", "", "追加端口")
	flag.StringVar(&r.hostsFile, "hf", "", "主机文件")
	flag.StringVar(&r.portsFile, "pf", "", "端口文件")

	flag.StringVar(&r.scanMode, "m", "all", "扫描模式")
	flag.IntVar(&r.threads, "t", 600, "并发线程数")
	flag.IntVar(&r.threads, "threads", 600, "并发线程数")
	flag.IntVar(&r.moduleThreads, "mt", 10, "模块线程数")
	flag.IntVar(&r.moduleThreads, "module-threads", 10, "模块线程数")
	flag.Int64Var(&r.timeout, "time", 3, "超时(秒)")
	flag.Int64Var(&r.timeout, "timeout", 3, "超时(秒)")
	flag.Int64Var(&r.globalTimeout, "gt", 180, "全局超时(秒)")
	flag.Int64Var(&r.globalTimeout, "global-timeout", 180, "全局超时(秒)")
	flag.IntVar(&r.liveTop, "top", 10, "存活TOP N")
	flag.BoolVar(&r.disablePing, "np", false, "禁用存活检测")
	flag.BoolVar(&r.disablePing, "no-alive", false, "禁用存活检测")
	flag.BoolVar(&r.usePing, "ping", false, "使用Ping")
	flag.BoolVar(&r.enableFinger, "fingerprint", false, "启用指纹识别")
	flag.BoolVar(&r.localMode, "local", false, "本地模式")
	flag.IntVar(&r.maxRetries, "retry", 3, "最大重试次数")
	flag.BoolVar(&r.fastAlive, "fast-alive", false, "快速探活模式，适合大批量网段")
	flag.StringVar(&r.fastAlivePorts, "fast-alive-ports", "80,443,22,445,3389,8080,8443", "快速探活 TCP 端口")
	flag.BoolVar(&r.adaptivePool, "adaptive", true, "启用自适应并发池（根据网络环境自动调整）")
	flag.BoolVar(&r.tieredScan, "tiered", false, "启用端口分级扫描（Top10→Top100→Top1000→全端口）")

	// Phase 10: 扫描引擎增强
	flag.BoolVar(&r.enableSYNScan, "syn", false, "启用 SYN 半开扫描（需要管理员权限）")
	flag.BoolVar(&r.enableUDPScan, "udp", false, "启用 UDP 扫描")
	flag.StringVar(&r.udpPorts, "udp-ports", "53,67,68,69,123,161,162,389,500,514,520,623,1900,5353,5355", "UDP 端口列表")
	flag.BoolVar(&r.adaptiveTimeout, "adaptive-timeout", true, "启用自适应超时")
	flag.IntVar(&r.rateLimit, "rate", 0, "扫描速率限制（packets/sec，0=不限制）")
	flag.StringVar(&r.iface, "iface", "", "网络接口绑定")
	flag.BoolVar(&r.disableFingerPrint, "no-fingerprint", false, "禁用扫描指纹清除")

	flag.StringVar(&r.username, "user", "", "用户名")
	flag.StringVar(&r.password, "pwd", "", "密码")
	flag.StringVar(&r.addUsers, "usera", "", "追加用户名")
	flag.StringVar(&r.addPasswd, "pwda", "", "追加密码")
	flag.StringVar(&r.usersFile, "userf", "", "用户名文件")
	flag.StringVar(&r.passwdFile, "pwdf", "", "密码文件")
	flag.StringVar(&r.hashFile, "hashf", "", "哈希文件")
	flag.StringVar(&r.hashValue, "hash", "", "哈希值")
	flag.StringVar(&r.domain, "domain", "", "域名")
	flag.StringVar(&r.sshKey, "sshkey", "", "SSH密钥路径")

	flag.StringVar(&r.targetURL, "u", "", "目标URL")
	flag.StringVar(&r.urlsFile, "uf", "", "URL文件")
	flag.StringVar(&r.cookie, "cookie", "", "Cookie")
	flag.Int64Var(&r.webTimeout, "wt", 5, "Web超时(秒)")
	flag.StringVar(&r.httpProxy, "proxy", "", "HTTP代理")
	flag.StringVar(&r.socks5Proxy, "socks5", "", "SOCKS5代理")
	flag.StringVar(&r.fpRules, "fp-rules", "", "FingerprintHub JSON 指纹规则文件")
	flag.BoolVar(&r.wappalyzer, "wappalyzer", true, "启用 wappalyzergo Web 技术识别")
	flag.BoolVar(&r.webPoc, "webpoc", false, "启用 WebPoc 明显漏洞检测")
	flag.StringVar(&r.webPocLevel, "webpoc-level", "safe", "WebPoc 检测深度: safe/default/deep")

	flag.StringVar(&r.pocPath, "pocpath", "", "POC路径")
	flag.StringVar(&r.pocName, "pocname", "", "POC名称")
	flag.BoolVar(&r.pocFull, "full", false, "完整POC扫描")
	flag.BoolVar(&r.dnsLog, "dns", false, "DnsLog")
	flag.IntVar(&r.pocNum, "num", 20, "POC并发数")
	flag.BoolVar(&r.noPoc, "nopoc", false, "禁用POC")
	flag.BoolVar(&r.noPoc, "no-poc", false, "禁用POC")
	flag.BoolVar(&r.nuclei, "nuclei", false, "启用外部 nuclei 标准模板扫描")
	flag.StringVar(&r.nucleiPath, "nuclei-path", "", "兼容旧参数：nuclei 可执行文件或 nuclei-templates 目录")
	flag.StringVar(&r.nucleiBin, "nuclei-bin", "", "nuclei 可执行文件路径")
	flag.StringVar(&r.nucleiTemplates, "nuclei-templates", "", "nuclei-templates 目录")

	flag.StringVar(&r.redisFile, "rf", "", "Redis文件")
	flag.StringVar(&r.redisShell, "rs", "", "Redis Shell")
	flag.BoolVar(&r.noRedis, "noredis", false, "禁用Redis利用")
	flag.StringVar(&r.rwPath, "rwp", "", "Redis写入路径")
	flag.StringVar(&r.rwContent, "rwc", "", "Redis写入内容")
	flag.StringVar(&r.rwFile, "rwf", "", "Redis写入文件")

	flag.BoolVar(&r.noBrute, "nobr", false, "禁用暴破")
	flag.BoolVar(&r.noBrute, "no-brute", false, "禁用暴破")
	flag.StringVar(&r.shellcode, "sc", "", "Shellcode (MS17-010 利用等使用)")
	flag.StringVar(&r.exploit, "exploit", "", "受控利用能力列表(逗号分隔, 默认关闭): redis-write-key, ms17010")

	flag.StringVar(&r.outputFile, "o", "result.txt", "输出文件")
	flag.StringVar(&r.outputFormat, "f", "txt", "输出格式")
	flag.BoolVar(&r.noSave, "no", false, "不保存结果")
	flag.BoolVar(&r.silent, "silent", false, "静默模式")
	flag.BoolVar(&r.noColor, "nocolor", false, "无颜色")
	flag.StringVar(&r.logLevel, "log", "SUCCESS", "日志级别")
	flag.BoolVar(&r.showProgress, "pg", false, "显示进度条")
	flag.BoolVar(&r.showPlan, "sp", false, "显示扫描计划")
	flag.BoolVar(&r.slowLog, "slow", false, "慢速日志")
	flag.StringVar(&r.language, "lang", "zh", "语言")

	flag.StringVar(&r.apiAddr, "api", "", "API地址")
	flag.StringVar(&r.secretKey, "secret", "", "密钥")

	// 持久化与报告
	flag.StringVar(&r.dbPath, "db", "", "SQLite数据库路径")
	flag.StringVar(&r.htmlReport, "report", "", "HTML报告输出路径")
	flag.Int64Var(&r.resumeID, "resume", 0, "恢复扫描ID")

	// 支持环境变量
	if envArgs := os.Getenv("FS_ARGS"); envArgs != "" {
		args := splitArgs(envArgs)
		flag.CommandLine.Parse(args)
		os.Unsetenv("FS_ARGS")
	} else {
		flag.Parse()
	}

	explicit := explicitFlags(flag.CommandLine)
	return r.buildConfig(explicit)
}

func explicitFlags(fs *flag.FlagSet) map[string]bool {
	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})
	return explicit
}

func flagSet(explicit map[string]bool, names ...string) bool {
	for _, name := range names {
		if explicit[name] {
			return true
		}
	}
	return false
}

func (r *rawFlags) buildConfig(explicit map[string]bool) *ScanConfig {
	cfg := DefaultConfig()
	cfg.AdaptivePool = true
	cfg.AdaptiveTimeout = true

	in := defaultConfigInputs()
	cfg.ConfigPath = strings.TrimSpace(r.configFile)

	var fc *fileConfig
	if cfg.ConfigPath != "" {
		loaded, err := loadFileConfig(cfg.ConfigPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "配置错误: %v\n", err)
			os.Exit(1)
		}
		fc = loaded
	}

	profile := ProfileDefault
	profileSource := "default"
	if fc != nil && strings.TrimSpace(fc.Profile) != "" {
		profile = fc.Profile
		profileSource = "config"
	}
	if flagSet(explicit, "profile") {
		profile = r.profile
		profileSource = "cli"
	}
	applyProfile(cfg, &in, profile)
	if fc != nil {
		applyFileConfig(cfg, &in, fc)
	}
	applyCLIOverrides(cfg, &in, r, explicit)
	finalizeConfig(cfg, in, flagSet(explicit, "tiered"))
	summarizeConfigSources(cfg, fc, explicit, profileSource)
	return cfg
}

func applyCLIOverrides(cfg *ScanConfig, in *configInputs, r *rawFlags, explicit map[string]bool) {
	if cfg == nil || in == nil || r == nil {
		return
	}

	if flagSet(explicit, "h", "target") {
		in.host = r.host
	}
	if flagSet(explicit, "project") {
		cfg.ProjectName = strings.TrimSpace(r.projectName)
	}
	if flagSet(explicit, "eh") {
		in.excludeHosts = r.excludeHosts
	}
	if flagSet(explicit, "p", "ports") {
		in.ports = r.ports
	}
	if flagSet(explicit, "ep") {
		in.excludePorts = r.excludePorts
	}
	if flagSet(explicit, "pa") {
		in.addPorts = r.addPorts
	}
	if flagSet(explicit, "hf") {
		in.hostsFile = r.hostsFile
	}
	if flagSet(explicit, "pf") {
		in.portsFile = r.portsFile
	}
	if flagSet(explicit, "m") {
		cfg.ScanMode = r.scanMode
	}
	if flagSet(explicit, "t", "threads") {
		cfg.Threads = r.threads
		cfg.ThreadsExplicit = true
	}
	if flagSet(explicit, "mt", "module-threads") {
		cfg.ModuleThreads = r.moduleThreads
	}
	if flagSet(explicit, "time", "timeout") {
		cfg.Timeout = time.Duration(r.timeout) * time.Second
	}
	if flagSet(explicit, "gt", "global-timeout") {
		cfg.GlobalTimeout = time.Duration(r.globalTimeout) * time.Second
		cfg.GlobalTimeoutExplicit = true
	}
	if flagSet(explicit, "np", "no-alive") {
		cfg.DisablePing = r.disablePing
	}
	if flagSet(explicit, "ping") {
		cfg.UsePing = r.usePing
	}
	if flagSet(explicit, "fingerprint") {
		cfg.EnableFinger = r.enableFinger
	}
	if flagSet(explicit, "local") {
		cfg.LocalMode = r.localMode
	}
	if flagSet(explicit, "retry") {
		cfg.MaxRetries = r.maxRetries
	}
	if flagSet(explicit, "fast-alive") {
		cfg.FastAlive = r.fastAlive
	}
	if flagSet(explicit, "fast-alive-ports") {
		in.fastAlivePorts = r.fastAlivePorts
	}
	if flagSet(explicit, "adaptive") {
		cfg.AdaptivePool = r.adaptivePool
	}
	if flagSet(explicit, "tiered") {
		cfg.EnableTieredScan = r.tieredScan
	}
	if flagSet(explicit, "syn") {
		cfg.EnableSYNScan = r.enableSYNScan
	}
	if flagSet(explicit, "udp") {
		cfg.EnableUDPScan = r.enableUDPScan
	}
	if flagSet(explicit, "udp-ports") {
		in.udpPorts = r.udpPorts
	}
	if flagSet(explicit, "adaptive-timeout") {
		cfg.AdaptiveTimeout = r.adaptiveTimeout
	}
	if flagSet(explicit, "rate") {
		cfg.RateLimit = r.rateLimit
	}
	if flagSet(explicit, "iface") {
		cfg.Interface = r.iface
	}
	if flagSet(explicit, "no-fingerprint") {
		cfg.DisableFingerPrint = r.disableFingerPrint
	}
	if flagSet(explicit, "user") {
		in.username = r.username
	}
	if flagSet(explicit, "pwd") {
		in.password = r.password
	}
	if flagSet(explicit, "usera") {
		in.addUsers = r.addUsers
	}
	if flagSet(explicit, "pwda") {
		in.addPasswd = r.addPasswd
	}
	if flagSet(explicit, "userf") {
		in.usersFile = r.usersFile
	}
	if flagSet(explicit, "pwdf") {
		in.passwdFile = r.passwdFile
	}
	if flagSet(explicit, "hashf") {
		in.hashFile = r.hashFile
	}
	if flagSet(explicit, "hash") {
		in.hashValue = r.hashValue
	}
	if flagSet(explicit, "domain") {
		cfg.Domain = r.domain
	}
	if flagSet(explicit, "sshkey") {
		cfg.SSHKeyPath = r.sshKey
	}
	if flagSet(explicit, "u") {
		in.targetURL = r.targetURL
	}
	if flagSet(explicit, "uf") {
		in.urlsFile = r.urlsFile
	}
	if flagSet(explicit, "cookie") {
		cfg.Cookie = r.cookie
	}
	if flagSet(explicit, "wt") {
		cfg.WebTimeout = time.Duration(r.webTimeout) * time.Second
	}
	if flagSet(explicit, "proxy") {
		cfg.HTTPProxy = r.httpProxy
	}
	if flagSet(explicit, "socks5") {
		cfg.Socks5Proxy = r.socks5Proxy
	}
	if flagSet(explicit, "fp-rules") {
		cfg.FingerprintRules = strings.TrimSpace(r.fpRules)
	}
	if flagSet(explicit, "wappalyzer") {
		cfg.EnableWappalyzer = r.wappalyzer
	}
	if flagSet(explicit, "webpoc") {
		cfg.EnableWebPoc = r.webPoc
	}
	if flagSet(explicit, "webpoc-level") {
		cfg.WebPocLevel = r.webPocLevel
	}
	if flagSet(explicit, "pocpath") {
		cfg.PocPath = r.pocPath
	}
	if flagSet(explicit, "pocname") {
		cfg.PocName = r.pocName
	}
	if flagSet(explicit, "full") {
		cfg.PocFull = r.pocFull
	}
	if flagSet(explicit, "dns") {
		cfg.DnsLog = r.dnsLog
	}
	if flagSet(explicit, "num") {
		cfg.PocNum = r.pocNum
	}
	if flagSet(explicit, "nopoc", "no-poc") {
		cfg.DisablePoc = r.noPoc
	}
	if flagSet(explicit, "nuclei") {
		cfg.EnableNuclei = r.nuclei
	}
	if flagSet(explicit, "nuclei-path") {
		cfg.NucleiPath = strings.TrimSpace(r.nucleiPath)
	}
	if flagSet(explicit, "nuclei-bin") {
		cfg.NucleiBin = strings.TrimSpace(r.nucleiBin)
	}
	if flagSet(explicit, "nuclei-templates") {
		cfg.NucleiTemplates = strings.TrimSpace(r.nucleiTemplates)
	}
	if flagSet(explicit, "rf") {
		cfg.RedisFile = r.redisFile
	}
	if flagSet(explicit, "rs") {
		cfg.RedisShell = r.redisShell
	}
	if flagSet(explicit, "noredis") {
		cfg.DisableRedis = r.noRedis
	}
	if flagSet(explicit, "rwp") {
		cfg.RedisWritePath = r.rwPath
	}
	if flagSet(explicit, "rwc") {
		cfg.RedisWriteContent = r.rwContent
	}
	if flagSet(explicit, "rwf") {
		cfg.RedisWriteFile = r.rwFile
	}
	if flagSet(explicit, "nobr", "no-brute") {
		cfg.DisableBrute = r.noBrute
	}
	if flagSet(explicit, "sc") {
		cfg.Shellcode = r.shellcode
	}
	if flagSet(explicit, "exploit") {
		cfg.Exploits = parseExploitList(cfg, r.exploit)
	}
	if flagSet(explicit, "o") {
		cfg.OutputPath = r.outputFile
	}
	if flagSet(explicit, "f") {
		cfg.OutputFormat = r.outputFormat
	}
	if flagSet(explicit, "no") {
		cfg.DisableSave = r.noSave
	}
	if flagSet(explicit, "silent") {
		cfg.Silent = r.silent
	}
	if flagSet(explicit, "nocolor") {
		cfg.NoColor = r.noColor
	}
	if flagSet(explicit, "log") {
		cfg.LogLevel = r.logLevel
	}
	if flagSet(explicit, "pg") {
		cfg.ShowProgress = r.showProgress
	}
	if flagSet(explicit, "sp") {
		cfg.ShowScanPlan = r.showPlan
	}
	if flagSet(explicit, "slow") {
		cfg.SlowLog = r.slowLog
	}
	if flagSet(explicit, "lang") {
		cfg.Language = r.language
	}
	if flagSet(explicit, "api") {
		cfg.APIAddr = r.apiAddr
	}
	if flagSet(explicit, "secret") {
		cfg.SecretKey = r.secretKey
	}
	if flagSet(explicit, "db") {
		cfg.DBPath = r.dbPath
	}
	if flagSet(explicit, "report") {
		cfg.HTMLReport = r.htmlReport
	}
	if flagSet(explicit, "resume") {
		cfg.ResumeID = r.resumeID
	}
}

func normalizeNucleiConfig(cfg *ScanConfig) {
	if cfg == nil || !cfg.EnableNuclei {
		return
	}
	if cfg.NucleiBin == "" && cfg.NucleiTemplates == "" && cfg.NucleiPath != "" {
		if st, err := os.Stat(cfg.NucleiPath); err == nil && st.IsDir() {
			cfg.NucleiTemplates = cfg.NucleiPath
		} else {
			cfg.NucleiBin = cfg.NucleiPath
		}
	}
	if cfg.NucleiBin == "" {
		cfg.NucleiBin = "nuclei"
	}
}

func splitArgs(s string) []string {
	var args []string
	var cur strings.Builder
	inQuote := false
	quoteChar := ' '

	for _, ch := range s {
		switch {
		case ch == '"' || ch == '\'':
			if inQuote && ch == quoteChar {
				inQuote = false
			} else if !inQuote {
				inQuote = true
				quoteChar = ch
			} else {
				cur.WriteRune(ch)
			}
		case ch == ' ' && !inQuote:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(ch)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}
