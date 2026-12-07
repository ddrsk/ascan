package config

import "time"

type ScanConfig struct {
	// 配置入口
	Profile        string
	ConfigPath     string
	ConfigWarnings []string
	ConfigSources  map[string]string

	// 目标
	Targets         []string
	Ports           []int
	ExcludeIPs      []string
	ExcludePorts    []int
	HostPorts       []string // host:port 格式的直接目标
	RawTargets      string
	RawPorts        string
	RawExcludePorts string
	RawURLs         string
	ProjectName     string

	// P14-L2: 高价值端口优先策略（覆盖默认优先级表）
	RawPortPriority string // 配置文件 port.priority，有序端口列表，逗号分隔

	// P14-L7: 断点恢复注入的存活主机列表（来自 PortScan TaskSpace checkpoint）。
	// 非空时恢复模式生效：跳过 Discovery，AliveHosts 直接使用该列表。
	AliveHostsOverride []string

	// 扫描控制
	Threads               int
	ThreadsExplicit       bool // 用户是否显式指定线程数（CLI 或配置文件）；P14-L6 大规模线程上限仅在未显式指定时生效
	ModuleThreads         int
	Timeout               time.Duration
	GlobalTimeout         time.Duration
	GlobalTimeoutExplicit bool
	DisablePing           bool
	UsePing               bool
	EnableFinger          bool
	ScanMode              string // "all" 或逗号分隔的插件名
	LocalMode             bool
	// P14 回归加固：本地插件二级风险确认（4.4）。
	// credential/persistence/shell/cleanup 类本地插件除 -m 显式指定外，
	// 还需要该开关（配置文件 local.allow_high_risk）才执行；默认关闭。
	LocalAllowHighRisk bool
	MaxRetries         int
	FastAlive          bool
	FastAlivePorts     []int
	RawFastAlivePorts  string
	// P14-L4: 探活增强
	TCPProbe          bool    // ICMP/Ping 响应率过低时自动 TCP 补充探测（默认开启）
	TCPProbeThreshold float64 // 触发阈值：响应率低于该值时启用 TCP 补充探测（默认 0.10）
	ICMPRate          int     // ICMP 发包速率限制（packets/sec，0=不限速，默认 1000）
	AdaptivePool      bool    // 启用自适应并发池
	EnableTieredScan  bool    // 启用端口分级扫描（Top10→Top100→Top1000→全端口）

	// Phase 10: 扫描引擎增强
	EnableSYNScan      bool   // 启用 SYN 半开扫描
	EnableUDPScan      bool   // 启用 UDP 扫描
	UDPPorts           []int  // UDP 端口列表
	AdaptiveTimeout    bool   // 启用自适应超时
	RateLimit          int    // 扫描速率限制（packets/sec）
	Interface          string // 网络接口绑定
	DisableFingerPrint bool   // 禁用扫描指纹清除

	// P14-L9: 代理环境扫描可信度
	ProxyVerifyForce   bool // 直连模式也强制运行控制探针与深验证（默认仅代理模式启用）
	ProxyVerifyBudget  int  // 深验证抽样预算（默认 200；0=自动）
	ProxyVerifyDisable bool // 显式关闭深验证（明确自担风险时使用）

	// 认证
	Usernames    map[string][]string // 按协议分类的用户名列表
	Passwords    []string
	BruteTimeout time.Duration // Per-service credential-check budget; zero uses 60 seconds.
	Domain       string
	SSHKeyPath   string
	Hashes       [][]byte

	// Web
	URLs        []string
	Cookie      string
	UserAgent   string
	WebTimeout  time.Duration
	HTTPProxy   string
	Socks5Proxy string

	// P6-P8: WebScan / Web 指纹 / WebPoc
	EnableWebPoc                bool    // 是否启用 WebPocScan（默认关闭，受 -nopoc 约束）
	WebPocLevel                 string  // safe / default(默认) / deep；-full 强制 deep
	WebPocAssetRequestBudget    int     // 单个 Web 资产允许的 POC 请求总数
	WebPocTemplateRequestBudget int     // 单个模板允许的最大请求数
	WebPocBatchSize             int     // WebPocScan 每批处理的资产数
	WebPocErrorThreshold        float64 // 批次错误率降级阈值（0-1）
	WebPocQuarantineThreshold   int     // 模板连续请求错误后隔离阈值
	FingerprintRules            string  // FingerprintHub 规则文件路径（空=内嵌规则）
	EnableWappalyzer            bool    // 启用 wappalyzergo 离线 Web 技术识别（默认开启）
	// 主动指纹只访问 FingerprintHub 中声明的安全 GET 路径；默认关闭，web/deep profile 开启。
	EnableActiveFingerprint       bool
	FingerprintRequestBudget      int // 每个 Web 资产最多追加的指纹请求数
	FingerprintRequestConcurrency int // 全局主动指纹请求并发
	FingerprintRequestRate        int // 全局主动指纹请求速率（requests/sec，0=不限速）

	// POC
	PocPath         string
	PocName         string
	DisablePoc      bool
	EnableNuclei    bool
	NucleiPath      string // 兼容旧参数: 可能是 nuclei 二进制，也可能是模板目录
	NucleiBin       string
	NucleiTemplates string
	DisableBrute    bool
	DisableRedis    bool
	PocFull         bool
	DnsLog          bool
	PocNum          int

	// Redis
	RedisFile         string
	RedisShell        string
	RedisWritePath    string
	RedisWriteContent string
	RedisWriteFile    string

	// 漏洞利用
	Shellcode string

	// P10: 受控利用能力（默认关闭，显式 -exploit 列表才执行写入/执行型动作）
	Exploits []string

	// 输出
	OutputPath   string
	OutputFormat string // "txt", "json", "csv"
	Silent       bool
	NoColor      bool
	LogLevel     string
	ShowProgress bool
	ShowScanPlan bool
	SlowLog      bool
	DisableSave  bool
	Language     string

	// API
	APIAddr   string
	SecretKey string

	// 持久化与报告
	DBPath     string // SQLite数据库路径
	HTMLReport string // HTML报告输出路径
	ResumeID   int64  // 恢复扫描的ID
}

func DefaultConfig() *ScanConfig {
	return &ScanConfig{
		Threads:                       600,
		ModuleThreads:                 10,
		BruteTimeout:                  60 * time.Second,
		Timeout:                       3 * time.Second,
		AdaptivePool:                  true,
		AdaptiveTimeout:               true,
		GlobalTimeout:                 180 * time.Second,
		WebTimeout:                    5 * time.Second,
		ScanMode:                      "all",
		MaxRetries:                    3,
		TCPProbe:                      true,
		TCPProbeThreshold:             0.10,
		ICMPRate:                      1000,
		PocNum:                        20,
		EnableWebPoc:                  false,
		WebPocLevel:                   "safe",
		WebPocAssetRequestBudget:      24,
		WebPocTemplateRequestBudget:   4,
		WebPocBatchSize:               64,
		WebPocErrorThreshold:          0.60,
		WebPocQuarantineThreshold:     3,
		EnableWappalyzer:              true,
		FingerprintRequestBudget:      4,
		FingerprintRequestConcurrency: 4,
		FingerprintRequestRate:        20,
		OutputPath:                    "result.txt",
		OutputFormat:                  "txt",
		LogLevel:                      "SUCCESS",
		Language:                      "zh",
		UserAgent:                     "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/104.0.0.0 Safari/537.36",
		Usernames:                     defaultUserdict(),
	}
}

func defaultUserdict() map[string][]string {
	return map[string][]string{
		"ftp":        {"ftp", "admin", "www", "web", "root", "db", "wwwroot", "data"},
		"mysql":      {"root", "mysql"},
		"mssql":      {"sa", "sql"},
		"smb":        {"administrator", "admin", "guest"},
		"rdp":        {"administrator", "admin", "guest"},
		"postgresql": {"postgres", "admin"},
		"ssh":        {"root", "admin"},
		"mongodb":    {"root", "admin"},
		"oracle":     {"sys", "system", "admin", "test", "web", "orcl"},
		"telnet":     {"root", "admin", "test"},
		"elastic":    {"elastic", "admin", "kibana"},
		"rabbitmq":   {"guest", "admin", "administrator", "rabbit", "rabbitmq", "root"},
		"kafka":      {"admin", "kafka", "root", "test"},
		"activemq":   {"admin", "root", "activemq", "system", "user"},
		"ldap":       {"admin", "administrator", "root", "cn=admin", "cn=administrator", "cn=manager"},
		"smtp":       {"admin", "root", "postmaster", "mail", "smtp", "administrator"},
		"imap":       {"admin", "mail", "postmaster", "root", "user", "test"},
		"pop3":       {"admin", "root", "mail", "user", "test", "postmaster"},
		"rsync":      {"rsync", "root", "admin", "backup"},
		"cassandra":  {"cassandra", "admin", "root", "system"},
		"neo4j":      {"neo4j", "admin", "root", "test"},
	}
}
