package Plugins

import (
	"ascan/Common"
	"ascan/internal/log"
	"ascan/internal/result"
	"ascan/internal/vuln"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func init() {
	// ═══════════════════════════════════════════════
	// 服务爆破类插件
	// ═══════════════════════════════════════════════

	vuln.Register("ftp", &nativePlugin{
		name:       "ftp",
		ports:      []int{21},
		protocols:  []string{"ftp"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "FTP 匿名登录与弱口令爆破（原生实现，全局取消贯穿）",
		run:        FtpScanV2,
	})

	vuln.Register("ssh", &nativePlugin{
		name:       "ssh",
		ports:      []int{22, 2222},
		protocols:  []string{"ssh"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "SSH 弱口令与密钥认证检测（密钥/密码双模式，支持全局取消贯穿）",
		run:        SshScanV2,
	})

	vuln.Register("telnet", &nativePlugin{
		name:       "telnet",
		ports:      []int{23},
		protocols:  []string{"telnet"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "Telnet 未授权与弱口令爆破（原生实现，登录等待可取消）",
		run:        TelnetScanV2,
	})

	vuln.Register("smb", &nativePlugin{
		name:       "smb",
		ports:      []int{445},
		protocols:  []string{"smb"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "SMB/SMB2 弱口令与 NTLM 哈希认证检测（go-smb2 统一实现，账号锁定跳过，全局取消贯穿）",
		run:        SmbScanV2,
	})

	vuln.Register("rdp", &nativePlugin{
		name:       "rdp",
		ports:      []int{3389, 13389},
		protocols:  []string{"rdp"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "RDP 弱口令爆破（grdp 协议栈原生实现，域凭据支持，取消贯穿）",
		run:        RdpScanV2,
	})

	vuln.Register("vnc", &nativePlugin{
		name:       "vnc",
		ports:      []int{5900, 5901, 5902},
		protocols:  []string{"vnc"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "VNC 弱口令爆破（go-vnc 原生实现，取消贯穿）",
		run:        VncScanV2,
	})

	vuln.Register("mysql", &nativePlugin{
		name:       "mysql",
		ports:      []int{3306, 3307, 13306},
		protocols:  []string{"mysql"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "MySQL 弱口令爆破（go-sql-driver 原生实现，全局取消贯穿，Access denied 不重试）",
		run:        MysqlScanV2,
	})

	vuln.Register("mssql", &nativePlugin{
		name:       "mssql",
		ports:      []int{1433, 1434},
		protocols:  []string{"mssql"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "MSSQL 弱口令爆破（go-mssqldb 原生实现，取消贯穿）",
		run:        MssqlScanV2,
	})

	vuln.Register("postgresql", &nativePlugin{
		name:       "postgresql",
		ports:      []int{5432, 5433},
		protocols:  []string{"postgresql"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "PostgreSQL 弱口令爆破（lib/pq 原生实现，DSN 正确转义，取消贯穿）",
		run:        PostgresScanV2,
	})

	vuln.Register("oracle", &nativePlugin{
		name:       "oracle",
		ports:      []int{1521, 1522},
		protocols:  []string{"oracle"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "Oracle 弱口令爆破（go-ora 原生实现，高危凭据优先/SYSDBA，取消贯穿）",
		run:        OracleScanV2,
	})

	vuln.Register("mongodb", &nativePlugin{
		name:       "mongodb",
		ports:      []int{27017, 27018},
		protocols:  []string{"mongodb"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "MongoDB 未授权访问检测（OP_MSG/OP_QUERY 原生实现，取消贯穿）",
		run:        MongodbScanV2,
	})

	vuln.Register("redis", &nativePlugin{
		name:       "redis",
		ports:      []int{6379, 6380},
		protocols:  []string{"redis"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     2,
		desc:       "Redis 未授权访问检测与弱口令（-exploit redis-write-key 可受控写入）",
		run:        RedisScanV2,
	})

	vuln.RegisterLegacy("memcached", []int{11211}, []string{"memcached"}, []string{vuln.TypeService},
		wrap(MemcachedScan))

	vuln.RegisterLegacy("elasticsearch", []int{9200, 9300}, []string{"elasticsearch"}, []string{vuln.TypeService},
		wrap(ElasticScan))

	vuln.RegisterLegacy("kafka", []int{9092, 9093}, []string{"kafka"}, []string{vuln.TypeService},
		wrap(Kafkascan))

	vuln.RegisterLegacy("rabbitmq", []int{5672, 15672}, []string{"amqp", "rabbitmq"}, []string{vuln.TypeService},
		wrap(RabbitMQScan))

	vuln.RegisterLegacy("activemq", []int{61613}, []string{"activemq", "stomp"}, []string{vuln.TypeService},
		wrap(ActiveMQScan))

	vuln.Register("ldap", &nativePlugin{
		name:       "ldap",
		ports:      []int{389, 636},
		protocols:  []string{"ldap", "ldaps"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapCredential,
		weight:     3,
		desc:       "LDAP 匿名访问与弱口令爆破（go-ldap 原生实现，修复自建超时拖尾，取消贯穿）",
		run:        LdapScanV2,
	})

	vuln.RegisterLegacy("smtp", []int{25, 465, 587}, []string{"smtp"}, []string{vuln.TypeService},
		wrap(SmtpScan))

	vuln.RegisterLegacy("imap", []int{143, 993}, []string{"imap", "imaps"}, []string{vuln.TypeService},
		wrap(IMAPScan))

	vuln.RegisterLegacy("pop3", []int{110, 995}, []string{"pop3", "pop3s"}, []string{vuln.TypeService},
		wrap(POP3Scan))

	vuln.RegisterLegacy("neo4j", []int{7687}, []string{"neo4j"}, []string{vuln.TypeService},
		wrap(Neo4jScan))

	vuln.RegisterLegacy("cassandra", []int{9042}, []string{"cassandra"}, []string{vuln.TypeService},
		wrap(Cassandrascan))

	vuln.RegisterLegacy("rsync", []int{873}, []string{"rsync"}, []string{vuln.TypeService},
		wrap(RsyncScan))

	vuln.RegisterLegacy("snmp", []int{161}, []string{"snmp"}, []string{vuln.TypeService},
		wrap(SNMPScan))

	// ═══════════════════════════════════════════════
	// 高价值服务探测插件
	// ═══════════════════════════════════════════════

	vuln.RegisterLegacy("nfs", []int{2049}, []string{"nfs"}, []string{vuln.TypeService},
		wrap(NfsScan))

	vuln.RegisterLegacy("rmi", []int{1099, 1098, 9999, 4444}, []string{"rmi"}, []string{vuln.TypeService},
		wrap(RmiScan))

	vuln.RegisterLegacy("ipmi", []int{623}, []string{"ipmi"}, []string{vuln.TypeService},
		wrap(IpmiScan))

	vuln.RegisterLegacy("jdwp", []int{8000, 8001, 8002, 8003, 50000}, []string{"jdwp"}, []string{vuln.TypeService},
		wrap(JdwpScan))

	// ═══════════════════════════════════════════════
	// 漏洞检测类插件
	// ═══════════════════════════════════════════════

	vuln.Register("ms17010", &nativePlugin{
		name:       "ms17010",
		ports:      []int{445},
		protocols:  []string{"smb"},
		types:      []string{vuln.TypeService},
		capability: vuln.ServiceCapDetect,
		weight:     3,
		risky:      true,
		desc:       "MS17-010/SMBGhost 漏洞检测（-exploit ms17010 + -sc shellcode 才执行利用）",
		run:        MS17010NativeRun,
	})

	vuln.RegisterLegacy("smbghost", []int{445}, []string{"smb"}, []string{vuln.TypeService},
		wrap(SmbGhostScan))

	// ═══════════════════════════════════════════════
	// 信息收集类插件
	// ═══════════════════════════════════════════════

	vuln.RegisterLegacy("netbios", []int{139, 445}, []string{"netbios", "smb"}, []string{vuln.TypeService},
		wrap(NetBIOS))

	vuln.RegisterLegacy("findnet", []int{135}, []string{"rpc"}, []string{vuln.TypeService},
		wrap(FindnetScan))

	vuln.RegisterLegacy("modbus", []int{502}, []string{"modbus"}, []string{vuln.TypeService},
		wrap(ModbusScan))

	// ═══════════════════════════════════════════════
	// P0 插件迁移（Phase 5a）
	// ═══════════════════════════════════════════════

	vuln.RegisterLegacy("dns", []int{53}, []string{"dns"}, []string{vuln.TypeService},
		wrap(DnsScan))

	vuln.RegisterLegacy("mqtt", []int{1883, 8883}, []string{"mqtt"}, []string{vuln.TypeService},
		wrap(MqttScan))

	vuln.RegisterLegacy("zookeeper", []int{2181}, []string{"zookeeper"}, []string{vuln.TypeService},
		wrap(ZookeeperScan))

	vuln.RegisterLegacy("bacnet", []int{47808}, []string{"bacnet"}, []string{vuln.TypeService},
		wrap(BACnetScan))

	vuln.RegisterLegacy("tftp", []int{69}, []string{"tftp"}, []string{vuln.TypeService},
		wrap(TftpScan))

	// ═══════════════════════════════════════════════
	// 高价值服务探测插件（新增）
	// ═══════════════════════════════════════════════

	vuln.RegisterLegacy("hadoop", []int{8088}, []string{"hadoop", "yarn"}, []string{vuln.TypeService},
		wrap(HadoopScan))

	vuln.RegisterLegacy("docker", []int{2375, 2376}, []string{"docker"}, []string{vuln.TypeService},
		wrap(DockerAPIScan))

	vuln.RegisterLegacy("springboot", []int{8080, 8443}, []string{"spring", "http"}, []string{vuln.TypeService},
		wrap(SpringBootScan))

	vuln.RegisterLegacy("etcd", []int{2379, 2380}, []string{"etcd"}, []string{vuln.TypeService},
		wrap(EtcdScan))

	vuln.RegisterLegacy("kubernetes", []int{6443}, []string{"kubernetes", "k8s"}, []string{vuln.TypeService},
		wrap(K8sScan))

	vuln.RegisterLegacy("consul", []int{8500, 8501}, []string{"consul"}, []string{vuln.TypeService},
		wrap(ConsulScan))

	vuln.RegisterLegacy("couchdb", []int{5984, 6984}, []string{"couchdb"}, []string{vuln.TypeService},
		wrap(CouchDBScan))

	vuln.RegisterLegacy("minio", []int{9000, 9001}, []string{"minio"}, []string{vuln.TypeService},
		wrap(MinIOScan))

	vuln.RegisterLegacy("gitea", []int{3000}, []string{"gitea", "gogs"}, []string{vuln.TypeService},
		wrap(GiteaScan))

	vuln.RegisterLegacy("harbor", []int{80, 443, 8080}, []string{"harbor"}, []string{vuln.TypeService},
		wrap(HarborScan))

	// ═══════════════════════════════════════════════
	// 工控协议插件
	// ═══════════════════════════════════════════════

	vuln.RegisterLegacy("s7comm", []int{102}, []string{"s7comm", "modbus"}, []string{vuln.TypeService},
		wrap(S7commScan))

	vuln.RegisterLegacy("enip", []int{44818}, []string{"enip", "cip"}, []string{vuln.TypeService},
		wrap(EnipScan))

	// ═══════════════════════════════════════════════
	// 本地信息收集
	// ═══════════════════════════════════════════════

	vuln.Register("localinfo", &nativePlugin{
		name:       "localinfo",
		types:      []string{vuln.TypeLocal},
		capability: vuln.CapCredential,
		risky:      true,
		weight:     4,
		desc:       "本地敏感文件/配置探测（credential，需显式 -m localinfo）",
		run:        wrap(LocalInfoScan),
	})

	vuln.Register("dcinfo", &nativePlugin{
		name:       "dcinfo",
		types:      []string{vuln.TypeLocal},
		capability: vuln.CapInfo,
		desc:       "域控/域环境信息收集（info，需显式 -m dcinfo）",
		run:        wrap(DCInfoScan),
	})

	vuln.Register("minidump", &nativePlugin{
		name:       "minidump",
		types:      []string{vuln.TypeLocal},
		capability: vuln.CapCredential,
		risky:      true,
		weight:     5,
		desc:       "本地进程内存转储（credential/高风险，需显式 -m minidump）",
		run:        wrap(MiniDump),
	})
}

type nativePlugin struct {
	name       string
	ports      []int
	protocols  []string
	types      []string
	capability string // P11 元数据：能力类型（detect/credential/info；本地: info/credential/...）
	weight     int    // P11 元数据：资源权重（默认 1）
	risky      bool   // P11 元数据：是否高风险（exploit 类），默认 false
	desc       string // P11 元数据：插件说明
	run        func(*vuln.PluginContext) error
}

func (p *nativePlugin) Name() string        { return p.name }
func (p *nativePlugin) Ports() []int        { return p.ports }
func (p *nativePlugin) Protocols() []string { return p.protocols }
func (p *nativePlugin) Types() []string     { return p.types }
func (p *nativePlugin) Run(ctx *vuln.PluginContext) error {
	if p.run == nil {
		return nil
	}
	return p.run(ctx)
}
func (p *nativePlugin) PluginCapability() string { return p.capability }
func (p *nativePlugin) PluginWeight() int        { return p.weight }
func (p *nativePlugin) PluginRisky() bool        { return p.risky }
func (p *nativePlugin) Desc() string             { return p.desc }

// wrap 将旧版 func(*Common.HostInfo) error 包装为 PluginContext 接口。
// 配置同步与结果/日志接管由扫描级 legacyBridge 统一完成（见 legacy_bridge.go）：
// 任务只做注册/注销，不再互相互斥，旧插件可与原生插件同样并发执行。
// 另外在包装层强制执行 ctx 超时/取消：旧插件内部只使用 Common.Timeout 的
// 网络截止时间，感知不到扫描取消与调度器插件超时；超时后立即返回
// ctx.Err() 供调度器记录，遗留 goroutine 由插件内部网络截止时间兜底收敛。
func wrap(fn func(*Common.HostInfo) error) func(*vuln.PluginContext) error {
	return func(ctx *vuln.PluginContext) error {
		if ctx == nil {
			return nil
		}
		info := &Common.HostInfo{
			Host:  ctx.Target.Host,
			Ports: strconv.Itoa(ctx.Target.Port),
		}

		t := enterLegacy(ctx)
		defer exitLegacy(t)

		if ctx.Context == nil {
			return fn(info)
		}
		done := make(chan error, 1)
		go func() {
			defer func() {
				if r := recover(); r != nil {
					done <- fmt.Errorf("legacy plugin panic: %v", r)
				}
				// 任务结束上报：若已被超时/取消放弃，记录拖尾时长（overrun）；
				// 正常完成则 no-op。日志/结果迟到路由由 drain 表接手。
				finishLegacy(t)
			}()
			// 旧插件在 fn 自身 goroutine 内同步调用 SaveResult/Log，
			// 登记 worker goid 让桥按调用方精确路由（helper goroutine 才走启发式）。
			markWorkerGoroutine(t)
			done <- fn(info)
		}()
		select {
		case err := <-done:
			return err
		case <-ctx.Context.Done():
			// 放弃任务：移入 drain 表并计入拖尾统计，随后返回取消原因。
			// 插件 goroutine 继续运行，由其内部网络截止时间兜底收敛；
			// 结束时经 finishLegacy 上报真实拖尾时长。
			abandonLegacy(t)
			return ctx.Context.Err()
		}
	}
}

func routeCommonLog(ctx *vuln.PluginContext, entry *Common.LogEntry) {
	if ctx == nil || entry == nil || entry.Content == "" {
		return
	}
	msg := entry.Content
	if ctx.PluginName != "" {
		msg = fmt.Sprintf("[%s] %s", ctx.PluginName, msg)
	}
	if ctx.Logger != nil {
		switch entry.Level {
		case Common.LogLevelError:
			ctx.Logger.Errorf("%s", msg)
		case Common.LogLevelSuccess:
			ctx.Logger.Successf("%s", msg)
		case Common.LogLevelInfo:
			ctx.Logger.Infof("%s", msg)
		case Common.LogLevelBase:
			ctx.Logger.Basef("%s", msg)
		default:
			ctx.Logger.Debugf("%s", msg)
		}
	}
	if ctx.Store != nil && ctx.ScanID > 0 {
		_ = ctx.Store.AddLog(ctx.ScanID, mapCommonLogLevel(entry.Level), "VulnScan", msg)
	}
}

func copyCommonDetails(in map[string]interface{}) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func mapCommonResultType(t Common.ResultType) result.Type {
	switch t {
	case Common.HOST:
		return result.HOST
	case Common.PORT:
		return result.PORT
	case Common.SERVICE:
		return result.SERVICE
	case Common.VULN:
		return result.VULN
	default:
		return result.SERVICE
	}
}

func mapCommonLogLevel(level string) string {
	switch level {
	case Common.LogLevelError:
		return log.LevelError
	case Common.LogLevelSuccess:
		return log.LevelSuccess
	case Common.LogLevelInfo:
		return log.LevelInfo
	case Common.LogLevelBase:
		return log.LevelBase
	default:
		return log.LevelDebug
	}
}

func parseCommonTarget(raw, defaultHost string, defaultPort int) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return defaultHost, defaultPort
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		host := u.Hostname()
		port := defaultPort
		if parsed, err := strconv.Atoi(u.Port()); err == nil && parsed > 0 {
			port = parsed
		}
		if host == "" {
			host = defaultHost
		}
		return host, port
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		port := defaultPort
		if parsed, err := strconv.Atoi(portStr); err == nil && parsed > 0 {
			port = parsed
		}
		if host == "" {
			host = defaultHost
		}
		return host, port
	}
	if idx := strings.LastIndex(raw, ":"); idx > 0 && idx < len(raw)-1 && strings.Count(raw, ":") == 1 {
		port := defaultPort
		if parsed, err := strconv.Atoi(raw[idx+1:]); err == nil && parsed > 0 {
			port = parsed
			return raw[:idx], port
		}
	}
	return raw, defaultPort
}
