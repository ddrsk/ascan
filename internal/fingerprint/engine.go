package fingerprint

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// ServiceInfo 服务识别结果
type ServiceInfo struct {
	Service       string
	Version       string
	Info          string
	Hostname      string
	OS            string
	VendorProduct string
	DeviceType    string
	Banner        string
	Confidence    int // 0-100 置信度
	Method        string // "banner", "probe", "port-guess"
}

// Engine 服务指纹识别引擎
type Engine struct {
	db         *ProbeDB
	maxRarity  int
	timeout    time.Duration
	maxProbes  int
}

// NewEngine 创建指纹引擎
func NewEngine(db *ProbeDB, timeout time.Duration) *Engine {
	return &Engine{
		db:        db,
		maxRarity: 7,
		timeout:   timeout,
		maxProbes: 3,
	}
}

// SetMaxRarity 设置最大稀有度（1-9，越高越全面但越慢）
func (e *Engine) SetMaxRarity(r int) {
	e.maxRarity = r
}

// SetMaxProbes 设置每个端口最多尝试的探测数量
func (e *Engine) SetMaxProbes(n int) {
	e.maxProbes = n
}

// IdentifyService 对单个 host:port 进行服务识别
func (e *Engine) IdentifyService(host string, port int) *ServiceInfo {
	addr := fmt.Sprintf("%s:%d", host, port)

	// 阶段1: NULL探测 — 连接后只读取banner
	if e.db.NullProbe != nil {
		result := e.sendProbe(addr, e.db.NullProbe)
		if result != nil && result.Service != "" && !result.IsSoft {
			return &ServiceInfo{
				Service:       result.Service,
				Version:       result.Version,
				Info:          result.Info,
				Hostname:      result.Hostname,
				OS:            result.OS,
				VendorProduct: result.VendorProduct,
				DeviceType:    result.DeviceType,
				Confidence:    90,
				Method:        "probe-null",
			}
		}
	}

	// 阶段2: 尝试适用于该端口的探测
	probes := e.db.ProbesForPort(port, e.maxRarity)
	tried := 0
	var softResult *MatchResult

	for _, probe := range probes {
		if probe.Name == "NULL" {
			continue
		}
		if tried >= e.maxProbes {
			break
		}
		tried++

		result := e.sendProbe(addr, probe)
		if result != nil {
			if !result.IsSoft {
				return &ServiceInfo{
					Service:       result.Service,
					Version:       result.Version,
					Info:          result.Info,
					Hostname:      result.Hostname,
					OS:            result.OS,
					VendorProduct: result.VendorProduct,
					DeviceType:    result.DeviceType,
					Confidence:    80,
					Method:        fmt.Sprintf("probe-%s", probe.Name),
				}
			}
			if softResult == nil {
				softResult = result
			}
		}
	}

	// 阶段3: 使用soft match结果
	if softResult != nil {
		return &ServiceInfo{
			Service:    softResult.Service,
			Version:    softResult.Version,
			Info:       softResult.Info,
			Confidence: 50,
			Method:     "probe-soft",
		}
	}

	return nil
}

func (e *Engine) sendProbe(addr string, probe *Probe) *MatchResult {
	timeout := e.timeout
	if probe.TotalWaitMS > 0 {
		t := time.Duration(probe.TotalWaitMS) * time.Millisecond
		if t < timeout {
			timeout = t
		}
	}

	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()

	// 发送探测数据
	if len(probe.Data) > 0 {
		conn.SetWriteDeadline(time.Now().Add(timeout))
		_, err = conn.Write(probe.Data)
		if err != nil {
			return nil
		}
	}

	// 读取响应
	conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if n <= 0 {
		return nil
	}

	return probe.MatchResponse(buf[:n])
}

// BatchIdentify 批量服务识别
func (e *Engine) BatchIdentify(targets []Target, threads int) []IdentifyResult {
	if threads <= 0 {
		threads = 10
	}

	results := make([]IdentifyResult, len(targets))
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, target Target) {
			defer func() { <-sem; wg.Done() }()
			info := e.IdentifyService(target.Host, target.Port)
			results[idx] = IdentifyResult{
				Host: target.Host,
				Port: target.Port,
				Info: info,
			}
		}(i, t)
	}
	wg.Wait()

	return results
}

// Target 扫描目标
type Target struct {
	Host string
	Port int
}

// IdentifyResult 识别结果
type IdentifyResult struct {
	Host string
	Port int
	Info *ServiceInfo
}

// DefaultProbeRules 内置的基础探测规则（不依赖外部文件）
func DefaultProbeRules() *ProbeDB {
	rules := `
Probe TCP NULL q||
totalwaitms 3000
rarity 1
match ssh m|^SSH-([\d.]+)-OpenSSH[_-]([\w.]+)| p/OpenSSH/ v/$2/ i/protocol $1/
match ssh m|^SSH-([\d.]+)-| p/SSH/ i/protocol $1/
match ftp m|^220[- ]| p/FTP/
match smtp m|^220[- ].*SMTP| p/SMTP/
match smtp m|^220[- ].*smtp| p/SMTP/
match mysql m|^.\x00\x00\x00\x0a([\d.]+)| p/MySQL/ v/$1/
match redis m|^-ERR| p/Redis/
match redis m|^\+PONG| p/Redis/
match redis m|^\$\d+\r\nredis_version:([\d.]+)| p/Redis/ v/$1/
match http m|^HTTP/1\.[01] \d{3}| p/HTTP/
match pop3 m|^\+OK| p/POP3/
match imap m|^\* OK.*IMAP| p/IMAP/
match mongodb m|^.*ismaster| p/MongoDB/
match postgresql m|^R\x00\x00\x00| p/PostgreSQL/

Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|
totalwaitms 5000
rarity 1
ports 80,443,8080,8443,8000,8888,3000,5000,9090
match http m|^HTTP/1\.[01] (\d{3})| p/HTTP/ i/status $1/
match http m|^HTTP/2| p/HTTP/2/

Probe TCP SSLSessionReq q|\x16\x03\x00\x00S\x01\x00\x00O\x03\x00|
totalwaitms 3000
rarity 3
sslports 443,8443,993,995,465,636
match ssl m|^\x16\x03| p/SSL-TLS/

Probe TCP RTSPRequest q|OPTIONS rtsp://localhost RTSP/1.0\r\n\r\n|
totalwaitms 3000
rarity 5
ports 554,8554
match rtsp m|^RTSP/1\.0 (\d{3})| p/RTSP/ i/status $1/

Probe TCP DNSVersionBindReqTCP q|\x00\x1e\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07version\x04bind\x00\x00\x10\x00\x03|
totalwaitms 3000
rarity 5
ports 53
match dns m|^\x00..\x00\x00\x84| p/DNS/

Probe TCP RPCCheck q|\x80\x00\x00\x28\x72\xfe\x1d\x13\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa0\x00\x01\x97\x7c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00|
totalwaitms 3000
rarity 5
ports 111,135
match rpc m|^\x80\x00\x00\x28| p/RPC/

Probe TCP SMBProgNeg q|\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xfe\x00\x00\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e\x45\x54\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31\x2e\x30\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67\x72\x6f\x75\x70\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e\x32\x58\x30\x30\x32\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00|
totalwaitms 3000
rarity 3
ports 139,445
match smb m|^\x00\x00\x00.\xff\x53\x4d\x42| p/SMB/

Probe TCP RDP q|\x03\x00\x00\x2b\x26\xe0\x00\x00\x00\x00\x00\x43\x6f\x6f\x6b\x69\x65\x3a\x20\x6d\x73\x74\x73\x68\x61\x73\x68\x3d\x6e\x63\x72\x61\x63\x6b\x0d\x0a\x01\x00\x08\x00\x03\x00\x00\x00|
totalwaitms 3000
rarity 3
ports 3389,13389
match rdp m|^\x03\x00\x00| p/RDP/

Probe TCP Telnet q|\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18\xff\xfd\x1f|
totalwaitms 3000
rarity 3
ports 23
match telnet m|^\xff| p/Telnet/

Probe TCP RedisInfo q|*1\r\n\$4\r\ninfo\r\n|
totalwaitms 3000
rarity 2
ports 6379,6380
match redis m|redis_version:([\d.]+)| p/Redis/ v/$1/
match redis m|\$\d+\r\n| p/Redis/
`
	db, _ := ParseProbeDB(strings.NewReader(rules))
	return db
}

// MergeServiceInfo 融合多个识别结果，选择置信度最高的
func MergeServiceInfo(results ...*ServiceInfo) *ServiceInfo {
	var best *ServiceInfo
	for _, r := range results {
		if r == nil {
			continue
		}
		if best == nil || r.Confidence > best.Confidence {
			best = r
		}
	}
	return best
}

// PortServiceGuess 基于端口猜测服务（最低置信度回退）
func PortServiceGuess(port int) *ServiceInfo {
	known := map[int]string{
		21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
		53: "dns", 80: "http", 110: "pop3", 111: "rpc",
		135: "rpc", 139: "netbios", 143: "imap", 161: "snmp",
		389: "ldap", 443: "https", 445: "smb", 465: "smtp",
		502: "modbus", 554: "rtsp", 587: "smtp", 636: "ldaps",
		873: "rsync", 993: "imaps", 995: "pop3s",
		1433: "mssql", 1434: "mssql", 1521: "oracle", 1522: "oracle",
		2222: "ssh", 3306: "mysql", 3307: "mysql", 3389: "rdp",
		5432: "postgresql", 5433: "postgresql",
		5672: "amqp", 5900: "vnc", 5901: "vnc", 5902: "vnc",
		6379: "redis", 6380: "redis",
		7687: "neo4j", 8080: "http", 8443: "https",
		9042: "cassandra", 9092: "kafka", 9093: "kafka",
		9200: "elasticsearch", 9300: "elasticsearch",
		11211: "memcached", 13306: "mysql", 13389: "rdp",
		15672: "rabbitmq", 27017: "mongodb", 27018: "mongodb",
		61613: "activemq",
	}

	if s, ok := known[port]; ok {
		return &ServiceInfo{
			Service:    s,
			Confidence: 20,
			Method:     "port-guess",
		}
	}
	return nil
}

// BannerIdentify 从已有banner识别服务
func BannerIdentify(banner string, port int) *ServiceInfo {
	if len(banner) == 0 {
		return nil
	}

	lower := strings.ToLower(banner)
	var service string
	confidence := 70

	switch {
	case strings.HasPrefix(banner, "SSH-"):
		service = "ssh"
		confidence = 95
	case strings.Contains(lower, "ftp") && (strings.HasPrefix(banner, "220") || strings.HasPrefix(banner, "230")):
		service = "ftp"
		confidence = 90
	case strings.Contains(lower, "smtp"):
		service = "smtp"
		confidence = 90
	case strings.Contains(lower, "mysql"):
		service = "mysql"
		confidence = 90
	case strings.Contains(lower, "postgresql"):
		service = "postgresql"
		confidence = 90
	case strings.Contains(lower, "redis") || strings.HasPrefix(banner, "-ERR") || strings.HasPrefix(banner, "+PONG"):
		service = "redis"
		confidence = 85
	case strings.Contains(lower, "mongodb") || strings.Contains(lower, "ismaster"):
		service = "mongodb"
		confidence = 85
	case strings.HasPrefix(banner, "HTTP/"):
		service = "http"
		confidence = 95
	case strings.Contains(lower, "imap"):
		service = "imap"
		confidence = 90
	case strings.Contains(lower, "pop3") || (strings.HasPrefix(banner, "+OK") && !strings.Contains(lower, "redis")):
		service = "pop3"
		confidence = 85
	case strings.Contains(lower, "telnet") || (len(banner) > 0 && banner[0] == '\xff'):
		service = "telnet"
		confidence = 80
	}

	if service == "" {
		return nil
	}

	version := ""
	if service == "ssh" {
		parts := strings.SplitN(banner, "-", 3)
		if len(parts) >= 3 {
			version = strings.TrimSpace(parts[2])
			if idx := strings.Index(version, "\r"); idx >= 0 {
				version = version[:idx]
			}
			if idx := strings.Index(version, "\n"); idx >= 0 {
				version = version[:idx]
			}
		}
	}

	return &ServiceInfo{
		Service:    service,
		Version:    version,
		Banner:     truncateBanner(banner, 200),
		Confidence: confidence,
		Method:     "banner",
	}
}

func truncateBanner(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' {
			return '.'
		}
		return r
	}, s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

// WriteBanner 从连接中读取初始banner
func ReadBanner(conn io.Reader, buf []byte) (int, error) {
	return conn.Read(buf)
}
