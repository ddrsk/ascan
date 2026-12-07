package fingerprint

import (
	"bufio"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Probe 表示一个 nmap 风格的服务探测规则
type Probe struct {
	Protocol    string // "TCP" or "UDP"
	Name        string
	Data        []byte // 要发送的探测数据
	TotalWaitMS int    // 等待响应的毫秒数
	TCPWrapped  bool   // 是否是TCP wrapped探测
	Rarity      int    // 稀有度 1-9
	Ports       []int  // 适用端口
	SSLPorts    []int  // SSL端口
	Fallback    string // 回退探测名

	Matches []Match // 匹配规则
}

// Match 表示一条服务匹配规则
type Match struct {
	IsSoft      bool           // soft match 仅作参考
	Service     string         // 匹配到的服务名
	Pattern     *regexp.Regexp // 编译后的正则
	PatternStr  string         // 原始正则字符串
	VersionInfo VersionInfo    // 版本信息模板
}

// VersionInfo 版本信息提取模板
type VersionInfo struct {
	VendorProduct string
	Version       string
	Info          string
	Hostname      string
	OS            string
	DeviceType    string
	CPE           []string
}

// ProbeDB 探测规则库
type ProbeDB struct {
	Probes    []*Probe
	NullProbe *Probe // 空探测（只读取banner）
	byName    map[string]*Probe
}

// ParseProbeDB 从 nmap-service-probes 格式的 reader 中解析规则
func ParseProbeDB(r io.Reader) (*ProbeDB, error) {
	db := &ProbeDB{
		byName: make(map[string]*Probe),
	}

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)

	var current *Probe

	for scanner.Scan() {
		line := scanner.Text()

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "Probe ") {
			probe, err := parseProbeLine(line)
			if err != nil {
				continue
			}
			current = probe
			db.Probes = append(db.Probes, current)
			db.byName[current.Name] = current
			if current.Name == "NULL" {
				db.NullProbe = current
			}
			continue
		}

		if current == nil {
			continue
		}

		switch {
		case strings.HasPrefix(line, "match "):
			m, err := parseMatchLine(line, false)
			if err == nil {
				current.Matches = append(current.Matches, m)
			}
		case strings.HasPrefix(line, "softmatch "):
			m, err := parseMatchLine(line, true)
			if err == nil {
				current.Matches = append(current.Matches, m)
			}
		case strings.HasPrefix(line, "ports "):
			current.Ports = parsePorts(strings.TrimPrefix(line, "ports "))
		case strings.HasPrefix(line, "sslports "):
			current.SSLPorts = parsePorts(strings.TrimPrefix(line, "sslports "))
		case strings.HasPrefix(line, "totalwaitms "):
			val := strings.TrimPrefix(line, "totalwaitms ")
			current.TotalWaitMS, _ = strconv.Atoi(strings.TrimSpace(val))
		case strings.HasPrefix(line, "tcpwrappedms "):
			current.TCPWrapped = true
		case strings.HasPrefix(line, "rarity "):
			val := strings.TrimPrefix(line, "rarity ")
			current.Rarity, _ = strconv.Atoi(strings.TrimSpace(val))
		case strings.HasPrefix(line, "fallback "):
			current.Fallback = strings.TrimSpace(strings.TrimPrefix(line, "fallback "))
		}
	}

	return db, scanner.Err()
}

// GetProbe 按名称获取探测
func (db *ProbeDB) GetProbe(name string) *Probe {
	return db.byName[name]
}

// ProbesForPort 获取适用于指定端口的所有探测
func (db *ProbeDB) ProbesForPort(port int, includeRarity int) []*Probe {
	var result []*Probe
	// NULL探测总是第一个
	if db.NullProbe != nil {
		result = append(result, db.NullProbe)
	}
	for _, p := range db.Probes {
		if p.Name == "NULL" {
			continue
		}
		if p.Rarity > includeRarity {
			continue
		}
		if len(p.Ports) == 0 || containsPort(p.Ports, port) {
			result = append(result, p)
		}
	}
	return result
}

func containsPort(ports []int, port int) bool {
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

// MatchResponse 用探测的匹配规则匹配响应数据
func (p *Probe) MatchResponse(data []byte) *MatchResult {
	for _, m := range p.Matches {
		if m.Pattern == nil {
			continue
		}
		matches := m.Pattern.FindSubmatch(data)
		if matches != nil {
			result := &MatchResult{
				Service: m.Service,
				IsSoft:  m.IsSoft,
			}
			result.Version = expandTemplate(m.VersionInfo.Version, matches)
			result.Info = expandTemplate(m.VersionInfo.Info, matches)
			result.Hostname = expandTemplate(m.VersionInfo.Hostname, matches)
			result.OS = expandTemplate(m.VersionInfo.OS, matches)
			result.VendorProduct = expandTemplate(m.VersionInfo.VendorProduct, matches)
			result.DeviceType = expandTemplate(m.VersionInfo.DeviceType, matches)
			return result
		}
	}
	return nil
}

// MatchResult 匹配结果
type MatchResult struct {
	Service       string
	IsSoft        bool
	Version       string
	Info          string
	Hostname      string
	OS            string
	VendorProduct string
	DeviceType    string
}

func parseProbeLine(line string) (*Probe, error) {
	// "Probe TCP GetRequest q|GET / HTTP/1.0\r\n\r\n|"
	parts := strings.SplitN(line, " ", 4)
	if len(parts) < 4 {
		return nil, fmt.Errorf("invalid probe line")
	}

	probe := &Probe{
		Protocol: parts[1],
		Name:     parts[2],
		Rarity:   5,
	}

	// 解析探测数据 q|...|
	data := parts[3]
	if len(data) >= 3 && data[0] == 'q' && data[1] == '|' {
		end := strings.LastIndex(data, "|")
		if end > 2 {
			probe.Data = unescapeProbeData(data[2:end])
		}
	}

	return probe, nil
}

func parseMatchLine(line string, isSoft bool) (Match, error) {
	// "match ssh m|^SSH-([\d.]+)-OpenSSH[_-]([\w.]+)\r?\n| p/OpenSSH/ v/$2/ i/protocol $1/"
	// "softmatch ssh m|^SSH-| ..."
	prefix := "match "
	if isSoft {
		prefix = "softmatch "
	}
	line = strings.TrimPrefix(line, prefix)

	// 提取服务名
	spaceIdx := strings.Index(line, " ")
	if spaceIdx < 0 {
		return Match{}, fmt.Errorf("no space after service name")
	}
	service := line[:spaceIdx]
	rest := line[spaceIdx+1:]

	// 提取正则表达式 m|...|或m/..../
	m := Match{
		IsSoft:  isSoft,
		Service: service,
	}

	if len(rest) < 3 || rest[0] != 'm' {
		return m, fmt.Errorf("no pattern")
	}

	delim := rest[1]
	endDelim := delim
	if delim == '|' {
		endDelim = '|'
	}

	// 找到结束分隔符（跳过转义的）
	end := findUnescaped(rest[2:], endDelim)
	if end < 0 {
		return m, fmt.Errorf("unterminated pattern")
	}

	patternStr := rest[2 : end+2]
	m.PatternStr = patternStr

	// 解析flags
	flagStart := end + 3
	flags := ""
	if flagStart < len(rest) {
		for i := flagStart; i < len(rest) && rest[i] != ' '; i++ {
			flags += string(rest[i])
			flagStart = i + 1
		}
	}

	// 编译正则
	regexStr := patternStr
	if strings.Contains(flags, "i") {
		regexStr = "(?i)" + regexStr
	}
	if strings.Contains(flags, "s") {
		regexStr = "(?s)" + regexStr
	}

	compiled, err := regexp.Compile(regexStr)
	if err == nil {
		m.Pattern = compiled
	}

	// 解析版本信息模板
	if flagStart < len(rest) {
		m.VersionInfo = parseVersionInfo(rest[flagStart:])
	}

	return m, nil
}

func parseVersionInfo(s string) VersionInfo {
	vi := VersionInfo{}
	s = strings.TrimSpace(s)

	for len(s) > 0 {
		s = strings.TrimSpace(s)
		if len(s) < 2 {
			break
		}

		var key string
		switch {
		case strings.HasPrefix(s, "p/"):
			key = "p"
		case strings.HasPrefix(s, "v/"):
			key = "v"
		case strings.HasPrefix(s, "i/"):
			key = "i"
		case strings.HasPrefix(s, "h/"):
			key = "h"
		case strings.HasPrefix(s, "o/"):
			key = "o"
		case strings.HasPrefix(s, "d/"):
			key = "d"
		case strings.HasPrefix(s, "cpe:/"):
			end := strings.Index(s[4:], "/")
			if end >= 0 {
				vi.CPE = append(vi.CPE, s[:end+5])
				s = s[end+5:]
			} else {
				s = ""
			}
			continue
		default:
			s = s[1:]
			continue
		}

		// 找到结束的 /
		start := 2
		end := strings.Index(s[start:], "/")
		if end < 0 {
			break
		}
		val := s[start : start+end]

		switch key {
		case "p":
			vi.VendorProduct = val
		case "v":
			vi.Version = val
		case "i":
			vi.Info = val
		case "h":
			vi.Hostname = val
		case "o":
			vi.OS = val
		case "d":
			vi.DeviceType = val
		}

		s = s[start+end+1:]
	}

	return vi
}

func findUnescaped(s string, ch byte) int {
	escaped := false
	for i := 0; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == ch {
			return i
		}
	}
	return -1
}

func expandTemplate(tmpl string, matches [][]byte) string {
	if tmpl == "" {
		return ""
	}
	result := tmpl
	for i := len(matches) - 1; i >= 1; i-- {
		placeholder := fmt.Sprintf("$%d", i)
		result = strings.ReplaceAll(result, placeholder, string(matches[i]))
	}
	return result
}

func unescapeProbeData(s string) []byte {
	var result []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				result = append(result, '\n')
			case 'r':
				result = append(result, '\r')
			case 't':
				result = append(result, '\t')
			case '\\':
				result = append(result, '\\')
			case '0':
				result = append(result, 0)
			case 'x':
				if i+2 < len(s) {
					b, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
					if err == nil {
						result = append(result, byte(b))
						i += 2
					}
				}
			default:
				result = append(result, s[i])
			}
		} else {
			result = append(result, s[i])
		}
	}
	return result
}

func parsePorts(s string) []int {
	s = strings.TrimSpace(s)
	var ports []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			rangeParts := strings.SplitN(part, "-", 2)
			start, err1 := strconv.Atoi(rangeParts[0])
			end, err2 := strconv.Atoi(rangeParts[1])
			if err1 == nil && err2 == nil {
				for p := start; p <= end; p++ {
					ports = append(ports, p)
				}
			}
		} else {
			p, err := strconv.Atoi(part)
			if err == nil {
				ports = append(ports, p)
			}
		}
	}
	return ports
}
