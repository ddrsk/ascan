package config

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// ParsePorts 解析端口字符串为 int 列表
func ParsePorts(ports string) []int {
	groups := map[string]string{
		"service": ServicePorts,
		"db":      DbPorts,
		"web":     WebPorts,
		"all":     AllPorts,
		"main":    MainPorts,
	}
	ports = strings.TrimSpace(ports)
	if p, ok := groups[strings.ToLower(ports)]; ok {
		ports = p
	}
	if ports == "" {
		return nil
	}

	var result []int
	for _, seg := range strings.Split(ports, ",") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if strings.Contains(seg, "-") {
			parts := strings.SplitN(seg, "-", 2)
			if len(parts) != 2 {
				continue
			}
			lo, errLo := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, errHi := strconv.Atoi(strings.TrimSpace(parts[1]))
			if errLo != nil || errHi != nil {
				continue
			}
			if lo > hi {
				lo, hi = hi, lo
			}
			// 先收敛到合法端口范围再循环，避免异常区间（如 1-99999999）长时间占用 CPU。
			if lo < 1 {
				lo = 1
			}
			if hi > 65535 {
				hi = 65535
			}
			if lo > hi {
				continue
			}
			for p := lo; p <= hi; p++ {
				if p >= 1 && p <= 65535 {
					result = append(result, p)
				}
			}
		} else {
			if p, err := strconv.Atoi(seg); err == nil && p >= 1 && p <= 65535 {
				result = append(result, p)
			}
		}
	}
	return dedupInts(result)
}

// ParseTargets 解析主机目标，返回 (IP列表, host:port 列表)
func ParseTargets(host, hostsFile, excludeHosts, portsStr string) ([]string, []string) {
	var hosts []string
	var hostPorts []string

	// 命令行目标：支持混合 host、CIDR、范围、域名和 host:port。
	// 早期实现会在含冒号时只保留冒号前部分，导致 -target 10.0.0.1:8080
	// 丢失 8080 并且反而扫描默认端口。这里逐项解析，端口进入 hostPorts。
	tHosts, tHostPorts := parseTargetSpec(host)
	hosts = append(hosts, tHosts...)
	hostPorts = append(hostPorts, tHostPorts...)

	// 文件加载
	if hostsFile != "" {
		fHosts, fHP := readIPFile(hostsFile)
		hosts = append(hosts, fHosts...)
		hostPorts = append(hostPorts, fHP...)
	}

	// 排除规则同时作用于普通主机与 file/inline 中的 host:port。
	// 排除单个主机时移除它的全部端点；排除 host:port 时只移除该端点。
	excludeHostSet, excludeEndpointSet := parseExcludeSpec(excludeHosts)
	hosts = excludeHostsFromList(hosts, excludeHostSet)
	hostPorts = excludeEndpointsFromList(hostPorts, excludeHostSet, excludeEndpointSet)

	hosts = dedupStrings(hosts)
	hostPorts = dedupStrings(hostPorts)
	sort.Strings(hosts)
	sort.Strings(hostPorts)
	return hosts, hostPorts
}

// parseTargetSpec 解析逗号分隔的目标串，识别 host:port（单个冒号 + 数字端口）。
func parseTargetSpec(spec string) (hosts []string, hostPorts []string) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if host, port, ok := splitHostPortToken(token); ok {
			for _, h := range parseIPList(host) {
				hostPorts = append(hostPorts, net.JoinHostPort(h, strconv.Itoa(port)))
			}
			continue
		}
		hosts = append(hosts, parseIPList(token)...)
	}
	return hosts, hostPorts
}

// splitHostPortToken 仅在“恰好一个冒号且后缀为合法端口”时拆分，
// 避免把 IPv6 地址或非法输入误判为 host:port。
func splitHostPortToken(token string) (string, int, bool) {
	if strings.Count(token, ":") != 1 {
		return "", 0, false
	}
	host, portStr, ok := strings.Cut(token, ":")
	if !ok || strings.TrimSpace(host) == "" {
		return "", 0, false
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 1 || port > 65535 {
		return "", 0, false
	}
	return host, port, true
}

func parseExcludeSpec(spec string) (map[string]struct{}, map[string]struct{}) {
	hosts := make(map[string]struct{})
	endpoints := make(map[string]struct{})
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if host, port, ok := splitHostPortToken(token); ok {
			for _, h := range parseIPList(host) {
				endpoints[net.JoinHostPort(h, strconv.Itoa(port))] = struct{}{}
			}
			continue
		}
		for _, h := range parseIPList(token) {
			hosts[h] = struct{}{}
		}
	}
	return hosts, endpoints
}

func excludeHostsFromList(hosts []string, exclude map[string]struct{}) []string {
	if len(exclude) == 0 {
		return hosts
	}
	result := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if _, ok := exclude[h]; ok {
			continue
		}
		result = append(result, h)
	}
	return result
}

func excludeEndpointsFromList(endpoints []string, excludeHosts, excludeEndpoints map[string]struct{}) []string {
	if len(excludeHosts) == 0 && len(excludeEndpoints) == 0 {
		return endpoints
	}
	result := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if _, ok := excludeEndpoints[ep]; ok {
			continue
		}
		if host, _, err := net.SplitHostPort(ep); err == nil {
			if _, ok := excludeHosts[host]; ok {
				continue
			}
		}
		result = append(result, ep)
	}
	return result
}

func parseIPList(ipList string) []string {
	if ipList == "" {
		return nil
	}
	var result []string
	for _, ip := range strings.Split(ipList, ",") {
		ip = strings.TrimSpace(ip)
		if ip != "" {
			result = append(result, parseSingleIP(ip)...)
		}
	}
	return result
}

func parseSingleIP(ip string) []string {
	switch {
	case ip == "192":
		return parseSingleIP("192.168.0.0/16")
	case ip == "172":
		return parseSingleIP("172.16.0.0/12")
	case ip == "10":
		return parseSingleIP("10.0.0.0/8")
	case strings.HasSuffix(ip, "/8"):
		return parseSubnet8(ip)
	case strings.Contains(ip, "/"):
		return parseCIDR(ip)
	case containsLetter(ip):
		if isValidHostname(ip) {
			return []string{ip}
		}
		return nil
	case strings.Contains(ip, "-"):
		return parseIPRange(ip)
	default:
		if net.ParseIP(ip) != nil {
			return []string{ip}
		}
		return nil
	}
}

func parseCIDR(cidr string) []string {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil || ipNet.IP.To4() == nil {
		// 当前扫描链路仅支持 IPv4；IPv6 CIDR 不得被 ipToInt 静默转换成 0.0.0.0 段。
		return nil
	}
	start := ipNet.IP.String()
	mask := ipNet.Mask
	bcst := make(net.IP, len(ipNet.IP))
	copy(bcst, ipNet.IP)
	for i := 0; i < len(mask); i++ {
		idx := len(bcst) - i - 1
		bcst[idx] = ipNet.IP[idx] | ^mask[len(mask)-i-1]
	}
	return parseIPRange(fmt.Sprintf("%s-%s", start, bcst.String()))
}

func parseIPRange(ipRange string) []string {
	parts := strings.SplitN(ipRange, "-", 2)
	if len(parts) != 2 {
		return nil
	}
	startIP, endPart := parts[0], parts[1]
	start := net.ParseIP(startIP)
	if start == nil || start.To4() == nil {
		return nil
	}

	if !strings.Contains(endPart, ".") {
		return parseShortRange(startIP, endPart)
	}
	return parseFullRange(startIP, endPart)
}

func parseShortRange(startIP, suffix string) []string {
	endNum, err := strconv.Atoi(suffix)
	if err != nil || endNum > 255 {
		return nil
	}
	segs := strings.Split(startIP, ".")
	if len(segs) != 4 {
		return nil
	}
	prefix := strings.Join(segs[:3], ".")
	startNum, err := strconv.Atoi(segs[3])
	if err != nil || startNum < 0 || startNum > 255 || startNum > endNum {
		return nil
	}
	result := make([]string, 0, endNum-startNum+1)
	for i := startNum; i <= endNum; i++ {
		result = append(result, fmt.Sprintf("%s.%d", prefix, i))
	}
	return result
}

func parseFullRange(startIP, endIP string) []string {
	end := net.ParseIP(endIP)
	if end == nil || end.To4() == nil {
		return nil
	}
	s := ipToInt(startIP)
	e := ipToInt(endIP)
	if s > e {
		return nil
	}
	result := make([]string, 0, e-s+1)
	for i := s; i <= e; i++ {
		result = append(result, intToIP(i))
	}
	return result
}

func parseSubnet8(subnet string) []string {
	base := subnet[:len(subnet)-2]
	if net.ParseIP(base) == nil {
		return nil
	}
	first := strings.Split(base, ".")[0]
	var ips []string
	common := []int{0, 1, 2, 10, 100, 200, 254}
	for _, sec := range common {
		for third := 0; third < 256; third += 10 {
			ips = append(ips,
				fmt.Sprintf("%s.%d.%d.1", first, sec, third),
				fmt.Sprintf("%s.%d.%d.254", first, sec, third),
				fmt.Sprintf("%s.%d.%d.%d", first, sec, third, rand.Intn(252)+2),
			)
		}
	}
	for sec := 0; sec < 256; sec += 32 {
		for third := 0; third < 256; third += 32 {
			ips = append(ips,
				fmt.Sprintf("%s.%d.%d.1", first, sec, third),
				fmt.Sprintf("%s.%d.%d.%d", first, sec, third, rand.Intn(252)+2),
			)
		}
	}
	return ips
}

func readIPFile(filename string) (hosts []string, hostPorts []string) {
	f, err := os.Open(filename)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(scanner.Text()), "\ufeff"))
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, ":") {
			parts := strings.SplitN(line, ":", 2)
			portPart := strings.Split(parts[1], " ")[0]
			portPart = strings.Split(portPart, "#")[0]
			port, err := strconv.Atoi(portPart)
			if err != nil || port < 1 || port > 65535 {
				continue
			}
			for _, h := range parseIPList(parts[0]) {
				hostPorts = append(hostPorts, net.JoinHostPort(h, strconv.Itoa(port)))
			}
		} else {
			hosts = append(hosts, parseIPList(line)...)
		}
	}
	return
}

func parseURLList(target, urlsFile string) []string {
	m := make(map[string]struct{})
	if target != "" {
		for _, u := range strings.Split(target, ",") {
			if u = strings.TrimSpace(u); u != "" {
				m[u] = struct{}{}
			}
		}
	}
	if urlsFile != "" {
		if lines, err := readLines(urlsFile); err == nil {
			for _, u := range lines {
				m[u] = struct{}{}
			}
		}
	}
	result := make([]string, 0, len(m))
	for u := range m {
		result = append(result, u)
	}
	return result
}

func parsePasswordList(password, passwdFile string) []string {
	list, _ := parsePasswordListChecked(password, passwdFile)
	return list
}

func parsePasswordListChecked(password, passwdFile string) ([]string, error) {
	if password == "" && passwdFile == "" {
		return append([]string{}, DefaultPasswords...), nil
	}
	var list []string
	if password != "" {
		for _, p := range strings.Split(password, ",") {
			if p != "" {
				list = append(list, decodePassword(p))
			}
		}
	}
	if passwdFile != "" {
		lines, err := readPasswordFile(passwdFile)
		if err != nil {
			return dedupStrings(list), err
		}
		list = append(list, lines...)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("自定义口令字典为空，不回退到内置字典")
	}
	return dedupStrings(list), nil
}

func decodePassword(s string) string {
	if s == "<empty>" {
		return ""
	}
	return s
}

func readPasswordFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 4096), 1024*1024)
	var passwords []string
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		if line != "" {
			passwords = append(passwords, decodePassword(line))
		}
	}
	return passwords, scanner.Err()
}

func parseUserList(username, usersFile string) []string {
	var list []string
	if username != "" {
		list = append(list, strings.Split(username, ",")...)
	}
	if usersFile != "" {
		if lines, err := readLines(usersFile); err == nil {
			list = append(list, lines...)
		}
	}
	return dedupStrings(list)
}

func parseHashes(hashValue, hashFile string) [][]byte {
	var values []string
	if hashValue != "" && len(hashValue) == 32 {
		values = append(values, hashValue)
	}
	if hashFile != "" {
		if lines, err := readLines(hashFile); err == nil {
			for _, line := range lines {
				if len(line) == 32 {
					values = append(values, line)
				}
			}
		}
	}
	var result [][]byte
	for _, h := range dedupStrings(values) {
		if b, err := hex.DecodeString(h); err == nil {
			result = append(result, b)
		}
	}
	return result
}

// helpers

func readLines(filename string) ([]string, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var lines []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		if t := strings.TrimSpace(s.Text()); t != "" {
			lines = append(lines, t)
		}
	}
	return lines, s.Err()
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func dedupInts(in []int) []int {
	seen := make(map[int]struct{}, len(in))
	var out []int
	for _, v := range in {
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func containsLetter(s string) bool {
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

// isValidHostname 校验是否为合法主机名（RFC 1123 子集）
// 防止形如 "not-an-ip-$%" 的非法输入被当作扫描目标传入下游
func isValidHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func ipToInt(ip string) int {
	segs := strings.Split(ip, ".")
	if len(segs) != 4 {
		return 0
	}
	var result int
	for i, s := range segs {
		v, _ := strconv.Atoi(s)
		result |= v << (8 * (3 - i))
	}
	return result
}

func intToIP(n int) string {
	return fmt.Sprintf("%d.%d.%d.%d", (n>>24)&0xFF, (n>>16)&0xFF, (n>>8)&0xFF, n&0xFF)
}

// PortsFromString 解析逗号分隔的端口字符串
func PortsFromString(s string) []int {
	var ports []int
	for _, p := range strings.Split(s, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			ports = append(ports, v)
		}
	}
	return ports
}
