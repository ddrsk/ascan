package webscan

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"ascan/internal/config"
	"ascan/internal/pipeline"
)

// WebTarget 单个 Web 扫描目标
type WebTarget struct {
	URL           string // 规范化 URL（含协议和端口）
	Scheme        string // http / https
	Host          string
	Port          int
	Source        string // "service" / "url"
	AllowFallback bool   // Inferred protocol may try the other HTTP scheme within one budget.
}

// buildTargets 从 ServiceScan 服务结果和 -u/-uf URL 构建 Web 目标列表（去重）
func buildTargets(ctx *pipeline.Context) []WebTarget {
	if ctx == nil || ctx.Config == nil {
		return nil
	}
	seen := make(map[string]struct{})
	endpoints := make(map[string]bool)
	services := make(map[string]pipeline.ServiceResult)
	var targets []WebTarget

	add := func(t WebTarget) {
		if t.URL == "" || t.Host == "" {
			return
		}
		key := t.URL
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		endpoints[net.JoinHostPort(t.Host, strconv.Itoa(t.Port))] = true
		targets = append(targets, t)
	}

	// 1. 从服务识别结果生成（ServiceScan 已识别 HTTP/HTTPS 的服务）
	for _, svc := range ctx.Services {
		services[net.JoinHostPort(svc.Host, strconv.Itoa(svc.Port))] = svc
		if !isWebService(svc) {
			continue
		}
		if t, ok := targetFromService(svc); ok {
			add(t)
		}
	}

	// 2. 从 -u / -uf 直接 URL 生成
	for _, raw := range ctx.Config.URLs {
		for _, t := range targetFromURL(raw) {
			add(t)
		}
	}

	// 3. host:port 直接目标中的 Web 端口兜底生成
	{
		for _, hp := range ctx.Config.HostPorts {
			host, port, err := splitHostPort(hp)
			if err != nil || port == 0 {
				continue
			}
			if endpoints[net.JoinHostPort(host, strconv.Itoa(port))] {
				continue
			}
			if isWebPort(port) {
				scheme := "http"
				if isTLSPort(port) {
					scheme = "https"
				}
				add(WebTarget{
					URL:           webURL(scheme, host, port),
					Scheme:        scheme,
					Host:          host,
					Port:          port,
					Source:        "url",
					AllowFallback: true,
				})
			}
		}
	}

	// An empty banner is common for HTTP: the server waits for a request first.
	// Probe unknown TCP endpoints too, but do not send HTTP to identified binary services.
	for _, port := range ctx.OpenPorts {
		if strings.EqualFold(port.Protocol, "udp") {
			continue
		}
		key := net.JoinHostPort(port.Host, strconv.Itoa(port.Port))
		if endpoints[key] {
			continue
		}
		svc, known := services[key]
		if known && !isWebService(svc) && !unknownService(svc.Service) {
			continue
		}
		if !known {
			svc = pipeline.ServiceResult{Host: port.Host, Port: port.Port}
		}
		target, ok := targetFromService(svc)
		if ok {
			target.Source = "port"
			add(target)
		}
	}

	sort.Slice(targets, func(i, j int) bool {
		return targets[i].URL < targets[j].URL
	})
	return targets
}

func unknownService(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "unknown", "tcp", "tcpwrapped", "unrecognized":
		return true
	default:
		return false
	}
}

// isWebService 判断服务结果是否为 Web 服务
func isWebService(svc pipeline.ServiceResult) bool {
	name := strings.ToLower(strings.TrimSpace(svc.Service))
	if strings.Contains(name, "http") || name == "ssl" || name == "tls" {
		return true
	}
	if svc.Extras != nil {
		if _, ok := svc.Extras["url"]; ok {
			return true
		}
		if _, ok := svc.Extras["title"]; ok {
			return true
		}
	}
	return unknownService(name) && isWebPort(svc.Port)
}

func isWebPort(port int) bool {
	return commonWebPorts[port]
}

var commonWebPorts = func() map[int]bool {
	ports := make(map[int]bool)
	for _, port := range config.ParsePorts(config.WebPorts) {
		ports[port] = true
	}
	return ports
}()

func isTLSPort(port int) bool {
	switch port {
	case 443, 8443, 4443, 9443:
		return true
	default:
		return false
	}
}

func targetFromService(svc pipeline.ServiceResult) (WebTarget, bool) {
	scheme := "http"
	explicitProtocol := false
	if svc.Extras != nil {
		if proto := strings.ToLower(strings.TrimSpace(svc.Extras["protocol"])); proto == "https" || proto == "http" {
			scheme = proto
			explicitProtocol = true
		}
	}
	name := strings.ToLower(svc.Service)
	if !explicitProtocol && (strings.Contains(name, "https") || strings.Contains(name, "ssl") || strings.Contains(name, "tls")) {
		scheme = "https"
	}
	if !explicitProtocol && isTLSPort(svc.Port) {
		scheme = "https"
	}
	return WebTarget{
		URL:           webURL(scheme, svc.Host, svc.Port),
		Scheme:        scheme,
		Host:          svc.Host,
		Port:          svc.Port,
		Source:        "service",
		AllowFallback: true,
	}, true
}

// targetFromURL 从用户传入的 URL 生成目标（支持无协议、host:port、IPv6）
func targetFromURL(raw string) []WebTarget {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}

	scheme := ""
	rest := raw
	lower := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(lower, "http://"):
		scheme = "http"
		rest = raw[len("http://"):]
	case strings.HasPrefix(lower, "https://"):
		scheme = "https"
		rest = raw[len("https://"):]
	}

	// 去掉路径部分，只保留 host[:port]
	hostPort := rest
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		hostPort = rest[:idx]
	}

	host, port, err := splitHostPort(hostPort)
	if err != nil {
		return nil
	}
	if port == 0 {
		if scheme == "https" {
			port = 443
		} else {
			port = 80
		}
	}
	if scheme == "" {
		if isTLSPort(port) {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	parsedURL, err := url.Parse(webURL(scheme, host, port) + rest[len(hostPort):])
	if err != nil {
		return nil
	}
	parsedURL.Fragment = ""

	return []WebTarget{{
		URL:           parsedURL.String(),
		Scheme:        scheme,
		Host:          host,
		Port:          port,
		Source:        "url",
		AllowFallback: !strings.Contains(raw, "://"),
	}}
}

func displayTargetURL(target WebTarget) string {
	u, err := url.Parse(target.URL)
	if err != nil {
		return target.URL
	}
	if (target.Scheme == "http" && target.Port == 80) || (target.Scheme == "https" && target.Port == 443) {
		u.Host = urlHost(target.Host)
	}
	if u.Path == "/" {
		u.Path = ""
	}
	u.Fragment = ""
	return u.String()
}

func alternateTarget(target WebTarget) WebTarget {
	if target.Scheme == "http" {
		target.Scheme = "https"
	} else {
		target.Scheme = "http"
	}
	if u, err := url.Parse(target.URL); err == nil {
		u.Scheme = target.Scheme
		target.URL = u.String()
	}
	return target
}

// splitHostPort 拆分 host[:port]，port=0 表示未指定
func splitHostPort(hostPort string) (string, int, error) {
	hostPort = strings.TrimSpace(hostPort)
	if hostPort == "" {
		return "", 0, fmt.Errorf("empty host")
	}

	// 显式 IPv6 形式 [::1]:8080
	if strings.HasPrefix(hostPort, "[") {
		if end := strings.IndexByte(hostPort, ']'); end >= 0 {
			host := hostPort[1:end]
			if len(hostPort) > end+1 && hostPort[end+1] == ':' {
				portStr := hostPort[end+2:]
				port, err := strconv.Atoi(portStr)
				if err != nil || port < 1 || port > 65535 {
					return "", 0, fmt.Errorf("invalid port %q", portStr)
				}
				return host, port, nil
			}
			return host, 0, nil
		}
		return "", 0, fmt.Errorf("invalid ipv6 host")
	}

	// 裸 IPv6（无端口）
	if strings.Count(hostPort, ":") > 1 {
		if net.ParseIP(hostPort) != nil {
			return hostPort, 0, nil
		}
		return "", 0, fmt.Errorf("invalid ipv6 host")
	}

	// host:port 或纯 host
	if idx := strings.LastIndexByte(hostPort, ':'); idx >= 0 {
		host := hostPort[:idx]
		portStr := hostPort[idx+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, fmt.Errorf("invalid port %q", portStr)
		}
		return host, port, nil
	}
	return hostPort, 0, nil
}

func webURL(scheme, host string, port int) string {
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}).String()
}

// displayURL 输出时隐藏标准端口
func displayURL(scheme, host string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return (&url.URL{Scheme: scheme, Host: urlHost(host)}).String()
	}
	return webURL(scheme, host, port)
}

func urlHost(host string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]"
	}
	return host
}
