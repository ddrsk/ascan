package service

import (
	"context"
	"crypto/md5" //nolint:gosec
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"ascan/internal/config"
	"ascan/internal/pipeline"
)

const (
	maxWebBodyBytes    = 2 << 20
	maxFaviconBytes    = 1 << 20
	defaultWebProbeRTT = 5 * time.Second
)

var (
	webTitleRegex      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	webWhitespaceRegex = regexp.MustCompile(`\s+`)
)

type webInfo struct {
	URL           string
	RedirectURL   string
	Title         string
	StatusCode    int
	ContentLength int
	Server        string
	FaviconMMH3   string
	FaviconMD5    string
	Fingerprints  []string
}

func enrichWebService(parent context.Context, svc pipeline.ServiceResult, cfg *config.ScanConfig) pipeline.ServiceResult {
	if !shouldProbeWeb(svc) {
		return svc
	}
	if parent == nil {
		parent = context.Background()
	}
	for _, scheme := range preferredWebSchemes(svc) {
		info, err := probeWeb(parent, svc.Host, svc.Port, scheme, cfg)
		if err != nil || info.StatusCode == 0 {
			continue
		}
		if svc.Extras == nil {
			svc.Extras = make(map[string]string)
		}
		svc.Service = scheme
		svc.Extras["protocol"] = scheme
		svc.Extras["url"] = info.URL
		if info.RedirectURL != "" {
			svc.Extras["redirect_url"] = info.RedirectURL
		}
		if info.Title != "" {
			svc.Extras["title"] = info.Title
		}
		if info.Server != "" {
			svc.Extras["server"] = info.Server
		}
		if info.StatusCode > 0 {
			svc.Extras["status"] = strconv.Itoa(info.StatusCode)
		}
		if info.ContentLength > 0 {
			svc.Extras["content_length"] = strconv.Itoa(info.ContentLength)
		}
		if info.FaviconMMH3 != "" {
			svc.Extras["favicon_mmh3"] = info.FaviconMMH3
		}
		if info.FaviconMD5 != "" {
			svc.Extras["favicon_md5"] = info.FaviconMD5
		}
		if len(info.Fingerprints) > 0 {
			svc.Extras["fingerprints"] = strings.Join(info.Fingerprints, ",")
		}
		if svc.Extras["method"] == "" {
			svc.Extras["method"] = "web_probe"
		} else if !strings.Contains(svc.Extras["method"], "web_probe") {
			svc.Extras["method"] += "+web_probe"
		}
		if svc.Extras["confidence"] == "" {
			svc.Extras["confidence"] = "85"
		}
		if svc.Banner == "" {
			svc.Banner = fmt.Sprintf("HTTP %d title=%q server=%q", info.StatusCode, info.Title, info.Server)
		}
		return svc
	}
	return svc
}

func shouldProbeWeb(svc pipeline.ServiceResult) bool {
	name := strings.ToLower(strings.TrimSpace(svc.Service))
	if strings.Contains(name, "http") || strings.Contains(name, "ssl") || strings.Contains(name, "tls") {
		return true
	}
	switch svc.Port {
	case 80, 81, 82, 83, 84, 85, 88, 443, 7001, 7002, 8000, 8008, 8080, 8081, 8088, 8090, 8443, 8888, 9000, 9443:
		return true
	default:
		return false
	}
}

func preferredWebSchemes(svc pipeline.ServiceResult) []string {
	name := strings.ToLower(svc.Service)
	if strings.Contains(name, "https") || strings.Contains(name, "ssl") || strings.Contains(name, "tls") {
		return []string{"https", "http"}
	}
	switch svc.Port {
	case 443, 8443, 9443:
		return []string{"https", "http"}
	default:
		return []string{"http", "https"}
	}
}

func probeWeb(parent context.Context, host string, port int, scheme string, cfg *config.ScanConfig) (*webInfo, error) {
	timeout := defaultWebProbeRTT
	if cfg != nil && cfg.WebTimeout > 0 {
		timeout = cfg.WebTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	baseURL := webURL(scheme, host, port)
	noRedirect := webHTTPClient(timeout, cfg, false)
	followRedirect := webHTTPClient(timeout, cfg, true)

	resp, body, err := doWebGet(ctx, noRedirect, baseURL, cfg)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	info := &webInfo{
		URL:           displayWebURL(scheme, host, port),
		Title:         extractWebTitle(body),
		StatusCode:    resp.StatusCode,
		ContentLength: responseLength(resp, body),
		Server:        resp.Header.Get("Server"),
	}
	headers := formatHTTPHeaders(resp.Header)
	favMMH3, favMD5 := fetchFaviconHashes(ctx, noRedirect, baseURL, cfg)
	info.FaviconMMH3 = favMMH3
	info.FaviconMD5 = favMD5
	info.Fingerprints = detectWebFingerprints(body, headers, favMMH3, favMD5)

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if redirectURL := resolveWebRedirect(baseURL, resp.Header.Get("Location")); redirectURL != "" {
			if redirectResp, redirectBody, err := doWebGet(ctx, followRedirect, redirectURL, cfg); err == nil {
				defer redirectResp.Body.Close()
				info.RedirectURL = redirectURL
				if info.Title == "" {
					info.Title = extractWebTitle(redirectBody)
				}
				if info.Server == "" {
					info.Server = redirectResp.Header.Get("Server")
				}
				more := detectWebFingerprints(redirectBody, formatHTTPHeaders(redirectResp.Header), favMMH3, favMD5)
				info.Fingerprints = dedupStringList(append(info.Fingerprints, more...))
			}
		}
	}

	return info, nil
}

func doWebGet(ctx context.Context, client *http.Client, target string, cfg *config.ScanConfig) (*http.Response, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, err
	}
	if cfg != nil && cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	} else {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
	}
	if cfg != nil && cfg.Cookie != "" {
		req.Header.Set("Cookie", cfg.Cookie)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxWebBodyBytes))
	return resp, body, err
}

func webHTTPClient(timeout time.Duration, cfg *config.ScanConfig, followRedirect bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	if cfg != nil && cfg.HTTPProxy != "" {
		if proxyURL, err := url.Parse(cfg.HTTPProxy); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	if !followRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func webURL(scheme, host string, port int) string {
	return (&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, strconv.Itoa(port))}).String()
}

func displayWebURL(scheme, host string, port int) string {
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

func resolveWebRedirect(baseURL, location string) string {
	if location == "" {
		return ""
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(location)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}

func extractWebTitle(body []byte) string {
	matches := webTitleRegex.FindSubmatch(body)
	if len(matches) < 2 {
		return ""
	}
	title := strings.TrimSpace(string(matches[1]))
	title = webWhitespaceRegex.ReplaceAllString(title, " ")
	if !utf8.ValidString(title) {
		return ""
	}
	return truncateRunes(title, 100)
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes < 0 {
		return s
	}
	for i := range s {
		if maxRunes == 0 {
			return s[:i] + "..."
		}
		maxRunes--
	}
	return s
}

func responseLength(resp *http.Response, body []byte) int {
	if resp != nil && resp.ContentLength > 0 && resp.ContentLength <= int64(^uint(0)>>1) {
		return int(resp.ContentLength)
	}
	return len(body)
}

func formatHTTPHeaders(headers http.Header) string {
	var builder strings.Builder
	for name, values := range headers {
		for _, value := range values {
			fmt.Fprintf(&builder, "%s: %s\n", name, value)
		}
	}
	return builder.String()
}

func fetchFaviconHashes(ctx context.Context, client *http.Client, baseURL string, cfg *config.ScanConfig) (string, string) {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return "", ""
	}
	faviconURL := (&url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: "/favicon.ico"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, faviconURL, nil)
	if err != nil {
		return "", ""
	}
	if cfg != nil && cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFaviconBytes))
	if err != nil || len(data) == 0 {
		return "", ""
	}
	return faviconHashes(data)
}

func faviconHashes(data []byte) (string, string) {
	if len(data) == 0 {
		return "", ""
	}
	b64 := base64.StdEncoding.EncodeToString(data)
	mmh3 := mmh3Hash32([]byte(b64))
	sum := md5.Sum(data)
	return fmt.Sprintf("%d", mmh3), fmt.Sprintf("%x", sum)
}

func detectWebFingerprints(body []byte, headers, faviconMMH3, faviconMD5 string) []string {
	content := strings.ToLower(headers + "\n" + string(body))
	var hits []string
	rules := []struct {
		name     string
		keywords []string
	}{
		{"nginx", []string{"server: nginx"}},
		{"Apache", []string{"server: apache"}},
		{"Microsoft IIS", []string{"server: microsoft-iis", "server: iis"}},
		{"Tomcat", []string{"apache-coyote", "tomcat"}},
		{"WebLogic", []string{"weblogic", "oracle weblogic"}},
		{"Spring Boot", []string{"whitelabel error page", "spring boot"}},
		{"WordPress", []string{"wp-content", "wordpress"}},
		{"GitLab", []string{"gitlab", "about.gitlab.com"}},
		{"Jenkins", []string{"x-jenkins", "jenkins"}},
		{"Harbor", []string{"<title>harbor</title>", "harbor"}},
		{"Nacos", []string{"<title>nacos</title>", "nacos"}},
		{"Swagger", []string{"swagger-ui", "swagger"}},
		{"Grafana", []string{"grafana"}},
		{"Kibana", []string{"kibana"}},
	}
	for _, rule := range rules {
		for _, keyword := range rule.keywords {
			if strings.Contains(content, keyword) {
				hits = append(hits, rule.name)
				break
			}
		}
	}
	if faviconMMH3 != "" || faviconMD5 != "" {
		hits = append(hits, "favicon")
	}
	return dedupStringList(hits)
}

func dedupStringList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, item)
	}
	return out
}

func mmh3Hash32(data []byte) int32 {
	const (
		c1   uint32 = 0xcc9e2d51
		c2   uint32 = 0x1b873593
		seed uint32 = 0
	)

	length := len(data)
	nblocks := length / 4
	h1 := seed

	for i := 0; i < nblocks; i++ {
		k1 := uint32(data[i*4]) | uint32(data[i*4+1])<<8 |
			uint32(data[i*4+2])<<16 | uint32(data[i*4+3])<<24

		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2

		h1 ^= k1
		h1 = (h1 << 13) | (h1 >> 19)
		h1 = h1*5 + 0xe6546b64
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = (k1 << 15) | (k1 >> 17)
		k1 *= c2
		h1 ^= k1
	}

	h1 ^= uint32(length)
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}
