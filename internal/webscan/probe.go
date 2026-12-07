package webscan

import (
	"context"
	"crypto/md5" //nolint:gosec
	"crypto/tls"
	"fmt"
	"html"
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
	"ascan/internal/webscan/fingerprint"
	"golang.org/x/net/html/charset"
	"golang.org/x/text/transform"
)

const (
	maxWebBodyBytes  = 2 << 20 // 2MB
	maxFaviconBytes  = 1 << 20 // 1MB
	defaultProbeRTT  = 5 * time.Second
	maxProbeTitleLen = 100
)

var (
	titleRegex      = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	whitespaceRegex = regexp.MustCompile(`\s+`)
)

// probeResult 单次 Web 探测的原始结果
type probeResult struct {
	URL           string
	RedirectURL   string
	Title         string
	StatusCode    int
	ContentLength int
	Server        string
	FaviconMMH3   string
	FaviconMD5    string
	BodyMD5       string
	Body          []byte
	Headers       string
	ContentType   string
	Favicon       fingerprint.FaviconHashes
	ReadError     string
}

// probeWeb 对目标执行一次轻量 Web 探测
func probeWeb(parent context.Context, target WebTarget, cfg *config.ScanConfig, eng *fingerprint.Engine) (*probeResult, error) {
	return probeWebDialer(parent, target, cfg, eng, nil)
}

// probeWebDialer 带自定义拨号器的 Web 探测（P14 回归加固：代理策略统一）。
// dialer 非 nil 时所有 HTTP 请求经该拨号器发出（与 PortScan 相同的 ProxyDialer），
// 保证 SOCKS5 代理下 Web 探测真实走代理，而不是只支持 HTTP 代理环境变量。
// nil 时行为与旧版一致。
func probeWebDialer(parent context.Context, target WebTarget, cfg *config.ScanConfig, eng *fingerprint.Engine, dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}) (*probeResult, error) {
	timeout := defaultProbeRTT
	if cfg != nil && cfg.WebTimeout > 0 {
		timeout = cfg.WebTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	baseURL := target.URL
	noRedirect := webHTTPClient(timeout, cfg, false, dialer)
	followRedirect := webHTTPClient(timeout, cfg, true, dialer)
	defer noRedirect.CloseIdleConnections()
	defer followRedirect.CloseIdleConnections()

	resp, body, err := doWebGet(ctx, noRedirect, baseURL, cfg)
	if resp == nil {
		return nil, err
	}
	_ = resp.Body.Close()

	decodedBody := decodeWebBody(body, resp.Header.Get("Content-Type"))
	pr := &probeResult{
		URL:           displayTargetURL(target),
		Title:         extractWebTitle(decodedBody),
		StatusCode:    resp.StatusCode,
		ContentLength: responseLength(resp, body),
		Server:        resp.Header.Get("Server"),
		Body:          decodedBody,
		Headers:       formatHTTPHeaders(resp.Header),
		ContentType:   resp.Header.Get("Content-Type"),
	}
	if err != nil {
		pr.ReadError = err.Error()
	}
	sum := md5.Sum(body) //nolint:gosec
	pr.BodyMD5 = fmt.Sprintf("%x", sum)

	// 3xx 时跟随一次重定向，补充跳转后标题/Server/指纹数据
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if location := resp.Header.Get("Location"); location != "" {
			if redirectURL := resolveWebRedirect(baseURL, location); redirectURL != "" {
				if resp2, body2, err := doWebGet(ctx, followRedirect, redirectURL, cfg); err == nil {
					_ = resp2.Body.Close()
					pr.RedirectURL = redirectURL
					if pr.Title == "" {
						pr.Title = extractWebTitle(decodeWebBody(body2, resp2.Header.Get("Content-Type")))
					}
					if pr.Server == "" {
						pr.Server = resp2.Header.Get("Server")
					}
					if pr.ContentType == "" {
						pr.ContentType = resp2.Header.Get("Content-Type")
					}
					pr.Body = decodeWebBody(body2, resp2.Header.Get("Content-Type"))
					pr.Headers += "\n" + formatHTTPHeaders(resp2.Header)
				}
			}
		}
	}

	// Optional favicon work must not consume the landing-page/redirect budget.
	faviconCtx, faviconCancel := context.WithTimeout(ctx, time.Second)
	pr.Favicon = fetchFavicon(faviconCtx, noRedirect, baseURL, cfg)
	faviconCancel()
	pr.FaviconMMH3 = pr.Favicon.MMH3
	pr.FaviconMD5 = pr.Favicon.MD5

	// 指纹引擎可为 nil（调用方不启用指纹时）
	_ = eng
	return pr, nil
}

// assetFromProbe 将探测结果转换为 WebAsset
func assetFromProbe(target WebTarget, pr *probeResult, hits []fingerprint.Hit) pipeline.WebAsset {
	return pipeline.WebAsset{
		URL:           pr.URL,
		Host:          target.Host,
		Port:          target.Port,
		Scheme:        target.Scheme,
		Title:         pr.Title,
		StatusCode:    pr.StatusCode,
		ContentLength: pr.ContentLength,
		Server:        pr.Server,
		RedirectURL:   pr.RedirectURL,
		FaviconMMH3:   pr.FaviconMMH3,
		FaviconMD5:    pr.FaviconMD5,
		BodyMD5:       pr.BodyMD5,
		Source:        target.Source,
	}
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
	if err != nil {
		_ = resp.Body.Close()
	}
	return resp, body, err
}

func webHTTPClient(timeout time.Duration, cfg *config.ScanConfig, followRedirect bool, dialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	// P14 回归加固：代理拨号统一 —— 有 ProxyDialer 时优先使用（SOCKS5/HTTP CONNECT
	// 统一实现），否则回退到 HTTP 代理 URL（环境变量式代理）。
	if dialer != nil {
		transport.DialContext = dialer.DialContext
	} else if cfg != nil && cfg.HTTPProxy != "" {
		if proxyURL, err := url.Parse(cfg.HTTPProxy); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}
	if !followRedirect {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return client
}

func probeFingerprintPath(parent context.Context, baseURL, requestPath string, cfg *config.ScanConfig) ([]byte, string, error) {
	timeout := defaultProbeRTT
	if cfg != nil && cfg.WebTimeout > 0 {
		timeout = cfg.WebTimeout
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	targetURL := resolveWebRedirect(baseURL, requestPath)
	if targetURL == "" {
		return nil, "", fmt.Errorf("invalid fingerprint path %q", requestPath)
	}
	client := webHTTPClient(timeout, cfg, true, nil)
	defer client.CloseIdleConnections()
	resp, body, err := doWebGet(ctx, client, targetURL, cfg)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	return body, formatHTTPHeaders(resp.Header), nil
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
	matches := titleRegex.FindSubmatch(body)
	if len(matches) < 2 {
		return ""
	}
	title := strings.TrimSpace(html.UnescapeString(string(matches[1])))
	title = whitespaceRegex.ReplaceAllString(title, " ")
	if !utf8.ValidString(title) {
		return ""
	}
	return truncateRunes(title, maxProbeTitleLen)
}

func decodeWebBody(body []byte, contentType string) []byte {
	if len(body) == 0 || utf8.Valid(body) {
		return body
	}
	encoding, _, _ := charset.DetermineEncoding(body, contentType)
	decoded, _, err := transform.Bytes(encoding.NewDecoder(), body)
	if err != nil || len(decoded) == 0 {
		return body
	}
	return decoded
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

func fetchFavicon(ctx context.Context, client *http.Client, baseURL string, cfg *config.ScanConfig) fingerprint.FaviconHashes {
	parsed, err := url.Parse(baseURL)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	faviconURL := (&url.URL{Scheme: parsed.Scheme, Host: parsed.Host, Path: "/favicon.ico"}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, faviconURL, nil)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	if cfg != nil && cfg.UserAgent != "" {
		req.Header.Set("User-Agent", cfg.UserAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return fingerprint.FaviconHashes{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fingerprint.FaviconHashes{}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFaviconBytes))
	if err != nil || len(data) == 0 {
		return fingerprint.FaviconHashes{}
	}
	return fingerprint.CalculateFaviconHashes(data)
}

// statusText 状态码可读文本
func statusText(code int) string {
	if text := http.StatusText(code); text != "" {
		return strconv.Itoa(code) + " " + text
	}
	return strconv.Itoa(code)
}
