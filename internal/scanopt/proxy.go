package scanopt

/*
proxy.go - 代理链支持

解决的问题：
- 需要通过代理服务器进行扫描
- 复杂网络环境需要 SOCKS5/HTTP 代理链
- 代理配置错误/不可达时静默降级导致误判漏扫

设计原则：
- 统一代理接口，支持 SOCKS5 和 HTTP 代理
- 支持 socks5://user:pass@host:port 与 host:port 两种写法
- 提供 CheckProxy 拨号自检：启动时验证代理可达，给出明确提示
*/

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// ProxyDialer 代理拨号器接口
type ProxyDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// ProxyCheckResult 代理自检结果
type ProxyCheckResult struct {
	OK        bool           // 代理是否可用
	ProxyAddr string         // 实际使用的代理地址（host:port）
	Elapsed   time.Duration  // 检查耗时
	Err       error          // 失败原因
	Hint      string         // 修复建议
}

// NewProxyDialer 根据配置创建代理拨号器
// 支持 SOCKS5 和 HTTP 代理
func NewProxyDialer(socks5Proxy, httpProxy string, timeout time.Duration) (ProxyDialer, error) {
	// 优先使用 SOCKS5 代理
	if socks5Proxy != "" {
		return newSOCKS5Dialer(socks5Proxy, timeout)
	}

	// HTTP 代理
	if httpProxy != "" {
		return newHTTPProxyDialer(httpProxy, timeout), nil
	}

	// 无代理，返回默认拨号器
	return &defaultDialer{timeout: timeout}, nil
}

// CheckProxy 代理拨号自检：对代理地址本身建立一次 TCP 连接。
// 任何配置了代理的扫描都应在启动时调用，把“代理不可达”在扫描开始前暴露出来，
// 避免整轮扫描把全部端口误判为关闭/超时。
func CheckProxy(socks5Proxy, httpProxy string, timeout time.Duration) ProxyCheckResult {
	start := time.Now()
	fail := func(err error, hint string) ProxyCheckResult {
		return ProxyCheckResult{OK: false, Elapsed: time.Since(start), Err: err, Hint: hint}
	}

	addr, kind := "", ""
	switch {
	case socks5Proxy != "":
		addr, kind = socks5Proxy, "socks5"
	case httpProxy != "":
		addr, kind = httpProxy, "http"
	default:
		return ProxyCheckResult{OK: true, Elapsed: time.Since(start)}
	}

	host, err := proxyHostPort(addr, kind)
	if err != nil {
		return fail(err, "请使用 host:port 或 scheme://[user:pass@]host:port 格式")
	}

	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return fail(err, "代理服务器不可达，请检查地址/端口/防火墙；代理不可用会导致所有端口被误判为关闭")
	}
	_ = conn.Close()

	return ProxyCheckResult{OK: true, ProxyAddr: host, Elapsed: time.Since(start)}
}

// proxyHostPort 从用户输入解析代理 host:port（兼容 URL 写法与缺省端口）。
func proxyHostPort(raw, kind string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty proxy address")
	}

	// scheme://... 写法
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", fmt.Errorf("parse proxy URL: %w", err)
		}
		host := u.Hostname()
		if host == "" {
			return "", fmt.Errorf("proxy URL missing host: %s", raw)
		}
		port := u.Port()
		if port == "" {
			if kind == "socks5" {
				port = "1080"
			} else {
				port = "8080"
			}
		}
		return net.JoinHostPort(host, port), nil
	}

	// user:pass@host:port 或 host[:port] 写法
	if idx := strings.LastIndex(raw, "@"); idx > 0 {
		raw = raw[idx+1:]
	}
	if !strings.Contains(raw, ":") {
		if kind == "socks5" {
			raw += ":1080"
		} else {
			raw += ":8080"
		}
	}
	return raw, nil
}

// newSOCKS5Dialer 创建 SOCKS5 代理拨号器
func newSOCKS5Dialer(addr string, timeout time.Duration) (ProxyDialer, error) {
	// 规范化：兼容 socks5://user:pass@host:port 与 user:pass@host:port
	norm, err := normalizeSOCKS5Addr(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid socks5 proxy: %w", err)
	}
	addr = norm

	// 支持认证格式: user:pass@host:port
	var auth *proxy.Auth
	if idx := strings.LastIndex(addr, "@"); idx > 0 {
		userPass := addr[:idx]
		addr = addr[idx+1:]
		if colonIdx := strings.Index(userPass, ":"); colonIdx > 0 {
			auth = &proxy.Auth{
				User:     userPass[:colonIdx],
				Password: userPass[colonIdx+1:],
			}
		}
	}

	dialer, err := proxy.SOCKS5("tcp", addr, auth, &net.Dialer{Timeout: timeout})
	if err != nil {
		return nil, fmt.Errorf("create SOCKS5 proxy: %w", err)
	}

	return &socks5Dialer{dialer: dialer, timeout: timeout}, nil
}

// normalizeSOCKS5Addr 把 socks5://user:pass@host:port 统一为 user:pass@host:port。
func normalizeSOCKS5Addr(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		return raw, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("missing host: %s", raw)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	out := net.JoinHostPort(host, port)
	if u.User != nil {
		pass, _ := u.User.Password()
		out = u.User.Username() + ":" + pass + "@" + out
	}
	return out, nil
}

// socks5Dialer SOCKS5 代理拨号器
type socks5Dialer struct {
	dialer  proxy.Dialer
	timeout time.Duration
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// SOCKS5 不原生支持 context，使用 goroutine + timeout 模拟
	type connErr struct {
		conn net.Conn
		err  error
	}
	ch := make(chan connErr, 1)
	go func() {
		conn, err := d.dialer.Dial(network, addr)
		ch <- connErr{conn, err}
	}()

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case result := <-ch:
		return result.conn, result.err
	}
}

// newHTTPProxyDialer 创建 HTTP 代理拨号器
func newHTTPProxyDialer(addr string, timeout time.Duration) ProxyDialer {
	return &httpProxyDialer{addr: addr, timeout: timeout}
}

// httpProxyDialer HTTP CONNECT 代理拨号器
type httpProxyDialer struct {
	addr    string
	timeout time.Duration
}

func (d *httpProxyDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// 解析代理 URL
	proxyURL, err := url.Parse(d.addr)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL: %w", err)
	}

	// 连接到代理服务器
	proxyAddr := proxyURL.Host
	if !strings.Contains(proxyAddr, ":") {
		proxyAddr = proxyAddr + ":8080"
	}

	dialer := &net.Dialer{Timeout: d.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect to proxy: %w", err)
	}

	// 发送 HTTP CONNECT 请求
	connectReq := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)

	// 添加认证头
	if proxyURL.User != nil {
		password, _ := proxyURL.User.Password()
		auth := proxyURL.User.Username() + ":" + password
		connectReq += fmt.Sprintf("Proxy-Authorization: Basic %s\r\n", base64Encode(auth))
	}

	connectReq += "\r\n"

	if _, err := conn.Write([]byte(connectReq)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("send CONNECT request: %w", err)
	}

	// 读取响应（带 deadline 防御恶意/半开代理挂死连接）
	_ = conn.SetReadDeadline(time.Now().Add(d.timeout))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("read CONNECT response: %w", err)
	}

	resp := string(buf[:n])
	if !strings.Contains(resp, "200") {
		conn.Close()
		return nil, fmt.Errorf("CONNECT failed: %s", strings.TrimSpace(resp))
	}

	// 清除 deadline，交给调用方使用
	_ = conn.SetReadDeadline(time.Time{})

	return conn, nil
}

// defaultDialer 默认拨号器（无代理）
type defaultDialer struct {
	timeout time.Duration
}

func (d *defaultDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: d.timeout}
	return dialer.DialContext(ctx, network, addr)
}

// base64Encode 简单的 Base64 编码（避免引入额外依赖）
func base64Encode(s string) string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var result []byte
	for i := 0; i < len(s); i += 3 {
		var b0, b1, b2 byte
		b0 = s[i]
		if i+1 < len(s) {
			b1 = s[i+1]
		}
		if i+2 < len(s) {
			b2 = s[i+2]
		}
		result = append(result, charset[(b0>>2)&0x3F])
		result = append(result, charset[((b0<<4)|(b1>>4))&0x3F])
		if i+1 < len(s) {
			result = append(result, charset[((b1<<2)|(b2>>6))&0x3F])
		} else {
			result = append(result, '=')
		}
		if i+2 < len(s) {
			result = append(result, charset[b2&0x3F])
		} else {
			result = append(result, '=')
		}
	}
	return string(result)
}
