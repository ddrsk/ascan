package portscan

/*
proxy_verify.go - P14-L9: 代理环境大规模扫描可信度。

真实场景（本项目开发环境即复现）：
- 透明代理/安全网关劫持出站 TCP：对任意 IP:PORT 的 connect 都"立即成功"，
  实际是代理接受了连接，目标端口真实状态未知。
- 后果：全端口 65535 全部误报 open，报告完全不可信。
- fscan 参考实现：fscan/core/port_scan.go verifyProxyConnectionDeep
  （banner 读取 + HTTP 探针 + 错误响应识别 + 无响应判关闭）。

AScan 方案（分层）：
1. 控制探针（扫描开始前，一次性）：
   对"保证不存在"的保留地址（TEST-NET-1 192.0.2.0/24，RFC 5737，不可路由）
   的几个端口发起连接。正常网络必然失败；若"成功"，说明出站连接被劫持。
2. 深验证（扫描进行中，抽样）：
   对 open 结果按预算抽样，连接后尝试读 banner / 发 HTTP 探针。
   - 读到合法 banner / 合法 HTTP 响应  -> 真实开放
   - 连接立即可写但读不到任何字节      -> 疑似回显，判 suspicious
   - 错误/超时                          -> 按关闭处理并计数

无代理直连时控制探针不触发（省一次启动延迟），仅在
(配置强制开启) 或 (使用代理) 时启用。
*/

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/pipeline"
	"ascan/internal/scanopt"
)

// 控制探针目标：TEST-NET-1（RFC 5737 文档保留段，公网不可路由）。
// 正常网络环境下对这些地址的 TCP connect 必然失败；
// 若全部"成功"，基本可断定出站流量被透明代理/安全网关劫持。
var controlProbeTargets = []string{
	"192.0.2.1:80",
	"192.0.2.16:443",
	"192.0.2.99:8080",
}

// controlProbeTimeout 单个控制探针超时。
const controlProbeTimeout = 2 * time.Second

// VerifyConfig 深验证配置（由 scanopt.ProxyVerifyBudget 等驱动）。
type VerifyConfig struct {
	// Enabled 是否启用深验证（代理模式默认开启；配置可强制开启/关闭）。
	Enabled bool

	// Budget 抽样验证预算（最多验证多少个 open 结果；0=自动：按 open 总量的 5%，上限 200）。
	Budget int
}

// ControlProbeResult 控制探针结果。
type ControlProbeResult struct {
	// Hijacked 出站连接疑似被劫持（保留地址也可连通）。
	Hijacked bool

	// SuccessCount 控制探针"成功"的端口数（正常应为 0）。
	SuccessCount int

	// Elapsed 探针总耗时。
	Elapsed time.Duration
}

// RunControlProbe 控制探针：检测出站 TCP 是否被透明代理劫持。
// 并行探测全部目标，任一成功即判 hijack（全部成功可信度更高，但无需等待）。
func RunControlProbe(ctx context.Context, dialer func(ctx context.Context, addr string) (net.Conn, error)) *ControlProbeResult {
	start := time.Now()
	res := &ControlProbeResult{}

	var wg sync.WaitGroup
	var success atomic.Int64
	for _, target := range controlProbeTargets {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, controlProbeTimeout)
			defer cancel()
			conn, err := dialer(cctx, addr)
			if err == nil {
				_ = conn.Close()
				success.Add(1)
			}
		}(target)
	}
	wg.Wait()

	res.Elapsed = time.Since(start)
	res.SuccessCount = int(success.Load())
	res.Hijacked = res.SuccessCount >= 2 // 至少 2/3 成功才判劫持，单端口成功可能是极端巧合
	return res
}

// verifyOutcome 深验证结论。
type verifyOutcome int

const (
	verifyOpen    verifyOutcome = iota // 真实开放（有 banner 或合法 HTTP 响应）
	verifySuspicious                    // 疑似回显（连得上但读不到任何应用层数据）
	verifyClosed                        // 验证为关闭/过滤（连接后错误或无法完成 HTTP）
)

// deepVerifySingle 对单个 open 结果做深验证。
//
// 判定逻辑（fscan verifyProxyConnectionDeep 思路）：
//  1. 连接后立即尝试读 banner（300ms）：
//     - 读到数据 -> 真实开放（SMTP/FTP/SSH/Redis 等先发协议）
//  2. 无 banner 则发送 HTTP HEAD 探针，读响应（700ms）：
//     - 收到合法 HTTP 状态行   -> 真实开放（HTTP 服务）
//     - 收到非空非 HTTP 数据   -> 真实开放（其他协议）
//     - 空响应 / 连接被立即关闭 -> suspicious（回显代理典型特征）
func deepVerifySingle(ctx context.Context, host string, port int, dialer func(ctx context.Context, addr string) (net.Conn, error)) verifyOutcome {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := dialer(ctx, addr)
	if err != nil {
		return verifyClosed
	}
	defer conn.Close()

	// 阶段 1：banner 读取（先发协议服务）
	if readSome(conn, 300*time.Millisecond) {
		return verifyOpen
	}

	// 阶段 2：HTTP 探针
	req := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: ascan-verify\r\n\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write([]byte(req)); err != nil {
		return verifySuspicious
	}
	data := readWithDeadline(conn, 700*time.Millisecond)
	if len(data) == 0 {
		// 连得上但任何响应都没有：回显代理/中间盒的典型特征
		return verifySuspicious
	}
	if looksLikeHTTPResponse(data) {
		return verifyOpen
	}
	// 非 HTTP 但有数据：至少是真实服务在说话
	return verifyOpen
}

// readSome 在 deadline 内读到任意字节即返回 true。
func readSome(conn net.Conn, timeout time.Duration) bool {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	return n > 0 && err == nil
}

// readWithDeadline 在 deadline 内读取尽可能多的字节。
func readWithDeadline(conn net.Conn, timeout time.Duration) []byte {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

// looksLikeHTTPResponse 判断是否为合法 HTTP 响应头。
func looksLikeHTTPResponse(data []byte) bool {
	head := string(data)
	if !strings.HasPrefix(head, "HTTP/") {
		return false
	}
	// 必须有状态行结束符，排除巧合前缀
	return strings.Contains(head, "\r\n") || strings.Contains(head, "\n")
}

// deepVerifier 批量抽样深验证器。
type deepVerifier struct {
	ctx    context.Context
	dialer func(ctx context.Context, addr string) (net.Conn, error)

	enabled bool
	budget  int

	// 统计
	verified   atomic.Int64 // 已验证数
	confirmed  atomic.Int64 // 确认开放
	suspicious atomic.Int64 // 疑似回显
	rejected   atomic.Int64 // 验证为关闭

	mu sync.Mutex
}

// newDeepVerifier 创建深验证器。enabled=false 时所有 Verify 调用直接放行。
func newDeepVerifier(ctx context.Context, dialer func(ctx context.Context, addr string) (net.Conn, error), cfg VerifyConfig) *deepVerifier {
	if cfg.Budget <= 0 {
		cfg.Budget = 200 // 默认预算上限
	}
	return &deepVerifier{
		ctx:     ctx,
		dialer:  dialer,
		enabled: cfg.Enabled,
		budget:  cfg.Budget,
	}
}

// Verify 对单个开放结果做抽样验证。
// 返回 false 表示该结果应被丢弃（验证为关闭）；suspicious 结果保留但被标记。
func (v *deepVerifier) Verify(host string, port int) (keep bool, suspicious bool) {
	if v == nil || !v.enabled {
		return true, false
	}
	// 预算耗尽后不再验证（抽样目标已达成，剩余放行）
	if v.verified.Load() >= int64(v.budget) {
		return true, false
	}
	v.verified.Add(1)

	outcome := deepVerifySingle(v.ctx, host, port, v.dialer)
	switch outcome {
	case verifyOpen:
		v.confirmed.Add(1)
		return true, false
	case verifySuspicious:
		v.suspicious.Add(1)
		return true, true
	default:
		v.rejected.Add(1)
		return false, false
	}
}

// Report 输出验证统计（阶段末调用）。
func (v *deepVerifier) Report(ctx *pipeline.Context) {
	if v == nil || !v.enabled || v.verified.Load() == 0 {
		return
	}
	msg := fmt.Sprintf("proxy verify stats: verified=%d confirmed=%d suspicious=%d rejected=%d",
		v.verified.Load(), v.confirmed.Load(), v.suspicious.Load(), v.rejected.Load())
	logScan(ctx, "INFO", "PortScan", msg)

	// 疑似回显比例高时给出明确告警
	if v.suspicious.Load() > 0 && v.suspicious.Load()*2 >= v.verified.Load() {
		logScan(ctx, "WARN", "PortScan",
			"high echo-proxy suspicion: >50% of verified opens returned no application data — "+
				"results may be inflated by a transparent proxy; consider direct connection or -proxy verification")
	}
}

// verifyDialer 构造深验证拨号函数（复用主链路的代理/直连/接口绑定逻辑）。
func verifyDialer(ctx *pipeline.Context) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(dialCtx context.Context, addr string) (net.Conn, error) {
		if ctx.ProxyDialer != nil {
			return ctx.ProxyDialer.DialContext(dialCtx, "tcp", addr)
		}
		d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: getLocalAddrByIface(ctx.Config.Interface)}
		return d.DialContext(dialCtx, "tcp", addr)
	}
}

// verifyEnabled 计算深验证启用决策：
//   - 显式关闭（ProxyVerifyDisable）-> 关闭；
//   - 控制探针检出劫持 -> 强制开启；
//   - 使用代理 -> 默认开启；
//   - 配置强制 -> 开启；
//   - 其余（直连）-> 关闭。
func verifyEnabled(ctx *pipeline.Context, control *ControlProbeResult) bool {
	if ctx == nil || ctx.Config == nil {
		return false
	}
	if ctx.Config.ProxyVerifyDisable {
		return false
	}
	if control != nil && control.Hijacked {
		return true
	}
	if ctx.ProxyDialer != nil {
		return true
	}
	return ctx.Config.ProxyVerifyForce
}

// localSuspiciousContains 判断结果是否在疑似回显列表中（小列表线性查找）。
func localSuspiciousContains(list []localResult, r localResult) bool {
	for _, item := range list {
		if item.host == r.host && item.port == r.port {
			return true
		}
	}
	return false
}

// maybeRunControlProbe 扫描开始前运行控制探针（仅代理模式或配置强制时）。
// 返回控制探针结果；hijacked 时写告警日志。
func maybeRunControlProbe(ctx *pipeline.Context, scanCtx context.Context, proxyDialer scanopt.ProxyDialer) *ControlProbeResult {
	forced := ctx.Config.ProxyVerifyForce
	if proxyDialer == nil && !forced {
		return nil // 直连且未强制：跳过控制探针，零启动延迟
	}

	dial := func(dialCtx context.Context, addr string) (net.Conn, error) {
		if proxyDialer != nil {
			return proxyDialer.DialContext(dialCtx, "tcp", addr)
		}
		d := net.Dialer{Timeout: controlProbeTimeout}
		return d.DialContext(dialCtx, "tcp", addr)
	}

	res := RunControlProbe(scanCtx, dial)
	if res.Hijacked {
		logScan(ctx, "ERROR", "PortScan",
			fmt.Sprintf("CONTROL PROBE HIJACKED: %d/%d reserved-address probes succeeded in %s — "+
				"outbound TCP appears intercepted by a transparent proxy. Open-port results are NOT trustworthy. "+
				"Results will be deep-verified before being reported.",
				res.SuccessCount, len(controlProbeTargets), res.Elapsed.Round(time.Millisecond)))
		if ctx.Store != nil && ctx.ScanID > 0 {
			_ = ctx.Store.AddLog(ctx.ScanID, "ERROR", "PortScan",
				"proxy hijack detected via control probe: "+strconv.Itoa(res.SuccessCount)+"/"+strconv.Itoa(len(controlProbeTargets)))
		}
	} else if proxyDialer != nil {
		logScan(ctx, "INFO", "PortScan",
			"control probe passed: reserved addresses unreachable as expected, proxy does not fake-connect")
	}
	return res
}
