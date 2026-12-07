package discovery

import (
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/store"
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type Stage struct{}

func NewStage() *Stage { return &Stage{} }

func (s *Stage) Name() string { return "Discovery" }

func (s *Stage) Run(ctx *pipeline.Context) error {
	// P14-L7: 恢复模式——存活主机列表已从 checkpoint 注入，跳过重复探活。
	if ctx.SkipDiscovery && len(ctx.AliveHosts) > 0 {
		ctx.Logger.Basef("恢复模式: 跳过存活检测 (checkpoint 注入 %d 台存活主机)", len(ctx.AliveHosts))
		if ctx.Store != nil && ctx.ScanID > 0 {
			_ = ctx.Store.AddLog(ctx.ScanID, "INFO", "Discovery",
				fmt.Sprintf("resume mode: discovery skipped, %d alive hosts injected from checkpoint", len(ctx.AliveHosts)))
		}
		return nil
	}

	if ctx.Config.DisablePing {
		ctx.Logger.Base("存活检测已禁用, 所有目标视为存活")
		ctx.AliveHosts = ctx.Config.Targets
		return nil
	}

	hosts := ctx.Config.Targets
	if len(hosts) == 0 {
		return nil
	}

	if len(hosts) == 1 {
		ctx.AliveHosts = hosts
		return nil
	}

	var alive []string
	usedICMP := false
	var tcpProbed []string
	if ctx.Config.FastAlive {
		saveDiscoveryProgress(ctx, "running", int64(len(hosts)), 0, "fast alive probing")
		alive = runFastAlive(ctx)
		if len(alive) == 0 {
			msg := "fast alive found no hosts, fallback to icmp/ping probing"
			ctx.Logger.Base(msg)
			if ctx.Store != nil && ctx.ScanID > 0 {
				_ = ctx.Store.AddLog(ctx.ScanID, "WARN", "Discovery", msg)
			}
			saveDiscoveryProgress(ctx, "running", int64(len(hosts)), 0, "fallback icmp/ping probing")
			if ctx.Config.UsePing {
				alive = runPing(hosts, ctx.Logger)
			} else {
				alive = probeICMP(ctx, hosts)
			}
			usedICMP = true
		}
	} else if ctx.Config.UsePing {
		saveDiscoveryProgress(ctx, "running", int64(len(hosts)), 0, "system ping probing")
		alive = runPing(hosts, ctx.Logger)
		usedICMP = true // Ping 同样可能被过滤，响应率低时也触发 TCP 补充探测
	} else {
		saveDiscoveryProgress(ctx, "running", int64(len(hosts)), 0, "icmp probing")
		alive = probeICMP(ctx, hosts)
		usedICMP = true
	}

	// P14-L4: ICMP/Ping 响应率过低时自动 TCP 补充探测。
	// 防火墙过滤 ICMP 的内网环境（极常见）下存活数不再为 0，避免整段漏扫。
	if usedICMP && ctx.Config.TCPProbe {
		threshold := ctx.Config.TCPProbeThreshold
		if threshold <= 0 {
			threshold = DefaultTCPProbeThreshold
		}
		added := tcpSupplementaryProbe(ctx.BaseContext(), hosts, alive, threshold, ctx.Logger)
		if len(added) > 0 {
			tcpProbed = added
			alive = append(alive, added...)
			if ctx.Store != nil && ctx.ScanID > 0 {
				_ = ctx.Store.AddLog(ctx.ScanID, "INFO", "Discovery",
					fmt.Sprintf("tcp supplementary probe found %d alive hosts (icmp rate low)", len(added)))
			}
		}
	}

	// 保存结果
	tcpSet := make(map[string]struct{}, len(tcpProbed))
	for _, ip := range tcpProbed {
		tcpSet[ip] = struct{}{}
	}
	for _, ip := range alive {
		r := &result.Result{
			Time:   time.Now(),
			Type:   result.HOST,
			Host:   ip,
			Status: "alive",
		}
		if _, tcp := tcpSet[ip]; tcp {
			r.Details = map[string]any{"protocol": "tcp"}
		}
		ctx.Collector.Add(r)
	}

	ctx.AliveHosts = alive
	ctx.Logger.Basef("存活主机: %d/%d", len(alive), len(hosts))
	// P14-L4: 大网段输出 /24、/16 网段存活 Top 统计
	logAliveSubnetStats(ctx, alive, hosts)
	saveDiscoveryProgress(ctx, "completed", int64(len(hosts)), int64(len(hosts)), fmt.Sprintf("alive hosts: %d/%d", len(alive), len(hosts)))
	return nil
}

func runFastAlive(ctx *pipeline.Context) []string {
	hosts := ctx.Config.Targets
	ports := ctx.Config.FastAlivePorts
	if len(ports) == 0 {
		ports = []int{80, 443, 22, 445, 3389, 8080, 8443}
	}
	workers := ctx.Config.Threads
	if workers <= 0 {
		workers = 600
	}
	if workers > 3000 {
		workers = 3000
	}
	timeout := ctx.Config.Timeout
	if timeout <= 0 || timeout > 800*time.Millisecond {
		timeout = 800 * time.Millisecond
	}
	ctx.Logger.Basef("快速探活: hosts=%d ports=%s timeout=%s workers=%d", len(hosts), portsPreview(ports), timeout, workers)

	type task struct {
		host string
		port int
	}
	tasks := make(chan task, workers*2)
	doneHosts := make(map[string]struct{})
	var doneMu sync.RWMutex
	aliveSet := make(map[string]struct{})
	var aliveMu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				doneMu.RLock()
				_, done := doneHosts[t.host]
				doneMu.RUnlock()
				if done {
					continue
				}
				if tcpAlive(t.host, t.port, timeout) {
					doneMu.Lock()
					doneHosts[t.host] = struct{}{}
					doneMu.Unlock()
					aliveMu.Lock()
					aliveSet[t.host] = struct{}{}
					aliveMu.Unlock()
				}
			}
		}()
	}

	for _, host := range hosts {
		if err := ctx.ControlError(); err != nil {
			break
		}
		for _, port := range ports {
			doneMu.RLock()
			_, done := doneHosts[host]
			doneMu.RUnlock()
			if done {
				break
			}
			tasks <- task{host: host, port: port}
		}
	}
	close(tasks)
	wg.Wait()

	alive := make([]string, 0, len(aliveSet))
	for _, host := range hosts {
		if _, ok := aliveSet[host]; ok {
			alive = append(alive, host)
		}
	}
	return alive
}

func tcpAlive(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprint(port)), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func portsPreview(ports []int) string {
	if len(ports) <= 12 {
		return fmt.Sprint(ports)
	}
	return fmt.Sprintf("%v...(+%d)", ports[:12], len(ports)-12)
}

func saveDiscoveryProgress(ctx *pipeline.Context, status string, total, completed int64, message string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	_ = ctx.Store.UpsertProgress(&store.ProgressRecord{
		ScanID:    ctx.ScanID,
		Stage:     "Discovery",
		Status:    status,
		Total:     total,
		Completed: completed,
		Message:   message,
		UpdatedAt: time.Now(),
	})
}

// probeICMP ICMP 探活入口：监听模式 > 无监听模式 > 系统 Ping 降级。
// P14-L4: 传入 ctx 以支持发包限速、自适应等待与取消贯穿。
func probeICMP(ctx *pipeline.Context, hosts []string) []string {
	logger := ctx.Logger
	conn, err := icmp.ListenPacket("ip4:icmp", "0.0.0.0")
	if err == nil {
		return runICMPListen(ctx, hosts, conn)
	}

	logger.Base("ICMP 监听失败, 尝试无监听模式")
	conn2, err := net.DialTimeout("ip4:icmp", "127.0.0.1", 3*time.Second)
	if err == nil {
		conn2.Close()
		return runICMPDial(ctx, hosts)
	}

	logger.Base("ICMP 不可用, 降级为 Ping")
	return runPing(hosts, logger)
}

// runICMPListen ICMP 监听模式探活（P14-L4 改造）。
// 相比旧实现的三点增强：
//  1. 发包限速：令牌桶控制 echo 发送速率（默认 1000 pps），避免大网段瞬间打满网络设备；
//  2. 自适应等待：最小等待 + 连续稳定阈值提前结束 + 最大等待兜底，替代固定 sleep 3s/6s；
//  3. 取消贯穿：扫描暂停/停止时立即中止等待，不再空耗。
func runICMPListen(ctx *pipeline.Context, hosts []string, conn *icmp.PacketConn) []string {
	var mu sync.Mutex
	seen := make(map[string]struct{})
	done := make(chan struct{})
	var responded atomic.Int64 // 已响应主机数（自适应等待的监控信号）

	go func() {
		buf := make([]byte, 100)
		for {
			select {
			case <-done:
				return
			default:
				conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				_, src, err := conn.ReadFrom(buf)
				if err != nil || src == nil {
					continue
				}
				mu.Lock()
				if _, dup := seen[src.String()]; !dup {
					seen[src.String()] = struct{}{}
					responded.Add(1)
				}
				mu.Unlock()
			}
		}
	}()

	// 发包：令牌桶限速（P14-L4），取消时立即中止
	rateLimiter := newICMPRateLimiter(ctx.Config.ICMPRate)
	for _, host := range hosts {
		if err := ctx.ControlError(); err != nil {
			ctx.Logger.Base("探活因暂停/停止而中止")
			close(done)
			conn.Close()
			return nil
		}
		if rateLimiter != nil {
			rateLimiter.Wait()
		}
		dst, err := net.ResolveIPAddr("ip", host)
		if err != nil {
			continue
		}
		conn.WriteTo(makeICMP(host), dst)
	}

	// P14-L4: 自适应等待替代固定 sleep（最小等待 + 稳定提前结束 + 最大兜底）
	waited := waitICMPAdaptiveWithCancel(ctx, len(hosts), &responded)
	close(done)
	conn.Close()
	ctx.Logger.Basef("ICMP 探活等待 %s (自适应结束)", waited.Round(time.Millisecond))

	hostSet := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		hostSet[h] = struct{}{}
	}

	mu.Lock()
	defer mu.Unlock()
	var alive []string
	for ip := range seen {
		if _, ok := hostSet[ip]; ok {
			alive = append(alive, ip)
		}
	}
	return alive
}

// waitICMPAdaptiveWithCancel 带取消的自适应等待：ControlError 或 BaseContext 取消时立即返回。
func waitICMPAdaptiveWithCancel(ctx *pipeline.Context, totalHosts int, responded *atomic.Int64) time.Duration {
	maxWait := icmpMaxWait(totalHosts)
	start := time.Now()
	var lastAlive int64
	lastChange := start

	base := ctx.BaseContext()
	for {
		select {
		case <-base.Done():
			return time.Since(start)
		default:
		}
		if err := ctx.ControlError(); err != nil {
			return time.Since(start)
		}

		time.Sleep(icmpAdaptiveCheckInterval)

		elapsed := time.Since(start)
		alive := responded.Load()

		if alive >= int64(totalHosts) {
			return elapsed
		}
		if elapsed >= maxWait {
			return elapsed
		}
		if elapsed >= icmpMinWaitTime {
			if alive > lastAlive {
				lastChange = time.Now()
				lastAlive = alive
			} else if time.Since(lastChange) >= icmpStableThreshold {
				return elapsed
			}
		} else if alive > lastAlive {
			lastChange = time.Now()
			lastAlive = alive
		}
	}
}

// runICMPDial 无监听 ICMP 并发探测（P14-L4：加发包限速与取消贯穿）。
func runICMPDial(ctx *pipeline.Context, hosts []string) []string {
	var mu sync.Mutex
	var alive []string
	var wg sync.WaitGroup
	sem := make(chan struct{}, 1000)
	rateLimiter := newICMPRateLimiter(ctx.Config.ICMPRate)
	base := ctx.BaseContext()

	for _, host := range hosts {
		if err := ctx.ControlError(); err != nil {
			ctx.Logger.Base("探活因暂停/停止而中止")
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer func() { <-sem; wg.Done() }()
			select {
			case <-base.Done():
				return
			default:
			}
			if rateLimiter != nil {
				rateLimiter.Wait()
			}
			if icmpAlive(h) {
				mu.Lock()
				alive = append(alive, h)
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
	return alive
}

func icmpAlive(host string) bool {
	conn, err := net.DialTimeout("ip4:icmp", host, 6*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(6 * time.Second))
	if _, err := conn.Write(makeICMP(host)); err != nil {
		return false
	}
	buf := make([]byte, 60)
	_, err = conn.Read(buf)
	return err == nil
}

func runPing(hosts []string, logger *log.Logger) []string {
	var mu sync.Mutex
	var alive []string
	var wg sync.WaitGroup
	sem := make(chan struct{}, 50)

	for _, host := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer func() { <-sem; wg.Done() }()
			if execPing(h) {
				mu.Lock()
				alive = append(alive, h)
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
	return alive
}

func execPing(ip string) bool {
	for _, ch := range []string{";", "&", "|", "`", "$", "\\", "'", "%", "\"", "\n"} {
		if strings.Contains(ip, ch) {
			return false
		}
	}

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("cmd", "/c", fmt.Sprintf("ping -n 1 -w 1 %s && echo true || echo false", ip))
	case "darwin":
		cmd = exec.Command("/bin/bash", "-c", fmt.Sprintf("ping -c 1 -W 1 %s && echo true || echo false", ip))
	default:
		cmd = exec.Command("/bin/bash", "-c", fmt.Sprintf("ping -c 1 -w 1 %s && echo true || echo false", ip))
	}

	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return false
	}
	output := out.String()
	return strings.Contains(output, "true") && strings.Count(output, ip) > 2
}

// makeICMP 构造标准 ICMP Echo Request 报文。
// 旧实现手搓字节并把 IP 字符串首字符塞进 identifier 字段，
// 产出非法报文导致大段存活探测失真，改用标准库正确编码。
func makeICMP(host string) []byte {
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{
			ID:   os.Getpid() & 0xffff,
			Seq:  1,
			Data: []byte("ascan-ping"),
		},
	}
	b, err := msg.Marshal(nil)
	if err != nil {
		return nil
	}
	return b
}
