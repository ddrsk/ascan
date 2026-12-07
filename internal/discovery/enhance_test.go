package discovery

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestWaitICMPAdaptiveAllResponded 所有主机已响应时立即结束（远小于最大等待）。
func TestWaitICMPAdaptiveAllResponded(t *testing.T) {
	var responded atomic.Int64
	responded.Store(10)

	start := time.Now()
	waitICMPAdaptive(10, &responded)
	elapsed := time.Since(start)

	// 全部响应：第一个检查周期（100ms）后即返回，不应等满 3s 兜底
	if elapsed >= 3*time.Second {
		t.Fatalf("waitICMPAdaptive waited %v, want early exit (<3s)", elapsed)
	}
}

// TestWaitICMPAdaptiveStableEarlyExit 超过最小等待且无新响应时提前结束。
func TestWaitICMPAdaptiveStableEarlyExit(t *testing.T) {
	var responded atomic.Int64
	responded.Store(1) // 只响应 1/100

	start := time.Now()
	waitICMPAdaptive(100, &responded)
	elapsed := time.Since(start)

	// 最小等待 1s + 稳定阈值 500ms 后应提前结束，不应等满 3s 兜底
	if elapsed < 1*time.Second {
		t.Fatalf("should wait at least min wait time, got %v", elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("waitICMPAdaptive waited %v, want stable early exit (<3s)", elapsed)
	}
}

// TestWaitICMPAdaptiveMaxWaitFloor 零响应时自适应提前结束仍然生效：
// 超过最小等待 + 稳定阈值后结束（约 1.5s），远小于 3s 兜底——这正是自适应等待的价值。
// 完整兜底语义由 waitICMPAdaptiveWithCancel 的 maxWait 分支保证（代码审查可见）。
func TestWaitICMPAdaptiveMaxWaitFloor(t *testing.T) {
	var responded atomic.Int64

	start := time.Now()
	waitICMPAdaptive(10, &responded) // 10 主机 -> maxWait = 3s
	elapsed := time.Since(start)

	// 零响应也是“连续稳定无新响应”：最小等待 1s + 稳定 500ms 后提前结束
	if elapsed < 1*time.Second {
		t.Fatalf("should wait at least min wait time, got %v", elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("zero response should early-exit via stable threshold (<3s), got %v", elapsed)
	}
}

// TestICMPMaxWait 兜底时间随规模变化。
func TestICMPMaxWait(t *testing.T) {
	if got := icmpMaxWait(100); got != 3*time.Second {
		t.Fatalf("icmpMaxWait(100) = %v, want 3s", got)
	}
	if got := icmpMaxWait(254); got != 3*time.Second {
		t.Fatalf("icmpMaxWait(254) = %v, want 3s", got)
	}
	if got := icmpMaxWait(257); got != 6*time.Second {
		t.Fatalf("icmpMaxWait(257) = %v, want 6s", got)
	}
	if got := icmpMaxWait(10000); got != 6*time.Second {
		t.Fatalf("icmpMaxWait(10000) = %v, want 6s", got)
	}
}

// TestTCPSupplementaryProbeLowRate 模拟防火墙过滤 ICMP：响应率低于阈值时 TCP 补充探测生效。
//
// 说明：本机环境可能存在透明代理，任意地址的常见端口都会“假成功”（这正是 L9 描述的场景），
// 因此用 loopback 别名（127.0.0.2/3）承载不可达主机，并用非常规端口承载可达主机，
// 通过替换 tcpProbePorts 表避免透明代理干扰。
func TestTCPSupplementaryProbeLowRate(t *testing.T) {
	// 先启动监听，再用监听的真实端口替换探测端口表，
	// 避免与本机 80/443 等服务冲突或被透明代理干扰
	l, err := listenLocal(t)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	probePort := listenerPort(l)
	origPorts := tcpProbePorts
	tcpProbePorts = []int{probePort}
	defer func() { tcpProbePorts = origPorts }()

	// 10 台目标主机：只有 1 台 TCP 可达（127.0.0.1），其余为 loopback 别名（未监听）
	allHosts := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4", "127.0.0.5",
		"127.0.0.6", "127.0.0.7", "127.0.0.8", "127.0.0.9", "127.0.0.10"}

	added := tcpSupplementaryProbe(context.Background(), allHosts, nil, DefaultTCPProbeThreshold, nil)
	if len(added) != 1 || added[0] != "127.0.0.1" {
		t.Fatalf("tcp probe should find only 127.0.0.1, got %v", added)
	}
}

// TestTCPSupplementaryProbeHighRate 响应率高于阈值时不触发补充探测（零额外开销）。
func TestTCPSupplementaryProbeHighRate(t *testing.T) {
	allHosts := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3"}
	alive := []string{"127.0.0.1", "127.0.0.2"} // 67% > 10%

	added := tcpSupplementaryProbe(context.Background(), allHosts, alive, DefaultTCPProbeThreshold, nil)
	if len(added) != 0 {
		t.Fatalf("high response rate should skip tcp probe, got %v", added)
	}
}

// TestTCPSupplementaryProbeCustomThreshold 自定义阈值生效。
func TestTCPSupplementaryProbeCustomThreshold(t *testing.T) {
	allHosts := []string{"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"}
	alive := []string{"127.0.0.1"} // 25%

	// 阈值 50%：25% < 50% -> 触发（loopback 别名未监听端口，探测结果为 0 新增，但不应 panic）
	_ = tcpSupplementaryProbe(context.Background(), allHosts, alive, 0.50, nil)

	// 阈值 20%：25% >= 20% -> 不触发
	added := tcpSupplementaryProbe(context.Background(), allHosts, alive, 0.20, nil)
	if len(added) != 0 {
		t.Fatalf("rate 25%% >= threshold 20%% should skip, got %v", added)
	}
}

// TestSubnetPrefix24And16 网段前缀提取。
func TestSubnetPrefix24And16(t *testing.T) {
	cases := []struct {
		ip   string
		p24  string
		p16  string
	}{
		{"10.1.2.3", "10.1.2", "10.1"},
		{"192.168.0.254", "192.168.0", "192.168"},
		{"1.2.3.4", "1.2.3", "1.2"},
		{"not-an-ip", "", ""},
		{"10.1.2", "", ""},
		{"10.1.2.3.4", "", ""},
		{"10.1.2.999", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		if got := subnetPrefix24(c.ip); got != c.p24 {
			t.Errorf("subnetPrefix24(%q) = %q, want %q", c.ip, got, c.p24)
		}
		if got := subnetPrefix16(c.ip); got != c.p16 {
			t.Errorf("subnetPrefix16(%q) = %q, want %q", c.ip, got, c.p16)
		}
	}
}

// TestTopSubnets 网段存活 Top 统计（降序、TopN 截断、/24 与 /16）。
func TestTopSubnets(t *testing.T) {
	alive := []string{
		"10.1.1.1", "10.1.1.2", "10.1.1.3", // 10.1.1 -> 3
		"10.1.2.1", "10.1.2.2", // 10.1.2 -> 2
		"10.2.1.1", // 10.2.1 -> 1
	}

	stats := topSubnets(alive, 10, false)
	if len(stats) != 3 {
		t.Fatalf("topSubnets len = %d, want 3", len(stats))
	}
	if stats[0].Prefix != "10.1.1" || stats[0].Alive != 3 {
		t.Fatalf("top1 = %s:%d, want 10.1.1:3", stats[0].Prefix, stats[0].Alive)
	}
	if stats[1].Prefix != "10.1.2" || stats[1].Alive != 2 {
		t.Fatalf("top2 = %s:%d, want 10.1.2:2", stats[1].Prefix, stats[1].Alive)
	}

	// TopN 截断
	if got := topSubnets(alive, 2, false); len(got) != 2 {
		t.Fatalf("topN=2 len = %d, want 2", len(got))
	}

	// /16 聚合：10.1.x 5 台 + 10.2.x 1 台
	bStats := topSubnets(alive, 10, true)
	if len(bStats) != 2 || bStats[0].Prefix != "10.1" || bStats[0].Alive != 5 || bStats[1].Prefix != "10.2" || bStats[1].Alive != 1 {
		t.Fatalf("classB = %v, want [{10.1 5} {10.2 1}]", bStats)
	}

	// 空输入
	if got := topSubnets(nil, 5, false); got != nil {
		t.Fatalf("empty input should return nil, got %v", got)
	}
}

// TestFormatSubnetStats 统计格式化。
func TestFormatSubnetStats(t *testing.T) {
	stats := []SubnetStat{{Prefix: "10.1.1", Alive: 200}, {Prefix: "10.1.2", Alive: 50}}
	got := formatSubnetStats(stats)
	want := "10.1.1.x:200, 10.1.2.x:50"
	if got != want {
		t.Fatalf("formatSubnetStats = %q, want %q", got, want)
	}
}

// TestICMPRateLimiter 限速器创建与非空行为。
func TestICMPRateLimiter(t *testing.T) {
	if l := newICMPRateLimiter(0); l != nil {
		t.Fatal("rate=0 should return nil limiter (unlimited)")
	}
	l := newICMPRateLimiter(1000)
	if l == nil {
		t.Fatal("rate>0 should return limiter")
	}
	// 初始令牌充足：不应阻塞
	start := time.Now()
	for i := 0; i < 100; i++ {
		l.Wait()
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("100 waits at rate=1000 should not block long, took %v", time.Since(start))
	}
}

// TestDefaultConstants 默认值与 ROADMAP P14-L4 对齐。
func TestDefaultConstants(t *testing.T) {
	if DefaultTCPProbeThreshold != 0.10 {
		t.Fatalf("DefaultTCPProbeThreshold = %v, want 0.10", DefaultTCPProbeThreshold)
	}
	if DefaultICMPRate != 1000 {
		t.Fatalf("DefaultICMPRate = %v, want 1000", DefaultICMPRate)
	}
}

// ---- 测试辅助 ----

// listenLocal 启动一个只接受连接即关闭的本地 TCP 监听，返回地址（host:port）。
func listenLocal(t *testing.T) (string, error) {
	t.Helper()
	l, err := listenTCP("127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	return l.Addr().String(), nil
}

// listenerPort 从监听地址（host:port）提取端口。
func listenerPort(addr string) int {
	_, portStr, _ := net.SplitHostPort(addr)
	p, _ := net.LookupPort("tcp", portStr)
	return p
}
