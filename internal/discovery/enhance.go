package discovery

/*
enhance.go - P14-L4 大规模探活增强

解决的问题（参考 fscan/core/icmp.go 的成熟思路，按 AScan 架构重写）：
- ICMP 监听模式原为固定 sleep 3s/6s：大网段下慢响应主机被漏判，小网段白等
- 无 ICMP 发包限速：大网段瞬间打满 ICMP echo，易触发交换机/网关丢包甚至限速
- 防火墙过滤 ICMP 的内网环境（极常见）存活数为 0，整段漏扫
- 探活结果只有总数，无法回答"哪个网段资产密度高"

设计原则：
- 自适应等待是"提前结束"而不是"缩短兜底"：最小等待保底 + 连续稳定阈值 + 最大等待兜底
- ICMP 限速默认对网关/交换机友好（1000 pps），可被配置覆盖
- TCP 补充探测只在 ICMP 响应率低于阈值时触发，避免额外请求开销
- 全部组件可独立测试，不依赖真实网络
*/

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/concurrency"
	"ascan/internal/pipeline"
)

// ICMP 自适应等待参数（与 fscan 对齐，均可按需调整）。
const (
	// icmpAdaptiveCheckInterval 自适应等待的检查间隔，避免 CPU 空转。
	icmpAdaptiveCheckInterval = 100 * time.Millisecond

	// icmpMinWaitTime 最小等待时间：保证基础响应收集，不提前放弃慢响应主机。
	icmpMinWaitTime = 1 * time.Second

	// icmpStableThreshold 稳定阈值：超过该时间无新响应即认为响应已稳定，提前结束。
	icmpStableThreshold = 500 * time.Millisecond
)

// icmpMaxWait 根据目标规模返回最大等待兜底时间。
// 与旧行为一致：小网段 3s，大网段 6s；自适应只影响提前结束，不影响兜底上限。
func icmpMaxWait(hostCount int) time.Duration {
	if hostCount <= 256 {
		return 3 * time.Second
	}
	return 6 * time.Second
}

// waitICMPAdaptive 自适应等待 ICMP 响应。
//
// 算法：监控存活数增量，连续 icmpStableThreshold 无新响应且已过最小等待时提前结束。
// 保守原则：
//   - 必须等待最小时间（1s），确保基础响应收集；
//   - 只有"连续 500ms 无新响应"才提前结束；
//   - 保留最大等待时间兜底（3s/6s），确保不漏掉慢响应主机。
//
// aliveCount 由调用方原子维护（监听协程每收到一个响应 +1）。
func waitICMPAdaptive(totalHosts int, aliveCount *atomic.Int64) time.Duration {
	maxWait := icmpMaxWait(totalHosts)
	start := time.Now()
	var lastAlive int64
	lastChange := start

	for {
		time.Sleep(icmpAdaptiveCheckInterval)

		elapsed := time.Since(start)
		alive := aliveCount.Load()

		// 条件 1：所有主机都已响应，立即结束
		if alive >= int64(totalHosts) {
			return elapsed
		}
		// 条件 2：超过最大等待时间，兜底结束
		if elapsed >= maxWait {
			return elapsed
		}
		// 条件 3：自适应提前结束（已过最小等待 + 连续稳定无新响应）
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

// tcpProbePorts TCP 补充探测使用的常用端口：内网大多数主机至少开放其一。
// 测试可临时替换（非并发修改），运行时保持默认表。
var tcpProbePorts = []int{80, 443, 22, 445}

// tcpProbeTimeout 单次 TCP 补充探测超时（只做存活判断，取短）。
const tcpProbeTimeout = 1 * time.Second

// DefaultTCPProbeThreshold ICMP 响应率低于该阈值时自动启用 TCP 补充探测（10%）。
const DefaultTCPProbeThreshold = 0.10

// tcpSupplementaryProbe TCP 补充探测：ICMP 响应率过低时对未响应主机做 TCP 并行探测。
//
// 场景：内网主机防火墙普遍过滤 ICMP echo，仅凭 ICMP 探活会把整段判死。
// 返回补充探测后新增的存活主机列表（不含原 ICMP 存活）。
func tcpSupplementaryProbe(ctx context.Context, allHosts []string, icmpAlive []string, threshold float64, logger interface{ Basef(string, ...interface{}) }) []string {
	if len(allHosts) == 0 {
		return nil
	}
	if threshold <= 0 {
		threshold = DefaultTCPProbeThreshold
	}

	responseRate := float64(len(icmpAlive)) / float64(len(allHosts))
	if responseRate >= threshold {
		return nil
	}

	aliveSet := make(map[string]struct{}, len(icmpAlive))
	for _, h := range icmpAlive {
		aliveSet[h] = struct{}{}
	}
	unresponded := make([]string, 0, len(allHosts)-len(icmpAlive))
	for _, h := range allHosts {
		if _, ok := aliveSet[h]; !ok {
			unresponded = append(unresponded, h)
		}
	}
	if len(unresponded) == 0 {
		return nil
	}

	if logger != nil {
		logger.Basef("ICMP 响应率过低 (%.1f%%), 对 %d 台未响应主机启用 TCP 补充探测 (ports=%v)",
			responseRate*100, len(unresponded), tcpProbePorts)
	}

	// 并发控制：与 fscan 对齐，上限 200
	workers := len(unresponded)
	if workers > 200 {
		workers = 200
	}
	if workers < 1 {
		workers = 1
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, workers)
	var found []string

	for _, host := range unresponded {
		wg.Add(1)
		sem <- struct{}{}
		go func(h string) {
			defer func() { <-sem; wg.Done() }()
			select {
			case <-ctx.Done():
				return
			default:
			}
			if tcpProbeAlive(ctx, h) {
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()

	sort.Strings(found)
	return found
}

// tcpProbeAlive 对单主机并行探测常用 TCP 端口，任一响应即判定存活。
func tcpProbeAlive(ctx context.Context, host string) bool {
	type dialResult struct {
		port int
		ok   bool
	}
	results := make(chan dialResult, len(tcpProbePorts))
	for _, port := range tcpProbePorts {
		go func(p int) {
			ok := tcpAliveCtx(ctx, host, p, tcpProbeTimeout)
			results <- dialResult{port: p, ok: ok}
		}(port)
	}
	for range tcpProbePorts {
		select {
		case <-ctx.Done():
			return false
		case r := <-results:
			if r.ok {
				return true
			}
		}
	}
	return false
}

// tcpAliveCtx 带上下文取消的 TCP 存活探测。
func tcpAliveCtx(ctx context.Context, host string, port int, timeout time.Duration) bool {
	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// SubnetStat 单个网段的存活统计。
type SubnetStat struct {
	Prefix string // /24 前缀，如 "10.1.1"
	Alive  int    // 存活主机数
}

// subnetPrefix24 提取 IPv4 的 /24 前缀（如 "10.1.1"）。
// 非点分 IPv4 返回空串（域名/IPv6 不参与网段统计）。
func subnetPrefix24(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return ""
	}
	for _, p := range parts {
		if p == "" {
			return ""
		}
		if n, err := strconv.Atoi(p); err != nil || n < 0 || n > 255 {
			return ""
		}
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

// subnetPrefix16 提取 IPv4 的 /16 前缀（如 "10.1"）。
func subnetPrefix16(ip string) string {
	pfx := subnetPrefix24(ip)
	if pfx == "" {
		return ""
	}
	idx := strings.LastIndex(pfx, ".")
	if idx <= 0 {
		return ""
	}
	return pfx[:idx]
}

// topSubnets 统计存活主机最多的前 N 个 /24 或 /16 网段（降序）。
func topSubnets(aliveHosts []string, topN int, classB bool) []SubnetStat {
	if len(aliveHosts) == 0 || topN <= 0 {
		return nil
	}
	counts := make(map[string]int, len(aliveHosts)/4+1)
	for _, ip := range aliveHosts {
		var pfx string
		if classB {
			pfx = subnetPrefix16(ip)
		} else {
			pfx = subnetPrefix24(ip)
		}
		if pfx == "" {
			continue
		}
		counts[pfx]++
	}
	stats := make([]SubnetStat, 0, len(counts))
	for pfx, n := range counts {
		stats = append(stats, SubnetStat{Prefix: pfx, Alive: n})
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Alive == stats[j].Alive {
			return stats[i].Prefix < stats[j].Prefix
		}
		return stats[i].Alive > stats[j].Alive
	})
	if len(stats) > topN {
		stats = stats[:topN]
	}
	return stats
}

// formatSubnetStats 将网段统计格式化为日志行（如 "10.1.1.x: 200 台"）。
func formatSubnetStats(stats []SubnetStat) string {
	if len(stats) == 0 {
		return ""
	}
	parts := make([]string, 0, len(stats))
	for _, s := range stats {
		parts = append(parts, fmt.Sprintf("%s.x:%d", s.Prefix, s.Alive))
	}
	return strings.Join(parts, ", ")
}

// logAliveSubnetStats 大网段探活输出 /24、/16 网段存活 Top 统计。
// 展示数量随规模调整（与 fscan getOptimalTopCount 思路一致）。
func logAliveSubnetStats(ctx *pipeline.Context, aliveHosts, allHosts []string) {
	if ctx == nil || len(aliveHosts) == 0 || len(allHosts) <= 256 {
		return
	}
	topN := 5
	switch {
	case len(allHosts) > 50000:
		topN = 20
	case len(allHosts) > 10000:
		topN = 15
	case len(allHosts) > 1000:
		topN = 10
	}

	if len(allHosts) > 1000 {
		if stats := topSubnets(aliveHosts, topN, true); len(stats) > 0 {
			ctx.Logger.Basef("/16 网段存活 Top%d: %s", len(stats), formatSubnetStats(stats))
			logSubnetStatsToStore(ctx, "/16", stats)
		}
	}
	if stats := topSubnets(aliveHosts, topN, false); len(stats) > 0 {
		ctx.Logger.Basef("/24 网段存活 Top%d: %s", len(stats), formatSubnetStats(stats))
		logSubnetStatsToStore(ctx, "/24", stats)
	}
}

// logSubnetStatsToStore 网段存活统计写入 scan_logs（可查询，报告排错用）。
func logSubnetStatsToStore(ctx *pipeline.Context, class string, stats []SubnetStat) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 || len(stats) == 0 {
		return
	}
	_ = ctx.Store.AddLog(ctx.ScanID, "INFO", "Discovery",
		class+" subnet alive stats: "+formatSubnetStats(stats))
}

// newICMPRateLimiter 创建 ICMP 发包限速器（令牌桶，对网关/交换机友好）。
// rate <= 0 时不限速。
func newICMPRateLimiter(rate int) *concurrency.RateLimiter {
	if rate <= 0 {
		return nil
	}
	return concurrency.NewRateLimiter(rate)
}

// DefaultICMPRate 默认 ICMP 发包速率（packets/sec）。
// 大网段下不限速会在瞬间产生数万 echo，容易触发网络设备丢包；
// 默认值取对交换机/网关友好的量级，配置可覆盖。
const DefaultICMPRate = 1000
