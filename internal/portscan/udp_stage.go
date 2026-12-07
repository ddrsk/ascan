package portscan

/*
udp_stage.go - P14-L10: UDP 独立轻量扫描阶段（方案 B）

设计原则（ROADMAP 4.1 / P14-L10）：
- UDP 与 TCP 结果模型严格分离：UDP 开放结果标记 protocol=udp，
  不进入 ServiceScan TCP 服务探测（service.go 按 protocol 过滤）。
- 默认只扫常用 UDP 端口（ctx.Config.UDPPorts，-udp-ports 可配置）。
- 探活列表已知存活，跳过 ICMP unreachable 判定，只认"有响应=开放"。
- 超时/暂停/停止通过 scanCtx 贯穿到每个探测。
- 全局超时预算独立于 TCP 扫描，避免 UDP 慢响应拖死整体任务。
*/

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/pipeline"
	"ascan/internal/result"
)

// udpStageWorkers UDP 阶段并发数。
// UDP 探测以等待响应为主，阻塞小，但保持保守避免本机缓冲区/网关压力。
const udpStageWorkers = 16

// udpStageGlobalBudget UDP 阶段整体预算（秒）。
// 超过预算即停止剩余 UDP 任务，已识别结果保留，状态记录 budget_exhausted。
// 使用变量而非常量，便于测试注入极短预算验证真实的 budget_exhausted 路径。
var udpStageGlobalBudget = 120 * time.Second

// runUDPStage 执行独立 UDP 扫描阶段，返回发现的开放 UDP 端口数。
// 结果写入 ctx.OpenPorts（Protocol="udp"）与 Collector（Status="open(udp)"），
// 不写入 openCount 等 TCP 统计，不影响 TCP 失败率告警与 checkpoint 坐标。
func (s *Stage) runUDPStage(ctx *pipeline.Context, scanCtx context.Context, hosts []string, timeout time.Duration) int {
	udpPorts := ctx.Config.UDPPorts
	if len(udpPorts) == 0 {
		logScan(ctx, "INFO", "PortScan", "udp stage skipped: no udp ports configured")
		return 0
	}
	if s.udpEngine == nil {
		logScan(ctx, "WARN", "PortScan", "udp stage skipped: udp engine unavailable")
		return 0
	}

	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// UDP 探测通常慢（多数端口无响应等超时），用较短的独立超时控制成本。
	udpTimeout := timeout
	if udpTimeout > 1500*time.Millisecond {
		udpTimeout = 1500 * time.Millisecond
	}

	total := len(hosts) * len(udpPorts)
	logScan(ctx, "INFO", "PortScan", fmt.Sprintf("udp stage started: hosts=%d, udp_ports=%d, tasks=%d, workers=%d, timeout=%v (independent of TCP results)",
		len(hosts), len(udpPorts), total, udpStageWorkers, udpTimeout))

	var openCount, scanned int64
	tasks := make(chan struct {
		host string
		port int
	}, udpStageWorkers)

	// 独立预算控制必须在启动 worker 之前创建：worker 的排队、拨号、读包、重试
	// 全部继承 budgetCtx，预算耗尽后不再继续等待。
	budgetCtx, cancel := context.WithTimeout(scanCtx, udpStageGlobalBudget)
	defer cancel()

	// 16 个 worker 不能无锁 append 同一个切片（会丢失结果并触发 data race）。
	// worker 只写本地结果，wg.Wait 后由主 goroutine 统一合并。
	var openMu sync.Mutex
	var openPorts []pipeline.PortResult

	var wg sync.WaitGroup
	for i := 0; i < udpStageWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range tasks {
				if budgetCtx.Err() != nil {
					continue
				}
				res := s.udpEngine.ScanPort(budgetCtx, t.host, t.port, udpTimeout)
				atomic.AddInt64(&scanned, 1)
				if res.Open {
					openMu.Lock()
					openPorts = append(openPorts, pipeline.PortResult{Host: t.host, Port: t.port, Protocol: "udp"})
					openMu.Unlock()
					atomic.AddInt64(&openCount, 1)
				}
			}
		}()
	}

enqueue:
	for _, host := range hosts {
		for _, port := range udpPorts {
			if budgetCtx.Err() != nil {
				break enqueue
			}
			select {
			case <-budgetCtx.Done():
				break enqueue
			case tasks <- struct {
				host string
				port int
			}{host, port}:
			}
		}
	}
	close(tasks)
	wg.Wait()

	for _, pr := range openPorts {
		// 协议标记：protocol=udp，与 TCP 结果严格分离
		ctx.OpenPorts = append(ctx.OpenPorts, pr)
		saveOpenPortUDP(ctx, pr.Host, pr.Port)
	}

	if budgetCtx.Err() != nil && scanCtx.Err() == nil {
		attempted := atomic.LoadInt64(&scanned)
		skipped := total - int(attempted)
		if skipped < 0 {
			skipped = 0
		}
		logScan(ctx, "WARN", "PortScan", fmt.Sprintf("udp stage budget exhausted: attempted=%d/%d skipped=%d (budget_exhausted, results so far are kept)", attempted, total, skipped))
		// 预算耗尽意味着覆盖不完整，最终状态必须能表达 partial，而不是“无发现”。
		atomic.AddInt64(&ctx.IncompleteChecks, 1)
	}

	return int(atomic.LoadInt64(&openCount))
}

// saveOpenPortUDP 保存 UDP 开放结果：Status 带 udp 标记，与 TCP 结果在报告层可区分。
func saveOpenPortUDP(ctx *pipeline.Context, host string, port int) {
	ctx.Collector.Add(&result.Result{
		Time:     time.Now(),
		Type:     result.PORT,
		Host:     host,
		Port:     port,
		Protocol: "udp",
		Status:   "open(udp)",
	})
	ctx.Logger.Infof("udp port open %s", net.JoinHostPort(host, strconv.Itoa(port)))
}
