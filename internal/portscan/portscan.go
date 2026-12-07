package portscan

import (
	"ascan/internal/concurrency"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/riskports"
	"ascan/internal/scanopt"
	"ascan/internal/store"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// largeScanTaskThreshold 大规模扫描提示阈值（任务数）：超过时输出规模提示。
// 参考fscan/core/port_scan.go：>10万输出大规模提示，>100万且线程>300 时压到 300。
const largeScanTaskThreshold = 100000

// largeScanMaxThreads 大规模扫描（任务数超过 largeScanThreadCapThreshold）时的默认线程上限。
// 防止 fd 耗尽；用户显式传参可覆盖（见 normalizeThreadsForLargeScan）。
const largeScanMaxThreads = 300

// largeScanThreadCapThreshold 触发线程上限的任务数阈值。
const largeScanThreadCapThreshold = 1000000

const (
	defaultBatchSize       = 4096
	subnetProbeThreshold   = 256 // 超过 1 个 /24 时触发网段预筛
	subnetProbeConcurrency = 500
	subnetProbeTimeout     = 1500 * time.Millisecond
)

var subnetProbePorts = []int{80, 443, 22, 445, 3389, 8080, 3306, 6379}
var gatewayProbePorts = []int{22, 80, 443, 23, 8080, 161, 53, 3389}
var gatewayOffsets = []string{".1", ".254"}

type Stage struct {
	// Phase 10: 扫描引擎
	synEngine *SynScanEngine
	udpEngine *UDPScanEngine
	fdMonitor *concurrency.FDMonitor
	timeout   *concurrency.AdaptiveTimeout
}

type scanTask struct {
	host string
	port int
	udp  bool // 是否为 UDP 端口
}

type scanOutcome int

const (
	outcomeClosed scanOutcome = iota
	outcomeOpen
	outcomeTimeout
	outcomeError
	outcomeExhausted
)

func NewStage() *Stage {
	s := &Stage{
		fdMonitor: concurrency.NewFDMonitor(),
	}
	// 尝试创建 SYN 扫描引擎
	s.synEngine = NewSynScanEngine()
	// 创建 UDP 扫描引擎
	s.udpEngine = NewUDPScanEngine(2)
	return s
}

func (s *Stage) Name() string { return "PortScan" }

func (s *Stage) Run(ctx *pipeline.Context) error {
	mergeExplicitHostPorts(ctx)

	hosts := ctx.AliveHosts
	hosts = uniqueHosts(hosts)
	ports := ctx.Config.Ports
	excludeSet := make(map[int]struct{}, len(ctx.Config.ExcludePorts))
	for _, p := range ctx.Config.ExcludePorts {
		excludeSet[p] = struct{}{}
	}

	if len(hosts) == 0 {
		logScan(ctx, "INFO", "PortScan", "no alive hosts, skip port scan")
		return nil
	}
	if len(ports) == 0 {
		logScan(ctx, "INFO", "PortScan", "no ports specified, skip port scan")
		return nil
	}
	// P14-L10（方案 B）：SYN 明确标记为实验能力，不进入稳定主链路。
	// 全端口规模化依赖分级扫描 + 高价值端口优先/端口喷洒 + 网段预筛 + 流式任务生成。
	if ctx.Config.EnableSYNScan {
		logScan(ctx, "WARN", "PortScan", "SYN scan is an experimental capability and is NOT wired into the stable main path; ignoring -syn and using TCP connect scan. Full-port scale relies on tiered scan + port-spray + subnet prefilter.")
	}

	timeout := ctx.Config.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	// 大规模扫描预筛：跨多个 /24 时先做网段探活，跳过空网段。
	// P14-L3: 预筛只作为提速手段，不作为最终跳过依据——0 命中时 fallback 原始列表。
	if len(hosts) > subnetProbeThreshold {
		filteredHosts, stats, probeErr := probeSubnets(ctx, hosts)
		if probeErr != nil {
			return probeErr // 暂停/停止：直接上抛
		}
		// P14-L3: 预筛统计写入 scan_logs（子网总数/命中/跳过/命中来源），回答"为什么跳过了哪些网段"
		logSubnetProbeStats(ctx, stats, len(hosts))
		if len(filteredHosts) == 0 {
			logScan(ctx, "WARN", "PortScan", "subnet prefilter found no alive subnets, falling back to original alive hosts (no_alive_evidence: prefilter is speed-only, never a skip decision)")
		} else {
			hosts = filteredHosts
		}
	}

	// P14-L10（方案 B）：UDP 独立轻量阶段——UDP 结果模型与 TCP 分离，
	// 开放结果标记 protocol=udp，不进入 ServiceScan TCP 服务探测。
	// 放在预筛之后：复用过滤后的存活列表；有独立预算，不占用 TCP 全局超时。
	if ctx.Config.EnableUDPScan && len(hosts) > 0 {
		udpOpen := s.runUDPStage(ctx, ctx.BaseContext(), hosts, timeout)
		logScan(ctx, "INFO", "PortScan", fmt.Sprintf("udp stage finished: open=%d, ports=%d, protocol=udp (kept separate from TCP results)", udpOpen, len(ctx.Config.UDPPorts)))
	}

	// P14-L1: 过滤排除端口后构造流式迭代器，替代全量物化的 makeBatches。
	// P14-L2: 高价值端口优先排序，决定任务生成顺序（端口喷洒顺序由 taskIterator 保证）。
	usablePorts := sortPortsByPriority(filterExcludedPorts(ports, excludeSet), parseCustomPriority(ctx.Config.RawPortPriority))
	if ctx.Config.EnableTieredScan {
		usablePorts = incrementalTierPorts(ports, excludeSet)
		if ctx.Config.RawPortPriority != "" {
			usablePorts = sortPortsByPriority(usablePorts, parseCustomPriority(ctx.Config.RawPortPriority))
		}
		ctx.Logger.Basef("增量分级扫描: Top10 -> Top100 -> Top1000 -> 剩余指定端口，共 %d 个端口；每个 IP:端口仅扫描一次，不按命中率跳过后续端口", len(usablePorts))
	}
	iter := newTaskIterator(hosts, usablePorts)
	totalTasks := iter.Total()
	if totalTasks == 0 {
		logScan(ctx, "INFO", "PortScan", "all ports excluded, skip port scan")
		return nil
	}

	// P14-L7: 写任务空间快照（主机列表 + 排序后端口 + 指纹 + 分段视图），
	// 恢复时校验指纹一致性，防止目标变化后盲恢复导致漏扫。
	PrepareResumeTaskSpace(ctx, iterInputHosts(iter), iterPorts(iter), totalTasks, defaultBatchSize, countBatches(totalTasks, defaultBatchSize), false)

	logLargeScanNotice(ctx, totalTasks, len(hosts), len(usablePorts))

	workers := normalizeThreadsForLargeScan(ctx, ctx.Config.Threads, totalTasks)
	if ctx.Config.GlobalTimeout > 0 {
		scanCtx, cancel := context.WithTimeout(ctx.BaseContext(), ctx.Config.GlobalTimeout)
		defer cancel()
		return s.runPortBatches(scanCtx, ctx, hosts, usablePorts, iter, workers, timeout, totalTasks)
	} else {
		scanCtx, cancel := context.WithCancel(ctx.BaseContext())
		defer cancel()
		return s.runPortBatches(scanCtx, ctx, hosts, usablePorts, iter, workers, timeout, totalTasks)
	}
}

func (s *Stage) runPortBatches(scanCtx context.Context, ctx *pipeline.Context, hosts []string, ports []int, iter *taskIterator, workers int, timeout time.Duration, totalTasks int64) error {
	// P14-L9: 代理环境可信度——控制探针 + 开放结果深验证。
	// 透明代理劫持下所有端口都会"假开放"，深验证是唯一可信度保障。
	control := maybeRunControlProbe(ctx, scanCtx, ctx.ProxyDialer)
	verifier := newDeepVerifier(scanCtx, verifyDialer(ctx), VerifyConfig{
		Enabled: verifyEnabled(ctx, control),
		Budget:  ctx.Config.ProxyVerifyBudget,
	})

	// 初始化自适应并发控制
	metrics := concurrency.NewScanMetrics()

	// 网络环境探测（如果目标数量足够）
	var netEnv concurrency.NetworkEnv
	ceiling := workers
	var netProfileRTTMedian, netProfileRTTP95 time.Duration
	if len(hosts) >= 5 && !ctx.Config.DisablePing && ctx.ProxyDialer == nil && ctx.Config.HTTPProxy == "" && ctx.Config.Socks5Proxy == "" && (ctx.Config.AdaptivePool || ctx.Config.AdaptiveTimeout) {
		netProfile := concurrency.ProbeNetwork(scanCtx, hosts, timeout)
		netEnv = netProfile.Env
		netProfileRTTMedian = netProfile.RTTMedian
		netProfileRTTP95 = netProfile.RTTP95
		target, _ := netProfile.RecommendConcurrency(workers, true)
		ctx.Logger.Basef("network profile: env=%s rtt_median=%v rtt_p95=%v unanswered=%.1f%% responses=%d/%d, recommended_workers=%d ceiling=%d (unanswered TCP ports are not measured packet loss)",
			netEnv, netProfile.RTTMedian, netProfile.RTTP95, netProfile.LossRate*100, netProfile.Samples, netProfile.Attempts, target, ceiling)
		workers = target
		// ceiling 作为绝对上限
		if ceiling < workers {
			workers = ceiling
		}
	} else {
		netEnv = concurrency.EnvWAN
	}

	adaptivePool := concurrency.NewAdaptivePool(workers, ceiling, metrics, netEnv)
	if !ctx.Config.AdaptivePool {
		adaptivePool.SetFixedCapacity(ceiling)
	}
	effectiveWorkers := adaptivePool.Cap()
	limiter := newRateLimiter(ctx)

	// P14 回归加固 4.8：自适应超时接入主路径。
	// 以网络探测/环境分类结果初始化超时控制器，每批次结束按 metrics 更新；
	// 后续批次的单连接超时用控制器推荐值（用户显式 timeout 作为基准保持语义）。
	adaptiveTimeout := concurrency.NewAdaptiveTimeout(timeout, netEnv)
	if ctx.Config.AdaptiveTimeout {
		if netProfileRTTMedian > 0 {
			adaptiveTimeout.UpdateRTT(netProfileRTTMedian, netProfileRTTP95)
		}
		if t := adaptiveTimeout.GetPortScanTimeout(); t > 0 && t != timeout {
			logScan(ctx, "INFO", "PortScan", fmt.Sprintf("adaptive timeout enabled: base=%v -> first_batch=%v (rtt_median=%v)", timeout, t, netProfileRTTMedian))
			timeout = t
		}
	}

	var mu sync.Mutex
	var openCount, scanned, errCount, timeoutCount int64
	// P14-L1: 批次在消费时才物化，内存占用与任务总数无关。
	scanner := newTaskBatchScanner(iter, defaultBatchSize)
	totalBatch := countBatches(totalTasks, defaultBatchSize)

	// P14-L7: 断点恢复——校验任务空间指纹后从保存的迭代坐标继续，并还原累计计数。
	if ctx.Resume != nil {
		rs := ctx.Resume
		if rs.HostsFingerprint != fingerprintHosts(iterInputHosts(iter)) || rs.PortsFingerprint != fingerprintPorts(iterPorts(iter)) {
			logScan(ctx, "WARN", "PortScan", "resume fingerprint mismatch (targets/ports changed), starting port scan from scratch")
		} else {
			iter.Seek(rs.IterHostIdx, rs.IterPortIdx)
			openCount = rs.OpenPorts
			scanned = rs.CompletedTasks
			errCount = rs.Errors
			timeoutCount = rs.Timeouts
			remaining := totalTasks - rs.CompletedTasks
			logScan(ctx, "INFO", "PortScan",
				"resuming port scan from checkpoint: coordinate=(host="+strconv.Itoa(rs.IterHostIdx)+
					", port="+strconv.Itoa(rs.IterPortIdx)+"), completed="+strconv.FormatInt(rs.CompletedTasks, 10)+
					"/"+strconv.FormatInt(totalTasks, 10)+", remaining="+strconv.FormatInt(remaining, 10)+
					", open="+strconv.FormatInt(rs.OpenPorts, 10)+", batch="+strconv.Itoa(rs.Batch)+"/"+strconv.Itoa(rs.TotalBatch))
			if ts := loadTaskSpaceFromContext(ctx); ts != nil && ts.Segment != nil {
				logScan(ctx, "INFO", "PortScan", "resume segment view: "+ts.Segment.Describe())
			}
		}
	}

	msg := "port scan started: tasks=" + strconv.FormatInt(totalTasks, 10) +
		", workers=" + strconv.Itoa(effectiveWorkers) + ", batches=" + strconv.Itoa(totalBatch) +
		", ceiling=" + strconv.Itoa(ceiling) + ", adaptive_pool=" + strconv.FormatBool(ctx.Config.AdaptivePool)
	if limiter != nil {
		msg += ", rate_limit=" + strconv.Itoa(ctx.Config.RateLimit)
	}
	logScan(ctx, "INFO", "PortScan", msg)
	saveProgress(ctx, "running", totalTasks, atomic.LoadInt64(&scanned), 0, 0, 0, 0, totalBatch, effectiveWorkers, msg)

	progressDone := make(chan struct{})
	defer close(progressDone)
	go logProgress(ctx, progressDone, &scanned, &openCount, &errCount, &timeoutCount, totalTasks, adaptivePool)

	// P0-1: 启动连接池定期清理，防止过期连接占用 fd
	if ctx.ConnPool != nil {
		poolCleanupDone := make(chan struct{})
		go func() {
			ticker := time.NewTicker(30 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-poolCleanupDone:
					return
				case <-ticker.C:
					ctx.ConnPool.Cleanup(60 * time.Second)
				}
			}
		}()
		defer close(poolCleanupDone)
	}

	// 4.11: 主机级黑洞退避跟踪器（跨批次累积连续超时序列，阶段末由 bh.Report 输出统计）。
	bh := newBlackholeTracker()

	batchNo := 0
	for {
		if err := ctx.ControlError(); err != nil {
			saveProgress(ctx, statusFromControlError(err), totalTasks, atomic.LoadInt64(&scanned), atomic.LoadInt64(&openCount),
				atomic.LoadInt64(&errCount), atomic.LoadInt64(&timeoutCount), batchNo, totalBatch, effectiveWorkers, "port scan "+statusFromControlError(err))
			return err
		}
		if scanCtx.Err() != nil {
			break
		}

		// P14-L1: 流式取下一批；批次物化仅在此时发生，任意时刻内存中只有一批任务。
		batchHost, batchPort := iter.Position()
		beforeBatch := atomic.LoadInt64(&scanned)
		batch, ok := scanner.Next()
		if !ok {
			break
		}
		batchNo++

		runBatchAdaptiveBH(scanCtx, ctx, batch, adaptivePool, limiter, timeout, &mu, &openCount, &scanned, &errCount, &timeoutCount, metrics, verifier, bh)
		done := atomic.LoadInt64(&scanned)
		if done-beforeBatch < int64(len(batch)) || scanCtx.Err() != nil {
			// Completion is unordered within a batch. Replay this batch, never skip unsent work.
			iter.Seek(batchHost, batchPort)
			saveCheckpointWithIterator(ctx, batchNo-1, totalBatch, beforeBatch, totalTasks, effectiveWorkers, iter)
			logScan(ctx, "WARN", "PortScan", "partial batch interrupted; resume will replay this batch to avoid missing tasks")
			break
		}
		open := atomic.LoadInt64(&openCount)
		errs := atomic.LoadInt64(&errCount)
		timeouts := atomic.LoadInt64(&timeoutCount)
		prevWorkers := effectiveWorkers
		effectiveWorkers = adaptivePool.MaybeAdjust()
		// P14 回归加固 4.8/4.10：批次末更新自适应超时 + 输出并发调整决策日志。
		if ctx.Config.AdaptiveTimeout {
			adaptiveTimeout.UpdateEnv(netEnv)
			if recentRTT := metrics.RTTFast(); recentRTT > 0 {
				// A rolling latency estimate with extra headroom, not a measured percentile.
				margin := recentRTT * 4
				if margin < netProfileRTTP95 {
					margin = netProfileRTTP95
				}
				adaptiveTimeout.UpdateRTT(recentRTT, margin)
			}
			if t := adaptiveTimeout.GetPortScanTimeout(); t > 0 {
				newTimeout := t
				if newTimeout != timeout {
					logScan(ctx, "INFO", "PortScan", fmt.Sprintf("adaptive timeout adjust: %v -> %v (after batch %d)", timeout, newTimeout, batchNo))
					timeout = newTimeout
				}
			}
		}
		if prevWorkers != effectiveWorkers {
			health := adaptivePool.GetHealth()
			// 4.4: 决策原因（slow-start/aimd scale-up/down）随日志输出，升速路径可解释。
			logScan(ctx, "INFO", "PortScan", fmt.Sprintf("concurrency adjust after batch %d: workers %d -> %d (health=%s, rtt_ratio=%.2f, exhausted=%d, reason=%s)",
				batchNo, prevWorkers, effectiveWorkers, health, adaptivePool.Stats().RTTRatio, adaptivePool.Stats().Exhausted, adaptivePool.LastAdjustReason()))
		} else if batchNo%10 == 0 {
			// 每 10 批输出一次稳态决策，让用户理解"为什么快/慢"
			health := adaptivePool.GetHealth()
			logScan(ctx, "DEBUG", "PortScan", fmt.Sprintf("concurrency steady after batch %d: workers=%d (health=%s, rtt_ratio=%.2f, reason=%s)", batchNo, effectiveWorkers, health, adaptivePool.Stats().RTTRatio, adaptivePool.LastAdjustReason()))
		}
		saveProgress(ctx, "running", totalTasks, done, open, errs, timeouts, batchNo, totalBatch, effectiveWorkers, "batch completed")
		saveCheckpointWithIterator(ctx, batchNo, totalBatch, done, totalTasks, effectiveWorkers, iter)
		// P14 回归加固 4.9: 网段维度分段进度入库（每 20 批一次），可按 scan_id 查询每 /24 扫描进度。
		if batchNo%segmentProgressInterval == 0 {
			saveSegmentProgress(ctx, iter, loadTaskSpaceFromContext(ctx), done, totalTasks)
		}
	}

	// P14 回归加固 4.9: 阶段结束时写入最终分段进度快照。
	saveSegmentProgress(ctx, iter, loadTaskSpaceFromContext(ctx), atomic.LoadInt64(&scanned), totalTasks)

	// P14-L5: 阶段末失败率统计与告警（fscan failedPortCollector 思路：失败率 > 5% 提示，> 20% 严重警告）
	reportFailureRate(ctx, "PortScan", atomic.LoadInt64(&scanned), atomic.LoadInt64(&errCount), atomic.LoadInt64(&timeoutCount), effectiveWorkers)

	// 4.11: 黑洞退避统计（报告可显示被退避目标数量）。
	bh.Report(ctx)

	status := "completed"
	if err := scanCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			status = "timeout"
			logScan(ctx, "WARN", "PortScan", "port scan reached global timeout")
		} else {
			status = "canceled"
			logScan(ctx, "WARN", "PortScan", "port scan canceled")
		}
	}
	// P14-L1: 中断/超时状态下，批次计数以实际消费为准，不再假设全部批次完成。
	finalBatch := totalBatch
	if status != "completed" {
		finalBatch = batchNo
	}
	saveProgress(ctx, status, totalTasks, atomic.LoadInt64(&scanned), atomic.LoadInt64(&openCount),
		atomic.LoadInt64(&errCount), atomic.LoadInt64(&timeoutCount), finalBatch, totalBatch, effectiveWorkers, "port scan "+status)

	ctx.Logger.Basef("端口扫描状态=%s，已扫描 %d/%d 个任务，found %d open ports", status, atomic.LoadInt64(&scanned), totalTasks, atomic.LoadInt64(&openCount))
	// P14-L9: 深验证统计与回显告警（验证器内部判断是否输出）
	verifier.Report(ctx)
	if status == "timeout" {
		return pipeline.ErrStageTimeout
	}
	if status == "canceled" {
		return scanCtx.Err()
	}
	return nil
}

func runBatchAdaptive(scanCtx context.Context, ctx *pipeline.Context, batch []scanTask, pool *concurrency.AdaptivePool, limiter *concurrency.RateLimiter, timeout time.Duration, mu *sync.Mutex, openCount, scanned, errCount, timeoutCount *int64, metrics *concurrency.ScanMetrics, verifier *deepVerifier) (int64, int64) {
	return runBatchAdaptiveBH(scanCtx, ctx, batch, pool, limiter, timeout, mu, openCount, scanned, errCount, timeoutCount, metrics, verifier, nil)
}

// runBatchAdaptiveBH runBatchAdaptive 的黑洞退避版本（4.11）：
// 疑似黑洞主机（连续超时）使用放大超时（slow lane），结果记入跟踪器。
// 主机级退避只标记和降级，不删除目标；统计由 tracker.Report 在阶段末输出。
func runBatchAdaptiveBH(scanCtx context.Context, ctx *pipeline.Context, batch []scanTask, pool *concurrency.AdaptivePool, limiter *concurrency.RateLimiter, timeout time.Duration, mu *sync.Mutex, openCount, scanned, errCount, timeoutCount *int64, metrics *concurrency.ScanMetrics, verifier *deepVerifier, bh *blackholeTracker) (int64, int64) {
	workers := pool.Ceiling()
	if workers <= 0 {
		workers = 1
	}
	if workers > len(batch) {
		workers = len(batch)
	}
	tasks := make(chan scanTask, workers*2)
	var wg sync.WaitGroup
	var batchErr, batchTimeout int64
	knownOpen := make(map[scanTask]struct{}, len(ctx.OpenPorts))
	for _, port := range ctx.OpenPorts {
		if port.Protocol != "udp" {
			knownOpen[scanTask{host: port.Host, port: port.Port}] = struct{}{}
		}
	}

	// P0-1: 减少锁竞争 — 每个 worker 在本地批量收集开放端口，
	// 周期性刷新到共享列表，而非每次结果都加锁
	const flushThreshold = 64 // 每积累 64 个结果刷新一次

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var localOpen []localResult
			var localSuspicious []localResult
			flushLocal := func() {
				if len(localOpen) == 0 {
					return
				}
				mu.Lock()
				for _, r := range localOpen {
					pr := pipeline.PortResult{Host: r.host, Port: r.port}
					// P14-L9: 回显疑似结果保留但打标，报告可区分
					if localSuspiciousContains(localSuspicious, r) {
						pr.Suspected = true
					}
					ctx.OpenPorts = append(ctx.OpenPorts, pr)
				}
				mu.Unlock()
				for _, r := range localOpen {
					saveOpenPort(ctx, r.host, r.port, localSuspiciousContains(localSuspicious, r))
				}
				localOpen = localOpen[:0]
				localSuspicious = localSuspicious[:0]
			}
			for task := range tasks {
				if scanCtx.Err() != nil {
					continue
				}
				if _, known := knownOpen[task]; known {
					if scanned != nil {
						atomic.AddInt64(scanned, 1)
					}
					continue
				}
				if err := pool.Acquire(scanCtx); err != nil {
					continue
				}
				func() {
					defer pool.Release()
					if !waitRateLimit(scanCtx, limiter) {
						return
					}

					// P0-1: 使用 DNS 缓存解析主机名；ConnPool 闸门限制并发连接；资源耗尽错误带退避重试
					// Filtered hosts retain the normal timeout; never multiply every remaining wait.
					start := time.Now()
					outcome := scanPort(scanCtx, task.host, task.port, bh.timeoutFor(task.host, timeout), ctx.DNSCache, ctx.Config.Interface, ctx.ProxyDialer, ctx.ConnPool)
					rtt := time.Since(start)

					// 4.11: 记录结果到黑洞跟踪器（超时累积序列，非超时重置）。
					bh.record(task.host, outcome)

					// 记录度量
					switch outcome {
					case outcomeOpen:
						if metrics != nil {
							metrics.RecordConnect(rtt)
						}
						// P14-L9: 深验证抽样——回显劫持环境下丢弃假开放结果
						keep, suspicious := verifier.Verify(task.host, task.port)
						if keep {
							atomic.AddInt64(openCount, 1)
							localOpen = append(localOpen, localResult{host: task.host, port: task.port})
							if suspicious {
								localSuspicious = append(localSuspicious, localResult{host: task.host, port: task.port})
							}
							if len(localOpen) >= flushThreshold {
								flushLocal()
							}
						}
					case outcomeTimeout:
						if metrics != nil {
							metrics.RecordTimeout()
						}
						if timeoutCount != nil {
							atomic.AddInt64(timeoutCount, 1)
						}
						atomic.AddInt64(&batchTimeout, 1)
					case outcomeClosed:
						if metrics != nil {
							metrics.RecordRefused(rtt)
						}
					case outcomeExhausted:
						if metrics != nil {
							metrics.RecordExhausted()
						}
						if errCount != nil {
							atomic.AddInt64(errCount, 1)
						}
						atomic.AddInt64(&batchErr, 1)
					case outcomeError:
						// 判断是连接拒绝还是其他错误
						if errCount != nil {
							atomic.AddInt64(errCount, 1)
						}
						atomic.AddInt64(&batchErr, 1)
					}
					if scanned != nil {
						atomic.AddInt64(scanned, 1)
					}

					// 周期性调整并发数
					pool.MaybeAdjust()
				}()
			}
			flushLocal() // worker 退出前刷新剩余结果
		}()
	}

enqueue:
	for _, task := range batch {
		select {
		case <-scanCtx.Done():
			break enqueue
		case tasks <- task:
		}
	}
	close(tasks)
	wg.Wait()
	return batchErr, batchTimeout
}

func newRateLimiter(ctx *pipeline.Context) *concurrency.RateLimiter {
	if ctx == nil || ctx.Config == nil || ctx.Config.RateLimit <= 0 {
		return nil
	}
	return concurrency.NewRateLimiter(ctx.Config.RateLimit)
}

func waitRateLimit(scanCtx context.Context, limiter *concurrency.RateLimiter) bool {
	if limiter == nil {
		return true
	}
	for {
		if scanCtx.Err() != nil {
			return false
		}
		if limiter.Allow() {
			return true
		}
		select {
		case <-scanCtx.Done():
			return false
		case <-time.After(time.Millisecond):
		}
	}
}

// mergeExplicitHostPorts 处理用户显式输入的 IP:端口。
// 关键约束：显式输入只是“要检查的目标”，不是“已确认开放”。
// 每个显式端点必须先经统一拨号（含代理/接口/连接池/超时）验证，
// 只有真正连通的端口才写入 OpenPorts 和结果；关闭/不可达端点不得报开放。
func mergeExplicitHostPorts(ctx *pipeline.Context) {
	if ctx == nil || ctx.Config == nil || len(ctx.Config.HostPorts) == 0 {
		return
	}
	seen := make(map[scanTask]bool, len(ctx.OpenPorts)+len(ctx.Config.HostPorts))
	for _, port := range ctx.OpenPorts {
		if port.Protocol != "udp" {
			seen[scanTask{host: port.Host, port: port.Port}] = true
		}
	}
	excludePorts := make(map[int]struct{}, len(ctx.Config.ExcludePorts))
	for _, p := range ctx.Config.ExcludePorts {
		excludePorts[p] = struct{}{}
	}
	timeout := ctx.Config.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	for _, hp := range ctx.Config.HostPorts {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(hp))
		if err != nil {
			ctx.Logger.Debugf("skip invalid host:port: %q (%v)", hp, err)
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			ctx.Logger.Debugf("skip invalid port: %q", hp)
			continue
		}
		if _, excluded := excludePorts[port]; excluded {
			ctx.Logger.Debugf("skip excluded explicit port: %q", hp)
			continue
		}
		key := scanTask{host: host, port: port}
		if seen[key] {
			continue
		}
		seen[key] = true

		switch outcome := scanPort(ctx.BaseContext(), host, port, timeout, ctx.DNSCache, ctx.Config.Interface, ctx.ProxyDialer, ctx.ConnPool); outcome {
		case outcomeOpen:
			ctx.OpenPorts = append(ctx.OpenPorts, pipeline.PortResult{Host: host, Port: port})
			saveOpenPort(ctx, host, port)
		case outcomeTimeout:
			logScan(ctx, "WARN", "PortScan", fmt.Sprintf("显式端口 %s 验证超时，未计为开放；请确认目标可达或调整 -time", net.JoinHostPort(host, strconv.Itoa(port))))
		default:
			ctx.Logger.Debugf("explicit endpoint not open: %s", net.JoinHostPort(host, strconv.Itoa(port)))
		}
	}
}

func uniqueHosts(hosts []string) []string {
	seen := make(map[string]struct{}, len(hosts))
	out := make([]string, 0, len(hosts))
	for _, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		out = append(out, host)
	}
	return out
}

// saveOpenPort 保存开放端口结果。
// P14-L9: suspected=true 表示深验证发现回显特征（连接成功但无应用层数据），
// 结果保留但标记，报告与输出可据此甄别。
func saveOpenPort(ctx *pipeline.Context, host string, port int, suspected ...bool) {
	r := &result.Result{
		Time:   time.Now(),
		Type:   result.PORT,
		Host:   host,
		Port:   port,
		Status: "open",
	}
	if len(suspected) > 0 && suspected[0] {
		r.Status = "open(suspected-echo)"
	}
	message := "port open " + net.JoinHostPort(host, strconv.Itoa(port))
	if info, ok := riskports.Lookup(port); ok {
		r.Details = map[string]any{"service": info.Service, "port_risk_level": info.Level, "port_risk_note": info.Remark}
		message += fmt.Sprintf(" [高危端口/服务暴露: %s, %s]", info.Service, info.Level)
	}
	if ctx.Collector != nil {
		if err := ctx.Collector.Add(r); err != nil {
			ctx.Logger.Errorf("保存端口结果失败: %v", err)
		}
	}
	ctx.Logger.Info(message)
}

// scanPort 扫描单个端口
// 优先使用 DNS 缓存解析主机名，减少重复 DNS 查询
// P3-1: 支持网络接口绑定
// D.4: 支持 SOCKS5/HTTP 代理
// P0-1: 连接闸门（ConnPool）限制并发出站连接数，资源耗尽类错误带退避重试
func scanPort(ctx context.Context, host string, port int, timeout time.Duration, dnsCache *scanopt.DNSCache, iface string, proxyDialer scanopt.ProxyDialer, pool *scanopt.ConnPool) scanOutcome {
	// 使用 DNS 缓存解析（如果提供）
	targetHost := host
	if dnsCache != nil && net.ParseIP(host) == nil {
		// host 不是 IP 地址，需要 DNS 解析
		addrs, err := dnsCache.Lookup(host)
		if err != nil || len(addrs) == 0 {
			return outcomeError
		}
		targetHost = addrs[0]
	}

	// P3-1: 预解析网络接口绑定地址（避免每次拨号重复枚举网卡）
	var localAddr net.Addr
	if iface != "" {
		localAddr = getLocalAddrByIface(iface)
	}

	// dial 闭包：代理 > 直连（含接口绑定），统一经 ConnPool 闸门限并发，
	// 供带退避重试的拨号使用。闸门仅限制同时存在的出站连接数。
	dial := func(dialCtx context.Context, addr string) (net.Conn, error) {
		release := func() {}
		if pool != nil {
			if err := pool.Acquire(dialCtx); err != nil {
				return nil, err // ErrPoolFull：可重试
			}
			release = pool.Release
		}
		conn, err := func() (net.Conn, error) {
			attemptCtx, cancel := context.WithTimeout(dialCtx, timeout)
			defer cancel()
			if proxyDialer != nil {
				return proxyDialer.DialContext(attemptCtx, "tcp", addr)
			}
			dialer := net.Dialer{Timeout: timeout, LocalAddr: localAddr}
			return dialer.DialContext(attemptCtx, "tcp", addr)
		}()
		if err != nil {
			release()
			return nil, err
		}
		// 成功：额度在连接关闭时释放
		return &gatedConn{Conn: conn, release: release}, nil
	}

	conn, err := dialWithRetry(ctx, targetHost, port, dial)
	if conn != nil {
		_ = conn.Close() // gatedConn.Close 释放连接闸门额度
	}
	if err == nil {
		return outcomeOpen
	}
	if concurrency.IsConnectionRefused(err) {
		return outcomeClosed
	}
	if isResourceExhaustionError(err) {
		return outcomeExhausted
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return outcomeTimeout
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return outcomeTimeout
	}
	return outcomeError
}

// getLocalAddrByIface 根据网络接口名称获取本地地址
// P3-1: 支持 -iface 参数指定出口网卡
func getLocalAddrByIface(iface string) net.Addr {
	if iface == "" {
		return nil
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, ifa := range ifaces {
		if ifa.Name != iface || ifa.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := ifa.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if ipNet, ok := addr.(*net.IPNet); ok && ipNet.IP.To4() != nil {
				return &net.TCPAddr{IP: ipNet.IP.To4()}
			}
		}
	}
	return nil
}

// gatedConn 包装 net.Conn，关闭时同步释放连接闸门额度。
type gatedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *gatedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		if c.release != nil {
			c.release()
		}
	})
	return err
}

// scanUDP 扫描 UDP 端口
func scanUDP(ctx context.Context, host string, port int, timeout time.Duration) scanOutcome {
	engine := NewUDPScanEngine(2)
	result := engine.ScanPort(ctx, host, port, timeout)
	if result.Open {
		return outcomeOpen
	}
	if result.Timeout {
		return outcomeTimeout
	}
	if result.Error != nil {
		return outcomeError
	}
	return outcomeClosed
}

func normalizeThreads(threads int, totalTasks int64) int {
	if threads <= 0 {
		threads = 600
	}
	if totalTasks > 0 && int64(threads) > totalTasks {
		threads = int(totalTasks)
	}
	if threads < 1 {
		return 1
	}
	return threads
}

// countUsablePorts 统计排除后的可用端口数（O(1) 内存）。
func countUsablePorts(ports []int, excludeSet map[int]struct{}) int64 {
	var n int64
	for _, port := range ports {
		if _, excluded := excludeSet[port]; !excluded {
			n++
		}
	}
	return n
}

// countBatches 计算流式批次数（O(1)），替代 makeBatches 返回的 len(batches)。
func countBatches(totalTasks, batchSize int64) int {
	if batchSize <= 0 {
		batchSize = defaultBatchSize
	}
	if totalTasks <= 0 {
		return 0
	}
	return int((totalTasks + batchSize - 1) / batchSize)
}

// logLargeScanNotice 大规模扫描提示：任务数超过阈值时输出规模信息，
// 并在超过线程上限阈值时按 largeScanMaxThreads 收敛默认线程（用户显式传参可覆盖）。
// 参考fscan/core/port_scan.go 的大规模扫描额外约束。
func logLargeScanNotice(ctx *pipeline.Context, totalTasks int64, hostCount, portCount int) {
	if totalTasks <= largeScanTaskThreshold {
		return
	}
	msg := "large scan: tasks=" + strconv.FormatInt(totalTasks, 10) +
		", hosts=" + strconv.Itoa(hostCount) +
		", ports=" + strconv.Itoa(portCount)
	if totalTasks > largeScanThreadCapThreshold {
		msg += ", default_max_threads=" + strconv.Itoa(largeScanMaxThreads) + " (override with -threads)"
	}
	logScan(ctx, "INFO", "PortScan", msg)
}

// normalizeThreadsForLargeScan 在 normalizeThreads 基础上增加大规模任务量的默认线程上限。
// 仅在用户未显式指定线程时生效（显式传参优先，尊重用户选择）。
func normalizeThreadsForLargeScan(ctx *pipeline.Context, threads int, totalTasks int64) int {
	workers := normalizeThreads(threads, totalTasks)
	if ctx != nil && ctx.Config != nil && !ctx.Config.ThreadsExplicit && totalTasks > largeScanThreadCapThreshold && workers > largeScanMaxThreads {
		logScan(ctx, "INFO", "PortScan",
			"large scan thread cap applied: threads "+strconv.Itoa(workers)+" -> "+strconv.Itoa(largeScanMaxThreads))
		return largeScanMaxThreads
	}
	return workers
}

func logProgress(ctx *pipeline.Context, done <-chan struct{}, scanned, open, errs, timeouts *int64, total int64, pools ...*concurrency.AdaptivePool) {
	interval := 10 * time.Second
	if ctx.Config.ShowProgress {
		interval = 3 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastTime := time.Now()
	lastCount := atomic.LoadInt64(scanned)

	for {
		select {
		case <-done:
			return
		case <-ticker.C:
			doneCount := atomic.LoadInt64(scanned)
			if doneCount >= total {
				return
			}
			percent := float64(doneCount) * 100 / float64(total)
			msg := "port scan progress " + strconv.FormatFloat(percent, 'f', 1, 64) +
				"% (" + strconv.FormatInt(doneCount, 10) + "/" + strconv.FormatInt(total, 10) +
				"), open=" + strconv.FormatInt(atomic.LoadInt64(open), 10) +
				", errors=" + strconv.FormatInt(atomic.LoadInt64(errs), 10) +
				", timeouts=" + strconv.FormatInt(atomic.LoadInt64(timeouts), 10)
			now := time.Now()
			msg += portScanPace(doneCount, total, doneCount-lastCount, now.Sub(lastTime))
			if len(pools) > 0 && pools[0] != nil {
				pool := pools[0]
				msg += fmt.Sprintf(", workers=%d/%d, in_flight=%d, health=%s", pool.Cap(), pool.Ceiling(), pool.InFlight(), pool.GetHealth())
			}
			lastTime, lastCount = now, doneCount
			logScan(ctx, "INFO", "PortScan", msg)
		}
	}
}

func portScanPace(completed, total, delta int64, elapsed time.Duration) string {
	if delta <= 0 || elapsed <= 0 {
		return ", rate=0 tasks/s, eta=waiting"
	}
	rate := float64(delta) / elapsed.Seconds()
	remaining := total - completed
	if remaining < 0 {
		remaining = 0
	}
	eta := time.Duration(float64(remaining) / rate * float64(time.Second)).Round(time.Second)
	return fmt.Sprintf(", rate=%.0f tasks/s, eta~%s", rate, eta)
}

func saveProgress(ctx *pipeline.Context, status string, total, completed, openPorts, errors, timeouts int64, batch, totalBatch, workers int, message string) {
	if ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	_ = ctx.Store.UpsertProgress(&store.ProgressRecord{
		ScanID:     ctx.ScanID,
		Stage:      "PortScan",
		Status:     status,
		Total:      total,
		Completed:  completed,
		OpenPorts:  openPorts,
		Errors:     errors,
		Timeouts:   timeouts,
		Batch:      batch,
		TotalBatch: totalBatch,
		Workers:    workers,
		Message:    message,
	})
}

func logScan(ctx *pipeline.Context, level, stage, message string) {
	switch level {
	case "WARN":
		ctx.Logger.Base(message)
	case "ERROR":
		ctx.Logger.Error(message)
	default:
		ctx.Logger.Base(message)
	}
	if ctx.Store != nil && ctx.ScanID > 0 {
		_ = ctx.Store.AddLog(ctx.ScanID, level, stage, message)
	}
}

func statusFromControlError(err error) string {
	switch {
	case errors.Is(err, pipeline.ErrScanPaused):
		return "paused"
	case errors.Is(err, pipeline.ErrScanStopped):
		return "stopped"
	default:
		return "failed"
	}
}

// =============================================================================
// 网段预筛 — 大规模扫描时跳过空 /24 网段
// =============================================================================

// subnetProbeStats 网段预筛统计（P14-L3）：写入 scan_logs，回答"为什么跳过了哪些网段"。
type subnetProbeStats struct {
	TotalSubnets    int      // 子网总数
	AliveSubnets    int      // 命中子网数
	SkippedSubnets  int      // 跳过子网数（TotalSubnets - AliveSubnets）
	GatewayHits     int      // 阶段 1（网关启发式）命中数
	HostProbeHits   int      // 阶段 2（逐主机兜底）命中数
	AlivePrefixes   []string // 命中的 /24 前缀列表（最多展示 16 个）
	NoAliveEvidence bool     // 0 命中时的语义标记（不误报 completed，仅提示）
}

// logSubnetProbeStats 预筛统计写入终端与 scan_logs。
func logSubnetProbeStats(ctx *pipeline.Context, stats *subnetProbeStats, totalHosts int) {
	if stats == nil || stats.TotalSubnets == 0 {
		return
	}
	msg := fmt.Sprintf("subnet prefilter: subnets=%d alive=%d skipped=%d gateway_hits=%d host_probe_hits=%d remaining_hosts=%d/%d",
		stats.TotalSubnets, stats.AliveSubnets, stats.SkippedSubnets,
		stats.GatewayHits, stats.HostProbeHits, len(stats.AlivePrefixes), stats.AliveSubnets)
	_ = msg // 终端输出走下面统一格式
	summary := fmt.Sprintf("网段预筛统计: 子网 %d, 命中 %d (网关 %d / 逐主机 %d), 跳过 %d, 剩余主机 %d/%d",
		stats.TotalSubnets, stats.AliveSubnets, stats.GatewayHits, stats.HostProbeHits,
		stats.SkippedSubnets, totalHosts, totalHosts)
	if stats.NoAliveEvidence {
		summary += " [no_alive_evidence]"
	}
	logScan(ctx, "INFO", "PortScan", summary)

	if len(stats.AlivePrefixes) > 0 {
		preview := stats.AlivePrefixes
		if len(preview) > 16 {
			preview = preview[:16]
		}
		logScan(ctx, "INFO", "PortScan", "alive subnets: "+strings.Join(preview, ", "))
	}
}

// probeSubnets 对每个 /24 网段做探活，返回属于存活网段的主机列表与统计信息。
// 暂停/停止等控制错误发生时返回 (nil, nil, err)，由调用方上抛。
func probeSubnets(ctx *pipeline.Context, hosts []string) ([]string, *subnetProbeStats, error) {
	// 按 /24 分组
	subnets := make(map[string][]string)
	for _, h := range hosts {
		prefix := subnetPrefix(h)
		if prefix != "" {
			subnets[prefix] = append(subnets[prefix], h)
		}
	}

	if len(subnets) <= 1 {
		return hosts, nil, nil
	}

	ctx.Logger.Basef("网段预筛: %d 个子网, %d 台主机", len(subnets), len(hosts))

	stats := &subnetProbeStats{TotalSubnets: len(subnets)}
	aliveSubnets := sync.Map{}
	gatewayHit := sync.Map{} // 阶段 1 命中记录（区分命中来源）
	var wg sync.WaitGroup
	limiter := make(chan struct{}, subnetProbeConcurrency)

	// 阶段 1：网关启发式 - 对每个子网的 .1 和 .254 打多个端口
	for prefix := range subnets {
		for _, suffix := range gatewayOffsets {
			gw := prefix + suffix
			for _, port := range gatewayProbePorts {
				wg.Add(1)
				limiter <- struct{}{}
				go func(pfx, addr string) {
					defer func() { <-limiter; wg.Done() }()
					conn, err := net.DialTimeout("tcp", net.JoinHostPort(gw, strconv.Itoa(port)), subnetProbeTimeout)
					if err == nil {
						_ = conn.Close()
						aliveSubnets.Store(pfx, true)
						gatewayHit.Store(pfx, true)
					}
				}(prefix, net.JoinHostPort(gw, strconv.Itoa(port)))
			}
		}
	}
	wg.Wait()

	// 阶段 2：逐主机兜底（仅对网关未命中的子网）
	// P0-2: 暂停/停止错误不再被吞掉——控制错误向上传递，由 Stage.Run 返回给流水线。
	var controlErr error
	for prefix, subnetHosts := range subnets {
		if _, alive := aliveSubnets.Load(prefix); alive {
			continue
		}

		for i, host := range subnetHosts {
			if err := ctx.ControlError(); err != nil {
				controlErr = err
				goto done
			}

			if _, alive := aliveSubnets.Load(prefix); alive {
				break
			}

			port := subnetProbePorts[i%len(subnetProbePorts)]
			wg.Add(1)
			limiter <- struct{}{}

			go func(pfx, h string, p int) {
				defer func() { <-limiter; wg.Done() }()
				conn, err := net.DialTimeout("tcp", net.JoinHostPort(h, strconv.Itoa(p)), subnetProbeTimeout)
				if err == nil {
					_ = conn.Close()
					aliveSubnets.Store(pfx, true)
				}
			}(prefix, host, port)
		}
	}
done:
	wg.Wait()
	if controlErr != nil {
		ctx.Logger.Base("网段预筛因暂停/停止而中止")
		return nil, nil, controlErr
	}

	aliveCount := 0
	gatewayHits := 0
	hostProbeHits := 0
	var alivePrefixes []string
	aliveSubnets.Range(func(key, _ interface{}) bool {
		aliveCount++
		pfx, _ := key.(string)
		if _, gw := gatewayHit.Load(pfx); gw {
			gatewayHits++
		} else {
			hostProbeHits++
		}
		alivePrefixes = append(alivePrefixes, pfx)
		return true
	})
	sort.Strings(alivePrefixes)

	if aliveCount == 0 {
		stats.NoAliveEvidence = true
		return nil, stats, nil
	}

	result := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if _, alive := aliveSubnets.Load(subnetPrefix(h)); alive {
			result = append(result, h)
		}
	}

	skipped := len(subnets) - aliveCount
	stats.AliveSubnets = aliveCount
	stats.SkippedSubnets = skipped
	stats.GatewayHits = gatewayHits
	stats.HostProbeHits = hostProbeHits
	stats.AlivePrefixes = alivePrefixes
	ctx.Logger.Basef("网段预筛完成: %d 个存活子网, 跳过 %d 个空子网, 剩余 %d 台主机", aliveCount, skipped, len(result))
	return result, stats, nil
}

// subnetPrefix 提取 IP 的 /24 前缀（如 "10.1.1"）
func subnetPrefix(ip string) string {
	lastDot := strings.LastIndex(ip, ".")
	if lastDot <= 0 {
		return ""
	}
	return ip[:lastDot]
}

func saveCheckpoint(ctx *pipeline.Context, batch, totalBatch int, completed, total int64, workers int) {
	saveCheckpointWithIterator(ctx, batch, totalBatch, completed, total, workers, nil)
}

// saveCheckpointWithIterator 在 saveCheckpoint 基础上记录流式迭代器坐标。
// P14-L1: checkpoint 记录“迭代坐标”（host index + port index），
// 恢复时可直接从坐标继续，保证不重扫、不漏扫（-resume 恢复链路由 P14-L7 贯穿）。
func saveCheckpointWithIterator(ctx *pipeline.Context, batch, totalBatch int, completed, total int64, workers int, iter *taskIterator) {
	if ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	state := map[string]any{
		"batch":       batch,
		"total_batch": totalBatch,
		"completed":   completed,
		"total":       total,
		"workers":     workers,
	}
	if iter != nil {
		hostIdx, portIdx := iter.Position()
		state["iter_host_idx"] = hostIdx
		state["iter_port_idx"] = portIdx
		state["iter_remaining"] = iter.remaining()
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, "PortScan", map[string]any{"completed": completed}, map[string]any{"remaining": total - completed}, state)
}

// =============================================================================
// 端口分级扫描 — Top10 → Top100 → Top1000 → 全端口
// =============================================================================

// incrementalTierPorts orders the requested port set without repeats or early termination.
// All tiers share the normal batch executor, its timeout, verification and resume coordinates.
func incrementalTierPorts(requested []int, excludeSet map[int]struct{}) []int {
	remaining := make(map[int]struct{}, len(requested))
	for _, port := range requested {
		if port < 1 || port > 65535 {
			continue
		}
		if _, excluded := excludeSet[port]; !excluded {
			remaining[port] = struct{}{}
		}
	}
	ordered := make([]int, 0, len(remaining))
	for _, tier := range [][]int{scanopt.Top10PortList, scanopt.Top100PortList, scanopt.Top1000PortList, requested} {
		for _, port := range tier {
			if _, ok := remaining[port]; ok {
				ordered = append(ordered, port)
				delete(remaining, port)
			}
		}
	}
	return ordered
}

// =============================================================================
// P14-L5: 失败率统计与告警
// =============================================================================

// localResult worker 本地缓冲的开放端口结果（P14-L9 提升为包级类型供深验证辅助函数使用）。
type localResult struct {
	host string
	port int
}

// failureRateThresholdWarn 失败率提示阈值（%）。
const failureRateThresholdWarn = 5.0

// failureRateThresholdCritical 失败率严重警告阈值（%）。
const failureRateThresholdCritical = 20.0

// failureRate 计算失败率（错误+超时占已完成任务的比例）。
// scanned <= 0 时返回 0（无样本不告警）。
func failureRate(scanned, errs, timeouts int64) float64 {
	if scanned <= 0 {
		return 0
	}
	return float64(errs+timeouts) / float64(scanned) * 100
}

// failureAdvice 根据失败构成给出可执行建议（fscan 思路：告警必须带建议）。
func failureAdvice(errs, timeouts int64) string {
	switch {
	case timeouts > errs*4:
		// 超时主导：黑洞目标/限速设备/超时过短
		return "timeout-dominated failures: consider increasing -timeout, lowering -threads, or checking for filtered subnets"
	case errs > timeouts*4:
		// 错误主导：多为资源耗尽或本地网络问题
		return "error-dominated failures: check fd limit (-threads too high) or local network stack"
	default:
		return "mixed failures: consider lowering -threads and increasing -timeout"
	}
}

// reportFailureRate 阶段末失败率统计与告警，写入终端与 scan_logs。
// 无样本（scanned=0）时不输出，避免噪音。
func reportFailureRate(ctx *pipeline.Context, stage string, scanned, errs, timeouts int64, workers int) {
	if scanned <= 0 {
		return
	}
	rate := failureRate(scanned, errs, timeouts)

	summary := fmt.Sprintf("%s failure stats: scanned=%d, errors=%d, timeouts=%d, failure_rate=%.1f%%, final_workers=%d",
		stage, scanned, errs, timeouts, rate, workers)

	switch {
	case rate >= failureRateThresholdCritical:
		logScan(ctx, "ERROR", "PortScan", summary+" — CRITICAL: "+failureAdvice(errs, timeouts))
	case rate >= failureRateThresholdWarn:
		logScan(ctx, "WARN", "PortScan", summary+" — "+failureAdvice(errs, timeouts))
	default:
		logScan(ctx, "INFO", "PortScan", summary)
	}
}
