package pipeline

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// =============================================================================
// 并行阶段流水线 — 按网段分组，网段间并行执行
//
// 核心思想：
//   原始 Pipeline: Discovery → PortScan → ServiceScan → VulnScan（串行，所有主机）
//   并行 Pipeline: 按 /24 网段分组，每个网段独立走完 4 个阶段，
//                  不同网段之间并行执行，阶段间数据互不干扰。
//
// 适用场景：大规模扫描（>500 主机，跨多个 /24 网段）
// =============================================================================

// SubnetGroup 按 /24 网段分组的主机列表
type SubnetGroup struct {
	Prefix string   // /24 前缀，如 "10.1.1"
	Hosts  []string // 该网段下的主机
}

// ConcurrentPipeline 并行阶段流水线
type ConcurrentPipeline struct {
	stages []Stage
	ctx    *Context
	maxPar int // 最大并行网段数
}

// NewConcurrentPipeline 创建并行流水线
func NewConcurrentPipeline(ctx *Context, maxParallel int) *ConcurrentPipeline {
	if maxParallel <= 0 {
		maxParallel = 8
	}
	return &ConcurrentPipeline{
		ctx:    ctx,
		maxPar: maxParallel,
	}
}

// AddStage 添加阶段（按顺序执行）
func (cp *ConcurrentPipeline) AddStage(s Stage) {
	cp.stages = append(cp.stages, s)
}

// Run 执行并行流水线
func (cp *ConcurrentPipeline) Run() error {
	if len(cp.stages) == 0 {
		return nil
	}

	allHosts := cp.ctx.AliveHosts
	seededFromAlive := len(allHosts) > 0
	if len(allHosts) == 0 {
		allHosts = cp.ctx.Config.Targets
	}
	if len(allHosts) == 0 {
		cp.ctx.Logger.Base("concurrent pipeline has no host targets, falling back to serial pipeline")
		p := New(cp.ctx)
		for _, s := range cp.stages {
			p.AddStage(s)
		}
		return p.Run()
	}

	// 按 /24 网段分组
	groups := groupBySubnet(allHosts)
	// Explicit host:port inputs belong to one subnet only, including explicit-only subnets.
	hostPortsBySubnet := make(map[string][]string)
	knownGroups := make(map[string]bool, len(groups))
	for _, group := range groups {
		knownGroups[group.Prefix] = true
	}
	for _, hp := range cp.ctx.Config.HostPorts {
		host, _, err := net.SplitHostPort(hp)
		if err != nil {
			continue
		}
		prefix := subnetPrefix24(host)
		if prefix == "" {
			prefix = "_other"
		}
		hostPortsBySubnet[prefix] = append(hostPortsBySubnet[prefix], hp)
		if !knownGroups[prefix] {
			groups = append(groups, SubnetGroup{Prefix: prefix})
			knownGroups[prefix] = true
		}
	}

	if len(groups) <= 1 {
		// 只有 1 个网段或无法分组，回退到串行 Pipeline
		cp.ctx.Logger.Basef("subnet groups: %d, falling back to serial pipeline", len(groups))
		p := New(cp.ctx)
		for _, s := range cp.stages {
			p.AddStage(s)
		}
		return p.Run()
	}

	cp.ctx.Logger.Basef("concurrent pipeline: %d subnets, max_parallel=%d, total_hosts=%d",
		len(groups), cp.maxPar, len(allHosts))

	// 并发控制
	sem := make(chan struct{}, cp.maxPar)
	var wg sync.WaitGroup

	// 共享计数器
	var totalOpenPorts int64
	var totalServices int64
	var mergeMu sync.Mutex

	// 子网并行执行后统一合并结果，避免主 Context 保留空的阶段数据。
	cp.ctx.AliveHosts = nil
	cp.ctx.OpenPorts = nil
	cp.ctx.Services = nil
	cp.ctx.WebAssets = nil

	// Service and vulnerability stages consume the merged assets once. Legacy plugins
	// share process state, so running their stages in each subnet can cancel each other.
	parallelStages := cp.stages
	var followupStages []Stage
	for i, stage := range cp.stages {
		if stage.Name() == "PortScan" {
			parallelStages = cp.stages[:i+1]
			followupStages = cp.stages[i+1:]
			break
		}
	}

	// 每个网段的错误
	var firstErr error
	var errOnce sync.Once

	for i, group := range groups {
		wg.Add(1)
		sem <- struct{}{}

		go func(g SubnetGroup, idx int) {
			defer func() {
				if r := recover(); r != nil {
					cp.ctx.Logger.Errorf("[subnet %s] panic: %v", g.Prefix, r)
					errOnce.Do(func() { firstErr = fmt.Errorf("subnet %s panic: %v", g.Prefix, r) })
				}
				<-sem
				wg.Done()
			}()

			start := time.Now()

			// 为该网段创建独立的 Context（共享组件引用，独立数据）
			subCfg := *cp.ctx.Config
			subCfg.Targets = append([]string(nil), g.Hosts...)
			subCfg.HostPorts = append([]string(nil), hostPortsBySubnet[g.Prefix]...)
			subCtx := &Context{
				RunContext:  cp.ctx.BaseContext(),
				Config:      &subCfg,
				Logger:      cp.ctx.Logger,
				Collector:   cp.ctx.Collector,
				Store:       cp.ctx.Store,
				ScanID:      cp.ctx.ScanID,
				ConnPool:    cp.ctx.ConnPool,
				DNSCache:    cp.ctx.DNSCache,
				Scheduler:   cp.ctx.Scheduler,
				ProxyDialer: cp.ctx.ProxyDialer,
				Tracker:     cp.ctx.Tracker,
			}
			if seededFromAlive {
				subCtx.AliveHosts = append([]string(nil), g.Hosts...)
			}
			defer func() {
				mergeMu.Lock()
				cp.ctx.AliveHosts = append(cp.ctx.AliveHosts, subCtx.AliveHosts...)
				cp.ctx.OpenPorts = append(cp.ctx.OpenPorts, subCtx.OpenPorts...)
				cp.ctx.Services = append(cp.ctx.Services, subCtx.Services...)
				cp.ctx.WebAssets = append(cp.ctx.WebAssets, subCtx.WebAssets...)
				mergeMu.Unlock()
			}()

			cp.ctx.Logger.Basef("[subnet %s] started: %d hosts", g.Prefix, len(g.Hosts))

			// 按顺序执行该网段的阶段
			for j, stage := range parallelStages {
				if err := cp.ctx.ControlError(); err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}

				name := stage.Name()
				cp.ctx.Logger.Basef("[subnet %s] stage started: %s", g.Prefix, name)
				if err := stage.Run(subCtx); err != nil {
					cp.ctx.Logger.Errorf("[subnet %s] stage %s failed: %v", g.Prefix, name, err)
					errOnce.Do(func() { firstErr = fmt.Errorf("subnet %s stage %s: %w", g.Prefix, name, err) })
					return
				}

				// 阶段间数据传递：下一阶段需要前一阶段的输出
				// Discovery → subCtx.AliveHosts
				// PortScan → subCtx.OpenPorts
				// ServiceScan → subCtx.Services
				_ = j // 阶段索引用于日志
			}

			// 收集该网段的结果统计
			openPorts := len(subCtx.OpenPorts)
			services := len(subCtx.Services)
			atomic.AddInt64(&totalOpenPorts, int64(openPorts))
			atomic.AddInt64(&totalServices, int64(services))

			// 漏洞数从 Collector 统计（VulnScan 已写入）
			// 这里用服务数近似（精确统计需要遍历 Collector，开销大）

			cp.ctx.Logger.Basef("[subnet %s] completed: %d hosts, %d open_ports, %d services, cost=%v",
				g.Prefix, len(g.Hosts), openPorts, services, time.Since(start).Round(time.Millisecond))

		}(group, i)
	}

	wg.Wait()

	// 合并所有网段的结果到主 Context
	cp.ctx.Logger.Basef("concurrent pipeline completed: %d subnets, total_open_ports=%d, total_services=%d",
		len(groups), atomic.LoadInt64(&totalOpenPorts), atomic.LoadInt64(&totalServices))

	if firstErr != nil {
		return firstErr
	}
	if len(followupStages) > 0 {
		followup := New(cp.ctx)
		for _, stage := range followupStages {
			followup.AddStage(stage)
		}
		return followup.Run()
	}
	return nil
}

// =============================================================================
// 网段分组工具
// =============================================================================

// groupBySubnet 按 /24 前缀将主机分组
func groupBySubnet(hosts []string) []SubnetGroup {
	groupMap := make(map[string][]string)
	seen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		prefix := subnetPrefix24(h)
		if prefix == "" {
			prefix = "_other"
		}
		groupMap[prefix] = append(groupMap[prefix], h)
	}

	groups := make([]SubnetGroup, 0, len(groupMap))
	for prefix, h := range groupMap {
		groups = append(groups, SubnetGroup{Prefix: prefix, Hosts: h})
	}

	// 按前缀排序，保证输出稳定
	sort.Slice(groups, func(i, j int) bool {
		return groups[i].Prefix < groups[j].Prefix
	})

	return groups
}

// subnetPrefix24 提取 IP 的 /24 前缀（如 "10.1.1"）
func subnetPrefix24(ip string) string {
	// 处理 IPv4
	if idx := strings.LastIndex(ip, "."); idx > 0 {
		return ip[:idx]
	}
	return ""
}

// GroupBySubnet 导出版本，供外部使用
func GroupBySubnet(hosts []string) []SubnetGroup {
	return groupBySubnet(hosts)
}

// FormatSubnetSummary 格式化网段分组摘要
func FormatSubnetSummary(groups []SubnetGroup) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("subnet groups: %d\n", len(groups)))
	for _, g := range groups {
		b.WriteString(fmt.Sprintf("  %s: %d hosts\n", g.Prefix, len(g.Hosts)))
	}
	return b.String()
}
