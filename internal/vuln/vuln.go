package vuln

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/scanopt"
	"ascan/internal/store"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Plugin 定义漏洞扫描插件接口
type Plugin interface {
	Name() string
	Ports() []int
	Protocols() []string // 匹配的协议名 (如 "ssh", "mysql", "redis")，优先于端口匹配
	Types() []string
	Run(ctx *PluginContext) error
}

// PluginContext 插件执行上下文
type PluginContext struct {
	Context    context.Context // Phase 11: 插件超时控制
	Target     pipeline.ServiceResult
	Config     *config.ScanConfig
	Logger     *log.Logger
	Collector  *result.Collector
	Store      *store.DB
	ScanID     int64
	PluginName string
}

const (
	TypeService = "service"
	TypeWeb     = "web"
	TypeLocal   = "local"
)

// quarantineThreshold P11：单次扫描内插件连续失败达到该次数后降级（跳过剩余任务）。
const quarantineThreshold = 3

// 失败原因类别（P14 回归加固 4.6：quarantine 决策需区分失败原因，避免误降级）。
const (
	failReasonTimeout  = "timeout"  // 插件超时（网络慢/黑洞目标）
	failReasonCanceled = "canceled" // 扫描暂停/停止/中断（不应计入降级）
	failReasonPanic    = "panic"    // 插件自身异常（最应降级）
	failReasonError    = "error"    // 其他错误（协议不匹配/认证失败等）
)

// pluginQuarantine 记录插件在本次扫描内的连续失败次数与原因分布。
// canceled 类失败不计入连续失败（扫描暂停/停止不是插件质量问题）。
type pluginQuarantine struct {
	mu      sync.Mutex
	fails   map[string]int
	reasons map[string]map[string]int // plugin -> reason -> count
}

func newPluginQuarantine() *pluginQuarantine {
	return &pluginQuarantine{
		fails:   make(map[string]int),
		reasons: make(map[string]map[string]int),
	}
}

// record 记录一次执行结果与失败原因；达到阈值返回 true（本次扫描内该插件进入降级）。
// reason 为空时按 failReasonError 处理；failReasonCanceled 不计入连续失败也不重置计数。
func (q *pluginQuarantine) record(plugin string, failed bool, reason ...string) bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if !failed {
		delete(q.fails, plugin)
		return false
	}
	r := failReasonError
	if len(reason) > 0 && reason[0] != "" {
		r = reason[0]
	}
	if q.reasons[plugin] == nil {
		q.reasons[plugin] = make(map[string]int)
	}
	q.reasons[plugin][r]++
	// 取消类失败不累计：暂停/停止/中断不是插件自身问题，不应触发降级。
	if r == failReasonCanceled {
		return false
	}
	q.fails[plugin]++
	return q.fails[plugin] >= quarantineThreshold
}

func (q *pluginQuarantine) quarantined(plugin string) bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.fails[plugin] >= quarantineThreshold
}

// reasonSummary 返回插件的失败原因分布（日志用），如 "timeout=2,error=1"。
func (q *pluginQuarantine) reasonSummary(plugin string) string {
	if q == nil {
		return ""
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	reasons := q.reasons[plugin]
	if len(reasons) == 0 {
		return ""
	}
	parts := make([]string, 0, len(reasons))
	for r, n := range reasons {
		parts = append(parts, fmt.Sprintf("%s=%d", r, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}

// Registry 插件注册表
type Registry struct {
	mu      sync.RWMutex
	plugins map[string]Plugin
}

var GlobalRegistry = &Registry{plugins: make(map[string]Plugin)}

func Register(name string, p Plugin) {
	GlobalRegistry.mu.Lock()
	defer GlobalRegistry.mu.Unlock()
	GlobalRegistry.plugins[name] = p
}

func (r *Registry) Get(name string) (Plugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.plugins[name]
	return p, ok
}

func (r *Registry) All() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.plugins))
	for name := range r.plugins {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Stage 漏洞扫描阶段
type Stage struct{}

func NewStage() *Stage { return &Stage{} }

func (s *Stage) Name() string { return "VulnScan" }

func (s *Stage) Run(ctx *pipeline.Context) (runErr error) {
	registerConfiguredPlugins(ctx)

	if ctx.Config.DisablePoc && ctx.Config.DisableBrute {
		ctx.Logger.Base("POC 和暴破均已禁用, 跳过漏洞扫描")
		return nil
	}
	pocState := "启用"
	if ctx.Config.DisablePoc {
		pocState = "禁用"
	}
	bruteState := "启用"
	if ctx.Config.DisableBrute {
		bruteState = "禁用"
	}
	ctx.Logger.Basef("VulnScan 开始: POC=%s, 弱口令检查=%s", pocState, bruteState)

	services := ctx.Services
	if len(services) == 0 && len(ctx.WebAssets) > 0 {
		services = servicesFromWebAssets(ctx.WebAssets)
		ctx.Services = append(ctx.Services, services...)
		ctx.Logger.Basef("VulnScan 已从 WebScan 资产生成 %d 个 Web 服务目标", len(services))
	}
	if len(services) == 0 {
		ctx.Logger.Base("无目标服务, 跳过漏洞扫描；弱口令检查未执行")
		return nil
	}

	// P14 回归加固：扫描级取消上下文。
	// 覆盖三层取消源：中断信号（RunContext）、全局超时、暂停/停止（ControlError 轮询）。
	// 注入 Common 后，legacy 插件以 Common.ScanContext() 替代 context.Background()
	// 派生超时，暂停/停止能真正贯穿旧插件内部；扫描结束/异常返回时统一撤销。
	scanCtx, cancelScan := s.newScanCancelContext(ctx)
	Common.SetScanContext(scanCtx)
	defer func() {
		if runErr == nil {
			runErr = vulnControlError(ctx)
		}
		if runErr != nil {
			ctx.Logger.Basef("漏洞与弱口令检查未完成: %v", runErr)
		}
		if n := atomic.LoadInt64(&ctx.IncompleteChecks); n > 0 {
			ctx.Logger.Basef("注意: %d 个插件检查未完成或异常，当前结果不代表完整检查结论", n)
		}
		cancelScan()
		Common.SetScanContext(nil)
	}()

	// Phase 9: 使用插件调度器按优先级分级执行
	if ctx.Scheduler != nil && !ctx.Config.DisablePoc {
		return s.runWithScheduler(ctx, services, newPluginQuarantine())
	}

	plugins, isCustom := resolvePlugins(ctx.Config.ScanMode)
	if len(plugins) == 0 {
		ctx.Logger.Base("无可用插件")
		return nil
	}

	ctx.Logger.Basef("使用插件: %s", strings.Join(pluginNames(plugins), ", "))

	// 构建任务列表
	type task struct {
		plugin Plugin
		target pipeline.ServiceResult
	}
	var tasks []task

	for _, svc := range services {
		if err := ctx.ControlError(); err != nil {
			return err
		}
		for _, p := range plugins {
			if isCustom || isApplicable(p, svc) {
				tasks = append(tasks, task{plugin: p, target: svc})
			}
		}
	}

	if len(tasks) == 0 {
		ctx.Logger.Base("无匹配的扫描任务")
		return nil
	}

	ctx.Logger.Basef("扫描任务: %d", len(tasks))

	// 并发执行
	threads := ctx.Config.Threads
	if threads <= 0 {
		threads = 1
	}
	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup
	var completed int64

	for _, t := range tasks {
		if err := vulnControlError(ctx); err != nil {
			wg.Wait()
			return err
		}
		select {
		case sem <- struct{}{}:
		case <-scanCtx.Done():
			wg.Wait()
			return vulnControlError(ctx)
		}
		wg.Add(1)
		go func(p Plugin, target pipeline.ServiceResult) {
			defer func() {
				<-sem
				atomic.AddInt64(&completed, 1)
				wg.Done()
			}()

			// P0-2: 插件超时控制 — 非调度器模式使用模块超时或默认 10s
			pluginTimeout := 10 * time.Second
			if ctx.Config.ModuleThreads > 0 {
				// 如果 ModuleThreads 被设置，说明用户期望更精细的控制，
				// 使用全局超时的 1/3 作为单插件超时上限
				if ctx.Config.GlobalTimeout > 0 {
					computed := ctx.Config.GlobalTimeout / 3
					if computed < pluginTimeout {
						pluginTimeout = computed
					}
				}
			}
			runPluginTask(ctx, p, target, credentialPluginTimeout(ctx.Config, p, pluginTimeout), nil)
		}(t.plugin, t.target)
	}
	wg.Wait()
	if err := vulnControlError(ctx); err != nil {
		return err
	}

	ctx.Logger.Basef("漏洞扫描完成, 执行 %d 个任务", completed)
	return nil
} // runWithScheduler 使用插件调度器按优先级分级执行
// P2-1: 每完成一个 Tier 保存 checkpoint，支持断点续扫
func (s *Stage) runWithScheduler(ctx *pipeline.Context, services []pipeline.ServiceResult, quarantine *pluginQuarantine) error {
	tiers := []struct {
		name string
		tier scanopt.PluginTier
	}{
		{"信息收集", scanopt.TierInfoCollection},
		{"漏洞检测", scanopt.TierVulnDetection},
		{"弱口令爆破", scanopt.TierBruteForce},
		{"深度探测", scanopt.TierDeepFingerprint},
	}

	// P2-1: 加载断点，恢复已执行的插件记录
	resumedFromTier := 0
	var allExecutedKeys []string
	if ctx.Store != nil && ctx.ScanID > 0 {
		if cp, err := ctx.Store.GetLatestCheckpoint(ctx.ScanID); err == nil && cp != nil && cp.Stage == "VulnScan" {
			// 从 state 中恢复已执行的插件列表
			var state struct {
				ExecutedTasks []string `json:"executed_tasks"`
				CompletedTier int      `json:"completed_tier"`
			}
			if json.Unmarshal([]byte(cp.State), &state) == nil {
				for _, key := range state.ExecutedTasks {
					if strings.Contains(key, "|") {
						ctx.Scheduler.MarkExecutedKey(key)
						continue
					}
					parts := strings.SplitN(key, ":", 2)
					if len(parts) == 2 {
						var port int
						fmt.Sscanf(parts[1], "%d", &port)
						ctx.Scheduler.MarkExecutedForAll(parts[0], port)
					}
				}
				resumedFromTier = state.CompletedTier
				allExecutedKeys = append(allExecutedKeys, state.ExecutedTasks...)
				ctx.Logger.Basef("VulnScan 恢复: 从 Tier %d 继续, 已恢复 %d 个已执行任务",
					resumedFromTier+1, len(state.ExecutedTasks))
			}
		}
	}

	var totalCompleted int64
	var executedMu sync.Mutex
	firstIncompleteTier := len(tiers)

	for tierIdx, t := range tiers {
		if err := vulnControlError(ctx); err != nil {
			return err
		}
		if t.tier == scanopt.TierBruteForce {
			if ctx.Config.DisableBrute {
				ctx.Logger.Base("弱口令检查: 已禁用")
			} else {
				ctx.Logger.Base("弱口令检查: 已启用，按识别到的服务执行")
			}
		}
		// P2-1: 跳过已完成的 Tier
		if tierIdx < resumedFromTier {
			ctx.Logger.Basef("[%s] 跳过（已完成）", t.name)
			continue
		}

		tierPlugins := ctx.Scheduler.GetPluginsByTier(t.tier)
		if len(tierPlugins) == 0 {
			continue
		}

		// 构建该级别的插件列表
		var plugins []Plugin
		for _, tp := range tierPlugins {
			if p, ok := GlobalRegistry.Get(tp.Name); ok {
				plugins = append(plugins, p)
			}
		}

		if len(plugins) == 0 {
			continue
		}

		// P11: 本次扫描内连续失败达到阈值的插件进入降级，剩余任务跳过
		var active []Plugin
		for _, p := range plugins {
			if quarantine.quarantined(p.Name()) {
				ctx.Logger.Basef("[%s] 插件 %s 连续失败达到阈值，本次扫描降级跳过", t.name, p.Name())
				continue
			}
			active = append(active, p)
		}
		plugins = active
		if len(plugins) == 0 {
			continue
		}

		// 构建任务列表
		type task struct {
			plugin Plugin
			target pipeline.ServiceResult
		}
		var tasks []task

		for _, svc := range services {
			if err := ctx.ControlError(); err != nil {
				return err
			}
			for _, p := range plugins {
				if isApplicable(p, svc) {
					// 检查调度器是否允许执行（断点恢复时会跳过已执行的）
					if ctx.Scheduler.ShouldExecute(p.Name(), svc.Host, svc.Port) {
						tasks = append(tasks, task{plugin: p, target: svc})
					}
				}
			}
		}

		if len(tasks) == 0 {
			if t.tier == scanopt.TierBruteForce && !ctx.Config.DisableBrute {
				ctx.Logger.Base("弱口令检查: 无匹配的服务任务，未执行口令尝试")
			}
			continue
		}

		tierCfg := ctx.Scheduler.GetTierConfig(t.tier)
		if tierCfg == nil {
			continue
		}
		concurrency := tierCfg.MaxConcurrency
		if concurrency > ctx.Config.Threads {
			concurrency = ctx.Config.Threads
		}
		if concurrency <= 0 {
			concurrency = 1
		}

		ctx.Logger.Basef("[%s] 插件: %d, 任务: %d, 并发: %d",
			t.name, len(plugins), len(tasks), concurrency)

		// 并发执行该级别的任务
		sem := make(chan struct{}, concurrency)
		var wg sync.WaitGroup
		incompleteBefore := atomic.LoadInt64(&ctx.IncompleteChecks)

		for _, task := range tasks {
			if err := vulnControlError(ctx); err != nil {
				wg.Wait()
				return err
			}
			select {
			case sem <- struct{}{}:
			case <-Common.ScanContext().Done():
				wg.Wait()
				return vulnControlError(ctx)
			}
			wg.Add(1)
			go func(p Plugin, target pipeline.ServiceResult) {
				defer func() {
					<-sem
					atomic.AddInt64(&totalCompleted, 1)
					wg.Done()
				}()

				// P0-2: 插件超时控制 — 使用调度器分级配置
				pluginTimeout := tierCfg.PluginTimeout
				if pluginTimeout <= 0 {
					pluginTimeout = 10 * time.Second
				}
				runPluginTask(ctx, p, target, credentialPluginTimeout(ctx.Config, p, pluginTimeout), func(name string, failed bool, reason string) {
					if !failed {
						ctx.Scheduler.MarkExecuted(name, target.Host, target.Port)
						executedMu.Lock()
						allExecutedKeys = append(allExecutedKeys, scanopt.PluginExecutionKey(name, target.Host, target.Port))
						executedMu.Unlock()
					}
					// A dictionary budget expiring on one host is not a broken plugin.
					if failed && reason == failReasonTimeout && PluginCapability(p) == ServiceCapCredential {
						return
					}
					if quarantine.record(name, failed, reason) {
						ctx.Logger.Basef("插件 %s 连续失败达到阈值(%d，原因: %s)，本次扫描剩余任务降级跳过", name, quarantineThreshold, quarantine.reasonSummary(name))
					}
				})
			}(task.plugin, task.target)
		}
		wg.Wait()
		if atomic.LoadInt64(&ctx.IncompleteChecks) > incompleteBefore && tierIdx < firstIncompleteTier {
			firstIncompleteTier = tierIdx
		}
		if ctx.Store != nil && ctx.ScanID > 0 {
			checkpointTier := tierIdx
			if firstIncompleteTier <= checkpointTier {
				checkpointTier = firstIncompleteTier - 1
			}
			saveVulnScanCheckpoint(ctx, checkpointTier, allExecutedKeys)
		}
		if err := vulnControlError(ctx); err != nil {
			return err
		}

		if failed := atomic.LoadInt64(&ctx.IncompleteChecks) - incompleteBefore; failed > 0 {
			ctx.Logger.Basef("[%s] 已结束，%d 个检查未完成/异常", t.name, failed)
		} else {
			ctx.Logger.Basef("[%s] 完成", t.name)
		}
	}

	ctx.Logger.Basef("漏洞扫描完成, 执行 %d 个任务", totalCompleted)
	return nil
}

func vulnControlError(ctx *pipeline.Context) error {
	if err := ctx.ControlError(); err != nil {
		return err
	}
	if err := Common.ScanContext().Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return pipeline.ErrStageTimeout
		}
		return err
	}
	return ctx.BaseContext().Err()
}

// newScanCancelContext 构建覆盖三层取消源的扫描级上下文：
// 1. RunContext（Ctrl+C 中断信号）；
// 2. GlobalTimeout（全局超时，> 0 时启用）；
// 3. 暂停/停止（ControlError 轮询 DB 状态，100ms 间隔，阶段退出时停止轮询）。
// 返回的 cancel 必须在 VulnScan 阶段退出时调用，避免轮询 goroutine 泄漏。
func (s *Stage) newScanCancelContext(ctx *pipeline.Context) (context.Context, context.CancelFunc) {
	base := ctx.BaseContext()
	if ctx.Config != nil && ctx.Config.GlobalTimeout > 0 {
		timeoutCtx, timeoutCancel := context.WithTimeout(base, ctx.Config.GlobalTimeout)
		base = timeoutCtx
		scanCtx, cancel := context.WithCancel(base)
		go pollControl(ctx, scanCtx, cancel)
		// 合并 cancel：阶段退出时同时停止轮询、释放取消传播与超时计时器。
		return scanCtx, func() {
			cancel()
			timeoutCancel()
		}
	}
	scanCtx, cancel := context.WithCancel(base)
	go pollControl(ctx, scanCtx, cancel)
	return scanCtx, cancel
}

// pollControl 轮询暂停/停止状态，命中时取消扫描级上下文；
// scanCtx 结束（阶段退出/全局超时）时轮询自行退出。
func pollControl(ctx *pipeline.Context, scanCtx context.Context, cancel context.CancelFunc) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-scanCtx.Done():
			return
		case <-ticker.C:
			if err := ctx.ControlError(); err != nil {
				cancel()
				return
			}
		}
	}
}

// runPluginTask 执行单个插件任务。
// P14 回归加固 4.6：onIssue 回调携带失败原因类别（timeout/canceled/panic/error），
// quarantine 据此决定是否降级（canceled 不计入）。
func credentialPluginTimeout(cfg *config.ScanConfig, p Plugin, fallback time.Duration) time.Duration {
	if PluginCapability(p) == ServiceCapCredential {
		return cfg.CredentialTimeout()
	}
	return fallback
}

func runPluginTask(ctx *pipeline.Context, p Plugin, target pipeline.ServiceResult, pluginTimeout time.Duration, onIssue func(name string, failed bool, reason string)) {
	if pluginTimeout <= 0 {
		pluginTimeout = 10 * time.Second
	}
	start := time.Now()
	// P14 回归加固：插件超时父上下文优先使用扫描级取消上下文（覆盖中断/全局超时/暂停停止），
	// 未注入时（单元测试/独立运行）退化为 BaseContext。
	parent := Common.ScanContext()
	if parent == context.Background() && ctx != nil {
		parent = ctx.BaseContext()
	}
	pluginCtx, pluginCancel := context.WithTimeout(parent, pluginTimeout)
	defer pluginCancel()

	pctx := &PluginContext{
		Context:    pluginCtx,
		Target:     target,
		Config:     ctx.Config,
		Logger:     ctx.Logger,
		Collector:  ctx.Collector,
		Store:      ctx.Store,
		ScanID:     ctx.ScanID,
		PluginName: p.Name(),
	}

	failed := false
	failReason := ""
	defer func() {
		if r := recover(); r != nil {
			failed = true
			failReason = failReasonPanic
			msg := fmt.Sprintf("插件 %s 扫描 %s:%d panic: %v", p.Name(), target.Host, target.Port, r)
			logPluginIssue(ctx, log.LevelError, msg)
		}
		if onIssue != nil {
			onIssue(p.Name(), failed, failReason)
		}
		if failed {
			atomic.AddInt64(&ctx.IncompleteChecks, 1)
		}
	}()

	err := p.Run(pctx)
	if err == nil {
		err = pluginCtx.Err()
	}
	if err != nil {
		failed = true
		// P14 回归加固 4.6：区分失败原因 —— 取消/超时/其他错误分别归类。
		switch {
		case pctx.Context.Err() == context.Canceled && parent.Err() != nil:
			// 父上下文被取消（暂停/停止/中断）传播到插件，非插件质量问题
			failReason = failReasonCanceled
			msg := fmt.Sprintf("插件 %s 扫描 %s:%d 被取消: %v", p.Name(), target.Host, target.Port, err)
			logPluginIssue(ctx, log.LevelDebug, msg)
		case pluginCtx.Err() == context.DeadlineExceeded:
			failReason = failReasonTimeout
			msg := fmt.Sprintf("插件 %s 扫描 %s:%d 超时(%v)，检查未完成，不能判定无漏洞/弱口令", p.Name(), target.Host, target.Port, pluginTimeout)
			logPluginIssue(ctx, "TIMEOUT", msg)
		default:
			failReason = failReasonError
			msg := fmt.Sprintf("插件 %s 扫描 %s:%d 错误: %v", p.Name(), target.Host, target.Port, err)
			logPluginIssue(ctx, log.LevelDebug, msg)
		}
		return
	}
	if cost := time.Since(start); cost > pluginTimeout/2 && pluginTimeout >= 2*time.Second {
		logPluginIssue(ctx, log.LevelDebug,
			fmt.Sprintf("插件 %s 扫描 %s:%d 耗时 %v", p.Name(), target.Host, target.Port, cost.Round(time.Millisecond)))
	}
}

func logPluginIssue(ctx *pipeline.Context, level, msg string) {
	if ctx == nil || msg == "" {
		return
	}
	if ctx.Logger != nil {
		switch level {
		case "TIMEOUT", "WARN":
			ctx.Logger.Basef("[WARN] %s", msg)
		case log.LevelError:
			ctx.Logger.Errorf("%s", msg)
		case log.LevelInfo:
			ctx.Logger.Infof("%s", msg)
		case log.LevelSuccess:
			ctx.Logger.Successf("%s", msg)
		default:
			ctx.Logger.Debugf("%s", msg)
		}
	}
	if ctx.Store != nil && ctx.ScanID > 0 {
		_ = ctx.Store.AddLog(ctx.ScanID, level, "VulnScan", msg)
	}
}

func registerConfiguredPlugins(ctx *pipeline.Context) {
	if ctx == nil || ctx.Config == nil || !ctx.Config.EnableNuclei {
		return
	}
	if p := NewNucleiPlugin(ctx.Config, ctx.Logger); p != nil {
		Register(p.Name(), p)
	}
}

// saveVulnScanCheckpoint 保存 VulnScan 断点
func saveVulnScanCheckpoint(ctx *pipeline.Context, completedTier int, executedKeys []string) {
	state := map[string]any{
		"executed_tasks": executedKeys,
		"completed_tier": completedTier + 1, // 下次从 Tier+1 开始
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, "VulnScan",
		map[string]any{"completed": len(executedKeys)},
		map[string]any{},
		state)
}

func resolvePlugins(scanMode string) ([]Plugin, bool) {
	if scanMode == "" || scanMode == "all" {
		var all []Plugin
		for _, name := range GlobalRegistry.All() {
			p, _ := GlobalRegistry.Get(name)
			all = append(all, p)
		}
		return all, false
	}

	// 自定义模式
	var plugins []Plugin
	for _, name := range strings.Split(scanMode, ",") {
		name = strings.TrimSpace(name)
		if p, ok := GlobalRegistry.Get(name); ok {
			plugins = append(plugins, p)
		}
	}
	return plugins, true
}

func isApplicable(p Plugin, svc pipeline.ServiceResult) bool {
	for _, t := range p.Types() {
		if t == TypeLocal {
			return false
		}
	}

	// 协议匹配优先：如果 ServiceScan 已识别出协议，按协议匹配
	if svc.Service != "" && svc.Service != "unknown" {
		protocols := p.Protocols()
		if len(protocols) > 0 {
			svcLower := strings.ToLower(svc.Service)
			for _, proto := range protocols {
				if strings.ToLower(proto) == svcLower {
					return true
				}
			}
			// 协议已识别但不匹配此插件
			return false
		}
	}

	// 回退：协议未识别或插件未声明协议时，按端口匹配
	ports := p.Ports()
	if len(ports) == 0 {
		return true
	}
	for _, pp := range ports {
		if pp == svc.Port {
			return true
		}
	}
	return false
}

func servicesFromWebAssets(assets []pipeline.WebAsset) []pipeline.ServiceResult {
	seen := make(map[string]struct{}, len(assets))
	services := make([]pipeline.ServiceResult, 0, len(assets))
	for _, asset := range assets {
		if asset.Host == "" || asset.Port <= 0 {
			continue
		}
		service := strings.ToLower(strings.TrimSpace(asset.Scheme))
		if service == "" {
			service = "http"
		}
		key := asset.Host + "|" + fmt.Sprint(asset.Port) + "|" + service + "|" + asset.URL
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		extras := map[string]string{
			"protocol": service,
			"url":      asset.URL,
			"method":   "webscan",
		}
		if asset.Title != "" {
			extras["title"] = asset.Title
		}
		if asset.Server != "" {
			extras["server"] = asset.Server
		}
		services = append(services, pipeline.ServiceResult{
			Host:    asset.Host,
			Port:    asset.Port,
			Service: service,
			Version: asset.Server,
			Extras:  extras,
		})
	}
	return services
}

func pluginNames(plugins []Plugin) []string {
	names := make([]string, len(plugins))
	for i, p := range plugins {
		names[i] = p.Name()
	}
	return names
}

// SaveVuln 辅助函数：插件内部保存漏洞结果
func SaveVuln(ctx *PluginContext, host string, port int, vulnType, detail string) {
	if ctx == nil || ctx.Collector == nil {
		return
	}
	_ = ctx.Collector.Add(&result.Result{
		Time:   time.Now(),
		Type:   result.VULN,
		Host:   host,
		Port:   port,
		Status: vulnType,
		Details: map[string]any{
			"plugin": pluginContextName(ctx),
			"type":   vulnType,
			"detail": detail,
		},
	})
	if ctx.Logger != nil {
		ctx.Logger.Successf("%s %s:%d %s", vulnType, host, port, detail)
	}
}

func pluginContextName(ctx *PluginContext) string {
	if ctx == nil {
		return ""
	}
	if ctx.PluginName != "" {
		return ctx.PluginName
	}
	if ctx.Target.Service != "" {
		return ctx.Target.Service
	}
	return "unknown"
}

// CheckErr 检查是否为需要重试的临时错误
func CheckErr(err error) bool {
	if err == nil {
		return false
	}
	retryKeywords := []string{
		"closed by the remote host", "too many connections",
		"eof", "connection attempt failed",
		"established connection failed", "unable to read",
		"no pg_hba.conf entry", "no connection could be made",
		"invalid packet size", "bad connection",
	}
	errLower := strings.ToLower(err.Error())
	for _, kw := range retryKeywords {
		if strings.Contains(errLower, kw) {
			time.Sleep(time.Second)
			return true
		}
	}
	return false
}

// BruteResult 暴破结果
type BruteResult struct {
	Success  bool
	Username string
	Password string
	Detail   string
}

// RunBrute 通用暴破框架
func RunBrute(ctx *PluginContext, protocol string, tryFunc func(host string, port int, user, pass string) (bool, string)) {
	if ctx.Config.DisableBrute {
		return
	}

	host := ctx.Target.Host
	port := ctx.Target.Port
	users := ctx.Config.Usernames[protocol]
	passwords := ctx.Config.Passwords

	if len(users) == 0 {
		return
	}

	maxRetries := ctx.Config.MaxRetries

	for _, user := range users {
		for _, pass := range passwords {
			realPass := strings.ReplaceAll(pass, "{user}", user)

			var success bool
			var detail string
			for retry := 0; retry < maxRetries; retry++ {
				success, detail = tryFunc(host, port, user, realPass)
				if success {
					break
				}
				if detail != "" && !isRetryable(detail) {
					break
				}
			}

			if success {
				SaveVuln(ctx, host, port, fmt.Sprintf("%s-weakpass", protocol),
					fmt.Sprintf("用户名: %s 密码: %s %s", user, realPass, detail))
				return
			}
		}
	}
}

func isRetryable(detail string) bool {
	lower := strings.ToLower(detail)
	return strings.Contains(lower, "timeout") || strings.Contains(lower, "connection")
}
