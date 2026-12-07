package Plugins

/*
legacy_bridge.go - Common 全局态 → 原生 PluginContext 的扫描级并发桥

解决的问题（替代旧 wrap() 的全程互斥方案）：
- 旧实现 wrap() 用 legacyCommonMu 覆盖整个插件执行期，所有 ~55 个旧插件
  在整个扫描期间被串行化成并发 1，扫描吞吐被彻底压死。
- 旧实现每个任务各自 SetResultSink/SetLogSink，并发下 install/restore 互相
  覆盖（后启动任务的 restore 会把先完成任务的 sink 恢复成过期的旧值）。
- SyncToCommon 每任务重复执行，且与 sink 恢复顺序耦合。

设计：
- sink 只安装一次（进程生命周期内 sync.Once），内部每次调用动态解析
  当前 bridge 状态，天然支持多代扫描。
- 配置同步（SyncToCommon）只在“任务数 0→1”的代际边界执行，此时没有
  插件在读取 Common 全局变量，写入安全；同一扫描内的并发任务共享同一
  份配置快照。
- 每个进入 wrap 的任务注册到任务表（goroutine id + host 两个索引），
  Common.SaveResult / Common.Log* 通过调用方 goroutine id 精确路由，
  插件内部自旋出的 helper goroutine 退化为 host 匹配或最近任务启发式。
- 结果写统一 Collector（bridge 持有），日志路由到 ctx.Logger/Store。
- bridge 未激活时：结果返回错误（与旧“输出未初始化”行为一致），
  日志返回 false 落回 Common 原生打印。

注意：本文件只做桥接，不改变任何插件自身的检测逻辑。
*/

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/result"
	"ascan/internal/store"
	"ascan/internal/vuln"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// errLegacyBridgeInactive bridge 未激活时 SaveResult 的错误。
// 与旧行为一致（Common.ResultOutput 未初始化时结果丢失）。
var errLegacyBridgeInactive = errors.New("legacy bridge inactive: Common.SaveResult called outside a bridged plugin task")

// legacyTask 一次插件任务在桥内的注册记录。
type legacyTask struct {
	ctx  *vuln.PluginContext
	goid uint64

	// abandonedAt 非 nil 表示 wrap 已放弃本任务（插件超时或扫描取消），
	// 但插件体内的 goroutine（fn 所在的 worker 及其派生 goroutine）仍在运行。
	// nil 表示正常退出。
	abandonedAt atomic.Pointer[time.Time]
	// finished 由 worker goroutine 出口置位；abandoned 但长时间未 finished
	// 的任务即拖尾任务（overrun 用 abandonedAt 与 finish 时间差量化）。
	finished atomic.Bool
}

// legacyBridgeState 一代扫描的桥状态。
// collector/logger/store/scanID 在同一次扫描内对所有任务相同；
// cfg 记录已同步的配置指针，用于代际变更检测。
type legacyBridgeState struct {
	collector *result.Collector
	logger    *log.Logger
	store     *store.DB
	scanID    int64
	cfg       *config.ScanConfig

	tasks  map[*legacyTask]struct{}
	byHost map[string]map[*legacyTask]struct{}

	// draining 已被 wrap 放弃（超时/取消）但插件 goroutine 仍在运行的任务。
	// 按 goroutine id 索引：拖尾 goroutine 迟到调用 SaveResult/Log 时可精确归属。
	draining map[uint64]*legacyTask

	// recent 最近进入的任务，用于 helper goroutine 日志路由的启发式回退。
	recent atomic.Pointer[legacyTask]

	// trails 拖尾统计：插件名 → 超时放弃次数/拖尾 goroutine 结束次数/迟到结果数/最大与累计 overrun。
	trails map[string]*LegacyTrailStat
}

var (
	legacySinksOnce sync.Once
	legacyMu        sync.Mutex
	legacyBridge    *legacyBridgeState

	// legacyTrails 跨扫描代累计的拖尾统计（进程生命周期），
	// 桥状态可被多代扫描重建，统计独立保存避免丢数。
	legacyTrails = map[string]*LegacyTrailStat{}
)

// LegacyTrailStat 单个旧插件的超时拖尾统计。
type LegacyTrailStat struct {
	Plugin        string        `json:"plugin"`
	Abandoned     int64         `json:"abandoned"`              // 被超时/取消放弃的任务数
	TrailEnded    int64         `json:"trail_ended"`            // 放弃后拖尾 goroutine 最终结束数
	LateResults   int64         `json:"late_results"`           // 拖尾期间迟到写入的结果数
	MaxOverrun    time.Duration `json:"max_overrun_ns"`         // 拖尾 goroutine 最长存活（放弃后）
	TotalOverrun  time.Duration `json:"total_overrun_ns"`       // 累计 overrun
	LastAbandoned time.Time     `json:"last_abandoned,omitempty"` // 最近一次放弃时间
}

// overruns 供出口汇总（必须在 legacyMu 锁内调用）。
func (s *LegacyTrailStat) recordEnd(overrun time.Duration) {
	s.TrailEnded++
	if overrun > s.MaxOverrun {
		s.MaxOverrun = overrun
	}
	s.TotalOverrun += overrun
}

// avgOverrun 平均拖尾时长。
func (s *LegacyTrailStat) avgOverrun() time.Duration {
	if s.TrailEnded == 0 {
		return 0
	}
	return s.TotalOverrun / time.Duration(s.TrailEnded)
}

// recordTrailEnd 拖尾 goroutine 结束上报（锁内变更，避免统计字段数据竞争）。
func recordTrailEnd(name string, overrun time.Duration) {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	trailStatLocked(name).recordEnd(overrun)
}

// recordTrailLateResult 迟到结果上报。
func recordTrailLateResult(name string) {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	trailStatLocked(name).LateResults++
}

// trailStatLocked 取（或建）插件统计项（调用方持锁）。
func trailStatLocked(name string) *LegacyTrailStat {
	stat := legacyTrails[name]
	if stat == nil {
		stat = &LegacyTrailStat{Plugin: name}
		legacyTrails[name] = stat
	}
	return stat
}

// enterLegacy 注册一个旧插件任务到桥，必要时完成代际配置同步。
// 返回 nil 仅当 ctx 为 nil。
func enterLegacy(ctx *vuln.PluginContext) *legacyTask {
	if ctx == nil {
		return nil
	}
	legacySinksOnce.Do(func() {
		Common.SetResultSink(legacyResultSink)
		Common.SetLogSink(legacyLogSink)
	})

	t := &legacyTask{ctx: ctx, goid: currentGoroutineID()}

	legacyMu.Lock()
	b := legacyBridge
	if b == nil {
		b = &legacyBridgeState{}
		legacyBridge = b
	}
	if b.draining == nil {
		b.draining = make(map[uint64]*legacyTask)
	}
	if b.trails == nil {
		b.trails = legacyTrails
	}
	// 代际同步：无活跃任务（0→1）或配置指针变化时重写 Common 全局变量。
	// 此时没有插件在读 Common，写入安全。
	first := len(b.tasks) == 0
	if first || b.cfg != ctx.Config {
		if ctx.Config != nil {
			SyncToCommon(ctx.Config)
		}
		b.cfg = ctx.Config
	}
	b.collector = ctx.Collector
	b.logger = ctx.Logger
	b.store = ctx.Store
	b.scanID = ctx.ScanID

	if b.tasks == nil {
		b.tasks = make(map[*legacyTask]struct{})
	}
	if b.byHost == nil {
		b.byHost = make(map[string]map[*legacyTask]struct{})
	}
	b.tasks[t] = struct{}{}
	host := ctx.Target.Host
	if host == "" {
		host = "*"
	}
	m := b.byHost[host]
	if m == nil {
		m = make(map[*legacyTask]struct{})
		b.byHost[host] = m
	}
	m[t] = struct{}{}
	b.recent.Store(t)
	legacyMu.Unlock()
	return t
}

// abandonLegacy 标记任务被放弃（wrap 在 ctx 超时/取消时调用）。
// 任务从活跃表移入 drain 表：拖尾 goroutine 的迟到调用仍可按 goid 精确归属，
// 并计入该插件的拖尾统计。
func abandonLegacy(t *legacyTask) {
	if t == nil {
		return
	}
	now := time.Now()
	t.abandonedAt.Store(&now)

	legacyMu.Lock()
	defer legacyMu.Unlock()
	b := legacyBridge
	if b == nil {
		return
	}
	// 从活跃表移除（结果/日志路由不再考虑它），移入 drain 表。
	delete(b.tasks, t)
	host := "*"
	if t.ctx != nil && t.ctx.Target.Host != "" {
		host = t.ctx.Target.Host
	}
	if m := b.byHost[host]; m != nil {
		delete(m, t)
		if len(m) == 0 {
			delete(b.byHost, host)
		}
	}
	if b.draining == nil {
		b.draining = make(map[uint64]*legacyTask)
	}
	b.draining[t.goid] = t

	stat := trailStatLocked(legacyTaskName(t))
	stat.Abandoned++
	stat.LastAbandoned = now
}

// finishLegacy 由 worker goroutine 出口调用：上报拖尾时长并从 drain 表移除。
// CAS 保证全进程只结算一次（worker defer 是唯一结算点，避免 wrap 侧重复计数）。
// 正常退出（未放弃）no-op。
func finishLegacy(t *legacyTask) {
	if t == nil {
		return
	}
	if !t.finished.CompareAndSwap(false, true) {
		return
	}
	abandonedAt := t.abandonedAt.Load()
	if abandonedAt == nil {
		return // 正常完成，无拖尾
	}
	overrun := time.Since(*abandonedAt)

	legacyMu.Lock()
	if b := legacyBridge; b != nil {
		delete(b.draining, t.goid)
	}
	legacyMu.Unlock()

	recordTrailEnd(legacyTaskName(t), overrun)
}

// markWorkerGoroutine 把 worker goroutine id 登记到任务上。
// 旧插件的 SaveResult/Log 几乎都在 fn 自身 goroutine 内同步调用，
// 以 worker goid 作为精确路由键比 wrap 调用方 goid 更准确；
// 已被放弃的任务不覆盖（drain 表键已按放弃时 goid 落定）。
func markWorkerGoroutine(t *legacyTask) {
	if t == nil || t.abandonedAt.Load() != nil {
		return
	}
	legacyMu.Lock()
	if t.abandonedAt.Load() == nil {
		t.goid = currentGoroutineID()
	}
	legacyMu.Unlock()
}

// legacyTaskName 插件归属名（优先 PluginName，退化为 target service）。
func legacyTaskName(t *legacyTask) string {
	if t == nil || t.ctx == nil {
		return "unknown"
	}
	if t.ctx.PluginName != "" {
		return t.ctx.PluginName
	}
	if t.ctx.Target.Service != "" {
		return t.ctx.Target.Service
	}
	return "unknown"
}

// legacyTrailStat 取（或建）插件统计项。
func legacyTrailStat(name string) *LegacyTrailStat {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	return trailStatLocked(name)
}

// exitLegacy 注销任务。必须 defer 调用。
// exitLegacy 注销任务。必须 defer 调用。
// 拖尾结算不在这里做：worker 路径由 worker defer 的 finishLegacy 统一结算
//（本函数在 wrap 返回时执行，早于拖尾 goroutine 真正结束）。
func exitLegacy(t *legacyTask) {
	if t == nil {
		return
	}
	legacyMu.Lock()
	if b := legacyBridge; b != nil {
		delete(b.tasks, t)
		host := "*"
		if t.ctx != nil && t.ctx.Target.Host != "" {
			host = t.ctx.Target.Host
		}
		if m := b.byHost[host]; m != nil {
			delete(m, t)
			if len(m) == 0 {
				delete(b.byHost, host)
			}
		}
	}
	legacyMu.Unlock()
}

// setLegacyShellcode 在桥锁内写 Common.Shellcode。
// 读取方（MS17010-Exp）在插件任务内读取；该值由 cfg 决定，
// 同一扫描内所有 ms17010 任务写入相同值，跨任务读取无行为分歧。
func setLegacyShellcode(v string) {
	legacyMu.Lock()
	Common.Shellcode = v
	legacyMu.Unlock()
}

func activeLegacyBridge() *legacyBridgeState {
	legacyMu.Lock()
	b := legacyBridge
	legacyMu.Unlock()
	return b
}

// legacyResultSink Common.SetResultSink 的桥实现。
func legacyResultSink(r *Common.ScanResult) error {
	b := activeLegacyBridge()
	if b == nil || r == nil {
		return errLegacyBridgeInactive
	}
	task, abandoned := b.resolveResultTask(r.Target)
	if abandoned && task != nil {
		// 拖尾结果：正常落库，同时计入该插件迟到结果统计。
		recordTrailLateResult(legacyTaskName(task))
	}
	return saveCommonResultTo(b, task, r)
}

// legacyLogSink Common.SetLogSink 的桥实现。
// 返回 false 时日志落回 Common 原生打印链路（与旧行为一致）。
func legacyLogSink(entry *Common.LogEntry) bool {
	b := activeLegacyBridge()
	if b == nil || entry == nil {
		return false
	}
	t := b.resolveLogTask()
	if t == nil || t.ctx == nil {
		return false
	}
	routeCommonLog(t.ctx, entry)
	return true
}

// resolveResultTask 结果路由：goroutine id 精确匹配 → host(+port) 匹配。
// 返回值 abandoned 表示该调用来自已放弃任务（超时/取消后）的拖尾 goroutine，
// 调用方据此计入迟到结果统计（结果本身仍正常落库）。
func (b *legacyBridgeState) resolveResultTask(target string) (t *legacyTask, abandoned bool) {
	goid := currentGoroutineID()
	legacyMu.Lock()
	defer legacyMu.Unlock()
	for task := range b.tasks {
		if task.goid == goid {
			return task, false
		}
	}
	if task := b.draining[goid]; task != nil {
		return task, true
	}
	host, port := parseCommonTarget(target, "", 0)
	var chosen *legacyTask
	for task := range b.byHost[host] {
		if chosen == nil {
			chosen = task
		}
		if port > 0 && task.ctx != nil && task.ctx.Target.Port == port {
			chosen = task
			break
		}
	}
	if chosen == nil {
		// 仍找不到：回退最近任务（保持旧行为），标记 abandoned 若其已放弃。
		chosen = b.recent.Load()
		if chosen != nil && chosen.abandonedAt.Load() != nil {
			abandoned = true
		}
	}
	return chosen, abandoned
}

// resolveLogTask 日志路由：goroutine id 精确匹配 → drain 表 → 最近任务启发式。
// 日志是装饰性输出，启发式误归因可接受；结果不走此路径。
func (b *legacyBridgeState) resolveLogTask() *legacyTask {
	goid := currentGoroutineID()
	legacyMu.Lock()
	defer legacyMu.Unlock()
	for t := range b.tasks {
		if t.goid == goid {
			return t
		}
	}
	if t := b.draining[goid]; t != nil {
		return t
	}
	return b.recent.Load()
}

// saveCommonResultTo 把旧 ScanResult 写入统一 Collector。
// saveCommonResultTo 把旧 ScanResult 写入统一 Collector。
func saveCommonResultTo(b *legacyBridgeState, task *legacyTask, legacy *Common.ScanResult) error {
	if b == nil || b.collector == nil || legacy == nil {
		return errLegacyBridgeInactive
	}

	var defHost string
	var defPort int
	var pluginName string
	if task != nil && task.ctx != nil {
		defHost = task.ctx.Target.Host
		defPort = task.ctx.Target.Port
		pluginName = task.ctx.PluginName
	}

	details := copyCommonDetails(legacy.Details)

	host, port := parseCommonTarget(legacy.Target, defHost, defPort)
	if host == "" {
		host = defHost
	}
	if port <= 0 {
		port = defPort
	}
	if port <= 0 {
		// 兜底：任务已注销（如超时后遗留 goroutine 迟到的结果）或裸 IP Target 时，
		// 从插件自带的 details["port"] 恢复端口，避免落库 port=0。
		port = portFromDetails(details)
	}
	if host == "" {
		// 无法归属目标，丢弃（与旧行为一致：无宿主的结果不可写）。
		return nil
	}
	if legacy.Type == Common.VULN && details["plugin"] == nil && pluginName != "" {
		details["plugin"] = pluginName
	}
	if legacy.Type == Common.SERVICE && details["service"] == nil && task != nil && task.ctx != nil && task.ctx.Target.Service != "" {
		details["service"] = task.ctx.Target.Service
	}
	if details["legacy_plugin"] == nil && pluginName != "" {
		details["legacy_plugin"] = pluginName
	}

	ts := legacy.Time
	if ts.IsZero() {
		ts = time.Now()
	}

	return b.collector.Add(&result.Result{
		Time:    ts,
		Type:    mapCommonResultType(legacy.Type),
		Host:    host,
		Port:    port,
		Status:  legacy.Status,
		Details: details,
	})
}

// portFromDetails 从插件 details["port"] 提取端口（插件普遍写入 info.Ports）。
func portFromDetails(details map[string]any) int {
	if details == nil {
		return 0
	}
	switch v := details["port"].(type) {
	case int:
		if v > 0 && v < 65536 {
			return v
		}
	case string:
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && p > 0 && p < 65536 {
			return p
		}
	default:
		if details["port"] != nil {
			if p, err := strconv.Atoi(strings.TrimSpace(fmt.Sprint(v))); err == nil && p > 0 && p < 65536 {
				return p
			}
		}
	}
	return 0
}

// currentGoroutineID 解析当前 goroutine id（运行时栈头格式稳定）。
func currentGoroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	s := strings.TrimPrefix(string(buf[:n]), "goroutine ")
	if i := strings.IndexByte(s, ' '); i >= 0 {
		s = s[:i]
	}
	id, _ := strconv.ParseUint(s, 10, 64)
	return id
}

// ============================================================================
// 拖尾统计导出：量化哪些旧插件经常被超时/取消放弃、放弃后 goroutine 还跑多久、
// 产生多少迟到结果 —— 为“哪些插件值得原生化”提供数据依据。
// ============================================================================

// LegacyTrailSnapshot 返回进程生命周期内累计的拖尾统计副本（按 Abandoned 降序）。
// 只含有拖尾记录的插件；从未超时的插件不出现在结果中。
func LegacyTrailSnapshot() []LegacyTrailStat {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	out := make([]LegacyTrailStat, 0, len(legacyTrails))
	for _, s := range legacyTrails {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Abandoned != out[j].Abandoned {
			return out[i].Abandoned > out[j].Abandoned
		}
		return out[i].MaxOverrun > out[j].MaxOverrun
	})
	return out
}

// FormatLegacyTrailReport 渲染拖尾统计报告（无记录时返回空串，调用方跳过输出）。
func FormatLegacyTrailReport() string {
	snap := LegacyTrailSnapshot()
	if len(snap) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n[Legacy 拖尾统计] 以下旧插件曾被超时/取消放弃，放弃后插件 goroutine 继续运行：\n")
	sb.WriteString(fmt.Sprintf("%-14s %8s %10s %12s %12s %12s\n",
		"插件", "放弃次数", "迟到结果", "最长拖尾", "平均拖尾", "最近放弃"))
	for _, s := range snap {
		sb.WriteString(fmt.Sprintf("%-14s %8d %10d %12s %12s %12s\n",
			s.Plugin,
			s.Abandoned,
			s.LateResults,
			s.MaxOverrun.Round(time.Millisecond),
			s.avgOverrun().Round(time.Millisecond),
			s.LastAbandoned.Format("15:04:05")))
	}
	sb.WriteString("说明: 放弃次数高/最长拖尾长的插件，其内部无法感知取消，\n")
	sb.WriteString("      是原生化（PluginContext 取消贯穿）优先级最高的候选。\n")
	return sb.String()
}

// ResetLegacyTrailStats 清空累计统计（测试用）。
func ResetLegacyTrailStats() {
	legacyMu.Lock()
	defer legacyMu.Unlock()
	legacyTrails = map[string]*LegacyTrailStat{}
}
