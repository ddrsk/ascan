// Package ascan 提供嵌入式扫描 SDK（P12 SDK，v0.2）。
//
// 设计约束（对应 ROADMAP 4.2 验收标准）：
//   - SDK 输出结构与 CLI 报告使用同一套结果语义（HOST/PORT/SERVICE/VULN）；
//   - 默认插件集合为安全集合：WebPoc、Nuclei、受控利用、本地高危能力默认关闭，
//     必须通过 Options 显式允许；
//   - 导出 API 只暴露基础类型，不泄漏 internal 包；
//   - 控制语义 v0.2：Start/Wait/Stop/Results/ResultsByType/OnProgress/OnFinding；
//     设置 Options.DBPath 后创建扫描记录，Pause/Resume 复用 CLI 任务库状态语义
//     （scans.status = paused + PortScan 断点 checkpoint，与 -resume 同一恢复路径）。
package ascan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/aggregator"
	"ascan/internal/config"
	"ascan/internal/discovery"
	"ascan/internal/localscan"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/portscan"
	"ascan/internal/result"
	"ascan/internal/scanopt"
	"ascan/internal/service"
	"ascan/internal/store"
	"ascan/internal/vuln"
	"ascan/internal/webscan"

	_ "ascan/internal/vuln/plugins" // 注册内置插件（与 CLI 同一插件集合）
)

// 控制语义哨兵错误：Wait() 返回值与运行状态一一对应。
var (
	ErrIncomplete = errors.New("ascan: plugin checks incomplete; inspect scan logs")
	// ErrPaused 扫描已暂停（Pause 触发），可通过 Resume 恢复。
	ErrPaused = errors.New("ascan: scan paused")
	// ErrStopped 扫描已被控制通道停止（流水线控制检查触发，非本进程 Stop）。
	ErrStopped = errors.New("ascan: scan stopped")
)

// Finding SDK 结果条目：与 CLI 报告同一套结果语义，仅暴露基础类型。
type Finding struct {
	Time   time.Time
	Type   string // "HOST" / "PORT" / "SERVICE" / "VULN"
	Host   string
	Port   int
	Status string
}

// Finding 类型常量（与 result.Type 一致，供 FilterFindings/ResultsByType 使用）。
const (
	TypeHost    = "HOST"
	TypePort    = "PORT"
	TypeService = "SERVICE"
	TypeVuln    = "VULN"
)

// Progress SDK 进度快照（OnProgress 回调载体）。
type Progress struct {
	ScanID  string
	Elapsed time.Duration
	Results int // 已收集结果条数
}

// Options SDK 扫描选项（仅基础类型，不暴露 internal 包）。
type Options struct {
	Targets  []string // 主机 / CIDR / IP 段（URL 模式与本地模式外必填）
	URLs     []string // Web 目标；设置后进入 URL 模式
	Ports    []int    // TCP 端口列表；空 = 跳过端口扫描
	UDPPorts []int    // UDP 端口列表；空 = 跳过 UDP 阶段

	Threads          int  // 并发线程，默认 600
	TimeoutSec       int  // 端口扫描超时秒数，默认 3
	GlobalTimeoutSec int  // 全局超时秒数，默认取内部默认值
	DisableAlive     bool // 跳过存活检测（与 CLI -np 一致）

	OutputPath   string // 结果文件路径；空 = 临时文件
	OutputFormat string // txt/json/csv，默认 txt

	// —— 任务库（可选）：设置后创建扫描记录并启用 Pause/Resume ——
	DBPath      string // SQLite 路径；空 = 不落库（暂停/恢复不可用）
	ProjectName string // 项目名称，写入扫描记录

	// —— 安全策略：SDK 默认安全集合，以下能力必须显式允许 ——
	EnableWebPoc       bool     // Web POC 扫描，默认 false
	EnableNuclei       bool     // Nuclei 引擎，默认 false
	AllowExploits      []string // 受控利用能力 ID 白名单；空 = 全部禁用
	AllowLocalHighRisk bool     // 本地插件高危能力（credential/persistence/shell），默认 false

	LocalMode bool // 本地扫描模式（忽略 Targets/URLs）

	// —— 观测回调（可选）——
	OnProgress func(Progress) // 约 2s 一次
	OnFinding  func(Finding)  // 每条新结果
	LogOut     io.Writer      // 日志输出，默认 os.Stderr
	LogLevel   string         // 默认 "ERROR"
	Silent     bool           // 静默控制台输出
}

// Scan 一个进行中的扫描任务句柄。
type Scan struct {
	ID string

	cancel    context.CancelFunc
	done      chan struct{}
	err       error
	collector *result.Collector
	onFinding func(Finding)

	store  *store.DB
	scanID int64

	mu       sync.Mutex
	findings []Finding
	seen     map[*result.Result]struct{}
	status   string // running / paused / stopped / completed / partial / failed
}

// Plan 返回该选项对应的扫描计划（与 CLI `-sp` 同一实现、同一语义）。
func Plan(opts Options) (string, error) {
	cfg, err := buildConfig(opts)
	if err != nil {
		return "", err
	}
	return config.FormatScanPlan(cfg), nil
}

// Start 启动一次嵌入式扫描（异步）。parent 取消或 Scan.Stop() 都会终止扫描。
// 设置 opts.DBPath 时会创建扫描记录（Pause/Resume 可用）。
func Start(parent context.Context, opts Options) (*Scan, error) {
	cfg, err := buildConfig(opts)
	if err != nil {
		return nil, err
	}

	var db *store.DB
	var scanID int64
	if strings.TrimSpace(opts.DBPath) != "" {
		db, err = store.Open(opts.DBPath)
		if err != nil {
			return nil, fmt.Errorf("ascan: open db: %w", err)
		}
		scanID, err = db.CreateScan(opts.ProjectName, cfg.RecordTargets(), cfg.RecordJSON(nil))
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("ascan: create scan record: %w", err)
		}
	}
	return launch(parent, opts, cfg, db, scanID, nil, false)
}

// Resume 恢复一次已暂停的扫描（v0.2，复用 CLI -resume 的任务库状态语义）：
// 目标列表来自扫描记录，PortScan 从断点 checkpoint 的迭代坐标继续。
// opts 需携带与原扫描一致的 DBPath 与 Ports（端口指纹不一致时回退全量重扫）。
func Resume(parent context.Context, id int64, opts Options) (*Scan, error) {
	if strings.TrimSpace(opts.DBPath) == "" {
		return nil, errors.New("ascan: resume requires Options.DBPath")
	}
	db, err := store.Open(opts.DBPath)
	if err != nil {
		return nil, fmt.Errorf("ascan: open db: %w", err)
	}
	rec, err := db.GetScan(id)
	if err != nil || rec == nil {
		db.Close()
		return nil, fmt.Errorf("ascan: scan #%d not found: %w", id, err)
	}
	status, _ := db.GetScanStatus(id)
	if status != "paused" {
		db.Close()
		return nil, fmt.Errorf("ascan: scan #%d status is %q, only paused scans can be resumed", id, status)
	}

	cfg, err := buildConfig(opts)
	if err != nil {
		db.Close()
		return nil, err
	}
	// 与 CLI -resume 相同：目标列表来自记录，端口等运行参数来自当前 Options。
	cfg.Targets, cfg.HostPorts = config.ParseTargets(rec.Targets, "", "", "")
	if rec.ProjectName != "" {
		cfg.ProjectName = rec.ProjectName
	}

	var resume *pipeline.ResumeState
	skipDiscovery := false
	if rs := portscan.LoadResumeState(db, id); rs != nil {
		resume = rs
		skipDiscovery = true
		if len(rs.Hosts) > 0 {
			cfg.AliveHostsOverride = append([]string(nil), rs.Hosts...)
		}
	}
	_ = db.UpdateScanStatus(id, "running", rec.TotalHost, rec.TotalPort, rec.TotalVuln)
	return launch(parent, opts, cfg, db, id, resume, skipDiscovery)
}

// launch Start/Resume 共用的运行体：构建组件、装配 pipeline.Context 并异步执行。
func launch(parent context.Context, opts Options, cfg *config.ScanConfig, db *store.DB, scanID int64, resume *pipeline.ResumeState, skipDiscovery bool) (*Scan, error) {
	if parent == nil {
		parent = context.Background()
	}
	runCtx, cancel := context.WithTimeout(parent, cfg.GlobalTimeout)

	out := opts.LogOut
	if out == nil {
		out = os.Stderr
	}
	level := strings.TrimSpace(opts.LogLevel)
	if level == "" {
		level = "ERROR"
	}
	logger := log.New(level, true, opts.Silent, out)

	collector, cleanup, err := newCollector(opts)
	if err != nil {
		cancel()
		if db != nil {
			db.Close()
		}
		return nil, err
	}

	// Phase 9 大规模扫描组件（与 CLI 同一构造）。
	connPool := scanopt.NewConnPool(cfg.Threads * 2)
	dnsCache := scanopt.NewDNSCache(10000, 5*time.Minute)
	scheduler := scanopt.NewPluginScheduler()
	for _, p := range scanopt.DefaultPluginPriorities {
		scheduler.Register(p)
	}

	pctx := &pipeline.Context{
		RunContext:    runCtx,
		Config:        cfg,
		Logger:        logger,
		Collector:     collector,
		Store:         db,
		ScanID:        scanID,
		ConnPool:      connPool,
		DNSCache:      dnsCache,
		Scheduler:     scheduler,
		Resume:        resume,
		SkipDiscovery: skipDiscovery,
	}
	// 与 CLI -resume 相同：注入断点中的存活主机列表，Discovery 阶段跳过。
	if skipDiscovery && len(cfg.AliveHostsOverride) > 0 {
		pctx.AliveHosts = append([]string(nil), cfg.AliveHostsOverride...)
	}

	s := &Scan{
		ID:        fmt.Sprintf("sdk-%d", time.Now().UnixNano()),
		cancel:    cancel,
		done:      make(chan struct{}),
		collector: collector,
		onFinding: opts.OnFinding,
		seen:      make(map[*result.Result]struct{}),
		store:     db,
		scanID:    scanID,
		status:    "running",
	}

	go func() {
		defer close(s.done)
		defer func() {
			_ = collector.Close()
			connPool.Close()
			if db != nil {
				db.Close()
			}
			cleanup()
		}()

		s.drain() // 启动瞬间可能已有结果
		err := runStages(pctx)
		s.drain() // 收尾前最后一次增量

		// 状态映射：pause/stopped 保留任务库语义；取消属正常停止；其余为失败。
		status := "completed"
		switch {
		case errors.Is(err, pipeline.ErrScanPaused):
			status = "paused"
		case errors.Is(err, pipeline.ErrScanStopped):
			status = "stopped"
		case errors.Is(runCtx.Err(), context.Canceled), errors.Is(runCtx.Err(), context.DeadlineExceeded):
			status = "stopped"
		case err != nil:
			status = "failed"
		case atomic.LoadInt64(&pctx.IncompleteChecks) > 0:
			status = "partial"
			err = ErrIncomplete
		}
		if db != nil {
			agg := aggregator.Aggregate(collector.Results())
			_ = db.UpdateScanStatus(scanID, status, agg.TotalHosts, agg.TotalPorts, agg.TotalVulns)
		}

		s.mu.Lock()
		s.err = mapRunError(err)
		s.status = status
		s.mu.Unlock()
	}()

	go s.pump(opts)
	return s, nil
}

// mapRunError 将内部流水线错误映射为 SDK 对外错误语义。
func mapRunError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, pipeline.ErrScanPaused):
		return ErrPaused
	case errors.Is(err, pipeline.ErrScanStopped):
		return ErrStopped
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return nil
	default:
		return err
	}
}

// Wait 阻塞直到扫描结束。Stop()/取消返回 nil；暂停返回 ErrPaused；
// 控制通道停止返回 ErrStopped；部分插件未完成返回 ErrIncomplete；真实失败返回错误。
func (s *Scan) Wait() error {
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// Stop 请求停止扫描（幂等）。已收集结果仍然可用；
// 设置了 DBPath 时任务库状态最终记为 stopped。
func (s *Scan) Stop() {
	if s != nil && s.cancel != nil {
		s.cancel()
	}
}

// Pause 请求暂停扫描（v0.2，复用任务库状态语义）。
// 仅在 Start/Resume 时提供了 Options.DBPath 时可用：将扫描状态置为 paused，
// 流水线在下一次控制检查点结束本轮运行（断点已随批次落库），随后可用
// Resume 恢复。未提供 DBPath 时返回错误。
func (s *Scan) Pause() error {
	if s == nil {
		return errors.New("ascan: nil scan")
	}
	s.mu.Lock()
	db, id := s.store, s.scanID
	s.mu.Unlock()
	if db == nil || id <= 0 {
		return errors.New("ascan: pause requires Options.DBPath (no scan record)")
	}
	agg := aggregator.Aggregate(s.collector.Results())
	return db.UpdateScanStatus(id, "paused", agg.TotalHosts, agg.TotalPorts, agg.TotalVulns)
}

// Status 返回当前运行状态：running / paused / stopped / completed / partial / failed。
// 结束状态在 Wait() 返回前写入。
func (s *Scan) Status() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// DBScanID 返回任务库中的扫描记录 ID（未设置 DBPath 时为 0）。
func (s *Scan) DBScanID() int64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.scanID
}

// Results 返回当前已收集结果的快照（值拷贝，增量语义由调用方 diff）。
func (s *Scan) Results() []Finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Finding, len(s.findings))
	copy(out, s.findings)
	return out
}

// ResultsByType 返回指定类型（HOST/PORT/SERVICE/VULN，大小写不敏感）的结果快照。
func (s *Scan) ResultsByType(findingType string) []Finding {
	return FilterFindings(s.Results(), findingType)
}

// FilterFindings 按类型过滤结果（大小写不敏感）。
// 不传类型时返回全部结果的拷贝；传入多个类型时取并集。
func FilterFindings(findings []Finding, types ...string) []Finding {
	if len(types) == 0 {
		out := make([]Finding, len(findings))
		copy(out, findings)
		return out
	}
	allowed := make(map[string]struct{}, len(types))
	for _, tp := range types {
		if normalized := strings.ToUpper(strings.TrimSpace(tp)); normalized != "" {
			allowed[normalized] = struct{}{}
		}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		if _, ok := allowed[strings.ToUpper(strings.TrimSpace(f.Type))]; ok {
			out = append(out, f)
		}
	}
	return out
}

// runStages 串行流水线编排（与 CLI 串行路径同一阶段集合）。
// 并行流水线按网段拆分依赖全局任务坐标语义，SDK 不暴露。
func runStages(ctx *pipeline.Context) error {
	p := pipeline.New(ctx)
	cfg := ctx.Config
	switch {
	case cfg.LocalMode:
		ctx.Logger.Base("SDK: 本地扫描模式 (LocalScan)")
		p.AddStage(localscan.NewStage())
	case len(cfg.URLs) > 0:
		ctx.Logger.Base("SDK: Web 扫描模式 (URL 目标)")
		p.AddStage(webscan.NewStage())
		p.AddStage(vuln.NewStage())
		p.AddStage(webscan.NewPocStage())
	default:
		ctx.Logger.Basef("SDK: 目标 %d 个主机, %d 个端口", len(cfg.Targets), len(cfg.Ports))
		p.AddStage(discovery.NewStage())
		p.AddStage(portscan.NewStage())
		p.AddStage(service.NewStage())
		p.AddStage(webscan.NewStage())
		p.AddStage(vuln.NewStage())
		p.AddStage(webscan.NewPocStage())
	}
	return p.Run()
}

// buildConfig 由 Options 构造内部 ScanConfig，并落实 SDK 安全默认集合。
func buildConfig(opts Options) (*config.ScanConfig, error) {
	if !opts.LocalMode && len(opts.Targets) == 0 && len(opts.URLs) == 0 {
		return nil, errors.New("ascan: targets or urls required (or LocalMode)")
	}

	cfg := config.DefaultConfig()
	cfg.Targets = append([]string(nil), opts.Targets...)
	cfg.URLs = append([]string(nil), opts.URLs...)
	cfg.Ports = append([]int(nil), opts.Ports...)
	cfg.UDPPorts = append([]int(nil), opts.UDPPorts...)
	cfg.LocalMode = opts.LocalMode
	cfg.DisablePing = opts.DisableAlive

	if opts.Threads > 0 {
		cfg.Threads = opts.Threads
	}
	if opts.TimeoutSec > 0 {
		cfg.Timeout = time.Duration(opts.TimeoutSec) * time.Second
	}
	if opts.GlobalTimeoutSec > 0 {
		cfg.GlobalTimeout = time.Duration(opts.GlobalTimeoutSec) * time.Second
	}
	cfg.OutputPath = opts.OutputPath
	cfg.OutputFormat = strings.ToLower(strings.TrimSpace(opts.OutputFormat))
	if cfg.OutputFormat == "" {
		cfg.OutputFormat = "txt"
	}
	cfg.ProjectName = strings.TrimSpace(opts.ProjectName)

	// 安全集合：显式允许才启用高危/外联能力（4.2 验收标准）。
	cfg.EnableWebPoc = opts.EnableWebPoc
	cfg.EnableNuclei = opts.EnableNuclei
	cfg.Exploits = append([]string(nil), opts.AllowExploits...)
	cfg.LocalAllowHighRisk = opts.AllowLocalHighRisk
	return cfg, nil
}

// newCollector 创建结果收集器；未指定输出路径时使用临时文件。
func newCollector(opts Options) (*result.Collector, func(), error) {
	format := strings.ToLower(strings.TrimSpace(opts.OutputFormat))
	if format == "" {
		format = "txt"
	}
	path := strings.TrimSpace(opts.OutputPath)
	if path == "" {
		suffix := "." + format
		tmp, err := os.CreateTemp("", "ascan-sdk-*"+suffix)
		if err != nil {
			return nil, nil, fmt.Errorf("ascan: temp output file: %w", err)
		}
		path = tmp.Name()
		_ = tmp.Close()
	}
	collector, err := result.NewCollector(path, format)
	if err != nil {
		return nil, nil, fmt.Errorf("ascan: collector: %w", err)
	}
	// 临时文件由调用方决定是否保留（SDK 不主动删除，避免丢结果）。
	return collector, func() {}, nil
}

// drain 增量拉取 collector 新结果，转换为 Finding 并触发 OnFinding。
func (s *Scan) drain() {
	if s.collector == nil {
		return
	}
	for _, r := range s.collector.Results() {
		s.mu.Lock()
		if _, ok := s.seen[r]; ok {
			s.mu.Unlock()
			continue
		}
		s.seen[r] = struct{}{}
		f := Finding{Time: r.Time, Type: string(r.Type), Host: r.Host, Port: r.Port, Status: r.Status}
		s.findings = append(s.findings, f)
		cb := s.onFinding
		s.mu.Unlock()
		if cb != nil {
			cb(f)
		}
	}
}

// pump 周期性增量拉取结果并触发进度/结果回调。
func (s *Scan) pump(opts Options) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	start := time.Now()
	ticks := 0
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			ticks++
			s.drain()
			if opts.OnProgress != nil && ticks%4 == 0 { // ~2s 一次
				s.mu.Lock()
				n := len(s.findings)
				s.mu.Unlock()
				opts.OnProgress(Progress{ScanID: s.ID, Elapsed: time.Since(start).Round(time.Second), Results: n})
			}
		}
	}
}
