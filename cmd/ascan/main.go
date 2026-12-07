package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"ascan/internal/aggregator"
	"ascan/internal/concurrency"
	"ascan/internal/config"
	"ascan/internal/discovery"
	"ascan/internal/exploit"
	"ascan/internal/localscan"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/portscan"
	"ascan/internal/progress"
	"ascan/internal/report"
	"ascan/internal/result"
	"ascan/internal/scanopt"
	"ascan/internal/service"
	"ascan/internal/store"
	"ascan/internal/vuln"
	"ascan/internal/webscan"

	Plugins "ascan/internal/vuln/plugins"
	_ "ascan/internal/vuln/plugins"
)

// ROADMAP 4.5: main.go 只保留编排与 IO。报告构建/排序/风险分级/落库已下沉：
//   - 报告数据构建/排序/高风险端口字典 -> internal/report/build.go
//   - 报告落库（SQLite 批量写入）     -> internal/report/persist.go
//   - 报告起止时间                    -> aggregator.Report.ApplyTimes
//   - 扫描记录目标串/配置快照/输入校验 -> internal/config/record.go
//   - fd 上限告警                     -> concurrency.FDLimitAdvice

func main() {
	cfg := config.ParseFlags()
	scanStartedAt := time.Now()

	logger := log.New(cfg.LogLevel, cfg.NoColor, cfg.Silent, os.Stdout)

	// P14-L6: 启动时 fd 上限检查——大规模扫描前给出可执行建议，避免扫描中途 fd 耗尽。
	if warning := concurrency.FDLimitAdvice(cfg.Threads); warning != "" {
		logger.Basef("[!] fd 检查: %s", warning)
		cfg.ConfigWarnings = append(cfg.ConfigWarnings, "fd 上限: "+warning)
	}

	if cfg.ShowScanPlan {
		// UX: -sp 只展示最终扫描计划，即出即退，不启动扫描。
		logger.Base(config.FormatScanPlan(cfg))
		return
	}
	for _, warning := range cfg.ConfigWarnings {
		logger.Basef("参数提示: %s", warning)
	}

	// 验证输入
	if cfg.ResumeID == 0 {
		if err := config.ValidateInput(cfg); err != nil {
			logger.Errorf("参数错误: %v", err)
			os.Exit(1)
		}
	}

	// 初始化 SQLite（默认启用，存放在可执行文件同级目录）
	var db *store.DB
	{
		dbPath := cfg.DBPath
		if dbPath == "" {
			exe, _ := os.Executable()
			dbPath = filepath.Join(filepath.Dir(exe), "ascan.db")
		}
		var err error
		db, err = store.Open(dbPath)
		if err != nil {
			logger.Errorf("打开数据库失败: %v", err)
		} else {
			defer db.Close()
		}
	}

	// 初始化结果收集器
	var collector *result.Collector
	if !cfg.DisableSave {
		var err error
		collector, err = result.NewCollector(cfg.OutputPath, cfg.OutputFormat)
		if err != nil {
			logger.Errorf("初始化输出失败: %v", err)
			os.Exit(1)
		}
		defer collector.Close()
	} else {
		collector, _ = result.NewCollector(os.DevNull, "txt")
		defer collector.Close()
	}

	// 创建扫描记录（或恢复已暂停的扫描）
	var scanID int64
	// P14-L7: 断点恢复状态（仅 -resume 且存在有效 PortScan 断点时非 nil）。
	var ctxResume *pipeline.ResumeState
	var ctxSkipDiscovery bool
	if cfg.ResumeID > 0 {
		if db == nil {
			logger.Errorf("恢复扫描需要数据库支持，但数据库未就绪")
			os.Exit(1)
		}
		rec, err := db.GetScan(cfg.ResumeID)
		if err != nil || rec == nil {
			logger.Errorf("找不到扫描记录 #%d: %v", cfg.ResumeID, err)
			os.Exit(1)
		}
		if rec.Targets == "" {
			logger.Errorf("扫描 #%d 无可恢复的目标", cfg.ResumeID)
			os.Exit(1)
		}
		// 用原扫描的目标重建目标列表，结果回写同一 scanID
		cfg.Targets, cfg.HostPorts = config.ParseTargets(rec.Targets, "", "", "")
		cfg.RawTargets = rec.Targets
		cfg.ProjectName = rec.ProjectName
		if !rec.StartTime.IsZero() {
			scanStartedAt = rec.StartTime
		}
		scanID = cfg.ResumeID
		db.UpdateScanStatus(scanID, "running", rec.TotalHost, rec.TotalPort, rec.TotalVuln)
		if cp, err := db.GetLatestCheckpoint(scanID); err == nil && cp != nil {
			logger.Basef("loaded checkpoint: stage=%s state=%s", cp.Stage, cp.State)
			_ = db.AddLog(scanID, "INFO", "Resume", "loaded checkpoint: stage="+cp.Stage+" state="+cp.State)
		}
		logger.Basef("恢复扫描 #%d, 目标: %s", scanID, rec.Targets)

		// P14-L7: 读取 PortScan 断点（任务空间 + 迭代坐标）。
		// 有效断点时：注入存活主机列表跳过 Discovery，强制串行流水线（坐标是全局的）。
		if rs := portscan.LoadResumeState(db, scanID); rs != nil {
			ctxResume = rs
			ctxSkipDiscovery = true
			// 注入断点中的存活主机列表（预筛后），保证 PortScan 任务空间与中断前一致
			if len(rs.Hosts) > 0 {
				cfg.Targets = append([]string(nil), rs.Hosts...)
				cfg.AliveHostsOverride = append([]string(nil), rs.Hosts...)
			}
			logger.Basef("PortScan 断点有效: completed=%d/%d, 坐标=(host=%d, port=%d), open=%d — 将跳过 Discovery 并从断点继续",
				rs.CompletedTasks, rs.TotalTasks, rs.IterHostIdx, rs.IterPortIdx, rs.OpenPorts)
			_ = db.AddLog(scanID, "INFO", "Resume", fmt.Sprintf("port scan resume state loaded: completed=%d/%d coordinate=(%d,%d) hosts=%d",
				rs.CompletedTasks, rs.TotalTasks, rs.IterHostIdx, rs.IterPortIdx, len(rs.Hosts)))
		} else {
			logger.Base("无有效 PortScan 断点，将执行完整扫描链路（Discovery -> PortScan -> ...）")
		}
	} else if db != nil {
		targets := cfg.RecordTargets()
		scanID, _ = db.CreateScan(cfg.ProjectName, targets, cfg.RecordJSON(nil))
		addScanLog(db, scanID, "INFO", "Scan", "scan started: "+targets)
	}

	// 注册中断处理：保证 Ctrl+C 时结果不丢失
	// （flush 输出文件 + 落库当前已收集结果，再退出）
	signalCtx, signalCancel := context.WithCancel(context.Background())
	defer signalCancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		signalCancel()
		logger.Base("收到中断信号，保存已扫描结果...")

		// 将已收集的结果落库（与正常结束路径一致）
		if db != nil && scanID > 0 {
			partial := aggregator.Aggregate(collector.Results())
			status := "paused"
			if current, err := db.GetScanStatus(scanID); err == nil && current == "stopped" {
				status = "stopped"
			}
			db.UpdateScanStatus(scanID, status,
				partial.TotalHosts, partial.TotalPorts, partial.TotalVulns)
			addScanLog(db, scanID, "WARN", "Scan", "scan interrupted, saved partial results")
			// P1: 批量写入
			report.SaveReport(db, scanID, partial, status)
			db.Close()
		}
		// flush 并关闭输出文件，避免缓冲结果丢失
		if collector != nil {
			collector.Close()
		}
		logger.Base("结果已保存，退出")
		os.Exit(0)
	}()

	// 构建 Pipeline Context
	// Phase 9: 初始化大规模扫描优化组件
	connPool := scanopt.NewConnPool(cfg.Threads * 2)
	defer connPool.Close()

	dnsCache := scanopt.NewDNSCache(10000, 5*time.Minute)
	scheduler := scanopt.NewPluginScheduler()
	for _, p := range scanopt.DefaultPluginPriorities {
		scheduler.Register(p)
	}
	_ = dnsCache

	// Phase 12: 初始化进度跟踪器
	tracker := progress.NewTracker(cfg.ShowProgress, cfg.Silent)
	_ = tracker

	var proxyDialer scanopt.ProxyDialer
	if cfg.Socks5Proxy != "" || cfg.HTTPProxy != "" {
		// 代理自检：扫描开始前验证代理可达，不可达时降级为直连并告警，
		// 避免整轮扫描把全部端口误判为关闭。
		check := scanopt.CheckProxy(cfg.Socks5Proxy, cfg.HTTPProxy, cfg.Timeout)
		if !check.OK {
			logger.Basef("[!] 代理自检失败 (%v): %v — 已降级为直连", check.Elapsed.Round(time.Millisecond), check.Err)
			logger.Basef("[!] 提示: %s", check.Hint)
			cfg.ConfigWarnings = append(cfg.ConfigWarnings, "代理自检失败已降级为直连: "+check.Err.Error())
			addScanLog(db, scanID, "WARN", "Proxy", "proxy self-check failed, fallback to direct: "+check.Err.Error())
		} else {
			dialer, err := scanopt.NewProxyDialer(cfg.Socks5Proxy, cfg.HTTPProxy, cfg.Timeout)
			if err != nil {
				logger.Basef("代理拨号初始化失败，端口扫描将降级为直连: %v", err)
				cfg.ConfigWarnings = append(cfg.ConfigWarnings, "代理拨号初始化失败，PortScan 已降级为直连")
			} else {
				proxyDialer = dialer
				if check.ProxyAddr != "" {
					logger.Basef("代理自检通过: %s (%v)", check.ProxyAddr, check.Elapsed.Round(time.Millisecond))
				}
				if cfg.Socks5Proxy != "" {
					logger.Basef("PortScan 代理已启用: socks5=%s", cfg.Socks5Proxy)
				} else {
					logger.Basef("PortScan 代理已启用: http=%s", cfg.HTTPProxy)
				}
			}
		}
	}

	// 构建 Pipeline Context（含取消信号、上下文组件和恢复状态）。
	ctx := &pipeline.Context{
		RunContext:  signalCtx,
		Config:      cfg,
		Logger:      logger,
		Collector:   collector,
		Store:       db,
		ScanID:      scanID,
		ConnPool:    connPool,
		DNSCache:    dnsCache,
		Scheduler:   scheduler,
		Tracker:     tracker,
		ProxyDialer: proxyDialer,
	}

	// P14-L7: 恢复模式直接注入存活主机列表（预筛后），Discovery 阶段跳过。
	if ctxSkipDiscovery && len(cfg.AliveHostsOverride) > 0 {
		ctx.AliveHosts = append([]string(nil), cfg.AliveHostsOverride...)
	}

	ctx.Resume = ctxResume
	ctx.SkipDiscovery = ctxSkipDiscovery

	// P1: 并行阶段流水线 — 大规模跨网段扫描时按网段并行
	var runPipeline func() error

	if cfg.LocalMode {
		logger.Base("本地扫描模式 (LocalScan)")
		for _, info := range localscan.AllLocalInfo() {
			logger.Basef("  本地插件: %s [capability=%s] %s", info.Name, info.Capability, info.Desc)
		}
		p := pipeline.New(ctx)
		p.AddStage(localscan.NewStage())
		runPipeline = p.Run
	} else if len(cfg.URLs) > 0 {
		logger.Base("Web 扫描模式 (URL 目标)")
		p := pipeline.New(ctx)
		p.AddStage(webscan.NewStage())
		p.AddStage(vuln.NewStage())
		p.AddStage(webscan.NewPocStage())
		runPipeline = p.Run
	} else {
		logger.Basef("目标: %d 个主机, %d 个端口", len(cfg.Targets), len(cfg.Ports))
		logger.Basef("已注册插件: %d", len(vuln.GlobalRegistry.All()))

		// 判断是否启用并行流水线：>500 主机且跨多个 /24 网段。
		// P14-L7: 恢复模式强制串行——迭代坐标是全局的，并行流水线按网段拆分会破坏坐标语义。
		subnets := pipeline.GroupBySubnet(cfg.Targets)
		useConcurrent := len(cfg.Targets) > 500 && len(subnets) > 1 && ctxResume == nil
		if !useConcurrent && ctxResume != nil && len(cfg.Targets) > 500 && len(subnets) > 1 {
			logger.Base("恢复模式: 迭代坐标为全局语义，强制串行流水线")
		}

		if useConcurrent {
			logger.Basef("启用并行流水线: %d 个网段, 并行度=4", len(subnets))
			cp := pipeline.NewConcurrentPipeline(ctx, 4)
			cp.AddStage(discovery.NewStage())
			cp.AddStage(portscan.NewStage())
			cp.AddStage(service.NewStage())
			cp.AddStage(webscan.NewStage())
			cp.AddStage(vuln.NewStage())
			cp.AddStage(webscan.NewPocStage())
			runPipeline = cp.Run
		} else {
			p := pipeline.New(ctx)
			p.AddStage(discovery.NewStage())
			p.AddStage(portscan.NewStage())
			p.AddStage(service.NewStage())
			p.AddStage(webscan.NewStage())
			p.AddStage(vuln.NewStage())
			p.AddStage(webscan.NewPocStage())
			runPipeline = p.Run
		}
	}

	// P10: 受控利用启动横幅（显式列出后再次提示副作用与授权要求）
	if len(cfg.Exploits) > 0 {
		logger.Base("[!] 已启用受控利用能力，目标必须获得授权：")
		for _, id := range cfg.Exploits {
			if info, ok := exploit.Lookup(id); ok {
				logger.Basef("[!]   - %s: %s (副作用: %s)", info.ID, info.Desc, info.SideEffects)
			}
		}
	}

	if err := runPipeline(); err != nil {
		logger.Errorf("扫描失败: %v", err)
		partial := aggregator.Aggregate(collector.Results())
		partial.Incomplete = true
		partial.ApplyTimes(scanStartedAt, time.Now())
		if errors.Is(err, pipeline.ErrStageTimeout) {
			logger.Base("扫描达到全局超时，已保存部分结果；后续弱口令检查未执行或未完成")
		} else if errors.Is(err, pipeline.ErrScanPaused) {
			logger.Base("扫描已暂停，已保存部分结果；后续弱口令检查将在恢复后继续")
		} else if errors.Is(err, pipeline.ErrScanStopped) {
			logger.Base("扫描已停止，已保存部分结果；后续弱口令检查未执行或未完成")
		}
		logger.Base(partial.FormatSummary())
		if db != nil && scanID > 0 {
			status := "failed"
			switch {
			case errors.Is(err, pipeline.ErrStageTimeout):
				status = "timeout"
			case errors.Is(err, pipeline.ErrScanPaused):
				status = "paused"
			case errors.Is(err, pipeline.ErrScanStopped):
				status = "stopped"
			}
			report.SaveScanReport(db, scanID, collector, status)
			addScanLog(db, scanID, "ERROR", "Scan", fmt.Sprintf("scan finished with status=%s: %v", status, err))
		}
		if errors.Is(err, pipeline.ErrScanPaused) || errors.Is(err, pipeline.ErrScanStopped) {
			return
		}
		if err := collector.Close(); err != nil {
			logger.Errorf("保存部分结果失败: %v", err)
		}
		if db != nil {
			_ = db.Close()
		}
		os.Exit(1)
	}

	// 生成聚合报告
	outputErr := collector.Close()
	rpt := aggregator.Aggregate(collector.Results())
	rpt.Incomplete = outputErr != nil || atomic.LoadInt64(&ctx.IncompleteChecks) > 0
	rpt.ApplyTimes(scanStartedAt, time.Now())
	logger.Base(rpt.FormatSummary())

	// Legacy 插件拖尾统计：量化哪些旧插件经常被超时/取消放弃且 goroutine 迟迟不退，
	// 为“哪些插件优先原生化”提供数据依据。无拖尾记录时不输出。
	if trailReport := Plugins.FormatLegacyTrailReport(); trailReport != "" {
		logger.Base(trailReport)
		if db != nil && scanID > 0 {
			_ = db.AddLog(scanID, "INFO", "VulnScan", "legacy trail stats: "+trailReport)
		}
	}

	// 更新数据库
	finalStatus := "completed"
	if rpt.Incomplete {
		finalStatus = "partial"
	}
	if outputErr != nil {
		finalStatus = "failed"
	}
	if db != nil && scanID > 0 {
		db.UpdateScanStatus(scanID, finalStatus, rpt.TotalHosts, rpt.TotalPorts, rpt.TotalVulns)
		addScanLog(db, scanID, "INFO", "Scan", fmt.Sprintf("scan finished: status=%s hosts=%d ports=%d services=%d vulns=%d",
			finalStatus, rpt.TotalHosts, rpt.TotalPorts, rpt.TotalServices, rpt.TotalVulns))
		// P1: 批量写入 — 即使无漏洞也写入主机资产（端口/服务信息）
		report.SaveReport(db, scanID, rpt, finalStatus)
	}

	// Flush the raw writer before a formatted report can reuse its TXT path.
	if outputErr != nil {
		logger.Errorf("保存原始结果失败，停止生成派生报告: %v", outputErr)
		return
	}
	if cfg.DisableSave {
		return
	}

	// 生成报告
	if cfg.HTMLReport != "" {
		if err := report.GenerateHTML(rpt, cfg.HTMLReport); err != nil {
			logger.Errorf("生成HTML报告失败: %v", err)
		} else {
			logger.Basef("HTML报告已保存: %s", cfg.HTMLReport)
		}
	}

	// 生成XLSX报告
	xlsxPath := derivedReportPath(cfg, ".xlsx")
	if xlsxPath != "" {
		xlsxReport := report.NewXlsxReport()
		reportData := report.BuildData(collector.Results(), scanStartedAt, rpt.EndTime)
		reportData.Incomplete = rpt.Incomplete
		if err := xlsxReport.Generate(reportData, xlsxPath); err != nil {
			logger.Errorf("生成XLSX报告失败: %v", err)
		} else {
			logger.Basef("XLSX报告已保存: %s", xlsxPath)
		}
	}

	// 生成格式化TXT报告
	txtPath := derivedReportPath(cfg, ".txt")
	if txtPath != "" {
		txtReport := report.NewFormattedTxtReport()
		reportData := report.BuildData(collector.Results(), scanStartedAt, rpt.EndTime)
		reportData.Incomplete = rpt.Incomplete
		if err := txtReport.Generate(reportData, txtPath); err != nil {
			logger.Errorf("生成TXT报告失败: %v", err)
		} else {
			logger.Basef("TXT报告已保存: %s", txtPath)
		}
	}
}

func derivedReportPath(cfg *config.ScanConfig, ext string) string {
	if cfg == nil || cfg.DisableSave {
		return ""
	}
	path := report.OutputPath(cfg.OutputPath, ext)
	if strings.EqualFold(filepath.Clean(path), filepath.Clean(cfg.OutputPath)) && !(ext == ".txt" && cfg.OutputFormat == "txt") {
		return report.OutputPath(cfg.OutputPath, ".report"+ext)
	}
	return path
}

func addScanLog(db *store.DB, scanID int64, level, stage, message string) {
	if db == nil || scanID <= 0 {
		return
	}
	_ = db.AddLog(scanID, strings.ToUpper(level), stage, message)
}
