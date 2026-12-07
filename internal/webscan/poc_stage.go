package webscan

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/store"
	"ascan/internal/webscan/poc"
)

// PocStage WebPocScan 阶段：对 WebScan 识别的 Web 资产运行轻量 Web POC。
//
// 规则：
//   - 默认只运行 safe-detect 与 default-check 模板（低请求数、低副作用）。
//   - -full / deep-check 及以上才运行多路径/多步骤模板。
//   - exploit-check 分级默认永不运行（P10 受控利用预留）。
//   - 模板与 Web 指纹联动：声明了产品的模板只对命中指纹的资产运行。
//   - 单资产请求成本受并发（PocNum）与 WebTimeout 限制，不影响其它阶段。
type PocStage struct{}

// NewPocStage 创建 WebPocScan 阶段
func NewPocStage() *PocStage {
	return &PocStage{}
}

func (s *PocStage) Name() string { return "WebPocScan" }

// Run 执行 Web POC 检测
func (s *PocStage) Run(ctx *pipeline.Context) error {
	if ctx == nil || ctx.Config == nil {
		return nil
	}
	if ctx.Config.DisablePoc || !ctx.Config.EnableWebPoc {
		ctx.Logger.Base("Web POC 已禁用, 跳过 WebPocScan")
		return nil
	}
	if len(ctx.WebAssets) == 0 {
		ctx.Logger.Base("无 Web 资产, 跳过 WebPocScan")
		return nil
	}

	maxLevel := poc.LevelFromConfig(ctx.Config.WebPocLevel, ctx.Config.PocFull)
	if maxLevel.Rank() > poc.LevelDeep.Rank() {
		ctx.Logger.Basef("WebPocScan 配置分级 exploit-check 尚未开放, 已降级为 deep-check")
		maxLevel = poc.LevelDeep
	}

	loader := poc.NewLoader(ctx.Config.PocPath, ctx.Config.PocName)
	all := loader.Templates()
	loadReport := loader.Report()
	if msg := loader.LoadError(); msg != "" {
		ctx.Logger.Basef("WebPocScan 模板兼容提示: %s", msg)
	}
	compatMessage := formatPocCompatibility(loadReport)
	ctx.Logger.Base(compatMessage)
	logPocScan(ctx, "INFO", compatMessage)
	for _, example := range loadReport.Examples {
		ctx.Logger.Debugf("WebPocScan 跳过模板: %s", example)
	}

	// 按分级过滤候选模板
	candidates := poc.FilterByLevel(all, maxLevel)
	if len(candidates) == 0 {
		ctx.Logger.Base("WebPocScan 无可用模板, 跳过")
		return nil
	}

	exec := poc.ExecutorFromConfig(ctx.Config)
	defer exec.CloseIdleConnections()
	concurrency := ctx.Config.PocNum
	if concurrency <= 0 {
		concurrency = 20
	}
	if concurrency > 64 {
		concurrency = 64
	}
	batchSize := ctx.Config.WebPocBatchSize
	if batchSize <= 0 {
		batchSize = 64
	}
	totalBatches := (len(ctx.WebAssets) + batchSize - 1) / batchSize
	guard := poc.NewHealthGuard(ctx.Config.WebPocQuarantineThreshold)
	startMessage := fmt.Sprintf("WebPocScan 开始: %d 个 Web 资产, %d 个模板(<=%s), 并发=%d, 单资产预算=%d, 单模板预算=%d, 批次=%d",
		len(ctx.WebAssets), len(candidates), maxLevel, concurrency, ctx.Config.WebPocAssetRequestBudget, ctx.Config.WebPocTemplateRequestBudget, totalBatches)
	ctx.Logger.Base(startMessage)
	logPocScan(ctx, "INFO", startMessage)
	savePocProgress(ctx, "running", int64(len(ctx.WebAssets)), 0, 0, 0, 0, 0, totalBatches, concurrency, startMessage)

	stageCtx, controlErrCh, cleanup := cancellableStageContext(ctx)
	defer cleanup()

	var overall poc.RunStats
	var hits, failed int64
	completed := 0
	completedBatches := 0
	highErrorBatches := 0
	degraded := false

	for batchIndex, start := 0, 0; start < len(ctx.WebAssets); batchIndex, start = batchIndex+1, start+batchSize {
		if err := ctx.ControlError(); err != nil {
			savePocProgress(ctx, pocStatusFromError(err), int64(len(ctx.WebAssets)), int64(completed), hits, int64(overall.Errors), int64(overall.Timeouts), batchIndex, totalBatches, concurrency, err.Error())
			return err
		}
		if err := stageCtx.Err(); err != nil {
			if controlErr := stageControlError(controlErrCh); controlErr != nil {
				return controlErr
			}
			return err
		}
		end := start + batchSize
		if end > len(ctx.WebAssets) {
			end = len(ctx.WebAssets)
		}
		batchStats, batchHits, batchFailed := runPocBatch(stageCtx, ctx, exec, candidates, ctx.WebAssets[start:end], guard, concurrency)
		overall.Merge(batchStats)
		hits += batchHits
		failed += batchFailed
		completed = end
		completedBatches = batchIndex + 1

		message := fmt.Sprintf("WebPocScan 批次 %d/%d: 资产=%d 请求=%d 命中=%d 错误=%d 超时=%d",
			batchIndex+1, totalBatches, end-start, batchStats.Requests, batchStats.Hits, batchStats.Errors, batchStats.Timeouts)
		savePocProgress(ctx, "running", int64(len(ctx.WebAssets)), int64(completed), hits, int64(overall.Errors), int64(overall.Timeouts), batchIndex+1, totalBatches, concurrency, message)
		savePocCheckpoint(ctx, completed, len(ctx.WebAssets), batchIndex+1, totalBatches, concurrency, overall, guard.QuarantinedIDs())

		if batchStats.Requests >= 8 && float64(batchStats.Errors)/float64(batchStats.Requests) >= ctx.Config.WebPocErrorThreshold {
			highErrorBatches++
			oldConcurrency := concurrency
			if concurrency > 2 {
				concurrency /= 2
				if concurrency < 2 {
					concurrency = 2
				}
			}
			warning := fmt.Sprintf("WebPocScan 批次错误率 %.1f%% 达到阈值，后续并发 %d->%d",
				100*float64(batchStats.Errors)/float64(batchStats.Requests), oldConcurrency, concurrency)
			ctx.Logger.Base(warning)
			logPocScan(ctx, "WARN", warning)
			if highErrorBatches >= 2 && completed < len(ctx.WebAssets) {
				degraded = true
				warning = "WebPocScan 连续批次错误率过高，已停止剩余 POC 验证；基础扫描结果不受影响"
				ctx.Logger.Base(warning)
				logPocScan(ctx, "WARN", warning)
				break
			}
		} else {
			highErrorBatches = 0
		}
	}
	if controlErr := stageControlError(controlErrCh); controlErr != nil {
		return controlErr
	}
	if err := ctx.BaseContext().Err(); err != nil {
		return err
	}

	if ctx.Tracker != nil && hits > 0 {
		for i := int64(0); i < hits; i++ {
			ctx.Tracker.AddVuln()
		}
	}
	status := "completed"
	if degraded {
		status = "degraded"
	}
	quarantined := guard.QuarantinedIDs()
	finishMessage := fmt.Sprintf("WebPocScan 完成: 状态=%s 资产=%d/%d 请求=%d 命中=%d 错误=%d 超时=%d 表达式错误=%d 预算跳过=%d 隔离模板=%d 保存失败=%d",
		status, completed, len(ctx.WebAssets), overall.Requests, hits, overall.Errors, overall.Timeouts, overall.EvalErrors, overall.SkippedBudget, len(quarantined), failed)
	ctx.Logger.Base(finishMessage)
	logPocScan(ctx, "INFO", finishMessage)
	if summary := formatPocRuntimeSummary(overall, 5); summary != "" {
		ctx.Logger.Base(summary)
		logPocScan(ctx, "INFO", summary)
	}
	savePocProgress(ctx, status, int64(len(ctx.WebAssets)), int64(completed), hits, int64(overall.Errors), int64(overall.Timeouts), completedBatches, totalBatches, concurrency, finishMessage)
	return nil
}

func runPocBatch(stageCtx context.Context, ctx *pipeline.Context, exec *poc.Executor, candidates []*poc.Template, assets []pipeline.WebAsset, guard *poc.HealthGuard, concurrency int) (poc.RunStats, int64, int64) {
	if concurrency < 1 {
		concurrency = 1
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	var statsMu sync.Mutex
	var aggregate poc.RunStats
	var hits, failed int64
	policy := poc.RunPolicy{
		AssetRequestBudget:    ctx.Config.WebPocAssetRequestBudget,
		TemplateRequestBudget: ctx.Config.WebPocTemplateRequestBudget,
		Guard:                 guard,
	}
	for _, asset := range assets {
		select {
		case <-stageCtx.Done():
			wg.Wait()
			return aggregate, hits, failed
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(asset pipeline.WebAsset) {
			defer func() {
				<-sem
				wg.Done()
			}()
			results, stats := exec.RunWithStats(stageCtx, asset, candidates, policy)
			statsMu.Lock()
			aggregate.Merge(stats)
			statsMu.Unlock()
			for _, r := range results {
				if err := savePocResult(ctx, asset, r); err != nil {
					atomic.AddInt64(&failed, 1)
					continue
				}
				atomic.AddInt64(&hits, 1)
			}
		}(asset)
	}
	wg.Wait()
	return aggregate, hits, failed
}

func formatPocCompatibility(report poc.LoadReport) string {
	parts := []string{fmt.Sprintf("WebPoc 模板审计: 内嵌=%d 外部=%d 外部兼容=%d 最终加载=%d 跳过=%d",
		report.EmbeddedFiles, report.ExternalFiles, report.ExternalCompatible, report.Loaded, report.Skipped)}
	if len(report.SkipReasons) > 0 {
		keys := make([]string, 0, len(report.SkipReasons))
		for reason := range report.SkipReasons {
			keys = append(keys, reason)
		}
		sort.Strings(keys)
		var reasons []string
		for _, reason := range keys {
			reasons = append(reasons, fmt.Sprintf("%s=%d", reason, report.SkipReasons[reason]))
		}
		parts = append(parts, "原因["+strings.Join(reasons, ", ")+"]")
	}
	if report.Filtered > 0 || report.Deduplicated > 0 {
		parts = append(parts, fmt.Sprintf("过滤=%d 去重=%d", report.Filtered, report.Deduplicated))
	}
	return strings.Join(parts, " ")
}

func formatPocRuntimeSummary(stats poc.RunStats, limit int) string {
	type row struct {
		id   string
		stat poc.TemplateStats
	}
	var rows []row
	for id, stat := range stats.Templates {
		if stat.Requests > 0 {
			rows = append(rows, row{id: id, stat: stat})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].stat.Errors != rows[j].stat.Errors {
			return rows[i].stat.Errors > rows[j].stat.Errors
		}
		if rows[i].stat.Hits != rows[j].stat.Hits {
			return rows[i].stat.Hits > rows[j].stat.Hits
		}
		return rows[i].stat.Requests > rows[j].stat.Requests
	})
	if limit <= 0 || limit > len(rows) {
		limit = len(rows)
	}
	var parts []string
	for _, item := range rows[:limit] {
		errorRate := 0.0
		if item.stat.Requests > 0 {
			errorRate = 100 * float64(item.stat.Errors) / float64(item.stat.Requests)
		}
		parts = append(parts, fmt.Sprintf("%s(req=%d hit=%d err=%d %.0f%%)", item.id, item.stat.Requests, item.stat.Hits, item.stat.Errors, errorRate))
	}
	if len(parts) == 0 {
		return ""
	}
	return "WebPoc 模板统计: " + strings.Join(parts, "; ")
}

func savePocProgress(ctx *pipeline.Context, status string, total, completed, hits, requestErrors, timeouts int64, batch, totalBatch, workers int, message string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	_ = ctx.Store.UpsertProgress(&store.ProgressRecord{
		ScanID:     ctx.ScanID,
		Stage:      "WebPocScan",
		Status:     status,
		Total:      total,
		Completed:  completed,
		OpenPorts:  hits,
		Errors:     requestErrors,
		Timeouts:   timeouts,
		Batch:      batch,
		TotalBatch: totalBatch,
		Workers:    workers,
		Message:    message,
		UpdatedAt:  time.Now(),
	})
}

func savePocCheckpoint(ctx *pipeline.Context, completed, total, batch, totalBatch, workers int, stats poc.RunStats, quarantined []string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	state := map[string]any{
		"completed":             completed,
		"total":                 total,
		"batch":                 batch,
		"total_batch":           totalBatch,
		"workers":               workers,
		"requests":              stats.Requests,
		"hits":                  stats.Hits,
		"errors":                stats.Errors,
		"timeouts":              stats.Timeouts,
		"quarantined_templates": quarantined,
	}
	_ = ctx.Store.SaveCheckpoint(ctx.ScanID, "WebPocScan",
		map[string]any{"completed_assets": completed},
		map[string]any{"remaining_assets": total - completed},
		state)
}

func logPocScan(ctx *pipeline.Context, level, message string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 || message == "" {
		return
	}
	_ = ctx.Store.AddLog(ctx.ScanID, level, "WebPocScan", message)
}

func pocStatusFromError(err error) string {
	switch {
	case errors.Is(err, pipeline.ErrScanPaused):
		return "paused"
	case errors.Is(err, pipeline.ErrScanStopped):
		return "stopped"
	default:
		return "failed"
	}
}

// savePocResult 将 Web POC 命中写入统一漏洞结果
func savePocResult(ctx *pipeline.Context, asset pipeline.WebAsset, r poc.Result) error {
	if ctx.Collector == nil || r.Template == nil {
		return nil
	}
	t := r.Template
	details := map[string]any{
		"plugin":          "webpoc:" + t.ID,
		"source":          "webpoc",
		"template_id":     t.ID,
		"type":            pocCategory(t),
		"vuln_id":         t.ID,
		"severity":        pocSeverity(t.Severity),
		"evidence":        r.Evidence,
		"url":             r.URL,
		"status_code":     r.StatusCode,
		"matched_path":    r.MatchedPath,
		"template_source": t.Source,
		"category":        t.Category,
		"poc_level":       string(t.Level),
	}
	port := asset.Port
	_ = ctx.Collector.Add(&result.Result{
		Time:    time.Now(),
		Type:    result.VULN,
		Host:    asset.Host,
		Port:    port,
		Status:  t.ID,
		Details: details,
	})
	ctx.Logger.Successf("WebPoc 命中 [%s] %s %s (%s)", t.Severity, r.URL, t.ID, t.Category)
	return nil
}

// pocSeverity 归一化严重程度
func pocSeverity(severity string) string {
	switch severity {
	case "critical", "high", "medium", "low", "info":
		return severity
	default:
		return "medium"
	}
}

// pocCategory 将模板类型映射为聚合器可识别的漏洞类型
func pocCategory(t *poc.Template) string {
	switch t.Category {
	case "unauth", "default-cred", "info-leak", "rce", "sqli", "ssrf", "file-read":
		return t.Category
	default:
		return "webpoc"
	}
}
