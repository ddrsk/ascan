package webscan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/webscan/fingerprint"
)

// Stage WebScan 阶段：对 HTTP/HTTPS 服务与 -u/-uf URL 执行轻量 Web 资产识别。
//
// 链路位置：Discovery -> PortScan -> ServiceScan -> WebScan -> VulnScan -> WebPocScan
//
// 设计目标：
//   - 独立于 ServiceScan 的顺手探测，产出结构化 WebAsset 供报告与 WebPocScan 消费。
//   - 默认轻量：独立超时、受限并发、最大响应体限制、超时降级不影响其它阶段。
//   - 指纹引擎不可用时降级为基础 WebTitle，不影响扫描完成。
type Stage struct{}

// NewStage 创建 WebScan 阶段
func NewStage() *Stage {
	return &Stage{}
}

func (s *Stage) Name() string { return "WebScan" }

// Run 执行 Web 资产识别
func (s *Stage) Run(ctx *pipeline.Context) error {
	if ctx == nil || ctx.Config == nil {
		return nil
	}

	targets := buildTargets(ctx)
	if len(targets) == 0 {
		ctx.Logger.Base("无 Web 目标, 跳过 WebScan")
		return nil
	}

	// 初始化指纹引擎（外部规则文件失败时降级为内嵌规则）
	eng := fingerprint.NewEngine(ctx.Config.FingerprintRules)
	eng.EnableWappalyzer(ctx.Config.EnableWappalyzer)
	activeFingerprints := newActiveFingerprintController(ctx.Config)
	if msg := eng.LoadError(); msg != "" {
		ctx.Logger.Debugf("WebScan 指纹规则降级: %s", msg)
	} else if ctx.Config.FingerprintRules != "" {
		ctx.Logger.Infof("WebScan 已加载外部指纹规则: %s (%d 条)", ctx.Config.FingerprintRules, eng.HubRuleCount())
	}

	threads := ctx.Config.ModuleThreads
	if threads <= 0 {
		threads = 8
	}
	if threads > 32 {
		threads = 32
	}

	stageTimeout := webStageTimeout(ctx, len(targets), threads)
	ctx.Logger.Basef("WebScan 开始: %d 个 Web 目标, 并发=%d, 单目标超时=%v, 阶段预算=%v, 主动指纹=%t",
		len(targets), threads, ctx.Config.WebTimeout, stageTimeout, activeFingerprints.enabled)

	total := int64(len(targets))
	stageCtx, controlErrCh, cleanup := cancellableStageContext(ctx, stageTimeout)
	defer cleanup()

	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup
	var completed, identified, failed, timeoutCount int64
	assets := make([]pipeline.WebAsset, 0, len(targets))
	var mu sync.Mutex
	startMsg := fmt.Sprintf("web scan started: targets=%d workers=%d stage_timeout=%v", len(targets), threads, stageTimeout)
	saveWebProgress(ctx, "running", total, 0, 0, 0, 0, threads, startMsg)
	logWebScan(ctx, "INFO", startMsg)

	progressDone := make(chan struct{})
	go startWebProgressLogger(ctx, progressDone, total, &completed, &identified, &failed, &timeoutCount, threads)
	defer close(progressDone)

	var runErr error
enqueue:
	for _, target := range targets {
		if err := ctx.ControlError(); err != nil {
			runErr = err
			break enqueue
		}
		if err := stageCtx.Err(); err != nil {
			runErr = err
			break enqueue
		}
		wg.Add(1)
		select {
		case <-stageCtx.Done():
			wg.Done()
			runErr = stageCtx.Err()
			break enqueue
		case sem <- struct{}{}:
		}
		go func(t WebTarget) {
			defer func() {
				<-sem
				atomic.AddInt64(&completed, 1)
				wg.Done()
			}()

			asset, err := s.probeTarget(stageCtx, ctx, eng, t)
			if err != nil {
				atomic.AddInt64(&failed, 1)
				if isWebTimeoutError(err) {
					atomic.AddInt64(&timeoutCount, 1)
				}
				ctx.Logger.Debugf("WebScan %s 探测失败: %v", t.URL, err)
				return
			}
			if asset == nil {
				return
			}
			atomic.AddInt64(&identified, 1)
			mu.Lock()
			assets = append(assets, *asset)
			mu.Unlock()
		}(target)
	}
	wg.Wait()
	if runErr == nil && stageCtx.Err() == nil && activeFingerprints.enabled && len(assets) > 0 {
		s.runActiveFingerprinting(stageCtx, ctx, eng, activeFingerprints, assets)
	}
	if controlErr := stageControlError(controlErrCh); controlErr != nil {
		runErr = controlErr
	}
	if runErr == nil {
		runErr = stageCtx.Err()
	}
	if runErr == nil {
		runErr = ctx.BaseContext().Err()
	}

	saved := finishWebScan(ctx, targets, assets, runErr, total, &completed, &failed, &timeoutCount, threads)
	if activeFingerprints.enabled {
		requests, hits, activeErrors, activeTimeouts := activeFingerprints.stats()
		msg := fmt.Sprintf("active fingerprint completed: requests=%d hits=%d errors=%d timeouts=%d budget_per_asset=%d",
			requests, hits, activeErrors, activeTimeouts, activeFingerprints.budget)
		ctx.Logger.Basef("主动 Web 指纹: 请求 %d, 命中 %d, 失败 %d, 超时 %d", requests, hits, activeErrors, activeTimeouts)
		logWebScan(ctx, "INFO", msg)
	}
	if ctx.Tracker != nil {
		ctx.Tracker.UpdateServices(int64(len(targets)), int64(saved))
	}
	if errors.Is(runErr, context.DeadlineExceeded) {
		return pipeline.ErrStageTimeout
	}
	return runErr
}

func finishWebScan(ctx *pipeline.Context, targets []WebTarget, assets []pipeline.WebAsset, runErr error, total int64, completed, failed, timeouts *int64, workers int) int {
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].URL < assets[j].URL
	})
	ctx.WebAssets = assets
	mergeWebAssetsIntoServices(ctx, assets)

	saved := 0
	for i := range assets {
		if err := saveWebAssetResult(ctx, &assets[i]); err == nil {
			saved++
		}
	}

	status := "completed"
	level := "INFO"
	action := "completed"
	if runErr != nil {
		level = "WARN"
		switch {
		case errors.Is(runErr, pipeline.ErrScanPaused):
			status = "paused"
			action = "paused"
		case errors.Is(runErr, pipeline.ErrScanStopped):
			status = "stopped"
			action = "stopped"
		case errors.Is(runErr, context.DeadlineExceeded):
			status = "timeout"
			action = "reached stage timeout"
		default:
			status = "canceled"
			action = "canceled"
		}
	}

	ctx.Logger.Basef("WebScan %s: 识别 %d/%d 个 Web 资产, 已处理 %d, 失败 %d, 超时 %d",
		action, saved, len(targets), atomic.LoadInt64(completed), atomic.LoadInt64(failed), atomic.LoadInt64(timeouts))
	msg := fmt.Sprintf("web scan %s: identified=%d/%d completed=%d failed=%d timeout=%d",
		status, saved, len(targets), atomic.LoadInt64(completed), atomic.LoadInt64(failed), atomic.LoadInt64(timeouts))
	saveWebProgress(ctx, status, total, atomic.LoadInt64(completed), int64(saved),
		atomic.LoadInt64(failed), atomic.LoadInt64(timeouts), workers, msg)
	saveWebCheckpoint(ctx, atomic.LoadInt64(completed), total, int64(saved),
		atomic.LoadInt64(failed), atomic.LoadInt64(timeouts), workers)
	logWebScan(ctx, level, msg)
	return saved
}

func isWebTimeoutError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func statusFromControlError(err error) string {
	switch {
	case errors.Is(err, pipeline.ErrScanPaused):
		return "paused"
	case errors.Is(err, pipeline.ErrScanStopped):
		return "stopped"
	default:
		return "canceled"
	}
}

func mergeWebAssetsIntoServices(ctx *pipeline.Context, assets []pipeline.WebAsset) {
	if ctx == nil || len(assets) == 0 {
		return
	}
	index := make(map[string]int, len(ctx.Services))
	for i, svc := range ctx.Services {
		index[serviceKey(svc.Host, svc.Port)] = i
	}
	for _, asset := range assets {
		if asset.Host == "" || asset.Port <= 0 {
			continue
		}
		key := serviceKey(asset.Host, asset.Port)
		if idx, ok := index[key]; ok {
			enrichServiceFromWebAsset(&ctx.Services[idx], asset)
			continue
		}
		svc := pipeline.ServiceResult{
			Host:    asset.Host,
			Port:    asset.Port,
			Service: asset.Scheme,
			Version: asset.Server,
			Extras:  make(map[string]string),
		}
		enrichServiceFromWebAsset(&svc, asset)
		ctx.Services = append(ctx.Services, svc)
		index[key] = len(ctx.Services) - 1
	}
}

func serviceKey(host string, port int) string {
	return net.JoinHostPort(host, fmt.Sprint(port))
}

func enrichServiceFromWebAsset(svc *pipeline.ServiceResult, asset pipeline.WebAsset) {
	if svc == nil {
		return
	}
	if svc.Extras == nil {
		svc.Extras = make(map[string]string)
	}
	if asset.Scheme != "" {
		svc.Service = asset.Scheme
		svc.Extras["protocol"] = asset.Scheme
	}
	if asset.Server != "" {
		svc.Version = asset.Server
		svc.Extras["server"] = asset.Server
	}
	if asset.URL != "" {
		svc.Extras["url"] = asset.URL
	}
	if asset.RedirectURL != "" {
		svc.Extras["redirect_url"] = asset.RedirectURL
	}
	if asset.Title != "" {
		svc.Extras["title"] = asset.Title
	}
	if asset.StatusCode > 0 {
		svc.Extras["status"] = fmt.Sprint(asset.StatusCode)
	}
	if asset.ContentLength > 0 {
		svc.Extras["content_length"] = fmt.Sprint(asset.ContentLength)
	}
	if asset.FaviconMMH3 != "" {
		svc.Extras["favicon_mmh3"] = asset.FaviconMMH3
	}
	if asset.FaviconMD5 != "" {
		svc.Extras["favicon_md5"] = asset.FaviconMD5
	}
	if len(asset.Fingerprints) > 0 {
		svc.Extras["fingerprints"] = strings.Join(asset.Fingerprints, ",")
	}
	if len(asset.FingerprintHits) > 0 {
		svc.Extras["fingerprint_hits"] = strings.Join(asset.FingerprintHits, ",")
	}
	if len(asset.FingerprintCategories) > 0 {
		svc.Extras["fingerprint_categories"] = fingerprint.FormatCategories(asset.FingerprintCategories)
	}
	if method := svc.Extras["method"]; method == "" {
		svc.Extras["method"] = "webscan"
	} else if !strings.Contains(method, "webscan") {
		svc.Extras["method"] = method + "+webscan"
	}
	if svc.Banner == "" && asset.StatusCode > 0 {
		svc.Banner = fmt.Sprintf("HTTP %d title=%q server=%q", asset.StatusCode, asset.Title, asset.Server)
	}
}

// probeTarget 探测单个 Web 目标并执行指纹识别
func (s *Stage) probeTarget(parent context.Context, ctx *pipeline.Context, eng *fingerprint.Engine, target WebTarget) (*pipeline.WebAsset, error) {
	// P14 回归加固：代理拨号统一 —— Web 探测复用与 PortScan 相同的 ProxyDialer。
	var dialer interface {
		DialContext(ctx context.Context, network, addr string) (net.Conn, error)
	}
	if ctx.ProxyDialer != nil {
		dialer = ctx.ProxyDialer
	}
	budget := defaultProbeRTT
	if ctx.Config.WebTimeout > 0 {
		budget = ctx.Config.WebTimeout
	}
	probeCtx, cancel := context.WithTimeout(parent, budget)
	defer cancel()
	firstCtx := probeCtx
	firstCancel := func() {}
	if target.AllowFallback {
		firstCtx, firstCancel = context.WithTimeout(probeCtx, budget/2)
	}
	pr, err := probeWebDialer(firstCtx, target, ctx.Config, eng, dialer)
	firstCancel()
	if target.AllowFallback && probeCtx.Err() == nil && (err != nil || needsHTTPSFallback(pr)) {
		fallback := alternateTarget(target)
		alternate, alternateErr := probeWebDialer(probeCtx, fallback, ctx.Config, eng, dialer)
		if alternateErr == nil && alternate != nil {
			target, pr, err = fallback, alternate, nil
		} else if pr == nil {
			err = alternateErr
		}
	}
	if err != nil || pr == nil {
		return nil, err
	}
	if pr.StatusCode == 0 {
		return nil, fmt.Errorf("empty response")
	}

	asset := assetFromProbe(target, pr, nil)
	if pr.ReadError != "" {
		ctx.Logger.Basef("[WARN] Web %s 已取得状态码 %d，但正文读取不完整: %s", asset.URL, asset.StatusCode, pr.ReadError)
	}

	// 指纹识别（内置 + FingerprintHub），失败不影响资产识别
	if eng != nil {
		hits := eng.Match(pr.Body, pr.Headers, pr.Favicon)
		asset.Fingerprints = eng.Names(hits)
		asset.FingerprintCategories = eng.Categories(hits)
		for _, hit := range hits {
			asset.FingerprintHits = append(asset.FingerprintHits, hit.Format())
		}
	}

	// 有状态码即视为识别成功
	if asset.StatusCode > 0 {
		ctx.Logger.Successf("Web 资产 %s [%s] title=%q server=%q", asset.URL, statusText(asset.StatusCode), asset.Title, asset.Server)
	}
	return &asset, nil
}

func needsHTTPSFallback(pr *probeResult) bool {
	if pr == nil || pr.StatusCode != 400 {
		return false
	}
	body := strings.ToLower(string(pr.Body))
	return strings.Contains(body, "client sent an http request to an https server") || strings.Contains(body, "plain http request was sent to https port")
}

func (s *Stage) runActiveFingerprinting(parent context.Context, ctx *pipeline.Context, eng *fingerprint.Engine, active *activeFingerprintController, assets []pipeline.WebAsset) {
	if eng == nil || active == nil || !active.enabled || len(assets) == 0 {
		return
	}
	workers := cap(active.sem)
	if workers <= 0 {
		workers = 1
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				s.enrichActiveFingerprints(parent, ctx, eng, active, &assets[index])
			}
		}()
	}
enqueue:
	for index := range assets {
		select {
		case <-parent.Done():
			break enqueue
		case jobs <- index:
		}
	}
	close(jobs)
	wg.Wait()
}

func (s *Stage) enrichActiveFingerprints(parent context.Context, ctx *pipeline.Context, eng *fingerprint.Engine, active *activeFingerprintController, asset *pipeline.WebAsset) {
	if asset == nil {
		return
	}
	existing := make([]fingerprint.Hit, 0, len(asset.Fingerprints))
	for _, name := range asset.Fingerprints {
		existing = append(existing, fingerprint.Hit{Name: name})
	}
	var activeHits []fingerprint.Hit
	for _, request := range eng.ActiveRequests(existing, active.budget) {
		body, headers, requestErr := active.request(parent, asset.URL, request, ctx.Config)
		asset.FingerprintRequests++
		if requestErr != nil {
			asset.FingerprintErrors++
			ctx.Logger.Debugf("WebScan 主动指纹 %s%s 失败: %v", asset.URL, request.Path, requestErr)
			continue
		}
		requestHits := eng.MatchActive(request.Path, body, headers)
		active.addHits(len(requestHits))
		activeHits = fingerprint.MergeHits(activeHits, requestHits)
	}
	if len(activeHits) == 0 {
		return
	}
	asset.Fingerprints = mergeFingerprintNames(asset.Fingerprints, eng.Names(activeHits))
	asset.FingerprintCategories = mergeFingerprintCategories(asset.FingerprintCategories, eng.Categories(activeHits))
	for _, hit := range activeHits {
		asset.FingerprintHits = append(asset.FingerprintHits, hit.Format())
	}
	sort.Strings(asset.FingerprintHits)
}

func mergeFingerprintNames(groups ...[]string) []string {
	seen := make(map[string]string)
	for _, group := range groups {
		for _, name := range group {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			key := strings.ToLower(name)
			if _, ok := seen[key]; !ok {
				seen[key] = name
			}
		}
	}
	merged := make([]string, 0, len(seen))
	for _, name := range seen {
		merged = append(merged, name)
	}
	sort.Strings(merged)
	return merged
}

func mergeFingerprintCategories(groups ...map[string][]string) map[string][]string {
	merged := make(map[string][]string)
	for _, group := range groups {
		for category, names := range group {
			merged[category] = mergeFingerprintNames(merged[category], names)
		}
	}
	if len(merged) == 0 {
		return nil
	}
	return merged
}

// saveWebAssetResult 将 Web 资产写入 Collector（SERVICE 类型，带完整 Web 详情）
func saveWebAssetResult(ctx *pipeline.Context, asset *pipeline.WebAsset) error {
	if ctx.Collector == nil || asset == nil {
		return nil
	}
	details := map[string]any{
		"service":        asset.Scheme,
		"protocol":       asset.Scheme,
		"url":            asset.URL,
		"status":         asset.StatusCode,
		"title":          asset.Title,
		"server":         asset.Server,
		"content_length": asset.ContentLength,
		"body_md5":       asset.BodyMD5,
		"is_web":         true,
		"method":         "webscan",
		"confidence":     "90",
	}
	if asset.RedirectURL != "" {
		details["redirect_url"] = asset.RedirectURL
	}
	if asset.FaviconMMH3 != "" {
		details["favicon_mmh3"] = asset.FaviconMMH3
	}
	if asset.FaviconMD5 != "" {
		details["favicon_md5"] = asset.FaviconMD5
	}
	if len(asset.Fingerprints) > 0 {
		details["fingerprints"] = asset.Fingerprints
	}
	if len(asset.FingerprintHits) > 0 {
		details["fingerprint_hits"] = asset.FingerprintHits
	}
	if len(asset.FingerprintCategories) > 0 {
		details["fingerprint_categories"] = asset.FingerprintCategories
	}
	if asset.FingerprintRequests > 0 {
		details["fingerprint_requests"] = asset.FingerprintRequests
		details["fingerprint_request_errors"] = asset.FingerprintErrors
	}
	_ = ctx.Collector.Add(&result.Result{
		Time:    time.Now(),
		Type:    result.SERVICE,
		Host:    asset.Host,
		Port:    asset.Port,
		Status:  "identified",
		Details: details,
	})
	return nil
}
