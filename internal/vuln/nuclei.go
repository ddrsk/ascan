package vuln

/*
nuclei.go - Nuclei POC 扫描引擎接口

解决的问题：
- Phase 0 移除了 Web 扫描能力
- 缺少社区 POC 覆盖（nuclei-templates）
- 无法发现 Web 漏洞

设计原则：
- 提供 Nuclei 引擎接口，支持外部 Nuclei 二进制调用
- 支持 nuclei-templates 目录配置
- 结果解析为标准 Plugin 接口格式
- 未安装 Nuclei 时优雅降级

使用方式：
  ascan -h 10.0.0.0/24 -nuclei -nuclei-path /path/to/nuclei
*/

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// NucleiEngine Nuclei 扫描引擎
type NucleiEngine struct {
	binaryPath  string
	templateDir string
	timeout     time.Duration
	logger      *log.Logger
	batchSize   int // P14 回归加固：批量目标策略——每批喂给 nuclei 的目标数上限
}

// 默认批量大小：单次 nuclei 进程处理的目标数。
// 大量 Web 资产时按批拆分：中断不丢已完成批次、单批超时可控。
const defaultNucleiBatchSize = 50

// NucleiResult Nuclei 单条扫描结果
type NucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name      string   `json:"name"`
		Severity  string   `json:"severity"`
		Author    string   `json:"author"`
		Tags      []string `json:"tags"`
		Reference []string `json:"reference"`
	} `json:"info"`
	Host      string   `json:"host"`
	IP        string   `json:"ip"`
	Port      string   `json:"port"`
	Protocol  string   `json:"protocol"`
	Matcher   string   `json:"matcher-name"`
	Extracted []string `json:"extracted-results"`
}

// NewNucleiEngine 创建 Nuclei 引擎
func NewNucleiEngine(binaryPath, templateDir string, timeout time.Duration, logger *log.Logger) *NucleiEngine {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	return &NucleiEngine{
		binaryPath:  binaryPath,
		templateDir: templateDir,
		timeout:     timeout,
		logger:      logger,
		batchSize:   defaultNucleiBatchSize,
	}
}

// SetBatchSize 设置批量大小（配置可覆盖默认值；<=0 时保持默认）。
func (e *NucleiEngine) SetBatchSize(n int) {
	if n > 0 {
		e.batchSize = n
	}
}

// NucleiBatchStats 批量运行的统计与跳过原因（写入 scan_logs，回答"为什么没扫某些目标"）。
type NucleiBatchStats struct {
	TotalTargets int            `json:"total_targets"`
	Batches      int            `json:"batches"`
	Completed    int            `json:"completed"`   // 成功完成的批次覆盖的目标数
	Hits         int            `json:"hits"`
	Skipped      map[string]int `json:"skipped,omitempty"` // 跳过原因 -> 目标数
}

// recordSkip 记录一条跳过原因。
func (s *NucleiBatchStats) recordSkip(reason string) {
	if s.Skipped == nil {
		s.Skipped = map[string]int{}
	}
	s.Skipped[reason]++
}

// ScanBatched 批量目标运行策略：把 targets 按 batchSize 分批依次执行 nuclei，
// 每批独立超时预算，中断（ctx 取消）时保留已完成批次结果并统计剩余为 skipped。
// 返回命中结果与批次统计；批次失败（进程错误）计为 batch_error 跳过，不中断后续批次。
func (e *NucleiEngine) ScanBatched(ctx context.Context, targets []string) ([]NucleiResult, *NucleiBatchStats) {
	stats := &NucleiBatchStats{TotalTargets: len(targets)}
	if len(targets) == 0 {
		return nil, stats
	}
	if !e.IsAvailable() {
		stats.recordSkip("engine-unavailable")
		return nil, stats
	}
	if e.templateDir != "" {
		if st, err := os.Stat(e.templateDir); err != nil || !st.IsDir() {
			stats.recordSkip("templates-unavailable")
			return nil, stats
		}
	}

	batchSize := e.batchSize
	if batchSize <= 0 {
		batchSize = defaultNucleiBatchSize
	}

	var all []NucleiResult
	for start := 0; start < len(targets); start += batchSize {
		if ctx.Err() != nil {
			stats.recordSkip("canceled")
			break
		}
		end := start + batchSize
		if end > len(targets) {
			end = len(targets)
		}
		batch := targets[start:end]
		stats.Batches++

		batchStart := time.Now()
		results, err := e.Scan(ctx, batch)
		if err != nil {
			if ctx.Err() != nil {
				// 中断：本批未完成的目标计为 skipped，保留已完成批次
				stats.recordSkip("canceled")
				break
			}
			if e.logger != nil {
				e.logger.Debugf("nuclei batch %d failed (%d targets): %v", stats.Batches, len(batch), err)
			}
			stats.recordSkip("batch-error")
			continue
		}
		all = append(all, results...)
		stats.Completed += len(batch)
		stats.Hits += len(results)
		if e.logger != nil {
			e.logger.Debugf("nuclei batch %d done: targets=%d hits=%d duration=%v",
				stats.Batches, len(batch), len(results), time.Since(batchStart).Round(time.Millisecond))
		}
	}
	return all, stats
}

// logBatchStats 把批量统计写入 scan_logs（ctx 为 PluginContext 时可用）。
func (s *NucleiBatchStats) logBatchStats(ctx *PluginContext) {
	if ctx == nil || s == nil {
		return
	}
	msg := fmt.Sprintf("nuclei batched run: targets=%d batches=%d completed=%d hits=%d", s.TotalTargets, s.Batches, s.Completed, s.Hits)
	if len(s.Skipped) > 0 {
		parts := make([]string, 0, len(s.Skipped))
		for reason, n := range s.Skipped {
			parts = append(parts, fmt.Sprintf("%s=%d", reason, n))
		}
		sort.Strings(parts)
		msg += ", skipped: " + strings.Join(parts, ", ")
	}
	logNucleiRun(ctx, "INFO", msg)
}

// IsAvailable 检查 Nuclei 是否可用
func (e *NucleiEngine) IsAvailable() bool {
	if e.binaryPath == "" {
		return false
	}
	cmd := exec.Command(e.binaryPath, "-version")
	_, err := cmd.CombinedOutput()
	return err == nil
}

// Scan 对目标执行 Nuclei 扫描
func (e *NucleiEngine) Scan(ctx context.Context, targets []string) ([]NucleiResult, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	if !e.IsAvailable() {
		return nil, fmt.Errorf("nuclei not available at: %s", e.binaryPath)
	}
	if e.templateDir != "" {
		if st, err := os.Stat(e.templateDir); err != nil || !st.IsDir() {
			return nil, fmt.Errorf("nuclei templates directory not readable: %s", e.templateDir)
		}
	}

	args := []string{
		"-json",
		"-silent",
		"-timeout", "5",
		"-retries", "1",
		"-rate-limit", "150",
	}

	if e.templateDir != "" {
		args = append(args, "-t", e.templateDir)
	}

	targetFile, err := os.CreateTemp("", "ascan-nuclei-targets-*.txt")
	if err != nil {
		return nil, fmt.Errorf("create nuclei target file: %w", err)
	}
	targetPath := targetFile.Name()
	defer os.Remove(targetPath)
	if _, err := targetFile.WriteString(strings.Join(targets, "\n") + "\n"); err != nil {
		targetFile.Close()
		return nil, fmt.Errorf("write nuclei target file: %w", err)
	}
	if err := targetFile.Close(); err != nil {
		return nil, fmt.Errorf("close nuclei target file: %w", err)
	}

	args = append(args, "-l", targetPath)

	scanCtx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	cmd := exec.CommandContext(scanCtx, e.binaryPath, args...)

	output, err := cmd.CombinedOutput()
	if err != nil {
		if scanCtx.Err() == context.DeadlineExceeded {
			return nil, fmt.Errorf("nuclei scan timed out after %v", e.timeout)
		}
		return nil, fmt.Errorf("nuclei scan failed: %w, output: %s", err, string(output))
	}

	return e.parseOutput(string(output))
}

// parseOutput 解析 Nuclei JSON 输出
func (e *NucleiEngine) parseOutput(output string) ([]NucleiResult, error) {
	var results []NucleiResult
	lines := strings.Split(strings.TrimSpace(output), "\n")

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r NucleiResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			e.logger.Debugf("failed to parse nuclei result: %v", err)
			continue
		}
		results = append(results, r)
	}

	return results, nil
}

// =============================================================================
// Nuclei 扫描插件 — 作为 Plugin 接口实现
// =============================================================================

// NucleiPlugin Nuclei 扫描插件
type NucleiPlugin struct {
	engine *NucleiEngine
}

// NewNucleiPlugin 创建 Nuclei 插件
func NewNucleiPlugin(cfg *config.ScanConfig, logger *log.Logger) *NucleiPlugin {
	if !cfg.EnableNuclei {
		return nil
	}
	binaryPath := cfg.NucleiBin
	if binaryPath == "" {
		binaryPath = cfg.NucleiPath
	}
	templateDir := cfg.NucleiTemplates
	if templateDir == "" {
		templateDir = cfg.PocPath
	}
	engine := NewNucleiEngine(binaryPath, templateDir, 10*time.Minute, logger)
	if !engine.IsAvailable() {
		logger.Basef("Nuclei not available at: %s, skipping", binaryPath)
		return nil
	}
	return &NucleiPlugin{engine: engine}
}

func (p *NucleiPlugin) Name() string        { return "nuclei" }
func (p *NucleiPlugin) Ports() []int        { return nil }
func (p *NucleiPlugin) Protocols() []string { return []string{"http", "https"} }
func (p *NucleiPlugin) Types() []string     { return []string{TypeWeb} }

func (p *NucleiPlugin) Run(ctx *PluginContext) error {
	if p.engine == nil {
		return fmt.Errorf("nuclei engine not initialized")
	}

	host := ctx.Target.Host
	port := ctx.Target.Port
	target := nucleiTargetURL(ctx.Target)

	// 同一目标可能带多个端口/协议变体，但单目标模式下直接运行批量策略（batch=1）。
	start := time.Now()
	logNucleiRun(ctx, "INFO", fmt.Sprintf("nuclei started target=%s templates=%s timeout=%v", target, p.engine.templateDir, p.engine.timeout))
	results, stats := p.engine.ScanBatched(ctx.Context, []string{target})
	stats.logBatchStats(ctx)
	if len(results) == 0 && len(stats.Skipped) > 0 {
		// 全部批次失败/被跳过时把主要跳过原因返回给调度器（用于 quarantine 统计）
		logNucleiRun(ctx, "ERROR", fmt.Sprintf("nuclei failed target=%s skipped=%v duration=%v", target, stats.Skipped, time.Since(start).Round(time.Millisecond)))
		if _, hasErr := stats.Skipped["batch-error"]; hasErr {
			return fmt.Errorf("nuclei batch failed for target=%s", target)
		}
		if _, hasCancel := stats.Skipped["canceled"]; hasCancel {
			return ctx.Context.Err()
		}
	}
	logNucleiRun(ctx, "INFO", fmt.Sprintf("nuclei completed target=%s hits=%d duration=%v", target, len(results), time.Since(start).Round(time.Millisecond)))

	for _, r := range results {
		detail := fmt.Sprintf("[Nuclei] %s (template: %s)", r.Info.Name, r.TemplateID)
		if len(r.Extracted) > 0 {
			detail += fmt.Sprintf(" extracted: %s", strings.Join(r.Extracted, ", "))
		}
		extra := map[string]any{
			"template_id": r.TemplateID,
			"nuclei_host": r.Host,
			"url":         target,
		}
		if r.Info.Name != "" {
			extra["name"] = r.Info.Name
		}
		if r.Protocol != "" {
			extra["protocol"] = r.Protocol
		}
		if r.Matcher != "" {
			extra["matcher"] = r.Matcher
		}
		if len(r.Extracted) > 0 {
			extra["extracted"] = r.Extracted
		}
		SaveFinding(ctx, Finding{
			Host:     host,
			Port:     port,
			Type:     fmt.Sprintf("nuclei-%s", r.TemplateID),
			Detail:   detail,
			Severity: strings.ToLower(strings.TrimSpace(r.Info.Severity)),
			Source:   "nuclei",
			Extra:    extra,
		})
	}

	return nil
}

func nucleiTargetURL(target pipeline.ServiceResult) string {
	if target.Extras != nil {
		if raw := strings.TrimSpace(target.Extras["url"]); raw != "" {
			return raw
		}
	}
	protocol := "http"
	if target.Port == 443 || target.Port == 8443 || strings.EqualFold(target.Service, "https") {
		protocol = "https"
	}
	return fmt.Sprintf("%s://%s", protocol, net.JoinHostPort(target.Host, fmt.Sprint(target.Port)))
}

func logNucleiRun(ctx *PluginContext, level, msg string) {
	if ctx == nil || msg == "" {
		return
	}
	if ctx.Logger != nil {
		switch strings.ToUpper(level) {
		case "ERROR":
			ctx.Logger.Errorf("%s", msg)
		default:
			ctx.Logger.Base(msg)
		}
	}
	if ctx.Store != nil && ctx.ScanID > 0 {
		_ = ctx.Store.AddLog(ctx.ScanID, strings.ToUpper(level), "Nuclei", msg)
	}
}

// nucleiSeverityToFloat 将 Nuclei 严重程度转换为数值
func nucleiSeverityToFloat(severity string) float64 {
	switch strings.ToLower(severity) {
	case "critical":
		return 9.8
	case "high":
		return 8.0
	case "medium":
		return 5.0
	case "low":
		return 3.0
	case "info":
		return 1.0
	default:
		return 5.0
	}
}

// =============================================================================
// Web 扫描插件 — 基础 HTTP 探测
// =============================================================================

// WebProbePlugin Web 基础探测插件
type WebProbePlugin struct{}

func (p *WebProbePlugin) Name() string        { return "webprobe" }
func (p *WebProbePlugin) Ports() []int        { return nil }
func (p *WebProbePlugin) Protocols() []string { return []string{"http", "https"} }
func (p *WebProbePlugin) Types() []string     { return []string{TypeWeb} }

func (p *WebProbePlugin) Run(ctx *PluginContext) error {
	host := ctx.Target.Host
	port := ctx.Target.Port
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, scheme := range []string{"https", "http"} {
		url := fmt.Sprintf("%s://%s:%d/", scheme, host, port)

		httpCtx, cancel := context.WithTimeout(ctx.Context, 5*time.Second)
		req, err := http.NewRequestWithContext(httpCtx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", ctx.Config.UserAgent)

		resp, err := client.Do(req)
		cancel()
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode > 0 {
			SaveVuln(ctx, host, port, "web-service-detected",
				fmt.Sprintf("%s returned HTTP %d", url, resp.StatusCode))
			return nil
		}
	}

	return nil
}

// =============================================================================
// Web 扫描注册
// =============================================================================

func init() {
	Register("webprobe", &WebProbePlugin{})
	// Nuclei 插件在 main.go 中根据配置动态注册
}

// Ensure pipeline is used
var _ = pipeline.ServiceResult{}
