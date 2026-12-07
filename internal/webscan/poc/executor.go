package poc

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"ascan/internal/config"
	"ascan/internal/pipeline"
)

const (
	maxPocBodyBytes = 2 << 20 // 2MB
)

// Options 执行选项
type Options struct {
	Timeout   time.Duration
	UserAgent string
	Cookie    string
	Proxy     string
}

// Result 单个模板命中结果
type Result struct {
	Template    *Template
	URL         string
	StatusCode  int
	MatchedPath string
	Evidence    string
}

// RunPolicy 控制单资产和单模板的请求上限。
type RunPolicy struct {
	AssetRequestBudget    int
	TemplateRequestBudget int
	Guard                 *HealthGuard
}

// TemplateStats 是单模板运行统计，用于命中率和错误率审计。
type TemplateStats struct {
	Considered int
	Executed   int
	Requests   int
	Errors     int
	Timeouts   int
	EvalErrors int
	Hits       int
}

// RunStats 是一次或一批资产的 Web POC 运行统计。
type RunStats struct {
	TemplatesConsidered int
	TemplatesExecuted   int
	SkippedProduct      int
	SkippedBudget       int
	SkippedUnsafe       int
	SkippedQuarantined  int
	Requests            int
	Errors              int
	Timeouts            int
	EvalErrors          int
	Hits                int
	Templates           map[string]TemplateStats
}

// Merge 合并并发资产产生的统计。
func (s *RunStats) Merge(other RunStats) {
	s.TemplatesConsidered += other.TemplatesConsidered
	s.TemplatesExecuted += other.TemplatesExecuted
	s.SkippedProduct += other.SkippedProduct
	s.SkippedBudget += other.SkippedBudget
	s.SkippedUnsafe += other.SkippedUnsafe
	s.SkippedQuarantined += other.SkippedQuarantined
	s.Requests += other.Requests
	s.Errors += other.Errors
	s.Timeouts += other.Timeouts
	s.EvalErrors += other.EvalErrors
	s.Hits += other.Hits
	if s.Templates == nil {
		s.Templates = make(map[string]TemplateStats)
	}
	for id, current := range other.Templates {
		merged := s.Templates[id]
		merged.Considered += current.Considered
		merged.Executed += current.Executed
		merged.Requests += current.Requests
		merged.Errors += current.Errors
		merged.Timeouts += current.Timeouts
		merged.EvalErrors += current.EvalErrors
		merged.Hits += current.Hits
		s.Templates[id] = merged
	}
}

type templateHealth struct {
	consecutiveErrors int
	quarantined       bool
}

// HealthGuard 对持续全请求失败的模板进行本次扫描内隔离。
type HealthGuard struct {
	mu        sync.Mutex
	threshold int
	state     map[string]*templateHealth
}

func NewHealthGuard(threshold int) *HealthGuard {
	if threshold < 1 {
		threshold = 3
	}
	return &HealthGuard{threshold: threshold, state: make(map[string]*templateHealth)}
}

func (g *HealthGuard) Allowed(id string) bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.state[id]
	return state == nil || !state.quarantined
}

func (g *HealthGuard) Record(id string, allRequestsFailed bool) {
	if g == nil || id == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	state := g.state[id]
	if state == nil {
		state = &templateHealth{}
		g.state[id] = state
	}
	if allRequestsFailed {
		state.consecutiveErrors++
		if state.consecutiveErrors >= g.threshold {
			state.quarantined = true
		}
		return
	}
	state.consecutiveErrors = 0
}

func (g *HealthGuard) QuarantinedIDs() []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var ids []string
	for id, state := range g.state {
		if state.quarantined {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

// Executor Web POC 执行器
type Executor struct {
	opts    Options
	noRedir *http.Client
	follow  *http.Client
	compat  sync.Map
}

// NewExecutor 创建执行器
func NewExecutor(opts Options) *Executor {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
	}
	e := &Executor{opts: opts}
	e.noRedir = pocHTTPClient(opts, false)
	e.follow = pocHTTPClient(opts, true)
	return e
}

// ExecutorFromConfig 从 ScanConfig 构建执行器
func ExecutorFromConfig(cfg *config.ScanConfig) *Executor {
	opts := Options{
		Timeout:   cfg.WebTimeout,
		UserAgent: cfg.UserAgent,
		Cookie:    cfg.Cookie,
		Proxy:     cfg.HTTPProxy,
	}
	return NewExecutor(opts)
}

func pocHTTPClient(opts Options, followRedirect bool) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}
	if opts.Proxy != "" {
		if proxyURL, err := url.Parse(opts.Proxy); err == nil {
			transport.Proxy = http.ProxyURL(proxyURL)
		}
	}
	client := &http.Client{
		Timeout:   opts.Timeout,
		Transport: transport,
	}
	if !followRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	} else {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
				return http.ErrUseLastResponse
			}
			return nil
		}
	}
	return client
}

// Run 对单个 Web 资产运行全部候选模板，返回命中结果
func (e *Executor) Run(ctx context.Context, asset pipeline.WebAsset, templates []*Template) []Result {
	hits, _ := e.RunWithStats(ctx, asset, templates, RunPolicy{})
	return hits
}

// RunWithStats 在预算和模板健康保护下运行候选模板。
func (e *Executor) RunWithStats(ctx context.Context, asset pipeline.WebAsset, templates []*Template, policy RunPolicy) ([]Result, RunStats) {
	var hits []Result
	stats := RunStats{Templates: make(map[string]TemplateStats)}
	productKey := webAssetProductKey(asset)
	remaining := policy.AssetRequestBudget
	if remaining <= 0 {
		remaining = math.MaxInt
	}
	templateBudget := policy.TemplateRequestBudget
	if templateBudget <= 0 {
		templateBudget = math.MaxInt
	}

	for _, t := range templates {
		if ctx.Err() != nil {
			break
		}
		if t == nil {
			continue
		}
		stats.TemplatesConsidered++
		ts := stats.Templates[t.ID]
		ts.Considered++
		if !productMatches(t, productKey) {
			stats.SkippedProduct++
			stats.Templates[t.ID] = ts
			continue
		}
		if !e.templateCompatible(t) {
			stats.SkippedUnsafe++
			stats.Templates[t.ID] = ts
			continue
		}
		if !policy.Guard.Allowed(t.ID) {
			stats.SkippedQuarantined++
			stats.Templates[t.ID] = ts
			continue
		}
		if len(t.Rules) > templateBudget || len(t.Rules) > remaining {
			stats.SkippedBudget++
			stats.Templates[t.ID] = ts
			continue
		}
		hit, ok, runStats := e.runTemplate(ctx, asset, t)
		remaining -= runStats.Requests
		stats.TemplatesExecuted++
		stats.Requests += runStats.Requests
		stats.Errors += runStats.Errors
		stats.Timeouts += runStats.Timeouts
		stats.EvalErrors += runStats.EvalErrors
		ts.Executed++
		ts.Requests += runStats.Requests
		ts.Errors += runStats.Errors
		ts.Timeouts += runStats.Timeouts
		ts.EvalErrors += runStats.EvalErrors
		policy.Guard.Record(t.ID, runStats.Requests > 0 && runStats.Errors == runStats.Requests)
		if ok {
			hits = append(hits, hit)
			stats.Hits++
			ts.Hits++
		}
		stats.Templates[t.ID] = ts
	}
	return hits, stats
}

func (e *Executor) templateCompatible(t *Template) bool {
	if t == nil {
		return false
	}
	if cached, ok := e.compat.Load(t); ok {
		return cached.(bool)
	}
	_, err := CheckCompatibility(t)
	compatible := err == nil
	e.compat.Store(t, compatible)
	return compatible
}

// runTemplate 执行单个模板。fscan 语义：全部规则命中；xray/afrog：顶层表达式为真
func (e *Executor) runTemplate(ctx context.Context, asset pipeline.WebAsset, t *Template) (Result, bool, TemplateStats) {
	vars := resolveSetVars(t.Set)
	base := assetURL(asset)
	var run TemplateStats
	var lastURL, lastPath string
	var lastStatus int

	if t.TopExpr == "" {
		// fscan 语义：所有规则按顺序执行并全部命中
		for _, rule := range t.Rules {
			run.Requests++
			env, target, err := e.sendRule(ctx, base, rule, vars)
			if err != nil {
				run.Errors++
				if isTimeoutError(err) {
					run.Timeouts++
				}
				return Result{}, false, run
			}
			lastURL, lastPath, lastStatus = target, renderTemplate(rule.Path, vars), env.Status
			matched, evalErr := EvaluateWithError(rule.Expression, env)
			if evalErr != nil {
				run.EvalErrors++
				return Result{}, false, run
			}
			if !matched {
				return Result{}, false, run
			}
		}
		return Result{Template: t, URL: lastURL, StatusCode: lastStatus, MatchedPath: lastPath, Evidence: e.evidence(t, lastPath, lastStatus)}, true, run
	}

	// xray/afrog 语义：先算 rN() 结果，再求顶层表达式
	ruleResults := make(map[string]bool)
	for _, rule := range t.Rules {
		run.Requests++
		env, target, err := e.sendRule(ctx, base, rule, vars)
		if err != nil {
			run.Errors++
			if isTimeoutError(err) {
				run.Timeouts++
			}
			ruleResults[rule.Name] = false
			continue
		}
		lastURL, lastPath, lastStatus = target, renderTemplate(rule.Path, vars), env.Status
		matched, evalErr := EvaluateWithError(rule.Expression, env)
		if evalErr != nil {
			run.EvalErrors++
		}
		ruleResults[rule.Name] = evalErr == nil && matched
	}
	env := &ExprEnv{RuleResults: ruleResults, Vars: vars}
	matched, evalErr := EvaluateWithError(t.TopExpr, env)
	if evalErr != nil {
		run.EvalErrors++
		return Result{}, false, run
	}
	if matched {
		return Result{Template: t, URL: lastURL, StatusCode: lastStatus, MatchedPath: lastPath, Evidence: e.evidence(t, lastPath, lastStatus)}, true, run
	}
	return Result{}, false, run
}

// sendRule 发送单条规则请求并构造求值环境
func (e *Executor) sendRule(ctx context.Context, base string, rule Rule, vars map[string]string) (*ExprEnv, string, error) {
	method := strings.ToUpper(firstNonEmpty(rule.Method, "GET"))
	if method != "GET" && method != "HEAD" && method != "OPTIONS" {
		return nil, "", errors.New("unsafe HTTP method blocked")
	}
	path := renderTemplate(rule.Path, vars)
	target, err := resolveBasePath(base, path)
	if err != nil {
		return nil, "", err
	}

	client := e.noRedir
	if rule.FollowRedirects {
		client = e.follow
	}

	var bodyReader io.Reader
	if strings.TrimSpace(rule.Body) != "" {
		bodyReader = strings.NewReader(renderTemplate(rule.Body, vars))
	}
	req, err := http.NewRequestWithContext(ctx, method, target, bodyReader)
	if err != nil {
		return nil, target, err
	}
	req.Header.Set("User-Agent", e.opts.UserAgent)
	req.Header.Set("Accept", "*/*")
	if e.opts.Cookie != "" {
		req.Header.Set("Cookie", e.opts.Cookie)
	}
	for k, v := range rule.Headers {
		req.Header.Set(k, renderTemplate(v, vars))
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, target, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPocBodyBytes))
	if err != nil {
		return nil, target, err
	}

	headers := formatHeaders(resp.Header)
	return &ExprEnv{
		Status:      resp.StatusCode,
		Body:        string(body),
		BodyBytes:   body,
		Headers:     headers,
		ContentType: resp.Header.Get("Content-Type"),
		Vars:        vars,
	}, target, nil
}

func (e *Executor) evidence(t *Template, path string, status int) string {
	parts := []string{"webpoc:" + t.ID}
	if t.Severity != "" {
		parts = append(parts, "severity="+t.Severity)
	}
	if t.Category != "" {
		parts = append(parts, "category="+t.Category)
	}
	if path != "" {
		parts = append(parts, "path="+path)
	}
	if status > 0 {
		parts = append(parts, "status="+itoa(status))
	}
	return strings.Join(parts, " ")
}

func resolveBasePath(base, path string) (string, error) {
	if path == "" {
		path = "/"
	}
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		baseURL, err := url.Parse(base)
		if err != nil {
			return "", err
		}
		targetURL, err := url.Parse(path)
		if err != nil {
			return "", err
		}
		if !sameOrigin(baseURL, targetURL) {
			return "", errors.New("cross-origin POC request blocked")
		}
		return targetURL.String(), nil
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	ref, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	return u.ResolveReference(ref).String(), nil
}

func sameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func isTimeoutError(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// CloseIdleConnections 释放本阶段创建的 HTTP 空闲连接。
func (e *Executor) CloseIdleConnections() {
	if e == nil {
		return
	}
	if e.noRedir != nil {
		e.noRedir.CloseIdleConnections()
	}
	if e.follow != nil {
		e.follow.CloseIdleConnections()
	}
}

func assetURL(asset pipeline.WebAsset) string {
	if asset.URL != "" {
		return asset.URL
	}
	scheme := asset.Scheme
	if scheme == "" {
		scheme = "http"
	}
	host := asset.Host
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if asset.Port > 0 && !((scheme == "http" && asset.Port == 80) || (scheme == "https" && asset.Port == 443)) {
		return scheme + "://" + host + ":" + itoa(asset.Port)
	}
	return scheme + "://" + host
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func formatHeaders(headers http.Header) string {
	var b strings.Builder
	for name, values := range headers {
		for _, value := range values {
			b.WriteString(name)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	return b.String()
}

// webAssetProductKey 构建用于产品联动的匹配串（指纹名 + title + server）
func webAssetProductKey(asset pipeline.WebAsset) string {
	parts := append([]string{}, asset.Fingerprints...)
	if asset.Title != "" {
		parts = append(parts, asset.Title)
	}
	if asset.Server != "" {
		parts = append(parts, asset.Server)
	}
	return strings.ToLower(strings.Join(parts, " "))
}

// productMatches 模板有关联产品时必须命中资产指纹才运行
func productMatches(t *Template, productKey string) bool {
	if len(t.Products) == 0 {
		return true
	}
	if productKey == "" {
		return false
	}
	for _, p := range t.Products {
		if p = strings.TrimSpace(p); p != "" && strings.Contains(productKey, strings.ToLower(p)) {
			return true
		}
	}
	return false
}
