package poc

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// =============================================================================
// POC 模板模型（P8）
//
// 支持 fscan/xray/afrog 风格模板的子集：
//   - fscan 风格：name + set + rules(数组) + detail，所有规则按顺序命中即漏洞命中
//   - xray/afrog 风格：id/info + rules(映射 r0,r1..) + expression(r0() && r1()) + set
//
// 每个模板带 Level 分级，默认只运行 safe-detect 与 default-check。
// =============================================================================

// Level POC 风险/消耗分级
type Level string

const (
	LevelSafe    Level = "safe-detect"   // 零副作用纯检测（默认运行）
	LevelDefault Level = "default-check" // 低请求数、低副作用（默认运行）
	LevelDeep    Level = "deep-check"    // 多路径/多步骤、较高消耗（-full 运行）
	LevelExploit Level = "exploit-check" // 利用/写入类（默认永不运行，P10 预留）
)

// Rank 返回分级的数值大小
func (l Level) Rank() int {
	switch l {
	case LevelSafe:
		return 0
	case LevelDefault:
		return 1
	case LevelDeep:
		return 2
	case LevelExploit:
		return 3
	default:
		return 1
	}
}

// LevelFromConfig 将配置（webpoc_level + full 标志）映射为允许的最大分级
func LevelFromConfig(level string, full bool) Level {
	if full {
		return LevelDeep
	}
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "safe", "safe-detect":
		return LevelSafe
	case "deep", "deep-check":
		return LevelDeep
	case "exploit", "exploit-check":
		return LevelExploit
	default:
		return LevelDefault
	}
}

// Rule 单条请求规则
type Rule struct {
	Name            string            `yaml:"name" json:"name"`
	Method          string            `yaml:"method" json:"method"`
	Path            string            `yaml:"path" json:"path"`
	Headers         map[string]string `yaml:"headers" json:"headers"`
	Body            string            `yaml:"body" json:"body"`
	FollowRedirects bool              `yaml:"follow_redirects" json:"follow_redirects"`
	Expression      string            `yaml:"expression" json:"expression"`
}

// Template POC 模板
type Template struct {
	Name      string            // 展示名（fscan name / afrog info.name / id）
	ID        string            // 模板 ID
	Level     Level             // 风险/消耗分级
	Severity  string            // critical/high/medium/low/info
	Category  string            // unauth / info-leak / default-cred / rce / ...
	Products  []string          // 关联的 Web 指纹产品（命中才运行；空=通用模板）
	Set       map[string]string // 变量声明：r1 -> randomLowercase(32)
	Rules     []Rule            // 有序规则（fscan 语义：全部命中才算漏洞）
	TopExpr   string            // xray/afrog 顶层组合表达式（为空时使用 fscan 语义）
	Transport string            // 模板声明的传输层，P8 仅接受 HTTP
	Source    string            // embedded / external
	Author    string
	Links     []string
}

// fscan 风格 YAML 结构
type fscanYAML struct {
	Name     string                 `yaml:"name"`
	ID       string                 `yaml:"id"`
	Level    string                 `yaml:"level"`
	Severity string                 `yaml:"severity"`
	Category string                 `yaml:"category"`
	Products []string               `yaml:"products"`
	Set      map[string]interface{} `yaml:"set"`
	Rules    []Rule                 `yaml:"rules"`
	Detail   struct {
		Author string   `yaml:"author"`
		Links  []string `yaml:"links"`
	} `yaml:"detail"`
}

// xray/afrog 风格 YAML 结构
type xrayYAML struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	Info struct {
		Name        string   `yaml:"name"`
		Author      any      `yaml:"author"`
		Severity    string   `yaml:"severity"`
		Description string   `yaml:"description"`
		Tags        string   `yaml:"tags"`
		Products    []string `yaml:"products"`
	} `yaml:"info"`
	Level      string                  `yaml:"level"`
	Category   string                  `yaml:"category"`
	Products   []string                `yaml:"products"`
	Set        map[string]interface{}  `yaml:"set"`
	Rules      map[string]xrayRuleYAML `yaml:"rules"`
	Expression string                  `yaml:"expression"`
	Transport  string                  `yaml:"transport"`
}

type xrayRuleYAML struct {
	Request struct {
		Method          string            `yaml:"method"`
		Path            string            `yaml:"path"`
		Headers         map[string]string `yaml:"headers"`
		Body            string            `yaml:"body"`
		FollowRedirects bool              `yaml:"follow_redirects"`
		Cache           bool              `yaml:"cache"`
	} `yaml:"request"`
	Expression string `yaml:"expression"`
}

// LoadTemplate 解析单个模板文件内容，返回模板
func LoadTemplate(data []byte, source string) (*Template, error) {
	var probe map[string]interface{}
	if err := yaml.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("yaml parse: %w", err)
	}
	if len(probe) == 0 {
		return nil, fmt.Errorf("empty template")
	}

	// fscan 风格：name + rules(数组)
	if _, hasName := probe["name"]; hasName {
		if rules, ok := probe["rules"].([]interface{}); ok && len(rules) > 0 {
			return loadFscanTemplate(data, source)
		}
	}

	// xray/afrog 风格：rules(映射) + expression
	if rules, ok := probe["rules"].(map[string]interface{}); ok && len(rules) > 0 {
		if _, hasExpr := probe["expression"]; hasExpr {
			return loadXrayTemplate(data, source)
		}
	}

	return nil, fmt.Errorf("unsupported template format")
}

func loadFscanTemplate(data []byte, source string) (*Template, error) {
	var raw fscanYAML
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("fscan format parse: %w", err)
	}
	severity := strings.ToLower(strings.TrimSpace(raw.Severity))
	if severity == "" {
		severity = "medium"
	}
	t := &Template{
		Name:     firstNonEmpty(raw.Name, raw.ID),
		ID:       firstNonEmpty(raw.ID, raw.Name),
		Level:    parseLevel(raw.Level, LevelDefault),
		Severity: severity,
		Category: raw.Category,
		Products: raw.Products,
		Source:   source,
		Author:   raw.Detail.Author,
		Links:    raw.Detail.Links,
		Set:      stringifySet(raw.Set),
		Rules:    normalizeRulePaths(raw.Rules),
	}
	if t.Name == "" {
		return nil, fmt.Errorf("template missing name")
	}
	return t, nil
}

func loadXrayTemplate(data []byte, source string) (*Template, error) {
	var raw xrayYAML
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("xray/afrog format parse: %w", err)
	}
	name := firstNonEmpty(raw.Info.Name, raw.Name, raw.ID)
	if name == "" {
		return nil, fmt.Errorf("template missing name/id")
	}

	// 按 r0, r1, r2... 顺序整理规则
	keys := make([]string, 0, len(raw.Rules))
	for k := range raw.Rules {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return ruleKeyLess(keys[i], keys[j])
	})

	var rules []Rule
	for _, k := range keys {
		yr := raw.Rules[k]
		rules = append(rules, Rule{
			Name:            k,
			Method:          firstNonEmpty(yr.Request.Method, "GET"),
			Path:            yr.Request.Path,
			Headers:         yr.Request.Headers,
			Body:            yr.Request.Body,
			FollowRedirects: yr.Request.FollowRedirects,
			Expression:      yr.Expression,
		})
	}

	// xray/afrog 外部模板默认按 deep-check 处理（保守），除非显式声明
	level := LevelDefault
	if source != "embedded" {
		level = LevelDeep
	}
	severity := strings.ToLower(strings.TrimSpace(raw.Info.Severity))
	if severity == "" {
		severity = "medium"
	}

	products := append(append([]string{}, raw.Products...), raw.Info.Products...)
	category := firstNonEmpty(raw.Category, categoryFromTags(raw.Info.Tags))
	if category == "" {
		category = "unknown"
	}
	return &Template{
		Name:      name,
		ID:        firstNonEmpty(raw.ID, name),
		Level:     parseLevel(raw.Level, level),
		Severity:  severity,
		Category:  category,
		Products:  products,
		Set:       stringifySet(raw.Set),
		Rules:     normalizeRulePaths(rules),
		TopExpr:   strings.TrimSpace(raw.Expression),
		Transport: strings.ToLower(strings.TrimSpace(raw.Transport)),
		Source:    source,
	}, nil
}

func normalizeRulePaths(rules []Rule) []Rule {
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		r.Method = strings.ToUpper(firstNonEmpty(r.Method, "GET"))
		r.Path = strings.TrimSpace(r.Path)
		if r.Path == "" {
			r.Path = "/"
		}
		if !strings.HasPrefix(r.Path, "/") && !strings.HasPrefix(r.Path, "http://") && !strings.HasPrefix(r.Path, "https://") {
			r.Path = "/" + r.Path
		}
		out = append(out, r)
	}
	return out
}

// CheckCompatibility 验证模板是否落在 P8 的只读 HTTP 检测子集内。
// reason 是稳定的统计分类，错误文本用于审计示例。
func CheckCompatibility(t *Template) (reason string, err error) {
	if t == nil || strings.TrimSpace(t.ID) == "" || len(t.Rules) == 0 {
		return "invalid-template", fmt.Errorf("missing id or rules")
	}
	if t.Transport != "" && t.Transport != "http" && t.Transport != "https" {
		return "unsupported-transport", fmt.Errorf("transport %q is not supported", t.Transport)
	}
	if t.Level == LevelExploit || dangerousTemplate(t) {
		return "unsafe-template", fmt.Errorf("write, exploit, or high-side-effect template is outside P8")
	}

	vars := resolveSetVars(t.Set)
	ruleResults := make(map[string]bool, len(t.Rules))
	dummy := &ExprEnv{
		Status:      200,
		Body:        "compatibility probe",
		BodyBytes:   []byte("compatibility probe"),
		Headers:     "Server: compatibility\nContent-Type: text/html\n",
		ContentType: "text/html",
		Vars:        vars,
		RuleResults: ruleResults,
	}
	for index, rule := range t.Rules {
		method := strings.ToUpper(strings.TrimSpace(rule.Method))
		switch method {
		case "GET", "HEAD", "OPTIONS":
		default:
			return "unsafe-method", fmt.Errorf("rule %d uses %s", index, method)
		}
		if strings.TrimSpace(rule.Body) != "" {
			return "unsafe-body", fmt.Errorf("rule %d sends a request body", index)
		}
		path := strings.TrimSpace(rule.Path)
		if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
			return "absolute-url", fmt.Errorf("rule %d uses an absolute URL", index)
		}
		if dangerousRequestPath(path) {
			return "unsafe-path", fmt.Errorf("rule %d contains an execution-like request path", index)
		}
		if strings.TrimSpace(rule.Expression) == "" {
			return "missing-expression", fmt.Errorf("rule %d has no expression", index)
		}
		if _, evalErr := EvaluateWithError(rule.Expression, dummy); evalErr != nil {
			return "unsupported-expression", fmt.Errorf("rule %d: %w", index, evalErr)
		}
		if rule.Name != "" {
			ruleResults[rule.Name] = false
		}
	}
	if strings.TrimSpace(t.TopExpr) != "" {
		if _, evalErr := EvaluateWithError(t.TopExpr, dummy); evalErr != nil {
			return "unsupported-expression", fmt.Errorf("top expression: %w", evalErr)
		}
	}
	return "", nil
}

func dangerousTemplate(t *Template) bool {
	text := strings.ToLower(strings.Join([]string{t.ID, t.Name, t.Category}, " "))
	for _, marker := range []string{
		" rce", "rce-", "-rce", "remote-code", "command-exec", "command_injection",
		"file-upload", "file_write", "file-write", "write-file", "webshell", "shell-upload",
		"deserial", "arbitrary-upload", "delete-file",
	} {
		if strings.Contains(" "+text, marker) {
			return true
		}
	}
	return false
}

func dangerousRequestPath(path string) bool {
	lower := strings.ToLower(path)
	for _, marker := range []string{"${jndi", "cmd=", "command=", "/exec", "exec?", "/shell", "powershell", "/bin/sh"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func parseLevel(s string, fallback Level) Level {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "safe-detect", "safe":
		return LevelSafe
	case "default-check", "default":
		return LevelDefault
	case "deep-check", "deep":
		return LevelDeep
	case "exploit-check", "exploit":
		return LevelExploit
	default:
		return fallback
	}
}

func stringifySet(set map[string]interface{}) map[string]string {
	if len(set) == 0 {
		return nil
	}
	out := make(map[string]string, len(set))
	for k, v := range set {
		out[k] = fmt.Sprintf("%v", v)
	}
	return out
}

func ruleKeyLess(a, b string) bool {
	ai, aok := ruleKeyNum(a)
	bi, bok := ruleKeyNum(b)
	if aok && bok {
		return ai < bi
	}
	return a < b
}

func ruleKeyNum(s string) (int, bool) {
	if len(s) > 1 && s[0] == 'r' {
		if n, err := strconv.Atoi(s[1:]); err == nil {
			return n, true
		}
	}
	return 0, false
}

func categoryFromTags(tags string) string {
	tags = strings.ToLower(tags)
	switch {
	case strings.Contains(tags, "unauth"), strings.Contains(tags, "unauthorized"), strings.Contains(tags, "bypass"):
		return "unauth"
	case strings.Contains(tags, "default"), strings.Contains(tags, "weakpass"), strings.Contains(tags, "password"):
		return "default-cred"
	case strings.Contains(tags, "info"), strings.Contains(tags, "leak"), strings.Contains(tags, "disclosure"), strings.Contains(tags, "exposure"):
		return "info-leak"
	case strings.Contains(tags, "rce"), strings.Contains(tags, "exec"):
		return "rce"
	case strings.Contains(tags, "sqli"):
		return "sqli"
	case strings.Contains(tags, "ssrf"):
		return "ssrf"
	case strings.Contains(tags, "fileread"), strings.Contains(tags, "lfi"), strings.Contains(tags, "traversal"):
		return "file-read"
	default:
		return "unknown"
	}
}

// resolveSetVars 依据 set 声明生成随机变量值
func resolveSetVars(set map[string]string) map[string]string {
	if len(set) == 0 {
		return nil
	}
	out := make(map[string]string, len(set))
	for name, spec := range set {
		out[name] = newSetValue(spec)
	}
	return out
}

// newSetValue 支持 randomLowercase(n) / randomInt(a,b) / 常量
func newSetValue(spec string) string {
	spec = strings.TrimSpace(spec)
	lower := strings.ToLower(spec)

	const letters = "abcdefghijklmnopqrstuvwxyz"
	switch {
	case strings.HasPrefix(lower, "randomlowercase(") && strings.HasSuffix(spec, ")"):
		if n, err := strconv.Atoi(spec[len("randomLowercase(") : len(spec)-1]); err == nil && n > 0 && n <= 256 {
			b := make([]byte, n)
			for i := range b {
				b[i] = letters[rand.Intn(len(letters))]
			}
			return string(b)
		}
	case strings.HasPrefix(lower, "randominteger(") && strings.HasSuffix(spec, ")"):
		if parts, ok := splitFuncArgs(spec[len("randomInteger(") : len(spec)-1]); ok && len(parts) == 2 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && lo <= hi {
				return strconv.Itoa(lo + rand.Intn(hi-lo+1))
			}
		}
	case strings.HasPrefix(lower, "randomint(") && strings.HasSuffix(spec, ")"):
		if parts, ok := splitFuncArgs(spec[len("randomInt(") : len(spec)-1]); ok && len(parts) == 2 {
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil && lo <= hi {
				return strconv.Itoa(lo + rand.Intn(hi-lo+1))
			}
		}
	}
	return spec
}

func splitFuncArgs(s string) ([]string, bool) {
	parts := strings.Split(s, ",")
	if len(parts) < 2 {
		return nil, false
	}
	return parts, true
}

// renderTemplate 用变量替换 path/body/headers 中的 {{var}}
func renderTemplate(text string, vars map[string]string) string {
	if !strings.Contains(text, "{{") {
		return text
	}
	out := text
	for name, value := range vars {
		out = strings.ReplaceAll(out, "{{"+name+"}}", value)
	}
	return out
}

func firstNonEmpty(items ...string) string {
	for _, item := range items {
		if strings.TrimSpace(item) != "" {
			return strings.TrimSpace(item)
		}
	}
	return ""
}

// FilterByLevel 按最大允许分级过滤模板
func FilterByLevel(templates []*Template, maxLevel Level) []*Template {
	if len(templates) == 0 {
		return nil
	}
	var out []*Template
	for _, t := range templates {
		if t == nil {
			continue
		}
		if t.Level.Rank() <= maxLevel.Rank() {
			out = append(out, t)
		}
	}
	return out
}

// templatePathOK 校验外部路径并收集 yaml 文件
func collectTemplateFiles(path string) ([]string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("poc path: %w", err)
	}
	if info.IsDir() {
		var files []string
		err := filepath.Walk(path, func(p string, fi os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			if fi.IsDir() {
				return nil
			}
			name := strings.ToLower(fi.Name())
			if strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml") {
				files = append(files, p)
			}
			return nil
		})
		return files, err
	}
	return []string{path}, nil
}
