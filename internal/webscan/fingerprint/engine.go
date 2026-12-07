package fingerprint

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode"

	wappalyzergo "github.com/projectdiscovery/wappalyzergo"
)

//go:embed web_fingerprint_v4.json
var fingerprintHubData []byte

// embeddedRules 内嵌 FingerprintHub 规则（只解析一次，引擎实例共享）
var (
	embeddedOnce  sync.Once
	embeddedRules []*HubFingerprint
	embeddedErr   error
)

// Hit 单条指纹命中结果
type Hit struct {
	Name       string  `json:"name"`
	Source     string  `json:"source"` // builtin / fingerprinthub / wappalyzer
	Category   string  `json:"category,omitempty"`
	Matcher    string  `json:"matcher"` // word / regex / favicon / technology
	Field      string  `json:"field"`   // body / header / favicon / response
	Confidence float64 `json:"confidence"`
	Verified   bool    `json:"verified"`
	Path       string  `json:"path,omitempty"`
	Evidence   string  `json:"evidence,omitempty"`
}

// Format 输出可读的命中摘要，例如: nginx[word/header/0.85/builtin]
func (h Hit) Format() string {
	meta := fmt.Sprintf("%s/%s/%.2f/%s", h.Matcher, h.Field, h.Confidence, h.Source)
	if h.Path != "" && h.Path != "/" {
		meta += "; path=" + shortEvidence(h.Path)
	}
	if h.Evidence != "" {
		meta += "; evidence=" + shortEvidence(h.Evidence)
	}
	return fmt.Sprintf("%s[%s]", h.Name, meta)
}

// ActiveRequest 是一条可安全执行的 FingerprintHub GET 路径请求。
type ActiveRequest struct {
	Method    string
	Path      string
	RuleCount int
	Verified  bool
}

// Engine Web 指纹匹配引擎
type Engine struct {
	mu            sync.RWMutex
	hub           []*HubFingerprint // FingerprintHub 规则（内嵌 + 外部覆盖）
	hubPath       string            // 外部规则文件路径
	loadErr       string            // 外部规则加载失败原因（用于降级提示）
	wappalyzer    *wappalyzergo.Wappalyze
	wappalyzerErr string
	wappalyzerOn  bool
	regexMap      sync.Map // pattern -> *regexp.Regexp 缓存
}

// NewEngine 创建指纹引擎
// externalPath 为 FingerprintHub JSON 文件路径；为空时使用内嵌规则。
// 外部文件不可用或解析失败时降级为内嵌规则，并记录原因。
func NewEngine(externalPath string) *Engine {
	e := &Engine{}
	embeddedOnce.Do(func() {
		embeddedRules, embeddedErr = parseHubData(fingerprintHubData)
	})
	if embeddedErr != nil {
		// 内嵌规则解析失败（极端情况）：引擎仍然可用，只是没有 hub 规则
		e.loadErr = fmt.Sprintf("embedded fingerprint rules failed: %v", embeddedErr)
	}
	e.hub = embeddedRules

	if strings.TrimSpace(externalPath) != "" {
		if err := e.loadExternal(externalPath); err != nil {
			e.hubPath = externalPath
			e.loadErr = fmt.Sprintf("external fingerprint rules %s failed: %v", externalPath, err)
		}
	}
	return e
}

// EnableWappalyzer 启用/禁用 wappalyzergo 离线技术识别。
// wappalyzergo 复用已获取的 header/body，不发起额外请求，适合大批量内网扫描默认开启。
func (e *Engine) EnableWappalyzer(enabled bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.wappalyzerOn = enabled
	if !enabled || e.wappalyzer != nil {
		return
	}
	client, err := wappalyzergo.New()
	if err != nil {
		e.wappalyzerErr = fmt.Sprintf("wappalyzergo init failed: %v", err)
		return
	}
	e.wappalyzer = client
	e.wappalyzerErr = ""
}

func parseHubData(data []byte) ([]*HubFingerprint, error) {
	var fps []*HubFingerprint
	if err := json.Unmarshal(data, &fps); err != nil {
		return nil, err
	}
	return fps, nil
}

func (e *Engine) loadExternal(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fps []*HubFingerprint
	if err := json.Unmarshal(data, &fps); err != nil {
		return err
	}
	if len(fps) == 0 {
		return fmt.Errorf("empty fingerprint rule file")
	}
	e.hub = fps
	return nil
}

// LoadError 返回外部规则加载失败原因（无则空串）
func (e *Engine) LoadError() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	switch {
	case e.loadErr != "" && e.wappalyzerErr != "":
		return e.loadErr + "; " + e.wappalyzerErr
	case e.loadErr != "":
		return e.loadErr
	default:
		return e.wappalyzerErr
	}
}

// HubRuleCount 返回当前生效的 FingerprintHub 规则数量
func (e *Engine) HubRuleCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.hub)
}

// Match 对响应执行指纹匹配（内置规则 + FingerprintHub 规则），返回去重后的命中列表
func (e *Engine) Match(body []byte, headers string, favicon FaviconHashes) []Hit {
	var hits []Hit
	seen := make(map[string]struct{})

	// 1. 内置规则（body 正则类 + header 关键词类）
	for _, rule := range BuiltinRules {
		field := "body"
		target := string(body)
		if rule.Part == "header" {
			field = "header"
			target = headers
		}
		if target == "" {
			continue
		}
		matched := false
		confidence := 0.6
		if rule.Insensitive {
			target = strings.ToLower(target)
			matched = strings.Contains(target, strings.ToLower(rule.Rule))
			if matched {
				confidence = 0.75
			}
		} else {
			matched = strings.Contains(target, rule.Rule)
		}
		if matched {
			hit := Hit{
				Name:       rule.Name,
				Source:     "builtin",
				Category:   normalizeCategory("", rule.Name),
				Matcher:    "word",
				Field:      field,
				Confidence: confidence,
				Path:       "/",
				Evidence:   shortEvidence(rule.Rule),
			}
			key := hitKey(hit)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				hits = append(hits, hit)
			}
		}
	}

	// 2. FingerprintHub 规则
	e.mu.RLock()
	hubRules := e.hub
	e.mu.RUnlock()
	for _, fp := range hubRules {
		if len(fp.HTTP) == 0 {
			continue
		}
	ruleLoop:
		for _, httpRule := range fp.HTTP {
			if !strings.EqualFold(httpRule.Method, "GET") || !httpRuleMatchesPath(httpRule, "/") {
				continue
			}
			for _, matcher := range httpRule.Matchers {
				if matched, field, evidence := e.matchMatcher(matcher, string(body), headers, favicon); matched {
					hit := Hit{
						Name:       fp.Name(),
						Source:     "fingerprinthub",
						Category:   hubCategory(fp),
						Matcher:    string(matcher.Type),
						Field:      field,
						Confidence: matcherConfidence(matcher.Type, field),
						Verified:   fp.Verified(),
						Path:       "/",
						Evidence:   evidence,
					}
					key := hitKey(hit)
					if _, ok := seen[key]; !ok {
						seen[key] = struct{}{}
						hits = append(hits, hit)
					}
					break ruleLoop
				}
			}
		}
	}

	// 3. wappalyzergo 离线技术识别：只复用当前响应，不增加网络请求。
	e.mu.RLock()
	wappClient := e.wappalyzer
	wappEnabled := e.wappalyzerOn
	e.mu.RUnlock()
	if wappEnabled && wappClient != nil {
		for name, info := range wappClient.FingerprintWithInfo(parseHeaderMap(headers), body) {
			hit := Hit{
				Name:       name,
				Source:     "wappalyzer",
				Category:   normalizeCategory(strings.Join(info.Categories, ","), name),
				Matcher:    "technology",
				Field:      "response",
				Confidence: 0.82,
				Verified:   true,
				Path:       "/",
				Evidence:   shortEvidence(strings.Join(info.Categories, ",")),
			}
			key := hitKey(hit)
			if _, ok := seen[key]; !ok {
				seen[key] = struct{}{}
				hits = append(hits, hit)
			}
		}
	}

	// 按置信度降序，名称升序，保证输出稳定
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Confidence != hits[j].Confidence {
			return hits[i].Confidence > hits[j].Confidence
		}
		return hits[i].Name < hits[j].Name
	})
	return hits
}

// ActiveRequests 返回尚未命中的安全 GET 路径。根路径和包含未解析模板的路径不会进入主动探测。
func (e *Engine) ActiveRequests(existing []Hit, limit int) []ActiveRequest {
	if e == nil || limit <= 0 {
		return nil
	}
	matchedNames := make(map[string]struct{}, len(existing))
	for _, hit := range existing {
		matchedNames[strings.ToLower(strings.TrimSpace(hit.Name))] = struct{}{}
	}

	e.mu.RLock()
	hubRules := e.hub
	e.mu.RUnlock()
	type candidate struct {
		ActiveRequest
		names map[string]struct{}
	}
	byPath := make(map[string]*candidate)
	for _, fp := range hubRules {
		if fp == nil {
			continue
		}
		if _, ok := matchedNames[strings.ToLower(strings.TrimSpace(fp.Name()))]; ok {
			continue
		}
		for _, rule := range fp.HTTP {
			if !strings.EqualFold(rule.Method, "GET") {
				continue
			}
			for _, rawPath := range rule.Path {
				requestPath, ok := normalizeRulePath(rawPath)
				if !ok || requestPath == "/" {
					continue
				}
				item := byPath[requestPath]
				if item == nil {
					item = &candidate{ActiveRequest: ActiveRequest{Method: "GET", Path: requestPath}, names: make(map[string]struct{})}
					byPath[requestPath] = item
				}
				nameKey := strings.ToLower(strings.TrimSpace(fp.Name()))
				if _, exists := item.names[nameKey]; !exists {
					item.names[nameKey] = struct{}{}
					item.RuleCount++
				}
				item.Verified = item.Verified || fp.Verified()
			}
		}
	}

	requests := make([]ActiveRequest, 0, len(byPath))
	for _, item := range byPath {
		requests = append(requests, item.ActiveRequest)
	}
	sort.Slice(requests, func(i, j int) bool {
		if requests[i].Verified != requests[j].Verified {
			return requests[i].Verified
		}
		if requests[i].RuleCount != requests[j].RuleCount {
			return requests[i].RuleCount > requests[j].RuleCount
		}
		return requests[i].Path < requests[j].Path
	})
	if len(requests) > limit {
		requests = requests[:limit]
	}
	return requests
}

// MatchActive 只匹配与指定主动请求路径关联的 FingerprintHub GET 规则。
func (e *Engine) MatchActive(requestPath string, body []byte, headers string) []Hit {
	if e == nil {
		return nil
	}
	requestPath, ok := normalizeRulePath(requestPath)
	if !ok || requestPath == "/" {
		return nil
	}

	e.mu.RLock()
	hubRules := e.hub
	e.mu.RUnlock()
	var hits []Hit
	seen := make(map[string]struct{})
	for _, fp := range hubRules {
		if fp == nil {
			continue
		}
	ruleLoop:
		for _, rule := range fp.HTTP {
			if !strings.EqualFold(rule.Method, "GET") || !httpRuleMatchesPath(rule, requestPath) {
				continue
			}
			for _, matcher := range rule.Matchers {
				matched, field, evidence := e.matchMatcher(matcher, string(body), headers, FaviconHashes{})
				if !matched {
					continue
				}
				hit := Hit{
					Name:       fp.Name(),
					Source:     "fingerprinthub-active",
					Category:   hubCategory(fp),
					Matcher:    string(matcher.Type),
					Field:      field,
					Confidence: matcherConfidence(matcher.Type, field),
					Verified:   fp.Verified(),
					Path:       requestPath,
					Evidence:   evidence,
				}
				if _, exists := seen[hitKey(hit)]; !exists {
					seen[hitKey(hit)] = struct{}{}
					hits = append(hits, hit)
				}
				break ruleLoop
			}
		}
	}
	sortHits(hits)
	return hits
}

// MergeHits 合并多次响应的指纹命中并保持稳定顺序。
func MergeHits(groups ...[]Hit) []Hit {
	seen := make(map[string]struct{})
	var merged []Hit
	for _, group := range groups {
		for _, hit := range group {
			key := hitKey(hit)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			merged = append(merged, hit)
		}
	}
	sortHits(merged)
	return merged
}

// Names 返回命中的指纹名称列表（报告展示用）
func (e *Engine) Names(hits []Hit) []string {
	if len(hits) == 0 {
		return nil
	}
	names := make([]string, 0, len(hits))
	seen := make(map[string]struct{}, len(hits))
	for _, h := range hits {
		if h.Name == "" {
			continue
		}
		if _, ok := seen[h.Name]; ok {
			continue
		}
		seen[h.Name] = struct{}{}
		names = append(names, h.Name)
	}
	return names
}

// Categories 按 CMS/中间件/WAF/CDN 等类别归并命中指纹。
func (e *Engine) Categories(hits []Hit) map[string][]string {
	if len(hits) == 0 {
		return nil
	}
	grouped := make(map[string][]string)
	seen := make(map[string]struct{})
	for _, h := range hits {
		name := strings.TrimSpace(h.Name)
		if name == "" {
			continue
		}
		category := normalizeCategory(h.Category, name)
		if category == "" {
			category = "other"
		}
		for _, cat := range strings.Split(category, ",") {
			cat = strings.TrimSpace(cat)
			if cat == "" {
				continue
			}
			key := cat + "|" + name
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			grouped[cat] = append(grouped[cat], name)
		}
	}
	for cat := range grouped {
		sort.Strings(grouped[cat])
	}
	return grouped
}

// FormatCategories 输出稳定、简短的分类摘要，例如: cms:WordPress; waf:Cloudflare。
func FormatCategories(grouped map[string][]string) string {
	if len(grouped) == 0 {
		return ""
	}
	keys := make([]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		values := dedupSorted(grouped[key])
		if len(values) == 0 {
			continue
		}
		parts = append(parts, key+":"+strings.Join(values, ","))
	}
	return strings.Join(parts, "; ")
}

// matchMatcher 匹配单条 matcher，返回 (是否命中, 命中字段)
func (e *Engine) matchMatcher(m Matcher, body, headers string, favicon FaviconHashes) (bool, string, string) {
	field := "body"
	if m.Part == "header" {
		field = "header"
	}

	switch m.Type {
	case MatcherWord:
		target := body
		if m.Part == "header" {
			target = headers
		}
		matched := matchWords(m, target)
		return matched, field, matcherEvidence(m, target, favicon, e)
	case MatcherRegex:
		target := body
		if m.Part == "header" {
			target = headers
		}
		matched := e.matchRegex(m, target)
		return matched, field, matcherEvidence(m, target, favicon, e)
	case MatcherFavicon:
		matched := matchFavicon(m, favicon)
		return matched, "favicon", matcherEvidence(m, "", favicon, e)
	default:
		return false, field, ""
	}
}

func matchWords(m Matcher, target string) bool {
	if m.CaseInsensitive {
		target = strings.ToLower(target)
	}
	isAnd := strings.EqualFold(m.Condition, "and")
	matched := 0
	for _, word := range m.Words {
		w := word
		if m.CaseInsensitive {
			w = strings.ToLower(w)
		}
		if strings.Contains(target, w) {
			if !isAnd {
				return true
			}
			matched++
		} else if isAnd {
			return false
		}
	}
	return isAnd && len(m.Words) > 0 && matched == len(m.Words)
}

func (e *Engine) matchRegex(m Matcher, target string) bool {
	isAnd := strings.EqualFold(m.Condition, "and")
	matched := 0
	for _, pattern := range m.Regex {
		cacheKey := pattern
		if m.CaseInsensitive {
			cacheKey = "(?i)" + pattern
		}
		re := e.compiledRegex(cacheKey)
		if re == nil {
			continue
		}
		if re.MatchString(target) {
			if !isAnd {
				return true
			}
			matched++
		} else if isAnd {
			return false
		}
	}
	return isAnd && len(m.Regex) > 0 && matched == len(m.Regex)
}

func matchFavicon(m Matcher, favicon FaviconHashes) bool {
	if favicon.MMH3 == "" && favicon.MD5 == "" {
		return false
	}
	for _, hash := range m.Hash {
		if hash == favicon.MMH3 || strings.EqualFold(hash, favicon.MD5) {
			return true
		}
	}
	return false
}

func (e *Engine) compiledRegex(pattern string) *regexp.Regexp {
	if cached, ok := e.regexMap.Load(pattern); ok {
		if re, ok := cached.(*regexp.Regexp); ok {
			return re
		}
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	actual, _ := e.regexMap.LoadOrStore(pattern, re)
	if r, ok := actual.(*regexp.Regexp); ok {
		return r
	}
	return re
}

func hitKey(h Hit) string {
	return h.Name + "|" + h.Source + "|" + h.Matcher + "|" + h.Field + "|" + h.Path
}

func httpRuleMatchesPath(rule HTTPRule, requestPath string) bool {
	if len(rule.Path) == 0 {
		return requestPath == "/"
	}
	for _, rawPath := range rule.Path {
		if normalized, ok := normalizeRulePath(rawPath); ok && normalized == requestPath {
			return true
		}
	}
	return false
}

func normalizeRulePath(raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	value = strings.ReplaceAll(value, "{{BaseURL}}", "")
	value = strings.ReplaceAll(value, "{{RootURL}}", "")
	if value == "" {
		return "/", true
	}
	if strings.Contains(value, "{{") || len(value) > 512 {
		return "", false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") {
		return "", false
	}
	pathValue := parsed.EscapedPath()
	if pathValue == "" {
		pathValue = "/"
	}
	if parsed.RawQuery != "" {
		pathValue += "?" + parsed.RawQuery
	}
	return pathValue, true
}

func matcherEvidence(m Matcher, target string, favicon FaviconHashes, e *Engine) string {
	switch m.Type {
	case MatcherWord:
		compareTarget := target
		if m.CaseInsensitive {
			compareTarget = strings.ToLower(compareTarget)
		}
		var matched []string
		for _, word := range m.Words {
			needle := word
			if m.CaseInsensitive {
				needle = strings.ToLower(needle)
			}
			if strings.Contains(compareTarget, needle) {
				matched = append(matched, word)
				if !strings.EqualFold(m.Condition, "and") {
					break
				}
			}
		}
		return shortEvidence("word=" + strings.Join(matched, "+"))
	case MatcherRegex:
		for _, pattern := range m.Regex {
			cacheKey := pattern
			if m.CaseInsensitive {
				cacheKey = "(?i)" + pattern
			}
			if re := e.compiledRegex(cacheKey); re != nil && re.MatchString(target) {
				return shortEvidence("regex=" + pattern)
			}
		}
	case MatcherFavicon:
		for _, hash := range m.Hash {
			if hash == favicon.MMH3 || strings.EqualFold(hash, favicon.MD5) {
				return "favicon=" + hash
			}
		}
	}
	return ""
}

func shortEvidence(value string) string {
	value = strings.Join(strings.Fields(strings.TrimSpace(value)), " ")
	const maxRunes = 96
	runes := []rune(value)
	if len(runes) > maxRunes {
		value = string(runes[:maxRunes]) + "..."
	}
	return value
}

func sortHits(hits []Hit) {
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Confidence != hits[j].Confidence {
			return hits[i].Confidence > hits[j].Confidence
		}
		if hits[i].Name != hits[j].Name {
			return hits[i].Name < hits[j].Name
		}
		return hits[i].Path < hits[j].Path
	})
}

func parseHeaderMap(headers string) map[string][]string {
	out := make(map[string][]string)
	for _, line := range strings.Split(headers, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" {
			continue
		}
		out[key] = append(out[key], value)
	}
	return out
}

func hubCategory(fp *HubFingerprint) string {
	if fp == nil {
		return ""
	}
	if fp.Info.Metadata != nil {
		for _, key := range []string{"category", "categories", "product", "vendor"} {
			if v, ok := fp.Info.Metadata[key]; ok {
				if category := normalizeCategory(fmt.Sprint(v), fp.Name()); category != "" {
					return category
				}
			}
		}
	}
	return normalizeCategory(fp.Info.Tags, fp.Name())
}

func normalizeCategory(raw, name string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	nameLower := strings.ToLower(strings.TrimSpace(name))
	combined := raw + "," + nameLower
	matches := []struct {
		category string
		needles  []string
	}{
		{"waf", []string{"waf", "web application firewall", "imperva", "incapsula", "barracuda", "modsecurity", "sucuri", "safedog", "安全狗", "yundun", "玄武盾", "长亭雷池", "safeline", "fortiweb", "f5 asm", "安恒明御", "绿盟waf", "天融信waf", "华为waf"}},
		{"cdn", []string{"cdn", "content delivery", "cloudfront", "cloudflare", "akamai", "fastly", "incapsula", "azure front door", "keycdn", "stackpath", "cdn77", "tencent cdn", "aliyun cdn", "腾讯云cdn", "阿里云cdn", "网宿", "白山云", "百度云加速", "chinacache"}},
		{"cms", []string{"cms", "content management", "wordpress", "joomla", "drupal", "discuz", "dedecms", "织梦", "typecho", "empirecms", "帝国cms", "metinfo", "米拓", "pbootcms", "z-blog", "phpcms", "siteserver", "jeecms", "pageadmin", "eyoucms"}},
		{"middleware", []string{"middleware", "web server", "reverse proxy", "nginx", "apache", "microsoft-iis", "tomcat", "weblogic", "websphere", "jetty", "jboss", "wildfly", "undertow", "resin", "openresty", "tengine", "caddy", "tongweb", "apusic", "金蝶天燕", "宝兰德bes", "东方通"}},
		{"framework", []string{"framework", "javascript framework", "web framework", "react", "vue", "angular", "jquery", "bootstrap", "laravel", "thinkphp", "django", "flask", "express", "spring boot", "spring framework", "struts", "shiro"}},
		{"oa", []string{"oa", "office automation", "禅道", "zentaosid", "致远", "seeyon", "泛微", "ecology", "e-cology", "e-office", "通达", "tongda", "蓝凌", "landray", "万户", "ezoffice", "金和", "红帆", "慧点", "华天动力"}},
		{"erp", []string{"erp", "用友", "yonyou", "ufida", "金蝶", "kingdee", "浪潮gs", "sap netweaver", "oracle e-business", "eas cloud"}},
		{"gateway", []string{"gateway", "ssl vpn", "vpn", "深信服", "sangfor", "huawei usg", "华为usg", "hillstone", "山石", "ruijie", "锐捷", "topsec", "天融信", "nsfocus", "绿盟", "f5 big-ip", "fortigate", "pan-os", "array networks", "安博通", "网御星云", "奇安信网神"}},
		{"devops", []string{"devops", "gitlab", "jenkins", "harbor", "nacos", "swagger", "gitea", "gogs", "nexus", "sonarqube", "jira", "confluence", "xxl-job", "jumpserver", "teleport", "portainer"}},
		{"monitoring", []string{"monitoring", "grafana", "kibana", "zabbix", "prometheus", "cacti", "nagios", "skywalking", "夜莺", "n9e", "open-falcon", "splunk"}},
		{"container", []string{"container", "docker", "kubernetes", "rancher", "harbor", "portainer", "openshift", "kube", "registry"}},
		{"database", []string{"database", "elasticsearch", "opensearch", "solr", "mongodb", "redis", "couchdb", "influxdb", "clickhouse", "phpmyadmin", "adminer"}},
		{"storage", []string{"storage", "nas", "minio", "ceph", "synology", "群晖", "qnap", "威联通", "terramaster", "openmediavault", "nextcloud", "owncloud"}},
		{"mail", []string{"mail server", "webmail", "exchange", "outlook web app", "roundcube", "zimbra", "coremail", "eyou", "亿邮", "263企业邮箱", "mailenable"}},
		{"iot", []string{"iot", "camera", "dvr", "nvr", "ipcam", "hikvision", "海康", "dahua", "大华", "uniview", "宇视", "router", "firmware", "打印机", "printer"}},
	}
	var cats []string
	seen := make(map[string]struct{})
	for _, item := range matches {
		for _, needle := range item.needles {
			if containsCategoryNeedle(combined, strings.ToLower(needle)) {
				if _, ok := seen[item.category]; !ok {
					seen[item.category] = struct{}{}
					cats = append(cats, item.category)
				}
				break
			}
		}
	}
	sort.Strings(cats)
	return strings.Join(cats, ",")
}

func containsCategoryNeedle(value, needle string) bool {
	if needle == "" {
		return false
	}
	if len(needle) > 3 || strings.IndexFunc(needle, func(r rune) bool { return r > unicode.MaxASCII }) >= 0 || strings.ContainsRune(needle, ' ') {
		return strings.Contains(value, needle)
	}
	for _, token := range strings.FieldsFunc(value, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	}) {
		if token == needle {
			return true
		}
	}
	return false
}

func dedupSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func matcherConfidence(t MatcherType, field string) float64 {
	switch t {
	case MatcherFavicon:
		return 0.95
	case MatcherRegex:
		return 0.85
	case MatcherWord:
		if field == "header" {
			return 0.8
		}
		return 0.7
	default:
		return 0.5
	}
}
