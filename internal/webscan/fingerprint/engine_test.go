package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltinRulesMatch(t *testing.T) {
	eng := NewEngine("")
	body := []byte(`<html><head><title>Harbor</title></head><body>docker registry</body></html>`)
	headers := "Server: nginx/1.18.0\nContent-Type: text/html"

	hits := eng.Match(body, headers, FaviconHashes{})
	names := eng.Names(hits)

	joined := strings.Join(names, ",")
	if !strings.Contains(joined, "nginx") {
		t.Errorf("expected nginx hit, got %v", names)
	}
	if !strings.Contains(joined, "Harbor") {
		t.Errorf("expected Harbor hit, got %v", names)
	}
	// 命中带来源与置信度（内置规则命中应为 builtin 来源 + header 字段）
	foundBuiltin := false
	foundHub := false
	for _, h := range hits {
		if h.Name == "nginx" && h.Source == "builtin" {
			foundBuiltin = true
			if h.Field != "header" {
				t.Errorf("nginx field=%q, want header", h.Field)
			}
			if h.Confidence <= 0 {
				t.Errorf("nginx confidence=%v should be positive", h.Confidence)
			}
		}
		if h.Name == "nginx" && h.Source == "fingerprinthub" {
			foundHub = true
		}
	}
	if !foundBuiltin {
		t.Error("builtin nginx hit missing")
	}
	if !foundHub {
		t.Log("fingerprinthub nginx hit 未命中（hub 规则可能不匹配该响应）")
	}
	categories := eng.Categories(hits)
	if len(categories["middleware"]) == 0 {
		t.Errorf("expected middleware category for nginx, got %#v", categories)
	}
}

func TestHubRulesMatch(t *testing.T) {
	eng := NewEngine("")
	if eng.HubRuleCount() == 0 {
		t.Fatal("embedded FingerprintHub rules not loaded")
	}
	// WordPress: /wp-content/ 出现在 body 时命中 wordpress
	body := []byte(`<html><link rel="stylesheet" href="/wp-content/themes/twenty/style.css"><title>My Site</title></html>`)
	hits := eng.Match(body, "", FaviconHashes{})
	names := eng.Names(hits)
	foundWordpress := false
	for _, n := range names {
		if strings.EqualFold(n, "wordpress") {
			foundWordpress = true
		}
	}
	if !foundWordpress {
		t.Errorf("expected wordpress hit, got %v", names)
	}
	// hub 来源的 wordpress 命中必须存在（hub 规则命中时应带来源 fingerprinthub）
	foundHubWordpress := false
	for _, h := range hits {
		if strings.EqualFold(h.Name, "wordpress") && h.Source == "fingerprinthub" {
			foundHubWordpress = true
		}
	}
	if !foundHubWordpress {
		t.Errorf("wordpress should be hit by FingerprintHub rules, got %+v", hits)
	}
}

func TestWappalyzerGoMatch(t *testing.T) {
	eng := NewEngine("")
	eng.EnableWappalyzer(true)

	headers := "Server: Apache/2.4.41\nX-Powered-By: PHP/7.4.3"
	body := []byte(`<html><head><meta name="generator" content="WordPress 6.0"></head><body><script src="/wp-includes/js/jquery/jquery.min.js"></script></body></html>`)
	hits := eng.Match(body, headers, FaviconHashes{})
	names := strings.Join(eng.Names(hits), ",")

	if !strings.Contains(strings.ToLower(names), "wordpress") {
		t.Fatalf("expected wappalyzer/fingerprint hit for WordPress, got names=%v hits=%+v", names, hits)
	}
	foundWappalyzer := false
	for _, h := range hits {
		if strings.HasPrefix(strings.ToLower(h.Name), "wordpress") && h.Source == "wappalyzer" {
			foundWappalyzer = true
			if h.Matcher != "technology" || h.Field != "response" {
				t.Fatalf("unexpected wappalyzer hit metadata: %+v", h)
			}
		}
	}
	if !foundWappalyzer {
		t.Fatalf("expected WordPress source=wappalyzer hit, got %+v", hits)
	}
	if categories := eng.Categories(hits); len(categories["cms"]) == 0 {
		t.Fatalf("expected cms category, got %#v", categories)
	}
}

func TestFaviconRuleMatch(t *testing.T) {
	eng := NewEngine("")
	body := []byte("<html></html>")

	// 错误 favicon hash 不应命中 favicon-only 规则
	miss := eng.Match(body, "", FaviconHashes{MMH3: "123456789"})
	for _, h := range miss {
		if h.Matcher == "favicon" {
			t.Errorf("favicon rule %q should not hit with wrong hash: %+v", h.Name, h)
		}
	}

	// 正确 favicon hash 命中（-646322113 对应 cisco rv110w_firmware 的内嵌 hub 规则）
	hits := eng.Match(body, "", FaviconHashes{MMH3: "-646322113"})
	found := false
	for _, h := range hits {
		if h.Name == "rv110w_firmware" && h.Matcher == "favicon" {
			found = true
			if h.Source != "fingerprinthub" || h.Field != "favicon" || h.Confidence != 0.95 {
				t.Errorf("favicon hit wrong metadata: %+v", h)
			}
		}
	}
	if !found {
		t.Errorf("favicon -646322113 应命中 rv110w_firmware, hits=%+v", hits)
	}
}

func TestExternalRulesLoadAndDegrade(t *testing.T) {
	// 外部规则可用
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	jsonData := `[{"id":"myapp","info":{"name":"MyApp"},"http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["hello-myapp"],"case-insensitive":true}]}]}]`
	if err := os.WriteFile(path, []byte(jsonData), 0644); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(path)
	if eng.LoadError() != "" {
		t.Fatalf("unexpected load error: %s", eng.LoadError())
	}
	if eng.HubRuleCount() != 1 {
		t.Fatalf("hub rule count=%d, want 1", eng.HubRuleCount())
	}
	hits := eng.Match([]byte("welcome to hello-myapp"), "", FaviconHashes{})
	if len(eng.Names(hits)) != 1 || eng.Names(hits)[0] != "MyApp" {
		t.Errorf("expected MyApp hit from external rules, got %v", eng.Names(hits))
	}

	// 外部规则路径不存在 → 降级为内嵌规则
	eng2 := NewEngine(filepath.Join(dir, "not-exist.json"))
	if eng2.LoadError() == "" {
		t.Error("expected load error for missing external rules")
	}
	if eng2.HubRuleCount() == 0 {
		t.Error("should degrade to embedded rules")
	}

	// 外部规则 JSON 非法 → 降级
	badPath := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(badPath, []byte("not json"), 0644)
	eng3 := NewEngine(badPath)
	if eng3.LoadError() == "" {
		t.Error("expected load error for invalid external rules")
	}
	if eng3.HubRuleCount() == 0 {
		t.Error("should degrade to embedded rules")
	}
}

func TestHubRulesCheckAllHTTPRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "multi-http.json")
	jsonData := `[{
		"id":"multi-http",
		"info":{"name":"MultiHTTP"},
		"http":[
			{"method":"GET","path":["{{BaseURL}}/missing"],"matchers":[{"type":"word","words":["not-present"]}]},
			{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["second-rule-hit"],"case-insensitive":true}]}
		]
	}]`
	if err := os.WriteFile(path, []byte(jsonData), 0644); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(path)
	hits := eng.Match([]byte("SECOND-RULE-HIT"), "", FaviconHashes{})
	names := eng.Names(hits)
	if len(names) != 1 || names[0] != "MultiHTTP" {
		t.Fatalf("expected second HTTP rule to match, got %v", names)
	}
}

func TestActiveFingerprintPathIsMatchedOnlyOnItsOwnResponse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "active.json")
	jsonData := `[
		{"id":"root-app","info":{"name":"RootApp","metadata":{"verified":true}},"http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["root-marker"]}]}]},
		{"id":"active-app","info":{"name":"ActiveApp","metadata":{"verified":true}},"http":[{"method":"GET","path":["{{BaseURL}}/version"],"matchers":[{"type":"word","words":["active-marker"]}]}]},
		{"id":"unsafe-post","info":{"name":"UnsafePost"},"http":[{"method":"POST","path":["{{BaseURL}}/submit"],"matchers":[{"type":"word","words":["post-marker"]}]}]}
	]`
	if err := os.WriteFile(path, []byte(jsonData), 0644); err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(path)
	rootHits := eng.Match([]byte("root-marker active-marker post-marker"), "", FaviconHashes{})
	rootNames := strings.Join(eng.Names(rootHits), ",")
	if !strings.Contains(rootNames, "RootApp") || strings.Contains(rootNames, "ActiveApp") || strings.Contains(rootNames, "UnsafePost") {
		t.Fatalf("root response matched wrong rules: names=%s hits=%+v", rootNames, rootHits)
	}

	requests := eng.ActiveRequests(rootHits, 1)
	if len(requests) != 1 || requests[0].Path != "/version" || requests[0].Method != "GET" {
		t.Fatalf("active requests = %#v, want one GET /version", requests)
	}
	activeHits := eng.MatchActive("/version", []byte("active-marker"), "")
	if len(activeHits) != 1 || activeHits[0].Name != "ActiveApp" {
		t.Fatalf("active hits = %+v", activeHits)
	}
	if activeHits[0].Source != "fingerprinthub-active" || activeHits[0].Path != "/version" || !strings.Contains(activeHits[0].Evidence, "active-marker") {
		t.Fatalf("active hit metadata incomplete: %+v", activeHits[0])
	}
}

func TestInternalProductCategoryMapping(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{name: "泛微 e-cology OA", want: "oa"},
		{name: "东方通 TongWeb", want: "middleware"},
		{name: "安恒明御 WAF", want: "waf"},
		{name: "网宿 CDN", want: "cdn"},
		{name: "用友 Yonyou ERP", want: "erp"},
		{name: "深信服 SSL VPN", want: "gateway"},
	}
	for _, tt := range tests {
		categories := strings.Split(normalizeCategory("", tt.name), ",")
		found := false
		for _, category := range categories {
			if category == tt.want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("normalizeCategory(%q)=%v, want %q", tt.name, categories, tt.want)
		}
	}
	if got := normalizeCategory("", "loadmaster"); strings.Contains(got, "oa") {
		t.Fatalf("short category token caused substring false positive: %q", got)
	}
}

func TestFaviconHashCalc(t *testing.T) {
	// 空数据
	if h := CalculateFaviconHashes(nil); h.MMH3 != "" || h.MD5 != "" {
		t.Errorf("empty data should give empty hashes, got %+v", h)
	}
	// 固定数据（mmh3 有符号 32 位）
	data := []byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	h := CalculateFaviconHashes(data)
	if h.MMH3 == "" || h.MD5 == "" {
		t.Errorf("hashes should not be empty: %+v", h)
	}
	if len(h.MD5) != 32 {
		t.Errorf("md5 len=%d, want 32", len(h.MD5))
	}
}
