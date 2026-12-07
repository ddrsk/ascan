package poc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadEmbeddedTemplates(t *testing.T) {
	loader := NewLoader("", "")
	all := loader.Templates()
	if len(all) == 0 {
		t.Fatal("no embedded templates loaded")
	}
	if loader.LoadError() != "" {
		t.Errorf("unexpected load error: %s", loader.LoadError())
	}

	levels := map[Level]int{}
	for _, tmpl := range all {
		if tmpl.Name == "" || tmpl.ID == "" {
			t.Errorf("template missing name/id: %+v", tmpl)
		}
		if len(tmpl.Rules) == 0 {
			t.Errorf("template %s has no rules", tmpl.Name)
		}
		levels[tmpl.Level]++
		for _, r := range tmpl.Rules {
			if !strings.HasPrefix(r.Path, "/") {
				t.Errorf("template %s rule path %q should start with /", tmpl.Name, r.Path)
			}
			if r.Method == "" {
				t.Errorf("template %s rule missing method", tmpl.Name)
			}
			if strings.TrimSpace(r.Expression) == "" && tmpl.TopExpr == "" {
				t.Errorf("template %s rule missing expression", tmpl.Name)
			}
		}
	}
	if levels[LevelSafe]+levels[LevelDefault] == 0 {
		t.Error("expected safe/default templates in embedded set")
	}
}

func TestFilterByLevel(t *testing.T) {
	loader := NewLoader("", "")
	all := loader.Templates()

	safe := FilterByLevel(all, LevelSafe)
	for _, tmpl := range safe {
		if tmpl.Level.Rank() > LevelSafe.Rank() {
			t.Errorf("template %s level=%s over safe", tmpl.Name, tmpl.Level)
		}
	}
	def := FilterByLevel(all, LevelDefault)
	if len(def) < len(safe) {
		t.Error("default set should include safe set")
	}
	deep := FilterByLevel(all, LevelDeep)
	if len(deep) != len(all) {
		t.Errorf("deep set len=%d, want %d (no exploit templates embedded)", len(deep), len(all))
	}
}

func TestLoadExternalTemplates(t *testing.T) {
	dir := t.TempDir()

	// fscan 风格
	fscanFile := filepath.Join(dir, "fscan-style.yml")
	_ = os.WriteFile(fscanFile, []byte(`
name: poc-yaml-fscan-style
level: safe-detect
severity: high
rules:
  - method: GET
    path: /check
    expression: |
      response.status == 200 && response.body.bcontains(b"marker")
`), 0644)

	// xray 风格（安全只读子集）
	xrayFile := filepath.Join(dir, "xray-style.yaml")
	_ = os.WriteFile(xrayFile, []byte(`
id: xray-style
info:
  name: Xray Style Check
  severity: low
rules:
  r0:
    request:
      method: GET
      path: /a
    expression: response.status == 200
  r1:
    request:
      method: GET
      path: /b
    expression: response.status == 500
expression: r0() && r1()
`), 0644)

	// 写入型模板不进入 P8 执行集合，但必须进入跳过原因统计。
	_ = os.WriteFile(filepath.Join(dir, "unsafe-post.yml"), []byte(`
name: unsafe-post
rules:
  - method: POST
    path: /write
    body: k=v
    expression: response.status == 200
`), 0644)

	_ = os.WriteFile(filepath.Join(dir, "unsupported-expression.yml"), []byte(`
name: unsupported-expression
rules:
  - method: GET
    path: /
    expression: response.headers["Server"].contains("nginx")
`), 0644)

	// 非法文件
	_ = os.WriteFile(filepath.Join(dir, "bad.yml"), []byte("::: not yaml"), 0644)

	embeddedCount := len(NewLoader("", "").Templates())
	loader := NewLoader(dir, "")
	all := loader.Templates()
	report := loader.Report()
	if len(all) != embeddedCount+2 {
		t.Fatalf("external templates len=%d, want embedded(%d)+2 (bad/unsafe files skipped), report=%+v", len(all), embeddedCount, report)
	}
	if report.ExternalFiles != 5 || report.ExternalCompatible != 2 {
		t.Fatalf("unexpected compatibility report: %+v", report)
	}
	if report.SkipReasons["unsafe-method"] != 1 || report.SkipReasons["parse-error"]+report.SkipReasons["unsupported-format"] != 1 {
		t.Fatalf("unexpected skip reasons: %+v", report.SkipReasons)
	}
	if report.SkipReasons["unsupported-expression"] != 1 {
		t.Fatalf("unsupported expression was not audited: %+v", report.SkipReasons)
	}

	var fscanT, xrayT *Template
	for _, tmpl := range all {
		switch tmpl.ID {
		case "poc-yaml-fscan-style":
			fscanT = tmpl
		case "xray-style":
			xrayT = tmpl
		}
	}
	if fscanT == nil {
		t.Fatal("fscan style template not loaded")
	}
	if fscanT.Level != LevelSafe || fscanT.Severity != "high" {
		t.Errorf("fscan template meta wrong: level=%s severity=%s", fscanT.Level, fscanT.Severity)
	}
	if xrayT == nil {
		t.Fatal("xray style template not loaded")
	}
	if xrayT.TopExpr != "r0() && r1()" {
		t.Errorf("xray TopExpr=%q", xrayT.TopExpr)
	}
	if len(xrayT.Rules) != 2 || xrayT.Rules[0].Method != "GET" || xrayT.Rules[1].Method != "GET" {
		t.Errorf("xray rules wrong: %+v", xrayT.Rules)
	}
	// 外部 xray 模板默认 deep-check（保守）
	if xrayT.Level != LevelDeep {
		t.Errorf("xray template level=%s, want deep-check", xrayT.Level)
	}
}

func TestLoaderPathMissing(t *testing.T) {
	loader := NewLoader(filepath.Join(t.TempDir(), "no-such-dir"), "")
	if loader.LoadError() == "" {
		t.Error("expected load error for missing external path")
	}
	// 降级：内嵌模板仍然可用
	if len(loader.Templates()) == 0 {
		t.Error("embedded templates should still load")
	}
}

func TestLevelFromConfig(t *testing.T) {
	cases := []struct {
		level string
		full  bool
		want  Level
	}{
		{"", false, LevelDefault},
		{"safe", false, LevelSafe},
		{"default", false, LevelDefault},
		{"deep", false, LevelDeep},
		{"exploit", false, LevelExploit},
		{"default", true, LevelDeep},
	}
	for _, c := range cases {
		if got := LevelFromConfig(c.level, c.full); got != c.want {
			t.Errorf("LevelFromConfig(%q, %v)=%s, want %s", c.level, c.full, got, c.want)
		}
	}
}

func TestResolveSetVars(t *testing.T) {
	set := map[string]string{
		"r1": "randomLowercase(8)",
		"r2": "randomInt(100,200)",
		"r3": "fixed-value",
	}
	vars := resolveSetVars(set)
	if len(vars["r1"]) != 8 {
		t.Errorf("r1 len=%d, want 8", len(vars["r1"]))
	}
	// randomInt 范围检查（多次采样均应在范围内）
	for i := 0; i < 20; i++ {
		v := resolveSetVars(set)["r2"]
		num := 0
		for _, ch := range v {
			num = num*10 + int(ch-'0')
		}
		if num < 100 || num > 200 {
			t.Fatalf("r2 out of range: %s", v)
		}
	}
	if vars["r3"] != "fixed-value" {
		t.Errorf("r3=%q", vars["r3"])
	}
}

func TestRenderTemplate(t *testing.T) {
	out := renderTemplate("/v2/keys/{{r1}}?x={{r2}}", map[string]string{"r1": "aaa", "r2": "123"})
	if out != "/v2/keys/aaa?x=123" {
		t.Errorf("render=%q", out)
	}
}
