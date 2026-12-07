package poc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ascan/internal/pipeline"
)

func TestExecutorFscanStyleHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/druid/index.html":
			_, _ = w.Write([]byte("Druid Stat Index v1"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmpl, err := LoadTemplate([]byte(`
name: druid-monitor-unauth
level: default-check
severity: high
rules:
  - method: GET
    path: /druid/index.html
    expression: |
      response.status == 200 && response.body.bcontains(b"Druid Stat Index")
`), "test")
	if err != nil {
		t.Fatal(err)
	}

	exec := NewExecutor(Options{Timeout: 3 * time.Second})
	asset := assetForURL(t, srv.URL)
	hits := exec.Run(context.Background(), asset, []*Template{tmpl})
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if hits[0].Template.ID != "druid-monitor-unauth" {
		t.Errorf("hit template=%s", hits[0].Template.ID)
	}
}

func TestExecutorFscanStyleNoHit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("nothing here"))
	}))
	defer srv.Close()

	tmpl, _ := LoadTemplate([]byte(`
name: check-marker
rules:
  - method: GET
    path: /
    expression: response.status == 200 && response.body.bcontains(b"missing-marker")
`), "test")
	exec := NewExecutor(Options{Timeout: 3 * time.Second})
	hits := exec.Run(context.Background(), assetForURL(t, srv.URL), []*Template{tmpl})
	if len(hits) != 0 {
		t.Fatalf("expected no hit, got %d", len(hits))
	}
}

func TestExecutorAfrogOrRules(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/swagger-ui.html":
			_, _ = w.Write([]byte("<html>Swagger UI</html>"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	tmpl, _ := LoadTemplate([]byte(`
id: swagger-or
info:
  name: Swagger OR Test
  severity: medium
rules:
  r0:
    request:
      method: GET
      path: /swagger-ui.html
    expression: response.status == 200 && response.body.bcontains(b"Swagger UI")
  r1:
    request:
      method: GET
      path: /v2/api-docs
    expression: response.status == 200
expression: r0() || r1()
`), "test")

	exec := NewExecutor(Options{Timeout: 3 * time.Second})
	hits := exec.Run(context.Background(), assetForURL(t, srv.URL), []*Template{tmpl})
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit (r0 matched), got %d", len(hits))
	}
}

func TestExecutorProductGating(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"username":"admin","password":"x"}`))
	}))
	defer srv.Close()

	tmpl, _ := LoadTemplate([]byte(`
name: nacos-users
products:
  - nacos
rules:
  - method: GET
    path: /nacos/v1/auth/users
    expression: response.status == 200 && response.body.bcontains(b"username")
`), "test")

	exec := NewExecutor(Options{Timeout: 3 * time.Second})

	// 未命中产品 → 不运行
	assetNoFp := assetForURL(t, srv.URL)
	assetNoFp.Fingerprints = []string{"nginx"}
	if hits := exec.Run(context.Background(), assetNoFp, []*Template{tmpl}); len(hits) != 0 {
		t.Fatalf("product mismatch should skip template, got %d hits", len(hits))
	}

	// 命中产品 → 运行并命中
	assetFp := assetForURL(t, srv.URL)
	assetFp.Fingerprints = []string{"nacos", "Nacos"}
	if hits := exec.Run(context.Background(), assetFp, []*Template{tmpl}); len(hits) != 1 {
		t.Fatalf("product match should run template, got %d hits", len(hits))
	}
}

func TestExecutorSetVariable(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(`{"username":"a","password":"b"}`))
	}))
	defer srv.Close()

	tmpl, _ := LoadTemplate([]byte(`
name: var-path
set:
  r1: randomLowercase(6)
rules:
  - method: GET
    path: /v2/keys/{{r1}}
    expression: response.status == 200 && response.body.bcontains(b"username")
`), "test")

	exec := NewExecutor(Options{Timeout: 3 * time.Second})
	hits := exec.Run(context.Background(), assetForURL(t, srv.URL), []*Template{tmpl})
	if len(hits) != 1 {
		t.Fatalf("expected hit, got %d", len(hits))
	}
	if len(gotPath) != len("/v2/keys/")+6 {
		t.Errorf("rendered path=%q, want /v2/keys/ + 6 chars", gotPath)
	}
}

func TestExecutorRequestBudgets(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte("marker"))
	}))
	defer srv.Close()

	twoRules, _ := LoadTemplate([]byte(`
name: two-rules
rules:
  - method: GET
    path: /a
    expression: response.status == 200
  - method: GET
    path: /b
    expression: response.status == 200
`), "test")
	oneRule, _ := LoadTemplate([]byte(`
name: one-rule
rules:
  - method: GET
    path: /c
    expression: response.status == 200
`), "test")

	exec := NewExecutor(Options{Timeout: time.Second})
	defer exec.CloseIdleConnections()
	asset := assetForURL(t, srv.URL)
	_, stats := exec.RunWithStats(context.Background(), asset, []*Template{twoRules}, RunPolicy{TemplateRequestBudget: 1, AssetRequestBudget: 10})
	if requests.Load() != 0 || stats.SkippedBudget != 1 {
		t.Fatalf("template budget was not enforced: requests=%d stats=%+v", requests.Load(), stats)
	}

	requests.Store(0)
	hits, stats := exec.RunWithStats(context.Background(), asset, []*Template{oneRule, oneRule}, RunPolicy{TemplateRequestBudget: 1, AssetRequestBudget: 1})
	if requests.Load() != 1 || len(hits) != 1 || stats.SkippedBudget != 1 {
		t.Fatalf("asset budget was not enforced: requests=%d hits=%d stats=%+v", requests.Load(), len(hits), stats)
	}
}

func TestExecutorBlocksUnsafeTemplate(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	tmpl, _ := LoadTemplate([]byte(`
name: unsafe-write
rules:
  - method: POST
    path: /write
    body: x=1
    expression: response.status == 200
`), "test")
	exec := NewExecutor(Options{Timeout: time.Second})
	_, stats := exec.RunWithStats(context.Background(), assetForURL(t, srv.URL), []*Template{tmpl}, RunPolicy{})
	if requests.Load() != 0 || stats.SkippedUnsafe != 1 {
		t.Fatalf("unsafe template should not issue requests: requests=%d stats=%+v", requests.Load(), stats)
	}
}

func TestResolveBasePathBlocksCrossOrigin(t *testing.T) {
	if _, err := resolveBasePath("http://127.0.0.1:8080", "http://127.0.0.1:9090/admin"); err == nil {
		t.Fatal("cross-origin absolute URL should be blocked")
	}
	got, err := resolveBasePath("http://127.0.0.1:8080", "http://127.0.0.1:8080/status")
	if err != nil || got != "http://127.0.0.1:8080/status" {
		t.Fatalf("same-origin absolute URL should resolve: got=%q err=%v", got, err)
	}
}

func TestExecutorEvidenceAndHealthGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("marker"))
	}))
	tmpl, _ := LoadTemplate([]byte(`
name: evidence-check
rules:
  - method: GET
    path: /evidence
    expression: response.status == 200 && response.body.bcontains(b"marker")
`), "test")
	exec := NewExecutor(Options{Timeout: 200 * time.Millisecond})
	hits, _ := exec.RunWithStats(context.Background(), assetForURL(t, srv.URL), []*Template{tmpl}, RunPolicy{AssetRequestBudget: 2, TemplateRequestBudget: 2})
	srv.Close()
	if len(hits) != 1 || hits[0].StatusCode != 200 || hits[0].MatchedPath != "/evidence" || !strings.Contains(hits[0].Evidence, "status=200") {
		t.Fatalf("unexpected evidence result: %+v", hits)
	}

	guard := NewHealthGuard(2)
	deadAsset := assetForURL(t, srv.URL)
	for i := 0; i < 2; i++ {
		_, _ = exec.RunWithStats(context.Background(), deadAsset, []*Template{tmpl}, RunPolicy{Guard: guard})
	}
	_, stats := exec.RunWithStats(context.Background(), deadAsset, []*Template{tmpl}, RunPolicy{Guard: guard})
	if stats.SkippedQuarantined != 1 || len(guard.QuarantinedIDs()) != 1 {
		t.Fatalf("template should be quarantined: stats=%+v ids=%v", stats, guard.QuarantinedIDs())
	}
}

func assetForURL(t *testing.T, raw string) pipeline.WebAsset {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("invalid test url %q: %v", raw, err)
	}
	host := u.Hostname()
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, _ := strconv.Atoi(p)
		port = n
	}
	scheme := u.Scheme
	if scheme == "" {
		scheme = "http"
	}
	cleanURL := scheme + "://" + u.Host
	return pipeline.WebAsset{
		URL:    cleanURL,
		Host:   host,
		Port:   port,
		Scheme: scheme,
	}
}
