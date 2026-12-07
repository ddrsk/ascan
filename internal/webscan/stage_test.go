package webscan

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/store"
)

func TestWebScanStageURLMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		case "/":
			w.Header().Set("Server", "nginx/1.25")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>Nacos 管理平台</title></head><body>nacos</body></html>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.URLs = []string{srv.URL}
	cfg.WebTimeout = 3 * time.Second

	col := newTestCollector(t)
	ctx := &pipeline.Context{
		Config:    cfg,
		Logger:    log.New("DEBUG", true, true, &strings.Builder{}),
		Collector: col,
	}

	stage := NewStage()
	if err := stage.Run(ctx); err != nil {
		t.Fatalf("WebScan.Run: %v", err)
	}

	if len(ctx.WebAssets) != 1 {
		t.Fatalf("WebAssets len=%d, want 1", len(ctx.WebAssets))
	}
	asset := ctx.WebAssets[0]
	if asset.StatusCode != http.StatusOK {
		t.Errorf("status=%d, want 200", asset.StatusCode)
	}
	if !strings.Contains(asset.Title, "Nacos") {
		t.Errorf("title=%q", asset.Title)
	}
	if !strings.Contains(asset.Server, "nginx") {
		t.Errorf("server=%q", asset.Server)
	}
	if asset.BodyMD5 == "" {
		t.Error("body_md5 empty")
	}

	// 指纹应命中 Nacos（FingerprintHub 或内置）
	fpJoined := strings.Join(asset.Fingerprints, ",")
	if !strings.Contains(strings.ToLower(fpJoined), "nacos") {
		t.Errorf("fingerprints=%v, want nacos hit", asset.Fingerprints)
	}

	// 收集器应收到 SERVICE 结果
	var serviceResult *result.Result
	for _, r := range col.Results() {
		if r.Type == result.SERVICE && r.Port > 0 {
			serviceResult = r
		}
	}
	if serviceResult == nil {
		t.Fatal("no SERVICE result collected")
	}
	if _, ok := serviceResult.Details["status"]; !ok {
		t.Error("service result missing status detail")
	}
	if title, _ := serviceResult.Details["title"].(string); !strings.Contains(title, "Nacos") {
		t.Errorf("service result title=%q", title)
	}
}

func TestWebScanStageFromServiceScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		default:
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<title>Office Anywhere</title>`))
		}
	}))
	defer srv.Close()

	parts := strings.Split(strings.TrimPrefix(srv.URL, "http://"), ":")
	port, _ := strconv.Atoi(parts[1])

	cfg := config.DefaultConfig()
	ctx := &pipeline.Context{
		Config: cfg,
		Logger: log.New("DEBUG", true, true, &strings.Builder{}),
		Services: []pipeline.ServiceResult{
			{Host: parts[0], Port: port, Service: "http", Extras: map[string]string{"protocol": "http"}},
		},
	}
	stage := NewStage()
	if err := stage.Run(ctx); err != nil {
		t.Fatalf("WebScan.Run: %v", err)
	}
	if len(ctx.WebAssets) != 1 {
		t.Fatalf("WebAssets len=%d, want 1", len(ctx.WebAssets))
	}
	if !strings.Contains(ctx.WebAssets[0].Title, "Office Anywhere") {
		t.Errorf("title=%q", ctx.WebAssets[0].Title)
	}
	if ctx.WebAssets[0].Source != "service" {
		t.Errorf("source=%q, want service", ctx.WebAssets[0].Source)
	}
	if got := ctx.Services[0].Extras["url"]; got == "" {
		t.Fatalf("service url not backfilled: %#v", ctx.Services[0].Extras)
	}
	if got := ctx.Services[0].Extras["title"]; !strings.Contains(got, "Office Anywhere") {
		t.Fatalf("service title = %q", got)
	}
}

func TestWebScanStageTimeoutSavesProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`<title>Slow Portal</title>`))
	}))
	defer srv.Close()

	db, err := store.Open(filepath.Join(t.TempDir(), "ascan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer db.Close()
	scanID, err := db.CreateScan("p6-timeout", srv.URL, "{}")
	if err != nil {
		t.Fatalf("create scan: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.URLs = []string{srv.URL}
	cfg.WebTimeout = time.Second
	cfg.GlobalTimeout = 50 * time.Millisecond
	ctx := &pipeline.Context{
		Config:    cfg,
		Logger:    log.New("DEBUG", true, true, &strings.Builder{}),
		Collector: newTestCollector(t),
		Store:     db,
		ScanID:    scanID,
	}

	if err := NewStage().Run(ctx); !errors.Is(err, pipeline.ErrStageTimeout) {
		t.Fatalf("WebScan.Run err = %v, want ErrStageTimeout", err)
	}
	records, err := db.GetProgress(scanID)
	if err != nil {
		t.Fatalf("get progress: %v", err)
	}
	if len(records) == 0 || records[0].Status != "timeout" {
		t.Fatalf("progress = %#v", records)
	}
}

func TestWebScanStageSavesProgress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`<title>Progress Portal</title>`))
	}))
	defer srv.Close()

	db, err := store.Open(filepath.Join(t.TempDir(), "ascan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer db.Close()
	scanID, err := db.CreateScan("p6", srv.URL, "{}")
	if err != nil {
		t.Fatalf("create scan: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.URLs = []string{srv.URL}
	cfg.WebTimeout = 2 * time.Second
	ctx := &pipeline.Context{
		Config:    cfg,
		Logger:    log.New("DEBUG", true, true, &strings.Builder{}),
		Collector: newTestCollector(t),
		Store:     db,
		ScanID:    scanID,
	}

	if err := NewStage().Run(ctx); err != nil {
		t.Fatalf("WebScan.Run: %v", err)
	}
	records, err := db.GetProgress(scanID)
	if err != nil {
		t.Fatalf("get progress: %v", err)
	}
	if len(records) == 0 {
		t.Fatal("no progress records")
	}
	got := records[0]
	if got.Stage != "WebScan" || got.Status != "completed" {
		t.Fatalf("progress = %#v", got)
	}
	if got.Total != 1 || got.Completed != 1 || got.OpenPorts != 1 {
		t.Fatalf("unexpected progress counters: %#v", got)
	}
}

func TestPocStageSavesExplainableVulnerability(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/config" {
			_, _ = w.Write([]byte("[core]\nrepositoryformatversion = 0\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	db, err := store.Open(filepath.Join(t.TempDir(), "ascan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer db.Close()
	scanID, _ := db.CreateScan("p8", srv.URL, "{}")
	cfg := config.DefaultConfig()
	cfg.EnableWebPoc = true
	cfg.WebPocLevel = "safe"
	cfg.WebPocBatchSize = 1
	asset := webAssetForTestURL(t, srv.URL)
	collector := newTestCollector(t)
	ctx := &pipeline.Context{
		Config: cfg, Logger: log.New("DEBUG", true, true, &strings.Builder{}),
		Collector: collector, Store: db, ScanID: scanID, WebAssets: []pipeline.WebAsset{asset},
	}

	if err := NewPocStage().Run(ctx); err != nil {
		t.Fatalf("PocStage.Run: %v", err)
	}
	var found bool
	for _, item := range collector.Results() {
		if item.Type != result.VULN || item.Status != "git-config-exposure" {
			continue
		}
		found = true
		if item.Details["matched_path"] != "/.git/config" || item.Details["status_code"] != 200 {
			t.Fatalf("missing explainable POC details: %#v", item.Details)
		}
	}
	if !found {
		t.Fatal("git config exposure result not collected")
	}
	progress, _ := db.GetProgress(scanID)
	if len(progress) == 0 || progress[0].Stage != "WebPocScan" || progress[0].Status != "completed" {
		t.Fatalf("unexpected POC progress: %#v", progress)
	}
}

func TestPocStageDegradesAfterHighErrorBatches(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.EnableWebPoc = true
	cfg.WebPocLevel = "default"
	cfg.WebTimeout = 100 * time.Millisecond
	cfg.WebPocBatchSize = 2
	cfg.WebPocErrorThreshold = 0.50
	cfg.WebPocQuarantineThreshold = 20
	assets := make([]pipeline.WebAsset, 6)
	for i := range assets {
		assets[i] = pipeline.WebAsset{URL: "http://127.0.0.1:1", Host: "127.0.0.1", Port: 1, Scheme: "http"}
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "ascan.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer db.Close()
	scanID, _ := db.CreateScan("p8-degrade", "127.0.0.1", "{}")
	ctx := &pipeline.Context{
		Config: cfg, Logger: log.New("DEBUG", true, true, &strings.Builder{}),
		Collector: newTestCollector(t), Store: db, ScanID: scanID, WebAssets: assets,
	}
	if err := NewPocStage().Run(ctx); err != nil {
		t.Fatalf("PocStage.Run: %v", err)
	}
	progress, _ := db.GetProgress(scanID)
	if len(progress) == 0 || progress[0].Status != "degraded" || progress[0].Completed >= progress[0].Total {
		t.Fatalf("expected degraded partial POC stage: %#v", progress)
	}
}

func webAssetForTestURL(t *testing.T, raw string) pipeline.WebAsset {
	t.Helper()
	u := strings.TrimPrefix(raw, "http://")
	parts := strings.Split(u, ":")
	port, err := strconv.Atoi(parts[len(parts)-1])
	if err != nil {
		t.Fatalf("parse test port: %v", err)
	}
	return pipeline.WebAsset{URL: raw, Host: parts[0], Port: port, Scheme: "http"}
}

func TestWebScanStageNoWebTargets(t *testing.T) {
	cfg := config.DefaultConfig()
	ctx := &pipeline.Context{
		Config: cfg,
		Logger: log.New("DEBUG", true, true, &strings.Builder{}),
		Services: []pipeline.ServiceResult{
			{Host: "10.0.0.1", Port: 22, Service: "ssh"},
		},
	}
	stage := NewStage()
	if err := stage.Run(ctx); err != nil {
		t.Fatalf("WebScan.Run: %v", err)
	}
	if len(ctx.WebAssets) != 0 {
		t.Errorf("WebAssets len=%d, want 0 for non-web services", len(ctx.WebAssets))
	}
}

func TestWebScanStageActiveFingerprint(t *testing.T) {
	var versionRequests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		case "/version":
			versionRequests.Add(1)
			_, _ = w.Write([]byte(`{"etcdserver":"3.5","etcdcluster":"3.5"}`))
		default:
			_, _ = w.Write([]byte(`<title>Generic Portal</title>`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "active-rules.json")
	rules := `[{"id":"etcd","info":{"name":"etcd-io","metadata":{"verified":true}},"http":[{"method":"GET","path":["{{BaseURL}}/version"],"matchers":[{"type":"word","words":["etcdserver","etcdcluster"],"condition":"and"}]}]}]`
	if err := os.WriteFile(rulesPath, []byte(rules), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.URLs = []string{srv.URL}
	cfg.FingerprintRules = rulesPath
	cfg.EnableActiveFingerprint = true
	cfg.FingerprintRequestBudget = 1
	cfg.FingerprintRequestConcurrency = 1
	cfg.FingerprintRequestRate = 0
	ctx := &pipeline.Context{
		Config: cfg,
		Logger: log.New("DEBUG", true, true, &strings.Builder{}),
	}
	if err := NewStage().Run(ctx); err != nil {
		t.Fatalf("WebScan.Run: %v", err)
	}
	if versionRequests.Load() != 1 {
		t.Fatalf("version requests=%d, want 1", versionRequests.Load())
	}
	if len(ctx.WebAssets) != 1 || !strings.Contains(strings.Join(ctx.WebAssets[0].Fingerprints, ","), "etcd-io") {
		t.Fatalf("active fingerprint not preserved: %#v", ctx.WebAssets)
	}
	asset := ctx.WebAssets[0]
	if asset.FingerprintRequests != 1 || asset.FingerprintErrors != 0 {
		t.Fatalf("active request stats = %d/%d", asset.FingerprintRequests, asset.FingerprintErrors)
	}
	if len(asset.FingerprintHits) != 1 || !strings.Contains(asset.FingerprintHits[0], "path=/version") || !strings.Contains(asset.FingerprintHits[0], "evidence=") {
		t.Fatalf("active hit evidence missing: %#v", asset.FingerprintHits)
	}
}

func newTestCollector(t *testing.T) *result.Collector {
	t.Helper()
	path := filepath.Join(t.TempDir(), "result.txt")
	col, err := result.NewCollector(path, "txt")
	if err != nil {
		t.Fatalf("NewCollector: %v", err)
	}
	t.Cleanup(func() { _ = col.Close() })
	return col
}
