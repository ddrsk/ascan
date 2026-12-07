package main

import (
	"ascan/internal/aggregator"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/portscan"
	"ascan/internal/report"
	"ascan/internal/result"
	"ascan/internal/service"
	"ascan/internal/store"
	"ascan/internal/webscan"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
)

func TestTCPScanToWebMetadataAndReports(t *testing.T) {
	for _, tls := range []bool{false, true} {
		name := "http"
		if tls {
			name = "https"
		}
		t.Run(name, func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/favicon.ico" {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(401)
				_, _ = w.Write([]byte("<title>Internal Portal QA</title>"))
			})
			var srv *httptest.Server
			if tls {
				srv = httptest.NewTLSServer(handler)
			} else {
				srv = httptest.NewServer(handler)
			}
			defer srv.Close()
			port := srv.Listener.Addr().(*net.TCPAddr).Port
			dir := t.TempDir()
			col, err := result.NewCollector(filepath.Join(dir, "raw.json"), "json")
			if err != nil {
				t.Fatal(err)
			}
			defer col.Close()
			cfg := config.DefaultConfig()
			cfg.DisablePing = true
			cfg.Ports = []int{port}
			cfg.Threads = 4
			cfg.Timeout = 100 * time.Millisecond
			cfg.WebTimeout = 2 * time.Second
			cfg.EnableWappalyzer = false
			var output strings.Builder
			ctx := &pipeline.Context{Config: cfg, Logger: log.New("SUCCESS", true, false, &output), Collector: col, AliveHosts: []string{"127.0.0.1"}}
			p := pipeline.New(ctx)
			p.AddStage(portscan.NewStage())
			p.AddStage(service.NewStage())
			p.AddStage(webscan.NewStage())
			if err := p.Run(); err != nil {
				t.Fatal(err)
			}
			if len(ctx.WebAssets) != 1 || ctx.WebAssets[0].Title != "Internal Portal QA" || ctx.WebAssets[0].StatusCode != 401 || ctx.WebAssets[0].Scheme != name {
				t.Fatalf("web metadata missing: %+v; logs: %s", ctx.WebAssets, output.String())
			}
			if err := col.Close(); err != nil {
				t.Fatal(err)
			}
			agg := aggregator.Aggregate(col.Results())
			if !strings.Contains(agg.FormatSummary(), "401") || !strings.Contains(agg.FormatSummary(), "Internal Portal QA") {
				t.Fatal("terminal summary lost web metadata")
			}
			rpt := report.BuildData(col.Results(), time.Now(), time.Now())
			txt, html, xlsx := filepath.Join(dir, "report.txt"), filepath.Join(dir, "report.html"), filepath.Join(dir, "report.xlsx")
			if err := report.NewFormattedTxtReport().Generate(rpt, txt); err != nil {
				t.Fatal(err)
			}
			if err := report.GenerateHTML(agg, html); err != nil {
				t.Fatal(err)
			}
			if err := report.NewXlsxReport().Generate(rpt, xlsx); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{txt, html} {
				body, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(body), "401") || !strings.Contains(string(body), "Internal Portal QA") {
					t.Fatalf("metadata missing from %s", path)
				}
			}
			book, err := excelize.OpenFile(xlsx)
			if err != nil {
				t.Fatal(err)
			}
			defer book.Close()
			found := false
			for _, sheet := range book.GetSheetList() {
				rows, _ := book.GetRows(sheet)
				for _, row := range rows {
					line := strings.Join(row, "|")
					if strings.Contains(line, "Internal Portal QA") && strings.Contains(line, "401") {
						found = true
					}
				}
			}
			if !found {
				t.Fatal("XLSX lost title/status on same service row")
			}
			db, err := store.Open(filepath.Join(dir, "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			id, err := db.CreateScan("web-qa", srv.URL, "{}")
			if err != nil {
				t.Fatal(err)
			}
			report.SaveReport(db, id, agg, "completed")
			readDB, err := sql.Open("sqlite", filepath.Join(dir, "scan.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer readDB.Close()
			var title, status string
			if err := readDB.QueryRow("SELECT title,status FROM services WHERE scan_id=?", id).Scan(&title, &status); err != nil {
				t.Fatal(err)
			}
			if title != "Internal Portal QA" || status != "401" {
				t.Fatal("database lost web metadata")
			}
		})
	}
}
