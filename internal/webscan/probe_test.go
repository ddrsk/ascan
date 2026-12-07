package webscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ascan/internal/config"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

func TestProbeWebBasic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			w.Header().Set("Content-Type", "image/x-icon")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07})
		default:
			w.Header().Set("Server", "nginx/1.18.0")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<html><head><title>  Test  Page </title></head><body>hi</body></html>"))
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()

	targets := targetFromURL(srv.URL)
	if len(targets) != 1 {
		t.Fatalf("targetFromURL(%q) len=%d", srv.URL, len(targets))
	}

	pr, err := probeWeb(context.Background(), targets[0], cfg, nil)
	if err != nil {
		t.Fatalf("probeWeb: %v", err)
	}
	if pr.StatusCode != http.StatusOK {
		t.Errorf("status=%d, want 200", pr.StatusCode)
	}
	if pr.Title != "Test Page" {
		t.Errorf("title=%q, want %q", pr.Title, "Test Page")
	}
	if !strings.Contains(pr.Server, "nginx") {
		t.Errorf("server=%q, want nginx", pr.Server)
	}
	if pr.BodyMD5 == "" {
		t.Error("body_md5 empty")
	}
	if pr.FaviconMMH3 == "" || pr.FaviconMD5 == "" {
		t.Errorf("favicon hashes missing: mmh3=%q md5=%q", pr.FaviconMMH3, pr.FaviconMD5)
	}
}

func TestProbeWebRedirectFallbackTitle(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/favicon.ico":
			w.WriteHeader(http.StatusNotFound)
		case "/":
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
		default:
			_, _ = w.Write([]byte("<title>Login Page</title>"))
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	targets := targetFromURL(srv.URL)

	pr, err := probeWeb(context.Background(), targets[0], cfg, nil)
	if err != nil {
		t.Fatalf("probeWeb: %v", err)
	}
	if pr.StatusCode != http.StatusFound {
		t.Errorf("status=%d, want 302", pr.StatusCode)
	}
	if !strings.Contains(pr.RedirectURL, "/login") {
		t.Errorf("redirect_url=%q, want containing /login", pr.RedirectURL)
	}
	if pr.Title != "Login Page" {
		t.Errorf("title=%q, want Login Page (from redirect target)", pr.Title)
	}
}

func TestProbeWebUnreachable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.WebTimeout = 500 * 1000 * 1000 // 500ms
	targets := targetFromURL("http://127.0.0.1:1")
	if len(targets) != 1 {
		t.Fatal("target parse failed")
	}
	if _, err := probeWeb(context.Background(), targets[0], cfg, nil); err == nil {
		t.Error("expected error for unreachable target")
	}
}

func TestProbeWebDecodesGBKTitle(t *testing.T) {
	body, _, err := transform.Bytes(simplifiedchinese.GBK.NewEncoder(), []byte(`<html><title>内网管理平台</title></html>`))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=gbk")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	pr, err := probeWeb(context.Background(), targetFromURL(srv.URL)[0], config.DefaultConfig(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Title != "内网管理平台" {
		t.Fatalf("decoded title=%q", pr.Title)
	}
	if !strings.Contains(string(pr.Body), "内网管理平台") {
		t.Fatalf("decoded body was not retained for fingerprinting: %q", string(pr.Body))
	}
}

func TestWebHTTPClientLimitsRedirects(t *testing.T) {
	var requests atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := requests.Add(1)
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte("redirect " + strconv.FormatInt(current, 10)))
	}))
	defer srv.Close()

	resp, err := webHTTPClient(2*time.Second, config.DefaultConfig(), true, nil).Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("limited redirect request failed: %v", err)
	}
	defer resp.Body.Close()
	if requests.Load() != 3 {
		t.Fatalf("redirect requests=%d, want 3", requests.Load())
	}
}
