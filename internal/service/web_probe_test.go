package service

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"ascan/internal/config"
	"ascan/internal/pipeline"
)

func TestExtractWebTitle(t *testing.T) {
	title := extractWebTitle([]byte("<html><head><title>  AScan\n测试  </title></head></html>"))
	if title != "AScan 测试" {
		t.Fatalf("title = %q, want %q", title, "AScan 测试")
	}
}

func TestMMH3HashKnownValue(t *testing.T) {
	if got := mmh3Hash32([]byte("hello")); got != 613153351 {
		t.Fatalf("mmh3Hash32(hello) = %d, want 613153351", got)
	}
}

func TestEnrichWebService(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		switch r.URL.Path {
		case "/favicon.ico":
			_, _ = w.Write([]byte("favicon"))
		default:
			_, _ = w.Write([]byte("<html><title>Internal Console</title><body>GitLab</body></html>"))
		}
	}))
	defer server.Close()

	host, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	svc := enrichWebService(context.Background(), pipeline.ServiceResult{
		Host:    host,
		Port:    port,
		Service: "http",
		Extras:  map[string]string{},
	}, config.DefaultConfig())

	if svc.Service != "http" {
		t.Fatalf("service = %q, want http", svc.Service)
	}
	if svc.Extras["title"] != "Internal Console" {
		t.Fatalf("title = %q, want Internal Console", svc.Extras["title"])
	}
	if svc.Extras["status"] != "200" {
		t.Fatalf("status = %q, want 200", svc.Extras["status"])
	}
	if svc.Extras["favicon_mmh3"] == "" || svc.Extras["favicon_md5"] == "" {
		t.Fatalf("favicon hashes missing: %#v", svc.Extras)
	}
	if svc.Extras["fingerprints"] == "" {
		t.Fatalf("fingerprints missing: %#v", svc.Extras)
	}
}
