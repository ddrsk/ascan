package webscan

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBuildTargetsIncludesUnknownPortsAndMixedHostPorts(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.HostPorts = []string{"192.0.2.3:8080", "192.0.2.1:443"}
	ctx := &pipeline.Context{Config: cfg, Services: []pipeline.ServiceResult{
		{Host: "192.0.2.1", Port: 443, Service: "http", Extras: map[string]string{"protocol": "http"}},
		{Host: "192.0.2.2", Port: 45678, Service: "unknown"},
		{Host: "192.0.2.4", Port: 22, Service: "ssh"},
	}, OpenPorts: []pipeline.PortResult{
		{Host: "192.0.2.2", Port: 45678}, {Host: "192.0.2.2", Port: 45678},
		{Host: "192.0.2.4", Port: 22}, {Host: "192.0.2.5", Port: 5353, Protocol: "udp"},
	}}
	targets := buildTargets(ctx)
	if len(targets) != 3 {
		t.Fatalf("targets=%+v", targets)
	}
	seen := map[string]bool{}
	for _, target := range targets {
		seen[target.URL] = true
	}
	if !seen["http://192.0.2.1:443"] || !seen["http://192.0.2.2:45678"] || !seen["http://192.0.2.3:8080"] {
		t.Fatal("known protocol overridden, unknown port lost, or mixed host:port fallback suppressed")
	}
}

func TestWebTargetProtocolFallback(t *testing.T) {
	for _, useTLS := range []bool{false, true} {
		t.Run(strconv.FormatBool(useTLS), func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/favicon.ico" {
					w.WriteHeader(404)
					return
				}
				w.WriteHeader(403)
				_, _ = w.Write([]byte("<title>Internal &amp; Portal</title>"))
			})
			var server *httptest.Server
			if useTLS {
				server = httptest.NewTLSServer(handler)
			} else {
				server = httptest.NewServer(handler)
			}
			defer server.Close()
			host, rawPort, _ := net.SplitHostPort(server.Listener.Addr().String())
			port, _ := strconv.Atoi(rawPort)
			scheme := "https"
			if useTLS {
				scheme = "http"
			}
			cfg := config.DefaultConfig()
			cfg.WebTimeout = 2 * time.Second
			var output strings.Builder
			ctx := &pipeline.Context{Config: cfg, Logger: log.New("SUCCESS", true, true, &output)}
			asset, err := NewStage().probeTarget(context.Background(), ctx, nil, WebTarget{
				URL: webURL(scheme, host, port), Host: host, Port: port, Scheme: scheme, Source: "port", AllowFallback: true,
			})
			if err != nil || asset == nil {
				t.Fatalf("fallback: %v", err)
			}
			wantScheme := "http"
			if useTLS {
				wantScheme = "https"
			}
			if asset.Scheme != wantScheme || asset.Title != "Internal & Portal" || asset.StatusCode != 403 {
				t.Fatalf("asset=%+v", asset)
			}
			if !strings.Contains(output.String(), "Internal & Portal") || !strings.Contains(output.String(), "403") {
				t.Fatal("asset title/status hidden by normal or silent logging")
			}
		})
	}
}

func TestSlowFaviconDoesNotPreventRedirectTitle(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/login", 302)
		case "/login":
			_, _ = w.Write([]byte("<title>Redirected portal</title>"))
		case "/favicon.ico":
			<-r.Context().Done()
		}
	}))
	defer server.Close()
	cfg := config.DefaultConfig()
	cfg.WebTimeout = 150 * time.Millisecond
	target := targetFromURL(server.URL)[0]
	pr, err := probeWeb(context.Background(), target, cfg, nil)
	if err != nil || pr == nil {
		t.Fatal(err)
	}
	if pr.StatusCode != 302 || pr.Title != "Redirected portal" {
		t.Fatalf("redirect lost: %+v", pr)
	}
}

func TestSlowBodyPreservesHTTPStatusAndPartialTitle(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		_, _ = w.Write([]byte("<title>Header received</title>"))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer server.Close()
	cfg := config.DefaultConfig()
	cfg.WebTimeout = 100 * time.Millisecond
	pr, err := probeWeb(context.Background(), targetFromURL(server.URL)[0], cfg, nil)
	if err != nil || pr == nil || pr.StatusCode != 401 || pr.Title != "Header received" || pr.ReadError == "" {
		t.Fatalf("headers/body discarded after read timeout: result=%+v err=%v", pr, err)
	}
}

func TestURLPathAndQueryAreActuallyRequested(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/portal/login" && r.URL.Query().Get("tenant") == "qa" {
			_, _ = w.Write([]byte("<title>Tenant portal</title>"))
			return
		}
		w.WriteHeader(404)
	}))
	defer server.Close()
	targets := targetFromURL(server.URL + "/portal/login?tenant=qa#ignored")
	if len(targets) != 1 || strings.Contains(targets[0].URL, "#") || targets[0].AllowFallback {
		t.Fatal("explicit URL normalization changed protocol or fragment")
	}
	pr, err := probeWeb(context.Background(), targets[0], config.DefaultConfig(), nil)
	if err != nil || pr == nil || pr.Title != "Tenant portal" || !strings.Contains(pr.URL, "/portal/login?tenant=qa") {
		t.Fatalf("result=%+v err=%v", pr, err)
	}
}
