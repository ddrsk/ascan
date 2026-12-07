package webscan

import (
	"testing"

	"ascan/internal/config"
	"ascan/internal/pipeline"
)

func TestTargetFromURL(t *testing.T) {
	cases := []struct {
		raw    string
		scheme string
		host   string
		port   int
		ok     bool
	}{
		{"http://10.0.1.5:8080", "http", "10.0.1.5", 8080, true},
		{"https://10.0.1.5:8443", "https", "10.0.1.5", 8443, true},
		{"http://10.0.1.5", "http", "10.0.1.5", 80, true},
		{"https://10.0.1.5", "https", "10.0.1.5", 443, true},
		{"10.0.1.5:8080", "http", "10.0.1.5", 8080, true},
		{"10.0.1.5", "http", "10.0.1.5", 80, true},
		{"example.com/path?q=1", "http", "example.com", 80, true},
		{"http://[::1]:8080/x", "http", "::1", 8080, true},
		{"https://[fd00::1]", "https", "fd00::1", 443, true},
		{"ftp://10.0.1.5", "", "", 0, false},
		{"10.0.1.5:99999", "", "", 0, false},
	}
	for _, c := range cases {
		targets := targetFromURL(c.raw)
		if c.ok {
			if len(targets) != 1 {
				t.Fatalf("targetFromURL(%q) len=%d, want 1", c.raw, len(targets))
			}
			got := targets[0]
			if got.Scheme != c.scheme || got.Host != c.host || got.Port != c.port {
				t.Errorf("targetFromURL(%q) = %s://%s:%d, want %s://%s:%d",
					c.raw, got.Scheme, got.Host, got.Port, c.scheme, c.host, c.port)
			}
		} else if len(targets) != 0 {
			t.Errorf("targetFromURL(%q) expected failure, got %+v", c.raw, targets)
		}
	}
}

func TestBuildTargetsFromServicesAndURLs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.URLs = []string{"https://app.example.com"}
	cfg.HostPorts = nil

	ctx := &pipeline.Context{
		Config: cfg,
		Services: []pipeline.ServiceResult{
			{Host: "10.0.1.1", Port: 80, Service: "http"},
			{Host: "10.0.1.2", Port: 443, Service: "https"},
			{Host: "10.0.1.3", Port: 8080, Service: "http", Extras: map[string]string{"title": "x"}},
			// 非 Web 服务不应生成目标
			{Host: "10.0.1.4", Port: 22, Service: "ssh"},
			// 与 URL 目标重叠：应去重
			{Host: "app.example.com", Port: 443, Service: "https"},
		},
	}

	targets := buildTargets(ctx)
	seen := make(map[string]bool)
	for _, tg := range targets {
		if seen[tg.URL] {
		t.Errorf("duplicate target: %s", tg.URL)
		}
		seen[tg.URL] = true
	}

	wantURLs := map[string]bool{
		"http://10.0.1.1:80":        false,
		"https://10.0.1.2:443":      false,
		"http://10.0.1.3:8080":      false,
		"https://app.example.com:443": false,
	}
	for u := range seen {
		if _, ok := wantURLs[u]; !ok {
			t.Errorf("unexpected target url: %s", u)
		}
	}
	for u := range wantURLs {
		if !seen[u] {
			t.Errorf("missing target url: %s", u)
		}
	}
}

func TestBuildTargetsHostPortsFallback(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.HostPorts = []string{"10.0.1.1:8080", "10.0.1.2:22", "10.0.1.3:443"}
	ctx := &pipeline.Context{Config: cfg}
	targets := buildTargets(ctx)
	if len(targets) != 2 {
		t.Fatalf("expected 2 web targets from host:ports, got %d: %+v", len(targets), targets)
	}
}
