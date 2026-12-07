package vuln

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"context"
	"io"
	"path/filepath"
	"testing"
)

func TestSaveVulnUsesPluginName(t *testing.T) {
	collector, err := result.NewCollector(filepath.Join(t.TempDir(), "result.txt"), "txt")
	if err != nil {
		t.Fatalf("new collector: %v", err)
	}
	defer collector.Close()

	ctx := &PluginContext{
		Context:    context.Background(),
		Target:     pipeline.ServiceResult{Host: "127.0.0.1", Port: 22, Service: "ssh"},
		Config:     config.DefaultConfig(),
		Logger:     log.New("ERROR", true, true, io.Discard),
		Collector:  collector,
		PluginName: "ssh",
	}

	SaveVuln(ctx, "127.0.0.1", 22, "weak-password", "root:root")

	results := collector.Results()
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	if results[0].Details["plugin"] != "ssh" {
		t.Fatalf("plugin detail = %v, want ssh", results[0].Details["plugin"])
	}
}

func TestServicesFromWebAssetsKeepsURL(t *testing.T) {
	services := servicesFromWebAssets([]pipeline.WebAsset{
		{
			URL:    "https://console.internal.local:8443/login",
			Host:   "console.internal.local",
			Port:   8443,
			Scheme: "https",
			Title:  "Console",
			Server: "nginx",
		},
		{
			URL:    "https://console.internal.local:8443/login",
			Host:   "console.internal.local",
			Port:   8443,
			Scheme: "https",
		},
	})

	if len(services) != 1 {
		t.Fatalf("services = %d, want 1", len(services))
	}
	if services[0].Service != "https" {
		t.Fatalf("service = %q, want https", services[0].Service)
	}
	if services[0].Extras["url"] != "https://console.internal.local:8443/login" {
		t.Fatalf("url = %q", services[0].Extras["url"])
	}
	if services[0].Extras["title"] != "Console" || services[0].Extras["server"] != "nginx" {
		t.Fatalf("missing web metadata: %#v", services[0].Extras)
	}
}
