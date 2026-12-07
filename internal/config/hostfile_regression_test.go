package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHostFileOverlapsAndExplicitPortsAreDeduplicated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ips.txt")
	data := "\ufeff192.0.2.1 # note\n192.0.2.1\n192.0.2.0/30\n192.0.2.1:22\n192.0.2.1:0022 # same endpoint\n"
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	hosts, endpoints := ParseTargets("", path, "", "all")
	if len(hosts) != 4 || len(endpoints) != 1 || endpoints[0] != "192.0.2.1:22" {
		t.Fatalf("hosts=%v endpoints=%v", hosts, endpoints)
	}
}

func TestDefaultHostFileBudgetAndExplicitConfigTimeout(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(path, []byte("192.0.2.0/24\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := (&rawFlags{hostsFile: path}).buildConfig(map[string]bool{"hf": true})
	if cfg.GlobalTimeout <= 3*time.Minute {
		t.Fatalf("host-file scan retained short default timeout: %v", cfg.GlobalTimeout)
	}
	configPath := filepath.Join(dir, "scan.yaml")
	if err := os.WriteFile(configPath, []byte("target:\n  host: 192.0.2.1\nscan:\n  global_timeout: 45\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg = (&rawFlags{configFile: configPath}).buildConfig(map[string]bool{"config": true})
	if cfg.GlobalTimeout != 45*time.Second || !cfg.GlobalTimeoutExplicit {
		t.Fatalf("explicit config timeout not respected: %v", cfg.GlobalTimeout)
	}
}
