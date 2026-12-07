package config

import (
	"path/filepath"
	"testing"
)

func TestNormalizeNucleiConfigUsesLegacyPathAsTemplateDir(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableNuclei = true
	cfg.NucleiPath = t.TempDir()

	normalizeNucleiConfig(cfg)

	if cfg.NucleiBin != "nuclei" {
		t.Fatalf("NucleiBin = %q, want nuclei", cfg.NucleiBin)
	}
	if cfg.NucleiTemplates != cfg.NucleiPath {
		t.Fatalf("NucleiTemplates = %q, want %q", cfg.NucleiTemplates, cfg.NucleiPath)
	}
}

func TestNormalizeNucleiConfigUsesLegacyPathAsBinary(t *testing.T) {
	cfg := DefaultConfig()
	cfg.EnableNuclei = true
	cfg.NucleiPath = filepath.Join(t.TempDir(), "nuclei.exe")

	normalizeNucleiConfig(cfg)

	if cfg.NucleiBin != cfg.NucleiPath {
		t.Fatalf("NucleiBin = %q, want %q", cfg.NucleiBin, cfg.NucleiPath)
	}
	if cfg.NucleiTemplates != "" {
		t.Fatalf("NucleiTemplates = %q, want empty", cfg.NucleiTemplates)
	}
}
