package Plugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPluginsDoNotExitProcess(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, file := range files {
		name := file.Name()
		if file.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		if strings.Contains(string(data), "os."+"Exit(") {
			t.Fatalf("%s calls os.Exit; plugins must return errors instead of terminating the scanner", name)
		}
	}
}
