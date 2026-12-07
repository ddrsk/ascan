package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run against the built CLI so flag parsing, the real pipeline and process exit are covered.
func TestBuiltCLIHostFileWorkflow(t *testing.T) {
	binary := os.Getenv("ASCAN_SMOKE_BINARY")
	if binary == "" {
		t.Skip("set ASCAN_SMOKE_BINARY to test a built executable")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<title>Local scan fixture</title>"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	dir := t.TempDir()
	input := filepath.Join(dir, "ips.txt")
	if err := os.WriteFile(input, []byte("\ufeff127.0.0.1 # loopback\n127.0.0.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tiered := range []bool{false, true} {
		name := "default"
		if tiered {
			name = "tiered"
		}
		t.Run(name, func(t *testing.T) {
			runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			args := []string{"-hf", input, "-p", u.Port(), "-np", "-nocolor", "-time", "1", "-wt", "1", "-o", filepath.Join(dir, name+".txt"), "-db", filepath.Join(dir, name+".db")}
			if tiered {
				args = append(args, "-tiered")
			}
			cmd := exec.CommandContext(runCtx, binary, args...)
			cmd.Dir = dir
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("CLI error=%v:\n%s", err, output)
			}
			for _, want := range []string{"目标: 1 个主机, 1 个端口", "found 1 open ports", "stage started: ServiceScan", "stage started: VulnScan", "弱口令检查=启用", "pipeline completed", "扫描报告摘要"} {
				if !strings.Contains(string(output), want) {
					t.Errorf("CLI missing %q:\n%s", want, output)
				}
			}
			if strings.Count(string(output), "port open 127.0.0.1:"+u.Port()) != 1 {
				t.Fatalf("port discovery repeated:\n%s", output)
			}
		})
	}
	t.Run("explicit-timeout-is-visible", func(t *testing.T) {
		runCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(runCtx, binary,
			"-hf", input, "-p", "all", "-np", "-nocolor", "-gt", "1", "-rate", "1", "-t", "1", "-nopoc", "-nobr",
			"-o", filepath.Join(dir, "timeout.txt"), "-db", filepath.Join(dir, "timeout.db"))
		cmd.Dir = dir
		output, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if runCtx.Err() != nil || !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			t.Fatalf("expected CLI timeout exit, error=%v watchdog=%v:\n%s", err, runCtx.Err(), output)
		}
		for _, want := range []string{"扫描失败", "扫描达到全局超时", "扫描未完成"} {
			if !strings.Contains(string(output), want) {
				t.Errorf("timeout missing %q:\n%s", want, output)
			}
		}
		if strings.Contains(string(output), "漏洞结果: 未发现漏洞或弱口令") {
			t.Fatalf("partial scan incorrectly reported a clean vulnerability result:\n%s", output)
		}
	})
}
