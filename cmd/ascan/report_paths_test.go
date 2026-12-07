package main

import (
	"ascan/internal/config"
	"testing"
)

func TestDerivedReportDoesNotClobberRawOutput(t *testing.T) {
	for _, tc := range []struct{ raw, format, ext, want string }{
		{"result.txt", "json", ".txt", "result.report.txt"},
		{"result.xlsx", "csv", ".xlsx", "result.report.xlsx"},
		{"result.txt", "txt", ".txt", "result.txt"},
		{"result.json", "json", ".txt", "result.txt"},
	} {
		cfg := &config.ScanConfig{OutputPath: tc.raw, OutputFormat: tc.format}
		if got := derivedReportPath(cfg, tc.ext); got != tc.want {
			t.Fatalf("%+v: got %s", tc, got)
		}
		cfg.DisableSave = true
		if derivedReportPath(cfg, tc.ext) != "" {
			t.Fatal("no-save still generates a report")
		}
	}
}
