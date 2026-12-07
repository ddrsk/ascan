package report

import (
	"ascan/internal/aggregator"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
)

func TestIncompleteStatusInAllFormattedReports(t *testing.T) {
	dir := t.TempDir()
	data := &ReportData{Incomplete: true, StartTime: time.Now(), EndTime: time.Now()}
	txt, html, xlsxPath := filepath.Join(dir, "partial.txt"), filepath.Join(dir, "partial.html"), filepath.Join(dir, "partial.xlsx")
	writer := NewFormattedTxtReport()
	if err := writer.Generate(data, txt); err != nil {
		t.Fatal(err)
	}
	if err := GenerateHTML(&aggregator.Report{Incomplete: true}, html); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{txt, html} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(body), "部分检查未完成") {
			t.Fatalf("missing partial warning: %s", path)
		}
	}
	if err := NewXlsxReport().Generate(data, xlsxPath); err != nil {
		t.Fatal(err)
	}
	xlsx, err := excelize.OpenFile(xlsxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer xlsx.Close()
	value, err := xlsx.GetCellValue("扫描摘要", "B5")
	if err != nil || !strings.Contains(value, "部分检查未完成") {
		t.Fatal("XLSX dropped incomplete status")
	}
	data.Incomplete = false
	if err := writer.Generate(data, txt); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(txt)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "部分检查未完成") {
		t.Fatal("reused TXT writer retained previous report")
	}
}
