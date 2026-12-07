package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ascan/internal/aggregator"
	"ascan/internal/result"
	"github.com/xuri/excelize/v2"
)

func TestExposureDictionaryIsUsedInAllReports(t *testing.T) {
	var findings []*result.Result
	for _, port := range []int{21, 22, 23, 3389, 445, 3306, 5432, 6379, 27017, 5672} {
		findings = append(findings, &result.Result{Time: time.Now(), Type: result.PORT, Host: "192.0.2.1", Port: port})
	}
	data := BuildData(findings, time.Now(), time.Now())
	if len(data.HighRiskPorts) != len(findings) {
		t.Fatalf("report dropped exposures: got=%d want=%d", len(data.HighRiskPorts), len(findings))
	}
	dir := t.TempDir()
	txtPath := filepath.Join(dir, "report.txt")
	if err := NewFormattedTxtReport().Generate(data, txtPath); err != nil {
		t.Fatal(err)
	}
	htmlPath := filepath.Join(dir, "report.html")
	if err := GenerateHTML(aggregator.Aggregate(findings), htmlPath); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{txtPath, htmlPath} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, service := range []string{"ftp", "ssh", "rdp", "mysql", "postgresql", "redis", "mongodb", "amqp"} {
			if !strings.Contains(string(body), service) {
				t.Errorf("%s missing common service %s", filepath.Base(path), service)
			}
		}
	}
	xlsxPath := filepath.Join(dir, "report.xlsx")
	if err := NewXlsxReport().Generate(data, xlsxPath); err != nil {
		t.Fatal(err)
	}
	xlsx, err := excelize.OpenFile(xlsxPath)
	if err != nil {
		t.Fatal(err)
	}
	defer xlsx.Close()
	rows, err := xlsx.GetRows("高危端口")
	if err != nil || len(rows) != len(findings)+1 {
		t.Fatalf("XLSX exposures rows=%d err=%v", len(rows), err)
	}
}
