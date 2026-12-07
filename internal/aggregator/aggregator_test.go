package aggregator

import (
	"strings"
	"testing"
	"time"

	"ascan/internal/result"
)

func TestAggregateKeepsServiceDetails(t *testing.T) {
	report := Aggregate([]*result.Result{
		{
			Time:   time.Now(),
			Type:   result.SERVICE,
			Host:   "10.0.0.1",
			Port:   8080,
			Status: "identified",
			Details: map[string]any{
				"service":                "http",
				"title":                  "Internal Console",
				"server":                 "nginx",
				"fingerprints":           []string{"GitLab", "favicon"},
				"fingerprint_hits":       []string{"GitLab[word/body/0.70/fingerprinthub]"},
				"fingerprint_categories": map[string][]string{"devops": {"GitLab"}, "middleware": {"nginx"}},
			},
		},
	})

	if report.TotalHosts != 1 {
		t.Fatalf("TotalHosts = %d, want 1", report.TotalHosts)
	}
	if report.TotalPorts != 1 {
		t.Fatalf("TotalPorts = %d, want 1", report.TotalPorts)
	}
	if len(report.Hosts) != 1 || len(report.Hosts[0].ServiceDetails) != 1 {
		t.Fatalf("service details missing: %#v", report.Hosts)
	}
	detail := report.Hosts[0].ServiceDetails[0]
	if detail.Title != "Internal Console" || detail.Server != "nginx" {
		t.Fatalf("service detail = %#v", detail)
	}
	if len(detail.Fingerprints) != 2 {
		t.Fatalf("fingerprints = %#v, want 2 entries", detail.Fingerprints)
	}
	if len(detail.FingerprintHits) != 1 {
		t.Fatalf("fingerprint hits = %#v, want 1 entry", detail.FingerprintHits)
	}
	if !strings.Contains(detail.FingerprintCategories, "devops:GitLab") {
		t.Fatalf("fingerprint categories = %q, want devops:GitLab", detail.FingerprintCategories)
	}
}

func TestAggregateBuildsHumanReadableSummary(t *testing.T) {
	now := time.Now()
	report := Aggregate([]*result.Result{
		{Time: now, Type: result.PORT, Host: "10.0.0.1", Port: 80, Status: "open"},
		{Time: now.Add(time.Second), Type: result.PORT, Host: "10.0.0.2", Port: 80, Status: "open"},
		{
			Time:   now.Add(2 * time.Second),
			Type:   result.SERVICE,
			Host:   "10.0.0.1",
			Port:   80,
			Status: "identified",
			Details: map[string]any{
				"service": "http",
				"title":   "Internal Portal",
				"url":     "http://10.0.0.1",
			},
		},
		{
			Time:   now.Add(3 * time.Second),
			Type:   result.SERVICE,
			Host:   "10.0.0.2",
			Port:   80,
			Status: "identified",
			Details: map[string]any{
				"service": "http",
				"title":   "OA",
			},
		},
	})

	if report.TotalHosts != 2 || report.TotalPorts != 2 || report.TotalServices != 2 {
		t.Fatalf("unexpected totals: hosts=%d ports=%d services=%d",
			report.TotalHosts, report.TotalPorts, report.TotalServices)
	}
	if len(report.TopServices) == 0 || report.TopServices[0].Name != "http" || report.TopServices[0].Count != 2 {
		t.Fatalf("unexpected top services: %#v", report.TopServices)
	}
	if len(report.TopPorts) == 0 || report.TopPorts[0].Port != 80 || report.TopPorts[0].Count != 2 {
		t.Fatalf("unexpected top ports: %#v", report.TopPorts)
	}
	if len(report.WebAssets) != 2 {
		t.Fatalf("web assets = %d, want 2", len(report.WebAssets))
	}
	summary := report.FormatSummary()
	for _, want := range []string{"服务分布 Top10", "端口分布 Top10", "Web 资产示例", "漏洞结果: 未发现漏洞或弱口令"} {
		if !strings.Contains(summary, want) {
			t.Fatalf("summary missing %q:\n%s", want, summary)
		}
	}
}

func TestAggregateReportsHighRiskFTPPort(t *testing.T) {
	report := Aggregate([]*result.Result{
		{Time: time.Now(), Type: result.PORT, Host: "10.0.0.21", Port: 21, Status: "open"},
	})
	if len(report.HighRiskPorts) != 1 || report.HighRiskPorts[0].Port != 21 {
		t.Fatalf("high risk ports = %#v, want FTP 21", report.HighRiskPorts)
	}
	if !strings.Contains(report.FormatSummary(), "10.0.0.21:21") {
		t.Fatalf("summary does not show FTP 21:\n%s", report.FormatSummary())
	}
}

func TestCommonServicesAppearInExposureSummary(t *testing.T) {
	var results []*result.Result
	ports := []int{21, 22, 23, 3389, 445, 1433, 1521, 3306, 5432, 6379, 27017, 5672, 9092, 61616}
	for _, port := range ports {
		results = append(results, &result.Result{Type: result.PORT, Host: "192.0.2.1", Port: port})
	}
	rpt := Aggregate(results)
	if len(rpt.HighRiskPorts) != len(ports) {
		t.Fatalf("exposure count=%d, want %d", len(rpt.HighRiskPorts), len(ports))
	}
	for _, entry := range rpt.HighRiskPorts {
		if entry.Service == "" || entry.Remark == "" {
			t.Errorf("missing service hint: %+v", entry)
		}
	}
	rpt.Incomplete = true
	if summary := rpt.FormatSummary(); strings.Contains(summary, "漏洞结果: 未发现漏洞或弱口令") || !strings.Contains(summary, "扫描未完成") {
		t.Fatalf("partial scan reported as a clean completed scan:\n%s", summary)
	}
}
