package aggregator

import (
	"strings"
	"testing"

	"ascan/internal/result"
	"time"
)

// TestBuildSubnetSummary 多网段聚合统计：密度排序、计数守恒、热点端口。
func TestBuildSubnetSummary(t *testing.T) {
	now := time.Now()
	results := []*result.Result{
		// 10.1.1.x：3 台主机，4 个端口，1 个漏洞
		{Time: now, Type: result.HOST, Host: "10.1.1.1", Status: "alive"},
		{Time: now, Type: result.HOST, Host: "10.1.1.2", Status: "alive"},
		{Time: now, Type: result.HOST, Host: "10.1.1.3", Status: "alive"},
		{Time: now, Type: result.PORT, Host: "10.1.1.1", Port: 80, Status: "open"},
		{Time: now, Type: result.PORT, Host: "10.1.1.1", Port: 445, Status: "open"},
		{Time: now, Type: result.PORT, Host: "10.1.1.2", Port: 80, Status: "open"},
		{Time: now, Type: result.PORT, Host: "10.1.1.3", Port: 80, Status: "open"},
		{Time: now, Type: result.VULN, Host: "10.1.1.1", Port: 445, Status: "unauth", Details: map[string]any{"plugin": "ms17010", "type": "rce"}},

		// 10.2.1.x：1 台主机，1 个端口
		{Time: now, Type: result.HOST, Host: "10.2.1.1", Status: "alive"},
		{Time: now, Type: result.PORT, Host: "10.2.1.1", Port: 443, Status: "open"},
	}

	report := Aggregate(results)
	if len(report.Subnets) == 0 {
		t.Fatal("multi-subnet scan should produce subnet summary")
	}
	if len(report.Subnets) != 2 {
		t.Fatalf("subnets = %d, want 2", len(report.Subnets))
	}

	// 密度排序：10.1.1 (3 hosts) 在前
	first := report.Subnets[0]
	if first.Prefix != "10.1.1" || first.HostCount != 3 {
		t.Fatalf("top subnet = %s:%d, want 10.1.1:3", first.Prefix, first.HostCount)
	}
	if first.OpenPorts != 4 || first.VulnCount != 1 {
		t.Fatalf("top subnet ports=%d vulns=%d, want 4/1", first.OpenPorts, first.VulnCount)
	}
	if first.DensityRank != 1 {
		t.Fatalf("top subnet rank = %d, want 1", first.DensityRank)
	}

	// 计数守恒：网段主机数总和 == 报告主机总数
	totalSubnetHosts := 0
	for _, s := range report.Subnets {
		totalSubnetHosts += s.HostCount
	}
	if totalSubnetHosts != report.TotalHosts {
		t.Fatalf("subnet hosts total %d != report hosts %d", totalSubnetHosts, report.TotalHosts)
	}

	// 热点端口：10.1.1 网段 80 出现 3 次
	if first.TopPort != 80 {
		t.Fatalf("top port = %d, want 80", first.TopPort)
	}
}

// TestBuildSubnetSummarySingleSubnet 单网段扫描不产生网段汇总（避免噪音）。
func TestBuildSubnetSummarySingleSubnet(t *testing.T) {
	now := time.Now()
	results := []*result.Result{
		{Time: now, Type: result.HOST, Host: "10.1.1.1", Status: "alive"},
		{Time: now, Type: result.HOST, Host: "10.1.1.2", Status: "alive"},
		{Time: now, Type: result.PORT, Host: "10.1.1.1", Port: 80, Status: "open"},
	}
	report := Aggregate(results)
	if len(report.Subnets) != 0 {
		t.Fatalf("single subnet should skip summary, got %v", report.Subnets)
	}
}

// TestSubnetPrefixOf 前缀提取的健壮性。
func TestSubnetPrefixOf(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"10.1.2.3", "10.1.2"},
		{"example.internal", ""},
		{"10.1.2", ""},
		{"10.1.2.3.4", ""},
		{"256.1.1.1", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := subnetPrefixOf(c.host); got != c.want {
			t.Errorf("subnetPrefixOf(%q) = %q, want %q", c.host, got, c.want)
		}
	}
}

// TestFormatSubnetSummary 终端摘要格式。
func TestFormatSubnetSummary(t *testing.T) {
	report := &Report{
		Subnets: []SubnetSummary{
			{Prefix: "10.1.1", HostCount: 100, OpenPorts: 250, ServiceCnt: 40, VulnCount: 2, TopPort: 80, DensityRank: 1},
			{Prefix: "10.1.2", HostCount: 50, OpenPorts: 80, ServiceCnt: 10, VulnCount: 0, TopPort: 443, DensityRank: 2},
		},
	}
	out := report.FormatSubnetSummary(1)
	if !strings.Contains(out, "网段汇总 Top1") {
		t.Fatalf("summary header missing: %q", out)
	}
	if !strings.Contains(out, "10.1.1") {
		t.Fatalf("top subnet missing: %q", out)
	}
	if strings.Contains(out, "10.1.2") {
		t.Fatalf("limit=1 should not show second subnet: %q", out)
	}
	// 截断提示
	if !strings.Contains(out, "还有 1 个网段") {
		t.Fatalf("truncation hint missing: %q", out)
	}
}
