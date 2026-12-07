package report

import (
	"path/filepath"
	"testing"
	"time"

	"ascan/internal/result"
)

// 本测试锁定 ROADMAP 4.5 下沉后的 BuildData 行为（原 cmd/ascan buildReportData）。

func TestBuildDataAggregation(t *testing.T) {
	now := time.Now()
	results := []*result.Result{
		{Host: "10.0.0.10", Port: 445, Type: result.PORT, Time: now, Details: map[string]any{}},
		{Host: "10.0.0.10", Port: 445, Type: result.SERVICE, Time: now, Details: map[string]any{
			"service": "smb", "version": "4.1",
		}},
		{Host: "10.0.0.10", Port: 6379, Type: result.SERVICE, Time: now, Details: map[string]any{
			"service": "redis",
		}},
		{Host: "10.0.0.10", Port: 6379, Type: result.VULN, Time: now, Details: map[string]any{
			"service": "redis", "severity": "high", "detail": "unauth access",
		}},
		// 高风险端口去重：PORT + SERVICE 同一 host:port 只记一次
		{Host: "10.0.0.11", Port: 6379, Type: result.PORT, Time: now, Details: map[string]any{}},
		{Host: "10.0.0.11", Port: 6379, Type: result.SERVICE, Time: now, Details: map[string]any{
			"service": "redis",
		}},
		{Host: "192.168.1.5", Port: 3306, Type: result.SERVICE, Time: now, Details: map[string]any{
			"service": "mysql",
		}},
	}

	data := BuildData(results, now, now.Add(time.Minute))
	if data == nil {
		t.Fatal("BuildData returned nil")
	}

	// 主机聚合：3 台
	if len(data.Hosts) != 3 {
		t.Fatalf("hosts = %d, want 3", len(data.Hosts))
	}

	// 主机按漏洞数排序，10.0.0.10 有 1 个漏洞应排第一
	if data.Hosts[0].IP != "10.0.0.10" {
		t.Fatalf("first host = %s, want 10.0.0.10", data.Hosts[0].IP)
	}
	if data.Hosts[0].VulnCount != 1 {
		t.Fatalf("vuln count = %d, want 1", data.Hosts[0].VulnCount)
	}
	if data.Hosts[0].RiskLevel != "高危" {
		t.Fatalf("risk level = %s, want 高危", data.Hosts[0].RiskLevel)
	}
	// 10.0.0.10: 445+6379 两个端口，两个服务
	if data.Hosts[0].PortCount != 2 {
		t.Fatalf("port count = %d, want 2", data.Hosts[0].PortCount)
	}
	if data.Hosts[0].ServiceCount != 2 {
		t.Fatalf("service count = %d, want 2", data.Hosts[0].ServiceCount)
	}

	// 无漏洞但有高风险端口 → 中危
	for _, h := range data.Hosts {
		if h.IP == "10.0.0.11" && h.RiskLevel != "中危" {
			t.Fatalf("10.0.0.11 risk = %s, want 中危", h.RiskLevel)
		}
	}

	// 服务明细
	if len(data.Services) != 4 {
		t.Fatalf("services = %d, want 4", len(data.Services))
	}

	// 高风险端口：445@10、6379@10、6379@11、3306@192 各一次；
	// 6379@11 的 PORT+SERVICE 重复只记一次
	if len(data.HighRiskPorts) != 4 {
		t.Fatalf("high risk ports = %d, want 4", len(data.HighRiskPorts))
	}

	// /24 网段汇总：10.0.0（2 台）与 192.168.1（1 台）两个网段，按主机数降序
	if len(data.Subnets) != 2 {
		t.Fatalf("subnets = %d, want 2", len(data.Subnets))
	}
	if data.Subnets[0].Prefix != "10.0.0" || data.Subnets[0].Rank != 1 {
		t.Fatalf("subnet[0] = %+v, want 10.0.0 rank 1", data.Subnets[0])
	}
	if data.Subnets[0].Hosts != 2 {
		t.Fatalf("subnet hosts = %d, want 2", data.Subnets[0].Hosts)
	}
	if data.Subnets[0].TopPort != 6379 {
		t.Fatalf("subnet top port = %d, want 6379", data.Subnets[0].TopPort)
	}
	if data.Subnets[1].Prefix != "192.168.1" || data.Subnets[1].Hosts != 1 {
		t.Fatalf("subnet[1] = %+v, want 192.168.1 with 1 host", data.Subnets[1])
	}

	// 漏洞明细
	if len(data.Vulns) != 1 {
		t.Fatalf("vulns = %d, want 1", len(data.Vulns))
	}
	if data.Vulns[0].Severity != "high" || data.Vulns[0].Detail != "unauth access" {
		t.Fatalf("vuln detail mismatch: %+v", data.Vulns[0])
	}
}

func TestBuildDataSingleSubnetNoSummary(t *testing.T) {
	now := time.Now()
	data := BuildData([]*result.Result{
		{Host: "10.0.0.1", Port: 80, Type: result.PORT, Time: now},
		{Host: "10.0.0.2", Port: 443, Type: result.PORT, Time: now},
	}, now, now)
	// 单一 /24 不输出网段汇总（原逻辑 len(aggs) <= 1 返回 nil）
	if len(data.Subnets) != 0 {
		t.Fatalf("subnets = %d, want 0", len(data.Subnets))
	}
}

func TestBuildDataTimeFallbacks(t *testing.T) {
	now := time.Now()
	data := BuildData([]*result.Result{
		{Host: "10.0.0.1", Port: 80, Type: result.PORT, Time: now},
	}, time.Time{}, time.Time{})
	if data.StartTime.IsZero() || data.EndTime.IsZero() {
		t.Fatalf("time fallback failed: start=%v end=%v", data.StartTime, data.EndTime)
	}
}

func TestSubnetPrefix(t *testing.T) {
	// 注意：原实现只校验每段 1-3 位纯数字，不校验数值范围，保持原行为。
	cases := map[string]string{
		"10.0.1.5":    "10.0.1",
		"192.168.8.1": "192.168.8",
		"300.1.1.1":   "300.1.1",
		"not.an.ip":   "",
		"10.0.1":      "",
		// 原逻辑只校验每段 1-3 位纯数字，不校验数值范围：999 合法
		"10.0.1.999": "10.0.1",
		"a.b.c.d":    "",
		"10.0.1.x":   "",
		"10.0.1.":    "",
	}

	for input, want := range cases {
		if got := subnetPrefix(input); got != want {
			t.Errorf("subnetPrefix(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestTopPortOf(t *testing.T) {
	dist := map[int]int{80: 3, 443: 3, 22: 5}
	if got := topPortOf(dist); got != 22 {
		t.Fatalf("topPortOf = %d, want 22", got)
	}
	// 并列取较小端口
	dist2 := map[int]int{443: 2, 80: 2}
	if got := topPortOf(dist2); got != 80 {
		t.Fatalf("topPortOf tie = %d, want 80", got)
	}
	if got := topPortOf(nil); got != 0 {
		t.Fatalf("topPortOf(nil) = %d, want 0", got)
	}
}

func TestOutputPath(t *testing.T) {
	cases := []struct {
		in   string
		ext  string
		want string
	}{
		{"result.txt", ".xlsx", "result.xlsx"},
		{"out/report", ".txt", filepath.Join("out", "report.txt")},
		{"", ".txt", ""},
	}
	for _, c := range cases {
		if got := OutputPath(c.in, c.ext); got != c.want {
			t.Errorf("OutputPath(%q, %q) = %q, want %q", c.in, c.ext, got, c.want)
		}
	}
}

func TestDetailStringHelpers(t *testing.T) {
	details := map[string]any{
		"service":    " nginx ",
		"status":     200,
		"tags":       []string{"a", "b"},
		"joined":     "x,y,z",
		"stringer":   time.Second, // fmt.Stringer
		"categories": map[string][]string{"cms": {"wordpress"}, "server": {"nginx", "apache"}},
	}

	if got := detailString(details, "service"); got != "nginx" {
		t.Errorf("detailString trim = %q", got)
	}
	if got := detailString(details, "missing"); got != "" {
		t.Errorf("detailString missing = %q", got)
	}
	if got := detailString(nil, "service"); got != "" {
		t.Errorf("detailString nil map = %q", got)
	}
	if got := firstDetailString(details, "missing", "service"); got != "nginx" {
		t.Errorf("firstDetailString fallback = %q", got)
	}
	if got := detailString(details, "status"); got != "200" {
		t.Errorf("detailString int = %q", got)
	}
	if got := detailString(details, "stringer"); got != "1s" {
		t.Errorf("detailString stringer = %q", got)
	}
	if got := detailStringSlice(details, "tags"); len(got) != 2 {
		t.Errorf("detailStringSlice []string = %v", got)
	}
	if got := detailStringSlice(details, "joined"); len(got) != 3 || got[0] != "x" {
		t.Errorf("detailStringSlice csv = %v", got)
	}
	got := detailCategoryString(details, "categories")
	if got == "" || !contains(got, "cms:wordpress") || !contains(got, "server:apache,nginx") {
		t.Errorf("detailCategoryString = %q", got)
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func TestHighRiskPortDict(t *testing.T) {
	for _, port := range []int{21, 22, 23, 3389, 445, 1433, 1521, 3306, 5432, 6379, 27017, 27018, 9042, 7687, 5984, 5672, 9092, 61616, 389, 873, 2049} {
		if !isHighRiskPort(port) {
			t.Errorf("common service port %d missing from exposure dictionary", port)
		}
	}
	if !isHighRiskPort(6379) || isHighRiskPort(12345) {
		t.Fatal("isHighRiskPort dict mismatch")
	}
	if highRiskPortLevel(6379) != "高危" || highRiskPortLevel(22) != "中危" {
		t.Fatal("highRiskPortLevel mismatch")
	}
	if highRiskPortRemark(445) == "常见高风险服务端口" {
		t.Fatal("highRiskPortRemark(445) should have specific remark")
	}
}
