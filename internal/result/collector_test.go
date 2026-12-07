package result

import (
	"encoding/json"
	"os"
	"testing"
	"time"
)

// TestJSONOutputValid 回归: JSON 输出必须是合法的 JSON 对象
func TestJSONOutputValid(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-json-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	c.Add(&Result{Time: time.Now(), Type: PORT, Host: "1.2.3.4", Port: 80, Status: "open"})
	c.Add(&Result{Time: time.Now(), Type: VULN, Host: "1.2.3.4", Port: 80, Status: "redis-unauth"})
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, _ := os.ReadFile(tmp.Name())
	var output struct {
		ScanTime string `json:"scan_time"`
		Summary  struct {
			TotalHosts    int `json:"total_hosts"`
			TotalPorts    int `json:"total_ports"`
			TotalServices int `json:"total_services"`
			TotalVulns    int `json:"total_vulns"`
		} `json:"summary"`
		Ports []struct {
			Target string `json:"target"`
			Status string `json:"status"`
		} `json:"ports"`
		Vulns []struct {
			Target string `json:"target"`
			Status string `json:"status"`
		} `json:"vulns"`
	}
	if err := json.Unmarshal(data, &output); err != nil {
		t.Fatalf("输出不是合法 JSON: %v\n内容: %s", err, data)
	}
	if len(output.Ports) != 1 {
		t.Fatalf("期望 1 条端口记录, 实际 %d", len(output.Ports))
	}
	if len(output.Vulns) != 1 {
		t.Fatalf("期望 1 条漏洞记录, 实际 %d", len(output.Vulns))
	}
	if output.Ports[0].Target != "1.2.3.4:80" {
		t.Errorf("端口目标错误: %s", output.Ports[0].Target)
	}
	if output.Vulns[0].Status != "redis-unauth" {
		t.Errorf("漏洞状态错误: %s", output.Vulns[0].Status)
	}
}

// TestJSONEmptyIsArray 回归: 无结果时输出合法 JSON
func TestJSONEmptyIsArray(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-empty-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	data, _ := os.ReadFile(tmp.Name())
	var output map[string]interface{}
	if err := json.Unmarshal(data, &output); err != nil {
		t.Fatalf("空结果不是合法 JSON: %v (内容: %q)", err, data)
	}
	// 应该有 scan_time 和 summary 字段
	if _, ok := output["scan_time"]; !ok {
		t.Errorf("缺少 scan_time 字段")
	}
	if _, ok := output["summary"]; !ok {
		t.Errorf("缺少 summary 字段")
	}
}

// TestDoubleCloseSafe 回归: Ctrl+C 路径会调用 Close 两次（信号处理器 + defer）
func TestDoubleCloseSafe(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-dc-*.txt")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	c.Add(&Result{Time: time.Now(), Type: HOST, Host: "10.0.0.1", Status: "alive"})
	if err := c.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("second close 应安全返回 nil, got: %v", err)
	}
}

func TestCollectorMergesServiceDetailsByHostPort(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-service-merge-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer c.Close()

	c.Add(&Result{
		Time:   time.Now(),
		Type:   SERVICE,
		Host:   "1.2.3.4",
		Port:   80,
		Status: "identified",
		Details: map[string]any{
			"service": "http",
		},
	})
	c.Add(&Result{
		Time:   time.Now(),
		Type:   SERVICE,
		Host:   "1.2.3.4",
		Port:   80,
		Status: "identified",
		Details: map[string]any{
			"service":        "http",
			"title":          "Admin",
			"server":         "nginx",
			"favicon_mmh3":   "123",
			"content_length": 42,
		},
	})

	results := c.Results()
	if len(results) != 1 {
		t.Fatalf("service results = %d, want 1", len(results))
	}
	if results[0].Details["title"] != "Admin" {
		t.Fatalf("merged title = %#v, want Admin", results[0].Details["title"])
	}
	if results[0].Details["server"] != "nginx" {
		t.Fatalf("merged server = %#v, want nginx", results[0].Details["server"])
	}
}

// 回归：同一 host:port 的 TCP/UDP 结果是两条独立发现，不能被 host:port 去重吞掉。
func TestCollectorKeepsTCPAndUDPSamePort(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-proto-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer c.Close()

	c.Add(&Result{Time: time.Now(), Type: PORT, Host: "1.2.3.4", Port: 53, Status: "open"})
	c.Add(&Result{Time: time.Now(), Type: PORT, Host: "1.2.3.4", Port: 53, Protocol: "udp", Status: "open(udp)"})

	results := c.Results()
	if len(results) != 2 {
		t.Fatalf("tcp/udp same port results = %d, want 2", len(results))
	}
}

// 回归：Results 返回快照，调用方补全结果不能影响 Collector 内部数据。
func TestCollectorResultsAreSnapshots(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-snapshot-*.txt")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer c.Close()

	c.Add(&Result{Time: time.Now(), Type: SERVICE, Host: "1.2.3.4", Port: 80, Status: "identified",
		Details: map[string]any{"service": "http"}})

	snapshot := c.Results()
	snapshot[0].Details["title"] = "mutated"

	fresh := c.Results()
	if _, ok := fresh[0].Details["title"]; ok {
		t.Fatal("mutating a Results snapshot changed the collector's internal result")
	}
}

func TestCollectorKeepsDifferentVulnEvidence(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-vuln-dedupe-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	defer c.Close()

	base := Result{
		Time:   time.Now(),
		Type:   VULN,
		Host:   "1.2.3.4",
		Port:   22,
		Status: "weak-password",
		Details: map[string]any{
			"plugin": "ssh",
			"type":   "weak-password",
			"detail": "用户名: root 密码: root",
		},
	}
	c.Add(&base)
	c.Add(&base)
	c.Add(&Result{
		Time:   time.Now(),
		Type:   VULN,
		Host:   "1.2.3.4",
		Port:   22,
		Status: "weak-password",
		Details: map[string]any{
			"plugin": "ssh",
			"type":   "weak-password",
			"detail": "用户名: admin 密码: admin",
		},
	})

	results := c.Results()
	if len(results) != 2 {
		t.Fatalf("vuln results = %d, want 2 different evidence entries", len(results))
	}
}
