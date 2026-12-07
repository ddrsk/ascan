package result

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCSVOutputValid 回归: CSV 输出必须是合法 CSV，表头列数与数据行一致。
func TestCSVOutputValid(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-csv-*.csv")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "csv")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	c.Add(&Result{Time: time.Now(), Type: HOST, Host: "10.1.1.1", Status: "alive"})
	c.Add(&Result{Time: time.Now(), Type: PORT, Host: "10.1.1.1", Port: 80, Status: "open"})
	c.Add(&Result{Time: time.Now(), Type: VULN, Host: "10.1.1.1", Port: 6379, Status: "redis-unauth"})
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, _ := os.ReadFile(tmp.Name())
	if len(data) == 0 {
		t.Fatal("CSV 输出为空")
	}
	// 输出是分节 CSV（# Hosts/# Ports/# Vulns 各节列数不同），按变长记录解析，
	// 可靠性标准：每节内部表头列数与数据行列数一致。
	r := csv.NewReader(strings.NewReader(string(data)))
	r.FieldsPerRecord = -1
	records, err := r.ReadAll()
	if err != nil {
		t.Fatalf("输出不是合法 CSV: %v\n内容: %s", err, data)
	}
	var section, headerCols int
	portRowFound := false
	for i, rec := range records {
		if len(rec) == 1 && strings.HasPrefix(rec[0], "# ") {
			section = i
			headerCols = 0
			continue
		}
		if headerCols == 0 {
			headerCols = len(rec)
			continue
		}
		if len(rec) != headerCols {
			t.Fatalf("节 %q 第 %d 行列数 %d 与表头 %d 不一致", records[section][0], i, len(rec), headerCols)
		}
		if records[section][0] == "# Ports" && len(rec) == 3 && rec[0] == "10.1.1.1:80" {
			portRowFound = true
			if rec[1] != "80" {
				t.Fatalf("端口列应为 80，实际 %q", rec[1])
			}
		}
	}
	if !portRowFound {
		t.Fatal("CSV 缺少端口记录行 10.1.1.1:80")
	}
}

// TestTXTOutputContainsRecords 回归: TXT 输出必须包含可读的记录行（非空、含目标与状态）。
func TestTXTOutputContainsRecords(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-txt-*.txt")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	c.Add(&Result{Time: time.Now(), Type: PORT, Host: "10.2.2.2", Port: 445, Status: "open"})
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, _ := os.ReadFile(tmp.Name())
	content := string(data)
	if !strings.Contains(content, "10.2.2.2") {
		t.Fatalf("TXT 输出缺少目标主机\n内容: %s", content)
	}
}

// TestConcurrentAddOutputIntegrity 回归: 并发 Add 下输出文件必须保持行完整性——
// JSON 格式关闭后必须可解析，不允许交错写入造成的半行损坏。
func TestConcurrentAddOutputIntegrity(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-conc-*.json")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "json")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	const workers = 8
	const perWorker = 25
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				host := fmt.Sprintf("10.%d.%d.%d", w, i/250+1, i%250+1)
				if err := c.Add(&Result{Time: time.Now(), Type: PORT, Host: host, Port: 80 + i, Status: "open"}); err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("并发 Add 出错: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	data, _ := os.ReadFile(tmp.Name())
	var wrapper struct {
		Ports []json.RawMessage `json:"ports"`
	}
	if err := json.Unmarshal(data, &wrapper); err != nil {
		t.Fatalf("并发写入后 JSON 损坏: %v\n内容头: %.200s", err, data)
	}
	if len(wrapper.Ports) != workers*perWorker {
		t.Fatalf("记录数不符: got %d, want %d（去重语义不得吞掉唯一主机）", len(wrapper.Ports), workers*perWorker)
	}
}

// TestClosedCollectorRejects 回归: Close 后 Add 必须显式报错而非静默丢数据。
func TestClosedCollectorRejects(t *testing.T) {
	tmp, _ := os.CreateTemp("", "ascan-closed-*.txt")
	tmp.Close()
	defer os.Remove(tmp.Name())

	c, err := NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := c.Add(&Result{Time: time.Now(), Type: HOST, Host: "10.3.3.3", Status: "alive"}); err == nil {
		t.Fatal("Close 后 Add 应返回错误，实际返回 nil")
	}
}
