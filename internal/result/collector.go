package result

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"ascan/internal/output"
)

// Collector 收集扫描结果并写入输出文件
// 使用 fscan 的分类缓冲输出系统，支持 TXT/JSON/CSV 格式
type Collector struct {
	mu      sync.Mutex
	results []*Result
	manager *output.Manager
	closed  bool

	// Phase 11: 结果去重
	seenHosts    map[string]bool // 已见主机
	seenPorts    map[string]bool // 已见端口
	seenServices map[string]int  // host:port -> results 索引，用于合并服务详情
	seenVulns    map[string]bool // host:port:plugin:vuln:evidence
}

// NewCollector 创建新的结果收集器
func NewCollector(path, format string) (*Collector, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, fmt.Errorf("create output dir: %w", err)
	}

	// 映射格式
	var outFormat output.Format
	switch format {
	case "txt":
		outFormat = output.FormatTXT
	case "json":
		outFormat = output.FormatJSON
	case "csv":
		outFormat = output.FormatCSV
	default:
		return nil, fmt.Errorf("unsupported format: %s", format)
	}

	config := output.DefaultManagerConfig(path, outFormat)
	mgr, err := output.NewManager(config)
	if err != nil {
		return nil, fmt.Errorf("create output manager: %w", err)
	}

	return &Collector{
		manager:      mgr,
		seenHosts:    make(map[string]bool),
		seenPorts:    make(map[string]bool),
		seenServices: make(map[string]int),
		seenVulns:    make(map[string]bool),
	}, nil
}

// Add 添加扫描结果
func (c *Collector) Add(r *Result) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return fmt.Errorf("collector is closed")
	}
	if r == nil {
		return nil
	}

	if duplicate, merged := c.addOrMergeLocked(r); duplicate {
		if merged && c.manager != nil {
			return c.manager.SaveResult(c.convertResult(r))
		}
		return nil
	}

	// 转换为 output.ScanResult 并写入
	scanResult := c.convertResult(r)
	return c.manager.SaveResult(scanResult)
}

// addOrMergeLocked 检查重复并合并服务详情。返回值: 是否重复、是否发生合并。
func (c *Collector) addOrMergeLocked(r *Result) (bool, bool) {
	switch r.Type {
	case HOST:
		if c.seenHosts[r.Host] {
			return true, false
		}
		c.seenHosts[r.Host] = true
	case PORT:
		key := resultIdentityKey(r)
		if c.seenPorts[key] {
			return true, false
		}
		c.seenPorts[key] = true
	case SERVICE:
		key := resultIdentityKey(r)
		if idx, ok := c.seenServices[key]; ok {
			current := c.results[idx]
			mergeResultDetails(current, r)
			if resultCompleteness(r) > resultCompleteness(current) {
				c.results[idx] = r
			}
			return true, true
		}
		c.seenServices[key] = len(c.results)
	case VULN:
		key := vulnDedupeKey(r)
		if c.seenVulns[key] {
			return true, false
		}
		c.seenVulns[key] = true
	}
	c.results = append(c.results, r)
	return false, false
}

// convertResult 将内部 Result 转换为 output.ScanResult
func (c *Collector) convertResult(r *Result) *output.ScanResult {
	// 映射类型
	var resultType output.ResultType
	switch r.Type {
	case HOST:
		resultType = output.TypeHost
	case PORT:
		resultType = output.TypePort
	case SERVICE:
		resultType = output.TypeService
	case VULN:
		resultType = output.TypeVuln
	default:
		resultType = output.TypeService
	}

	// 构建 target（带端口）
	target := r.Host
	if r.Port > 0 {
		target = fmt.Sprintf("%s:%d", r.Host, r.Port)
	}

	// 4.12 输出可靠性修复：CSV/TXT 写入器从 Details["port"] 读取端口列，
	// 转换层必须注入，否则端口列恒为空。克隆 Details 避免污染调用方数据。
	details := r.Details
	if r.Port > 0 || r.Protocol != "" {
		cloned := make(map[string]any, len(r.Details)+2)
		for k, v := range r.Details {
			cloned[k] = v
		}
		if r.Port > 0 {
			cloned["port"] = r.Port
		}
		if r.Protocol != "" {
			cloned["protocol"] = r.Protocol
		}
		details = cloned
	}

	return &output.ScanResult{
		Time:    r.Time,
		Type:    resultType,
		Target:  target,
		Status:  r.Status,
		Details: details,
	}
}

func mergeResultDetails(oldResult, newResult *Result) {
	if oldResult == nil || newResult == nil {
		return
	}
	if oldResult.Details == nil {
		oldResult.Details = make(map[string]any)
	}
	if newResult.Details == nil {
		newResult.Details = make(map[string]any)
	}
	for key, value := range oldResult.Details {
		if isEmptyValue(newResult.Details[key]) && !isEmptyValue(value) {
			newResult.Details[key] = value
		}
	}
	for key, value := range newResult.Details {
		if isEmptyValue(oldResult.Details[key]) && !isEmptyValue(value) {
			oldResult.Details[key] = value
		}
	}
	if isEmptyStatus(oldResult.Status) && !isEmptyStatus(newResult.Status) {
		oldResult.Status = newResult.Status
	}
}

func resultCompleteness(r *Result) int {
	if r == nil {
		return 0
	}
	score := 0
	if !isEmptyStatus(r.Status) {
		score++
	}
	if r.Details == nil {
		return score
	}
	if svc := detailString(r.Details, "service"); svc != "" && !strings.EqualFold(svc, "unknown") {
		score += 4
	}
	if detailString(r.Details, "version") != "" {
		score += 3
	}
	if detailString(r.Details, "title") != "" {
		score += 2
	}
	if detailString(r.Details, "server") != "" {
		score += 2
	}
	if !isEmptyValue(r.Details["status"]) || !isEmptyValue(r.Details["status_code"]) {
		score += 2
	}
	if !isEmptyValue(r.Details["fingerprints"]) {
		score += 3
	}
	if detailString(r.Details, "favicon_mmh3") != "" || detailString(r.Details, "favicon_md5") != "" {
		score += 3
	}
	if detailString(r.Details, "banner") != "" {
		score++
	}
	if detailString(r.Details, "confidence") != "" {
		score++
	}
	return score
}

func vulnDedupeKey(r *Result) string {
	if r == nil {
		return ""
	}
	plugin, vulnID, evidence := "", "", ""
	if r.Details != nil {
		plugin = firstDetailString(r.Details, "plugin", "source", "scanner")
		vulnID = firstDetailString(r.Details, "vuln_id", "id", "template_id", "template-id", "type")
		evidence = firstDetailString(r.Details, "evidence", "detail", "username", "password")
		if evidence == "" {
			if data, err := json.Marshal(r.Details); err == nil {
				evidence = string(data)
			}
		}
	}
	if plugin == "" {
		plugin = r.Status
	}
	if vulnID == "" {
		vulnID = r.Status
	}
	if evidence == "" {
		evidence = r.Status
	}
	protocol := strings.ToLower(strings.TrimSpace(r.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	return fmt.Sprintf("%s:%s:%d:%s:%s:%s", r.Host, protocol, r.Port, plugin, vulnID, sha1Hex(evidence))
}

func firstDetailString(details map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := detailString(details, key); value != "" {
			return value
		}
	}
	return ""
}

func detailString(details map[string]any, key string) string {
	if details == nil {
		return ""
	}
	switch v := details[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case fmt.Stringer:
		return strings.TrimSpace(v.String())
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func sha1Hex(value string) string {
	sum := sha1.Sum([]byte(value))
	return hex.EncodeToString(sum[:])
}

func isEmptyStatus(status string) bool {
	status = strings.TrimSpace(strings.ToLower(status))
	return status == "" || status == "unknown"
}

func isEmptyValue(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == "" || strings.EqualFold(strings.TrimSpace(v), "unknown")
	case []string:
		return len(v) == 0
	case []any:
		return len(v) == 0
	default:
		return false
	}
}

// Results 获取所有收集的结果。
// 返回值为独立快照：Result 与 Details 均被复制，调用方读取或补全时
// 不会与后续 Collector.Add 的合并写回互相污染。
func (c *Collector) Results() []*Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*Result, len(c.results))
	for i, r := range c.results {
		out[i] = cloneResult(r)
	}
	return out
}

func cloneResult(r *Result) *Result {
	if r == nil {
		return nil
	}
	cp := *r
	if r.Details != nil {
		cp.Details = make(map[string]any, len(r.Details))
		for k, v := range r.Details {
			cp.Details[k] = v
		}
	}
	return &cp
}

// resultIdentityKey 生成端口/服务结果的稳定身份键。
// 必须包含协议：同一 host:port 的 TCP 与 UDP 发现是两条独立结果，
// 仅用 host:port 会静默丢弃后到的一条。
func resultIdentityKey(r *Result) string {
	protocol := strings.ToLower(strings.TrimSpace(r.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	return fmt.Sprintf("%s:%s:%d", r.Host, protocol, r.Port)
}

// Close 关闭收集器，刷新并写入最终输出
func (c *Collector) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return nil
	}
	c.closed = true

	if c.manager != nil {
		return c.manager.Close()
	}
	return nil
}
