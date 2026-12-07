package aggregator

import (
	"ascan/internal/result"
	"ascan/internal/riskports"
	"fmt"
	"sort"
	"strings"
	"time"
)

// HostSummary 单个主机的汇总信息
type HostSummary struct {
	Host           string
	Ports          []int
	Services       map[int]string // port → service
	ServiceDetails []ServiceEntry
	Vulns          []VulnEntry
	RiskScore      float64
	RiskLevel      string // "critical", "high", "medium", "low", "info"
}

// ServiceEntry 单条服务记录
type ServiceEntry struct {
	Host                  string
	Port                  int
	Service               string
	Version               string
	Title                 string
	Server                string
	Status                string
	URL                   string
	Fingerprints          []string
	FingerprintHits       []string
	FingerprintCategories string
	FaviconMMH3           string
	FaviconMD5            string
}

// VulnEntry 单条漏洞记录
type VulnEntry struct {
	Port     int
	Service  string
	Plugin   string
	Type     string // "weak-password", "unauth", "rce", "info-leak"
	Detail   string
	Severity float64
}

// ServiceStat 服务分布统计
type ServiceStat struct {
	Name  string
	Count int
}

// PortStat 端口分布统计
type PortStat struct {
	Port    int
	Count   int
	Service string
}

type HighRiskPortSummary struct {
	Host    string
	Port    int
	Service string
	Level   string
	Remark  string
}

// SubnetSummary P14-L8: /24 网段维度汇总统计。
type SubnetSummary struct {
	Prefix      string // /24 前缀，如 "10.1.1"
	HostCount   int    // 该网段发现的主机数（存活）
	OpenPorts   int    // 该网段开放端口总数
	ServiceCnt  int    // 该网段服务识别总数
	VulnCount   int    // 该网段漏洞总数
	TopPort     int    // 最高频端口
	DensityRank int    // 密度排名（按主机数降序填充）
}

// Report 聚合报告
type Report struct {
	Incomplete    bool // Interrupted scans must not claim all vulnerability checks finished.
	ScanTime      time.Time
	EndTime       time.Time
	Duration      time.Duration
	TotalHosts    int
	TotalPorts    int
	TotalServices int
	TotalVulns    int
	Hosts         []*HostSummary
	TopServices   []ServiceStat
	TopPorts      []PortStat
	HighRiskPorts []HighRiskPortSummary
	WebAssets     []ServiceEntry
	RiskDistrib   map[string]int  // risk level → count
	Subnets       []SubnetSummary // P14-L8: /24 网段汇总（按主机密度降序）
}

// Aggregate 从扫描结果聚合生成报告
func Aggregate(results []*result.Result) *Report {
	report := &Report{
		ScanTime:    time.Now(),
		RiskDistrib: make(map[string]int),
	}

	hostMap := make(map[string]*HostSummary)
	portSet := make(map[string]bool)
	serviceDist := make(map[string]int)
	portDist := make(map[int]int)
	portService := make(map[int]map[string]int)
	var firstTime, lastTime time.Time

	for _, r := range results {
		if r == nil {
			continue
		}
		if !r.Time.IsZero() {
			if firstTime.IsZero() || r.Time.Before(firstTime) {
				firstTime = r.Time
			}
			if lastTime.IsZero() || r.Time.After(lastTime) {
				lastTime = r.Time
			}
		}
		host := r.Host
		if host == "" {
			continue
		}

		summary, ok := hostMap[host]
		if !ok {
			summary = &HostSummary{
				Host:     host,
				Services: make(map[int]string),
			}
			hostMap[host] = summary
		}

		switch r.Type {
		case result.PORT:
			if r.Port > 0 {
				key := fmt.Sprintf("%s:%d", host, r.Port)
				if !portSet[key] {
					portSet[key] = true
					summary.Ports = append(summary.Ports, r.Port)
					portDist[r.Port]++
				}
			}

		case result.SERVICE:
			if r.Port > 0 {
				entry := serviceEntryFromResult(r)
				if entry.Service != "" {
					summary.Services[r.Port] = entry.Service
					serviceDist[entry.Service]++
					if portService[r.Port] == nil {
						portService[r.Port] = make(map[string]int)
					}
					portService[r.Port][entry.Service]++
				}
				key := fmt.Sprintf("%s:%d", host, r.Port)
				if !portSet[key] {
					portSet[key] = true
					summary.Ports = append(summary.Ports, r.Port)
					portDist[r.Port]++
				}
				summary.ServiceDetails = append(summary.ServiceDetails, entry)
				if isWebService(entry) {
					report.WebAssets = append(report.WebAssets, entry)
				}
			}

		case result.VULN:
			entry := VulnEntry{
				Port:   r.Port,
				Detail: firstStringDetail(r.Details, "detail", "evidence"),
			}
			if entry.Detail == "" {
				entry.Detail = r.Status
			}
			if r.Details != nil {
				if svc, ok := r.Details["service"].(string); ok {
					entry.Service = svc
				}
				entry.Plugin = firstStringDetail(r.Details, "plugin", "scanner", "source")
				if entry.Service == "" {
					entry.Service = entry.Plugin
				}
				if t, ok := r.Details["type"].(string); ok {
					entry.Type = t
				}
			}
			if entry.Type == "" {
				entry.Type = r.Status
			}
			entry.Severity = calcSeverity(entry)
			summary.Vulns = append(summary.Vulns, entry)
		}
	}

	for _, summary := range hostMap {
		sort.Ints(summary.Ports)
		summary.RiskScore = calcHostRisk(summary)
		summary.RiskLevel = riskLevel(summary.RiskScore)
		report.Hosts = append(report.Hosts, summary)
		report.TotalVulns += len(summary.Vulns)
		report.RiskDistrib[summary.RiskLevel]++
	}

	sort.Slice(report.Hosts, func(i, j int) bool {
		return report.Hosts[i].RiskScore > report.Hosts[j].RiskScore
	})

	report.TotalHosts = len(hostMap)
	report.TotalPorts = len(portSet)
	report.TotalServices = len(report.ServiceRows())
	report.TopServices = topServices(serviceDist, 10)
	report.TopPorts = topPorts(portDist, portService, 10)
	report.HighRiskPorts = highRiskPorts(report.Hosts)
	report.Subnets = buildSubnetSummary(report.Hosts) // P14-L8: 网段维度汇总
	sort.Slice(report.WebAssets, func(i, j int) bool {
		return report.WebAssets[i].Host < report.WebAssets[j].Host ||
			(report.WebAssets[i].Host == report.WebAssets[j].Host && report.WebAssets[i].Port < report.WebAssets[j].Port)
	})
	if len(report.WebAssets) > 30 {
		report.WebAssets = report.WebAssets[:30]
	}
	if !firstTime.IsZero() {
		report.ScanTime = firstTime
	}
	if !lastTime.IsZero() {
		report.EndTime = lastTime
		report.Duration = lastTime.Sub(report.ScanTime)
	}

	return report
}

func serviceEntryFromResult(r *result.Result) ServiceEntry {
	entry := ServiceEntry{Host: r.Host, Port: r.Port}
	if r.Details == nil {
		return entry
	}
	entry.Service = stringDetail(r.Details, "service")
	entry.Version = stringDetail(r.Details, "version")
	entry.Title = stringDetail(r.Details, "title")
	entry.Server = stringDetail(r.Details, "server")
	entry.Status = firstStringDetail(r.Details, "status", "status_code")
	entry.URL = stringDetail(r.Details, "url")
	entry.Fingerprints = stringSliceDetail(r.Details, "fingerprints")
	entry.FingerprintHits = stringSliceDetail(r.Details, "fingerprint_hits")
	entry.FingerprintCategories = categoryDetail(r.Details, "fingerprint_categories")
	entry.FaviconMMH3 = stringDetail(r.Details, "favicon_mmh3")
	entry.FaviconMD5 = stringDetail(r.Details, "favicon_md5")
	return entry
}

// ServiceRows 返回所有服务明细，主要用于统计。
func (r *Report) ServiceRows() []ServiceEntry {
	if r == nil {
		return nil
	}
	var out []ServiceEntry
	for _, host := range r.Hosts {
		out = append(out, host.ServiceDetails...)
	}
	return out
}

func firstStringDetail(details map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := stringDetail(details, key); value != "" {
			return value
		}
	}
	return ""
}

func stringDetail(details map[string]any, key string) string {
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

func stringSliceDetail(details map[string]any, key string) []string {
	if details == nil {
		return nil
	}
	switch v := details[key].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
				out = append(out, text)
			}
		}
		return out
	case string:
		var out []string
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		return out
	default:
		return nil
	}
}

func categoryDetail(details map[string]any, key string) string {
	if details == nil {
		return ""
	}
	switch v := details[key].(type) {
	case map[string][]string:
		return formatCategoryMap(v)
	case map[string]any:
		out := make(map[string][]string, len(v))
		for cat, raw := range v {
			out[cat] = append(out[cat], valueToStringSlice(raw)...)
		}
		return formatCategoryMap(out)
	case string:
		return strings.TrimSpace(v)
	default:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
}

func valueToStringSlice(value any) []string {
	switch v := value.(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if text := strings.TrimSpace(fmt.Sprint(item)); text != "" {
				out = append(out, text)
			}
		}
		return out
	case string:
		var out []string
		for _, item := range strings.Split(v, ",") {
			if item = strings.TrimSpace(item); item != "" {
				out = append(out, item)
			}
		}
		return out
	default:
		if value == nil {
			return nil
		}
		return []string{strings.TrimSpace(fmt.Sprint(value))}
	}
}

func formatCategoryMap(grouped map[string][]string) string {
	if len(grouped) == 0 {
		return ""
	}
	keys := make([]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, strings.TrimSpace(key))
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == "" {
			continue
		}
		values := stringSetSorted(grouped[key])
		if len(values) == 0 {
			continue
		}
		parts = append(parts, key+":"+strings.Join(values, ","))
	}
	return strings.Join(parts, "; ")
}

func stringSetSorted(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func calcSeverity(v VulnEntry) float64 {
	base := 5.0

	switch strings.ToLower(firstNonEmpty(v.Type, v.Plugin)) {
	case "rce", "ms17010", "smbghost":
		base = 9.8
	case "unauth", "unauthorized":
		base = 8.0
	case "weak-password":
		base = 7.5
	case "info-leak":
		base = 4.0
	case "info":
		base = 2.0
	}

	// 高危服务加权
	highRiskServices := map[string]float64{
		"smb": 1.2, "rdp": 1.1, "ssh": 1.0,
		"mysql": 1.0, "mssql": 1.0, "redis": 1.1,
	}
	if factor, ok := highRiskServices[v.Service]; ok {
		base *= factor
	}

	if base > 10.0 {
		base = 10.0
	}
	return base
}

func calcHostRisk(h *HostSummary) float64 {
	if len(h.Vulns) == 0 {
		return 0
	}

	var maxSev float64
	var totalSev float64
	for _, v := range h.Vulns {
		totalSev += v.Severity
		if v.Severity > maxSev {
			maxSev = v.Severity
		}
	}

	// 综合评分：最高漏洞权重60% + 平均漏洞权重20% + 漏洞数量权重20%
	avgSev := totalSev / float64(len(h.Vulns))
	countFactor := float64(len(h.Vulns)) * 0.5
	if countFactor > 3.0 {
		countFactor = 3.0
	}

	score := maxSev*0.6 + avgSev*0.2 + countFactor*0.2
	if score > 10.0 {
		score = 10.0
	}
	return score
}

func riskLevel(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score >= 1.0:
		return "low"
	default:
		return "info"
	}
}

// FormatSummary 生成文本摘要
func (r *Report) FormatSummary() string {
	var b strings.Builder
	b.WriteString("═══════════════════ 扫描报告摘要 ═══════════════════\n")
	b.WriteString(fmt.Sprintf("扫描时间: %s\n", r.ScanTime.Format("2006-01-02 15:04:05")))
	if !r.EndTime.IsZero() {
		b.WriteString(fmt.Sprintf("结束时间: %s | 用时: %s\n", r.EndTime.Format("2006-01-02 15:04:05"), humanDuration(r.Duration)))
	}
	b.WriteString(fmt.Sprintf("资产概览: 主机 %d | 开放端口 %d | 服务 %d | 漏洞 %d\n",
		r.TotalHosts, r.TotalPorts, r.TotalServices, r.TotalVulns))
	b.WriteString(fmt.Sprintf("风险分布: 严重 %d | 高 %d | 中 %d | 低 %d | 信息 %d\n",
		r.RiskDistrib["critical"], r.RiskDistrib["high"],
		r.RiskDistrib["medium"], r.RiskDistrib["low"], r.RiskDistrib["info"]))
	b.WriteString("───────────────────────────────────────────────────\n")

	if len(r.TopServices) > 0 {
		b.WriteString("服务分布 Top10:\n")
		for _, stat := range r.TopServices {
			b.WriteString(fmt.Sprintf("  %s: %d\n", stat.Name, stat.Count))
		}
	}
	if len(r.TopPorts) > 0 {
		b.WriteString("端口分布 Top10:\n")
		for _, stat := range r.TopPorts {
			service := stat.Service
			if service == "" {
				service = "unknown"
			}
			b.WriteString(fmt.Sprintf("  %d/%s: %d\n", stat.Port, service, stat.Count))
		}
	}
	if len(r.HighRiskPorts) > 0 {
		b.WriteString(fmt.Sprintf("高危端口 / 需关注的服务暴露: %d 个（端口开放不等同于已确认漏洞）\n", len(r.HighRiskPorts)))
		for i, port := range r.HighRiskPorts {
			if i >= 20 {
				b.WriteString(fmt.Sprintf("  ... 还有 %d 个，完整列表见报告\n", len(r.HighRiskPorts)-20))
				break
			}
			b.WriteString(fmt.Sprintf("  [%s] %s:%d/%s %s\n", port.Level, port.Host, port.Port, port.Service, port.Remark))
		}
	}
	// P14-L8: 大网段扫描优先看资产密度分布
	if subnetSummary := r.FormatSubnetSummary(10); subnetSummary != "" {
		b.WriteString("───────────────────────────────────────────────────\n")
		b.WriteString(subnetSummary)
	}
	if len(r.WebAssets) > 0 {
		b.WriteString("Web 资产示例:\n")
		for i, svc := range r.WebAssets {
			if i >= 10 {
				b.WriteString(fmt.Sprintf("  ... 还有 %d 个 Web 资产\n", len(r.WebAssets)-10))
				break
			}
			title := firstNonEmpty(svc.Title, svc.Server, strings.Join(svc.Fingerprints, ","))
			line := fmt.Sprintf("  %s:%d %s [%s] %s", svc.Host, svc.Port, firstNonEmpty(svc.URL, svc.Service), firstNonEmpty(svc.Status, "-"), truncateForSummary(title, 60))
			if len(svc.FingerprintHits) > 0 {
				line += " hit:" + truncateForSummary(strings.Join(svc.FingerprintHits, ","), 80)
			}
			if svc.FingerprintCategories != "" {
				line += " cat:" + truncateForSummary(svc.FingerprintCategories, 60)
			}
			if svc.FaviconMMH3 != "" {
				line += " favicon:" + svc.FaviconMMH3
			}
			b.WriteString(line + "\n")
		}
	}
	if r.Incomplete {
		b.WriteString("检测状态: 扫描未完成，漏洞与弱口令检查可能未执行或仅完成部分任务\n")
	} else if r.TotalVulns == 0 {
		b.WriteString("漏洞结果: 未发现漏洞或弱口令\n")
	}
	b.WriteString("───────────────────────────────────────────────────\n")

	for i, h := range r.Hosts {
		if i >= 20 {
			b.WriteString(fmt.Sprintf("... 还有 %d 个主机\n", len(r.Hosts)-20))
			break
		}
		b.WriteString(fmt.Sprintf("[%s] %s (评分:%.1f) 端口:%d 漏洞:%d\n",
			strings.ToUpper(h.RiskLevel), h.Host, h.RiskScore,
			len(h.Ports), len(h.Vulns)))
		for j, svc := range h.ServiceDetails {
			if j >= 5 {
				break
			}
			if svc.Title != "" || len(svc.Fingerprints) > 0 {
				b.WriteString(fmt.Sprintf("  ├─ %d/%s %s %s\n",
					svc.Port, svc.Service, svc.Title, strings.Join(svc.Fingerprints, ",")))
				if len(svc.FingerprintHits) > 0 {
					b.WriteString(fmt.Sprintf("  │  hit: %s\n", truncateForSummary(strings.Join(svc.FingerprintHits, ","), 100)))
				}
				if svc.FingerprintCategories != "" {
					b.WriteString(fmt.Sprintf("  │  cat: %s\n", truncateForSummary(svc.FingerprintCategories, 100)))
				}
			}
		}
		for _, v := range h.Vulns {
			b.WriteString(fmt.Sprintf("  └─ [%.1f] %s:%d %s %s\n",
				v.Severity, firstNonEmpty(v.Service, v.Plugin, "unknown"), v.Port, v.Type, v.Detail))
		}
	}
	b.WriteString("═══════════════════════════════════════════════════\n")
	return b.String()
}

func isWebService(svc ServiceEntry) bool {
	name := strings.ToLower(svc.Service)
	return strings.Contains(name, "http") || svc.URL != "" || svc.Title != "" || svc.Server != ""
}

func topServices(serviceDist map[string]int, limit int) []ServiceStat {
	stats := make([]ServiceStat, 0, len(serviceDist))
	for name, count := range serviceDist {
		if name == "" {
			name = "unknown"
		}
		stats = append(stats, ServiceStat{Name: name, Count: count})
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Count == stats[j].Count {
			return stats[i].Name < stats[j].Name
		}
		return stats[i].Count > stats[j].Count
	})
	if limit > 0 && len(stats) > limit {
		return stats[:limit]
	}
	return stats
}

func topPorts(portDist map[int]int, portService map[int]map[string]int, limit int) []PortStat {
	stats := make([]PortStat, 0, len(portDist))
	for port, count := range portDist {
		stats = append(stats, PortStat{Port: port, Count: count, Service: dominantService(portService[port])})
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Count == stats[j].Count {
			return stats[i].Port < stats[j].Port
		}
		return stats[i].Count > stats[j].Count
	})
	if limit > 0 && len(stats) > limit {
		return stats[:limit]
	}
	return stats
}

func highRiskPorts(hosts []*HostSummary) []HighRiskPortSummary {
	seen := make(map[string]struct{})
	var out []HighRiskPortSummary
	for _, host := range hosts {
		if host == nil {
			continue
		}
		for _, port := range host.Ports {
			if !isHighRiskPort(port) {
				continue
			}
			key := fmt.Sprintf("%s:%d", host.Host, port)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			info, _ := riskports.Lookup(port)
			service := firstNonEmpty(host.Services[port], info.Service)
			out = append(out, HighRiskPortSummary{
				Host: host.Host, Port: port, Service: service,
				Level: highRiskPortLevel(port), Remark: highRiskPortRemark(port),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host == out[j].Host {
			return out[i].Port < out[j].Port
		}
		return out[i].Host < out[j].Host
	})
	return out
}

func isHighRiskPort(port int) bool {
	_, ok := riskports.Lookup(port)
	return ok
}

func highRiskPortLevel(port int) string {
	if info, ok := riskports.Lookup(port); ok {
		return info.Level
	}
	return "中危"
}

func highRiskPortRemark(port int) string {
	if info, ok := riskports.Lookup(port); ok {
		return info.Remark
	}
	return "常见高风险服务端口"
}

func dominantService(counts map[string]int) string {
	bestName := ""
	bestCount := 0
	for name, count := range counts {
		if count > bestCount || (count == bestCount && name < bestName) {
			bestName = name
			bestCount = count
		}
	}
	return bestName
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "-"
	}
	d = d.Round(time.Second)
	if d < time.Minute {
		return d.String()
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return fmt.Sprintf("%dh%dm%ds", h, m, s)
	}
	return fmt.Sprintf("%dm%ds", m, s)
}

func truncateForSummary(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if maxLen <= 3 || len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

// =============================================================================
// P14-L8: 网段维度汇总 —— 回答"哪个网段资产密度高"
// =============================================================================

// buildSubnetSummary 按主机 /24 前缀聚合统计（主机数/端口数/服务数/漏洞数/最高频端口），
// 按主机密度降序。主机非点分 IPv4（域名/IPv6）不参与网段统计。
func buildSubnetSummary(hosts []*HostSummary) []SubnetSummary {
	if len(hosts) == 0 {
		return nil
	}

	type subnetAgg struct {
		hosts    int
		ports    int
		services int
		vulns    int
		portDist map[int]int
	}

	aggs := make(map[string]*subnetAgg)
	for _, h := range hosts {
		prefix := subnetPrefixOf(h.Host)
		if prefix == "" {
			continue
		}
		agg, ok := aggs[prefix]
		if !ok {
			agg = &subnetAgg{portDist: make(map[int]int)}
			aggs[prefix] = agg
		}
		agg.hosts++
		agg.ports += len(h.Ports)
		agg.services += len(h.ServiceDetails)
		agg.vulns += len(h.Vulns)
		for _, p := range h.Ports {
			agg.portDist[p]++
		}
	}
	if len(aggs) <= 1 {
		// 单网段扫描无需网段汇总
		return nil
	}

	out := make([]SubnetSummary, 0, len(aggs))
	for prefix, agg := range aggs {
		s := SubnetSummary{
			Prefix:     prefix,
			HostCount:  agg.hosts,
			OpenPorts:  agg.ports,
			ServiceCnt: agg.services,
			VulnCount:  agg.vulns,
		}
		s.TopPort = topPortIn(agg.portDist)
		out = append(out, s)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].HostCount == out[j].HostCount {
			return out[i].Prefix < out[j].Prefix
		}
		return out[i].HostCount > out[j].HostCount
	})
	for i := range out {
		out[i].DensityRank = i + 1
	}
	return out
}

// subnetPrefixOf 提取主机地址的 /24 前缀（仅点分 IPv4）。
func subnetPrefixOf(host string) string {
	parts := strings.Split(host, ".")
	if len(parts) != 4 {
		return ""
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return ""
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return ""
			}
		}
		n := atoi(p)
		if n < 0 || n > 255 {
			return ""
		}
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

// atoi 无依赖的小整数解析（网段前缀已校验为纯数字）。
func atoi(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

// topPortIn 返回出现次数最多的端口（并列时取较小端口）。
func topPortIn(dist map[int]int) int {
	best, bestCount := 0, 0
	for port, count := range dist {
		if count > bestCount || (count == bestCount && port < best && port > 0) {
			best, bestCount = port, count
		}
	}
	return best
}

// FormatSubnetSummary 生成网段汇总文本（终端摘要 + 报告复用）。
// 展示前 limit 个网段。
func (r *Report) FormatSubnetSummary(limit int) string {
	if r == nil || len(r.Subnets) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = 10
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("网段汇总 Top%d (按资产密度):\n", minInt(limit, len(r.Subnets))))
	for i, s := range r.Subnets {
		if i >= limit {
			b.WriteString(fmt.Sprintf("  ... 还有 %d 个网段\n", len(r.Subnets)-limit))
			break
		}
		topPort := "-"
		if s.TopPort > 0 {
			topPort = fmt.Sprintf("%d", s.TopPort)
		}
		b.WriteString(fmt.Sprintf("  #%d %s.0/24: 主机 %d, 端口 %d, 服务 %d, 漏洞 %d, 热点端口 %s\n",
			s.DensityRank, s.Prefix, s.HostCount, s.OpenPorts, s.ServiceCnt, s.VulnCount, topPort))
	}
	return b.String()
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
