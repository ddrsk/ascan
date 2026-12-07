package report

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// FormattedTxtReport 格式化TXT报告生成器
type FormattedTxtReport struct {
	builder strings.Builder
}

// NewFormattedTxtReport 创建格式化TXT报告
func NewFormattedTxtReport() *FormattedTxtReport {
	return &FormattedTxtReport{}
}

// Generate 生成格式化TXT报告
func (t *FormattedTxtReport) Generate(data *ReportData, outputPath string) error {
	t.builder.Reset()
	// 写入报告头
	t.writeHeader(data)

	// 写入资产概览
	t.writeAssetSummary(data)

	// P14-L8: 写入网段汇总（大网段扫描第一屏看资产密度）
	t.writeSubnetSummary(data)

	// 写入重点资产
	t.writeKeyAssets(data)

	// 写入 Web 资产摘要
	t.writeWebAssets(data)

	// 写入高危端口
	t.writeHighRiskPorts(data)

	// 写入服务详情
	t.writeServiceDetails(data)

	// 写入漏洞详情
	t.writeVulnDetails(data)

	// 写入服务分布
	t.writeServiceDistribution(data)

	// 写入报告尾
	t.writeFooter(data)

	// 写入文件
	return os.WriteFile(outputPath, []byte(t.builder.String()), 0644)
}

// writeHeader 写入报告头
func (t *FormattedTxtReport) writeHeader(data *ReportData) {
	t.builder.WriteString("╔══════════════════════════════════════════════════════════════════════════════╗\n")
	t.builder.WriteString("║                           ASCAN 扫描报告                                   ║\n")
	t.builder.WriteString("╚══════════════════════════════════════════════════════════════════════════════╝\n\n")
	t.builder.WriteString(fmt.Sprintf("扫描时间: %s - %s\n", formatReportTime(data.StartTime), formatReportTime(data.EndTime)))
	t.builder.WriteString(fmt.Sprintf("报告生成: %s\n\n", time.Now().Format("2006-01-02 15:04:05")))
	if data.Incomplete {
		t.builder.WriteString("检测状态: 部分检查未完成，不代表无漏洞/弱口令；请查看扫描日志。\n\n")
	}
}

// writeAssetSummary 写入资产概览
func (t *FormattedTxtReport) writeAssetSummary(data *ReportData) {
	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                              资产概览                                       │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")
	t.builder.WriteString(fmt.Sprintf("│  主机总数: %-10d  开放端口: %-10d  服务数: %-10d          │\n", len(data.Hosts), t.countPorts(data), len(data.Services)))
	t.builder.WriteString(fmt.Sprintf("│  漏洞总数: %-10d  高危端口: %-10d  Web资产: %-10d        │\n", len(data.Vulns), len(data.HighRiskPorts), t.countWebServices(data)))
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")

	// 风险统计
	riskStats := make(map[string]int)
	for _, host := range data.Hosts {
		riskStats[host.RiskLevel]++
	}

	t.builder.WriteString("  风险分布:\n")
	totalHosts := len(data.Hosts)
	for _, level := range []string{"高危", "中危", "低危", "安全"} {
		if count, ok := riskStats[level]; ok {
			bar := scaledBar(count, totalHosts, 24)
			t.builder.WriteString(fmt.Sprintf("    %-6s: %d %s\n", level, count, bar))
		}
	}
	t.builder.WriteString("\n")
}

// writeSubnetSummary 写入 /24 网段汇总章节（P14-L8）。
// 多网段扫描时回答"哪个网段资产密度高"；单网段扫描自动跳过。
func (t *FormattedTxtReport) writeSubnetSummary(data *ReportData) {
	if len(data.Subnets) <= 1 {
		return
	}

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            网段汇总 (Top10)                                │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")
	for i, s := range data.Subnets {
		if i >= 10 {
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个网段                                                       │\n", len(data.Subnets)-10))
			break
		}
		topPort := "-"
		if s.TopPort > 0 {
			topPort = fmt.Sprintf("%d", s.TopPort)
		}
		t.builder.WriteString(fmt.Sprintf("│  #%d %-14s 主机:%-6d 端口:%-6d 服务:%-6d 漏洞:%-5d 热点:%-6s\n",
			s.Rank, s.Prefix+".0/24", s.Hosts, s.Ports, s.Services, s.Vulns, topPort))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeKeyAssets 写入重点资产。大批量扫描时优先看这里。
func (t *FormattedTxtReport) writeKeyAssets(data *ReportData) {
	if len(data.Hosts) == 0 {
		return
	}
	hosts := append([]HostInfo(nil), data.Hosts...)
	sort.Slice(hosts, func(i, j int) bool {
		if hosts[i].VulnCount != hosts[j].VulnCount {
			return hosts[i].VulnCount > hosts[j].VulnCount
		}
		if riskLevelValue(hosts[i].RiskLevel) != riskLevelValue(hosts[j].RiskLevel) {
			return riskLevelValue(hosts[i].RiskLevel) > riskLevelValue(hosts[j].RiskLevel)
		}
		if hosts[i].PortCount != hosts[j].PortCount {
			return hosts[i].PortCount > hosts[j].PortCount
		}
		return hosts[i].IP < hosts[j].IP
	})

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            重点资产                                         │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")
	for i, host := range hosts {
		if i >= 30 {
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个资产未展示                                                   │\n", len(hosts)-30))
			break
		}
		t.builder.WriteString(fmt.Sprintf("│  [%s] %-18s 端口:%-5d 服务:%-5d 漏洞:%-5d\n",
			host.RiskLevel, host.IP, host.PortCount, host.ServiceCount, host.VulnCount))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeWebAssets 写入 Web 资产摘要，便于内网门户、后台、网关快速排查。
func (t *FormattedTxtReport) writeWebAssets(data *ReportData) {
	var services []ServiceInfo
	for _, svc := range data.Services {
		name := strings.ToLower(svc.Name)
		if strings.Contains(name, "http") || svc.URL != "" || svc.Title != "" || svc.Server != "" {
			services = append(services, svc)
		}
	}
	if len(services) == 0 {
		return
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].Host == services[j].Host {
			return services[i].Port < services[j].Port
		}
		return services[i].Host < services[j].Host
	})

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            Web资产摘要                                      │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")
	for i, svc := range services {
		if i >= 50 {
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个 Web 资产                                                     │\n", len(services)-50))
			break
		}
		title := firstNonEmpty(svc.Title, svc.Server, strings.Join(svc.Fingerprints, ","))
		line := fmt.Sprintf("│  %-18s:%-6d %-8s %s",
			svc.Host, svc.Port, firstNonEmpty(svc.Status, svc.Name), truncateString(title, 48))
		if svc.FaviconMMH3 != "" {
			line += " favicon:" + svc.FaviconMMH3
		}
		if len(svc.FingerprintHits) > 0 {
			line += " hit:" + truncateString(strings.Join(svc.FingerprintHits, ","), 48)
		}
		if svc.FingerprintCategories != "" {
			line += " cat:" + truncateString(svc.FingerprintCategories, 42)
		}
		t.builder.WriteString(line + "\n")
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeHighRiskPorts 写入高危端口
func (t *FormattedTxtReport) writeHighRiskPorts(data *ReportData) {
	if len(data.HighRiskPorts) == 0 {
		return
	}

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            高危端口                                         │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")

	// 按风险等级排序
	sort.Slice(data.HighRiskPorts, func(i, j int) bool {
		return riskLevelValue(data.HighRiskPorts[i].RiskLevel) > riskLevelValue(data.HighRiskPorts[j].RiskLevel)
	})

	for i, port := range data.HighRiskPorts {
		if i >= 20 { // 最多显示20个
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个高危端口                                                      │\n", len(data.HighRiskPorts)-20))
			break
		}
		t.builder.WriteString(fmt.Sprintf("│  [%s] %-18s 端口: %-6d 服务: %-15s %s │\n",
			port.RiskLevel, port.IP, port.Port, port.Service, port.Remark))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeServiceDetails 写入服务详情
func (t *FormattedTxtReport) writeServiceDetails(data *ReportData) {
	if len(data.Services) == 0 {
		return
	}

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            服务详情                                         │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")
	for i, svc := range data.Services {
		if i >= 80 {
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个服务                                                          │\n", len(data.Services)-80))
			break
		}
		desc := svc.Name
		if svc.Status != "" {
			desc += " [" + svc.Status + "]"
		}
		if svc.Version != "" {
			desc += "/" + svc.Version
		}
		if svc.Title != "" {
			desc += " title:" + truncateString(svc.Title, 35)
		}
		if len(svc.Fingerprints) > 0 {
			desc += " fp:" + truncateString(strings.Join(svc.Fingerprints, ","), 30)
		}
		if len(svc.FingerprintHits) > 0 {
			desc += " hit:" + truncateString(strings.Join(svc.FingerprintHits, ","), 36)
		}
		if svc.FingerprintCategories != "" {
			desc += " cat:" + truncateString(svc.FingerprintCategories, 32)
		}
		t.builder.WriteString(fmt.Sprintf("│  %-18s:%-6d %s\n", svc.Host, svc.Port, truncateString(desc, 58)))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeVulnDetails 写入漏洞详情
func (t *FormattedTxtReport) writeVulnDetails(data *ReportData) {
	if len(data.Vulns) == 0 {
		return
	}

	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            漏洞详情                                         │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")

	// 按严重程度排序
	sort.Slice(data.Vulns, func(i, j int) bool {
		return severityValue(data.Vulns[i].Severity) > severityValue(data.Vulns[j].Severity)
	})

	for i, vuln := range data.Vulns {
		if i >= 50 { // 最多显示50个
			t.builder.WriteString(fmt.Sprintf("│  ... 还有 %d 个漏洞                                                          │\n", len(data.Vulns)-50))
			break
		}
		t.builder.WriteString(fmt.Sprintf("│  [%s] %s:%d %-10s %s\n",
			vuln.Severity, vuln.IP, vuln.Port, vuln.Type, truncateString(vuln.Detail, 60)))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeServiceDistribution 写入服务分布
func (t *FormattedTxtReport) writeServiceDistribution(data *ReportData) {
	t.builder.WriteString("┌──────────────────────────────────────────────────────────────────────────────┐\n")
	t.builder.WriteString("│                            服务分布                                         │\n")
	t.builder.WriteString("├──────────────────────────────────────────────────────────────────────────────┤\n")

	// 统计服务分布
	serviceCount := make(map[string]int)
	for _, svc := range data.Services {
		serviceCount[svc.Name]++
	}

	// 排序
	type serviceStat struct {
		Name  string
		Count int
	}
	var stats []serviceStat
	for name, count := range serviceCount {
		stats = append(stats, serviceStat{Name: name, Count: count})
	}
	sort.Slice(stats, func(i, j int) bool {
		return stats[i].Count > stats[j].Count
	})

	totalServices := len(data.Services)
	for _, stat := range stats {
		percent := float64(stat.Count) / float64(totalServices) * 100
		barLen := int(percent / 5) // 每5%一个块
		bar := strings.Repeat("█", barLen)
		t.builder.WriteString(fmt.Sprintf("│  %-15s: %4d (%5.1f%%) %s\n", stat.Name, stat.Count, percent, bar))
	}
	t.builder.WriteString("└──────────────────────────────────────────────────────────────────────────────┘\n\n")
}

// writeFooter 写入报告尾
func (t *FormattedTxtReport) writeFooter(data *ReportData) {
	t.builder.WriteString("╔══════════════════════════════════════════════════════════════════════════════╗\n")
	t.builder.WriteString("║                              报告结束                                       ║\n")
	t.builder.WriteString("╚══════════════════════════════════════════════════════════════════════════════╝\n")
}

// countPorts 计算总端口数
func (t *FormattedTxtReport) countPorts(data *ReportData) int {
	count := 0
	for _, host := range data.Hosts {
		count += host.PortCount
	}
	return count
}

func (t *FormattedTxtReport) countWebServices(data *ReportData) int {
	count := 0
	for _, svc := range data.Services {
		name := strings.ToLower(svc.Name)
		if strings.Contains(name, "http") || svc.URL != "" || svc.Title != "" || svc.Server != "" {
			count++
		}
	}
	return count
}

// riskLevelValue 风险等级数值
func riskLevelValue(level string) int {
	switch level {
	case "高危":
		return 4
	case "中危":
		return 3
	case "低危":
		return 2
	default:
		return 1
	}
}

// severityValue 严重程度数值
func severityValue(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

// truncateString 截断字符串
func truncateString(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-3] + "..."
}

func formatReportTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04:05")
}

func scaledBar(count, total, maxWidth int) string {
	if count <= 0 || total <= 0 || maxWidth <= 0 {
		return ""
	}
	width := int(float64(count) / float64(total) * float64(maxWidth))
	if width == 0 {
		width = 1
	}
	if width > maxWidth {
		width = maxWidth
	}
	return strings.Repeat("█", width)
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}
