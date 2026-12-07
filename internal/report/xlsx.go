package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"
)

// XlsxReport XLSX报告生成器
type XlsxReport struct {
	file *excelize.File
}

// NewXlsxReport 创建XLSX报告
func NewXlsxReport() *XlsxReport {
	return &XlsxReport{
		file: excelize.NewFile(),
	}
}

// Generate 生成XLSX报告
func (x *XlsxReport) Generate(data *ReportData, outputPath string) error {
	// 创建扫描摘要 sheet
	if err := x.createOverviewSheet(data); err != nil {
		return fmt.Errorf("创建扫描摘要失败: %w", err)
	}

	// P14-L8: 创建网段汇总 sheet（多网段扫描时才有内容）
	if len(data.Subnets) > 1 {
		if err := x.createSubnetSheet(data); err != nil {
			return fmt.Errorf("创建网段汇总失败: %w", err)
		}
	}

	// 创建资产总览 sheet
	if err := x.createAssetSummarySheet(data); err != nil {
		return fmt.Errorf("创建资产总览失败: %w", err)
	}

	// 创建漏洞详情 sheet
	if err := x.createVulnDetailSheet(data); err != nil {
		return fmt.Errorf("创建漏洞详情失败: %w", err)
	}

	// 创建高危端口 sheet
	if err := x.createHighRiskPortSheet(data); err != nil {
		return fmt.Errorf("创建高危端口失败: %w", err)
	}

	// 创建服务详情 sheet
	if err := x.createServiceDetailSheet(data); err != nil {
		return fmt.Errorf("创建服务详情失败: %w", err)
	}

	// 创建服务分布 sheet
	if err := x.createServiceDistSheet(data); err != nil {
		return fmt.Errorf("创建服务分布失败: %w", err)
	}

	// 保存文件
	if err := x.file.SaveAs(outputPath); err != nil {
		return fmt.Errorf("保存XLSX文件失败: %w", err)
	}

	return x.file.Close()
}

// createOverviewSheet 创建适合大批量资产扫描快速阅读的摘要页
func (x *XlsxReport) createOverviewSheet(data *ReportData) error {
	sheet := "扫描摘要"
	x.file.SetSheetName("Sheet1", sheet)

	titleStyle, _ := x.file.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Size: 14, Color: "#1F4E78"},
	})
	headerStyle, _ := x.file.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Size: 11},
		Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#D9EAF7"}},
	})

	x.file.SetCellValue(sheet, "A1", "ASCAN 扫描摘要")
	x.file.SetCellStyle(sheet, "A1", "A1", titleStyle)
	x.file.SetCellValue(sheet, "A3", "扫描开始")
	x.file.SetCellValue(sheet, "B3", formatTimeCell(data.StartTime))
	x.file.SetCellValue(sheet, "A4", "扫描结束")
	x.file.SetCellValue(sheet, "B4", formatTimeCell(data.EndTime))
	if data.Incomplete {
		x.file.SetCellValue(sheet, "A5", "检测状态")
		x.file.SetCellValue(sheet, "B5", "部分检查未完成，不代表无漏洞/弱口令")
	}
	x.file.SetCellValue(sheet, "A6", "发现主机")
	x.file.SetCellValue(sheet, "B6", len(data.Hosts))
	x.file.SetCellValue(sheet, "A7", "开放端口")
	x.file.SetCellValue(sheet, "B7", countReportPorts(data))
	x.file.SetCellValue(sheet, "A8", "识别服务")
	x.file.SetCellValue(sheet, "B8", len(data.Services))
	x.file.SetCellValue(sheet, "A9", "发现漏洞")
	x.file.SetCellValue(sheet, "B9", len(data.Vulns))
	x.file.SetCellValue(sheet, "A10", "高危端口")
	x.file.SetCellValue(sheet, "B10", len(data.HighRiskPorts))

	x.file.SetCellValue(sheet, "D3", "服务 Top10")
	x.file.SetCellStyle(sheet, "D3", "F3", headerStyle)
	x.file.SetCellValue(sheet, "D4", "服务")
	x.file.SetCellValue(sheet, "E4", "数量")
	for i, stat := range serviceStats(data.Services, 10) {
		row := i + 5
		x.file.SetCellValue(sheet, fmt.Sprintf("D%d", row), stat.Name)
		x.file.SetCellValue(sheet, fmt.Sprintf("E%d", row), stat.Count)
	}

	x.file.SetCellValue(sheet, "G3", "Web 资产示例")
	x.file.SetCellStyle(sheet, "G3", "J3", headerStyle)
	x.file.SetCellValue(sheet, "G4", "IP")
	x.file.SetCellValue(sheet, "H4", "端口")
	x.file.SetCellValue(sheet, "I4", "标题/Server")
	for i, svc := range webServices(data.Services, 15) {
		row := i + 5
		x.file.SetCellValue(sheet, fmt.Sprintf("G%d", row), svc.Host)
		x.file.SetCellValue(sheet, fmt.Sprintf("H%d", row), svc.Port)
		x.file.SetCellValue(sheet, fmt.Sprintf("I%d", row), firstNonEmptyCell(svc.Title, svc.Server, strings.Join(svc.Fingerprints, ",")))
	}

	x.file.SetColWidth(sheet, "A", "A", 14)
	x.file.SetColWidth(sheet, "B", "B", 22)
	x.file.SetColWidth(sheet, "D", "E", 18)
	x.file.SetColWidth(sheet, "G", "H", 16)
	x.file.SetColWidth(sheet, "I", "I", 45)
	return nil
}

// createSubnetSheet P14-L8: 创建 /24 网段汇总 sheet（按资产密度排序）。
func (x *XlsxReport) createSubnetSheet(data *ReportData) error {
	sheet := "网段汇总"
	x.file.NewSheet(sheet)

	titleStyle, _ := x.file.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Size: 14, Color: "#1F4E78"},
	})
	headerStyle, _ := x.file.NewStyle(&excelize.Style{
		Font: &excelize.Font{Bold: true, Size: 11},
		Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#D9EAF7"}},
	})

	x.file.SetCellValue(sheet, "A1", "/24 网段汇总（按资产密度排序）")
	x.file.SetCellStyle(sheet, "A1", "A1", titleStyle)

	titles := []string{"密度排名", "网段", "主机数", "开放端口数", "服务数", "漏洞数", "热点端口"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 3)
		x.file.SetCellValue(sheet, cell, title)
		x.file.SetCellStyle(sheet, cell, cell, headerStyle)
	}
	for i, s := range data.Subnets {
		row := i + 4
		values := []interface{}{s.Rank, s.Prefix + ".0/24", s.Hosts, s.Ports, s.Services, s.Vulns, s.TopPort}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}
	}

	x.file.SetColWidth(sheet, "A", "A", 10)
	x.file.SetColWidth(sheet, "B", "B", 18)
	x.file.SetColWidth(sheet, "C", "G", 14)
	return nil
}

// createAssetSummarySheet 创建资产总览sheet
func (x *XlsxReport) createAssetSummarySheet(data *ReportData) error {
	sheet := "资产总览"
	x.file.NewSheet(sheet)

	// 设置标题
	titles := []string{"序号", "IP地址", "开放端口数", "服务数", "漏洞数", "风险等级", "首次发现", "最后更新"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		x.file.SetCellValue(sheet, cell, title)
		// 设置标题样式
		style, _ := x.file.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#4472C4"}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		x.file.SetCellStyle(sheet, cell, cell, style)
	}

	// 填充数据
	for i, host := range data.Hosts {
		row := i + 2
		values := []interface{}{
			i + 1,
			host.IP,
			host.PortCount,
			host.ServiceCount,
			host.VulnCount,
			host.RiskLevel,
			host.FirstSeen.Format("2006-01-02 15:04:05"),
			host.LastSeen.Format("2006-01-02 15:04:05"),
		}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}

		// 风险等级颜色
		riskColor := getRiskColor(host.RiskLevel)
		style, _ := x.file.NewStyle(&excelize.Style{
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{riskColor}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		riskCell, _ := excelize.CoordinatesToCellName(6, row)
		x.file.SetCellStyle(sheet, riskCell, riskCell, style)
	}

	// 设置列宽
	x.file.SetColWidth(sheet, "A", "A", 8)
	x.file.SetColWidth(sheet, "B", "B", 18)
	x.file.SetColWidth(sheet, "C", "D", 12)
	x.file.SetColWidth(sheet, "E", "E", 10)
	x.file.SetColWidth(sheet, "F", "F", 12)
	x.file.SetColWidth(sheet, "G", "H", 20)

	return nil
}

// createVulnDetailSheet 创建漏洞详情sheet
func (x *XlsxReport) createVulnDetailSheet(data *ReportData) error {
	sheet := "漏洞详情"
	x.file.NewSheet(sheet)

	// 设置标题
	titles := []string{"序号", "IP地址", "端口", "服务", "漏洞类型", "严重程度", "详情", "发现时间"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		x.file.SetCellValue(sheet, cell, title)
		style, _ := x.file.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#C00000"}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		x.file.SetCellStyle(sheet, cell, cell, style)
	}

	// 填充数据
	for i, vuln := range data.Vulns {
		row := i + 2
		values := []interface{}{
			i + 1,
			vuln.IP,
			vuln.Port,
			vuln.Service,
			vuln.Type,
			vuln.Severity,
			vuln.Detail,
			vuln.Discovered.Format("2006-01-02 15:04:05"),
		}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}

		// 严重程度颜色
		severityColor := getSeverityColor(vuln.Severity)
		style, _ := x.file.NewStyle(&excelize.Style{
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{severityColor}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		severityCell, _ := excelize.CoordinatesToCellName(6, row)
		x.file.SetCellStyle(sheet, severityCell, severityCell, style)
	}

	// 设置列宽
	x.file.SetColWidth(sheet, "A", "A", 8)
	x.file.SetColWidth(sheet, "B", "B", 18)
	x.file.SetColWidth(sheet, "C", "C", 10)
	x.file.SetColWidth(sheet, "D", "D", 15)
	x.file.SetColWidth(sheet, "E", "E", 20)
	x.file.SetColWidth(sheet, "F", "F", 12)
	x.file.SetColWidth(sheet, "G", "G", 50)
	x.file.SetColWidth(sheet, "H", "H", 20)

	return nil
}

// createHighRiskPortSheet 创建高危端口sheet
func (x *XlsxReport) createHighRiskPortSheet(data *ReportData) error {
	sheet := "高危端口"
	x.file.NewSheet(sheet)

	// 设置标题
	titles := []string{"序号", "IP地址", "端口", "服务", "风险等级", "备注", "发现时间"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		x.file.SetCellValue(sheet, cell, title)
		style, _ := x.file.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#FF6600"}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		x.file.SetCellStyle(sheet, cell, cell, style)
	}

	// 填充数据
	for i, port := range data.HighRiskPorts {
		row := i + 2
		values := []interface{}{
			i + 1,
			port.IP,
			port.Port,
			port.Service,
			port.RiskLevel,
			port.Remark,
			port.Discovered.Format("2006-01-02 15:04:05"),
		}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}

		// 风险等级颜色
		riskColor := getRiskColor(port.RiskLevel)
		style, _ := x.file.NewStyle(&excelize.Style{
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{riskColor}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		riskCell, _ := excelize.CoordinatesToCellName(5, row)
		x.file.SetCellStyle(sheet, riskCell, riskCell, style)
	}

	// 设置列宽
	x.file.SetColWidth(sheet, "A", "A", 8)
	x.file.SetColWidth(sheet, "B", "B", 18)
	x.file.SetColWidth(sheet, "C", "C", 10)
	x.file.SetColWidth(sheet, "D", "D", 15)
	x.file.SetColWidth(sheet, "E", "E", 12)
	x.file.SetColWidth(sheet, "F", "F", 30)
	x.file.SetColWidth(sheet, "G", "G", 20)

	return nil
}

// createServiceDistSheet 创建服务分布sheet
func (x *XlsxReport) createServiceDistSheet(data *ReportData) error {
	sheet := "服务分布"
	x.file.NewSheet(sheet)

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

	// 设置标题
	titles := []string{"序号", "服务名称", "数量", "占比"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		x.file.SetCellValue(sheet, cell, title)
		style, _ := x.file.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#70AD47"}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		x.file.SetCellStyle(sheet, cell, cell, style)
	}

	// 填充数据
	totalServices := len(data.Services)
	for i, stat := range stats {
		row := i + 2
		percent := float64(stat.Count) / float64(totalServices) * 100
		values := []interface{}{
			i + 1,
			stat.Name,
			stat.Count,
			fmt.Sprintf("%.1f%%", percent),
		}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}
	}

	// 设置列宽
	x.file.SetColWidth(sheet, "A", "A", 8)
	x.file.SetColWidth(sheet, "B", "B", 20)
	x.file.SetColWidth(sheet, "C", "C", 10)
	x.file.SetColWidth(sheet, "D", "D", 10)

	return nil
}

// createServiceDetailSheet 创建服务详情sheet
func (x *XlsxReport) createServiceDetailSheet(data *ReportData) error {
	sheet := "服务详情"
	x.file.NewSheet(sheet)

	titles := []string{"序号", "IP地址", "端口", "服务", "版本", "标题", "状态码", "Server", "URL", "指纹", "指纹分类", "指纹命中证据", "Favicon(mmh3)", "Favicon(md5)"}
	for i, title := range titles {
		cell, _ := excelize.CoordinatesToCellName(i+1, 1)
		x.file.SetCellValue(sheet, cell, title)
		style, _ := x.file.NewStyle(&excelize.Style{
			Font:      &excelize.Font{Bold: true, Size: 11},
			Fill:      excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"#5B9BD5"}},
			Alignment: &excelize.Alignment{Horizontal: "center"},
		})
		x.file.SetCellStyle(sheet, cell, cell, style)
	}

	for i, svc := range data.Services {
		row := i + 2
		values := []interface{}{
			i + 1,
			svc.Host,
			svc.Port,
			svc.Name,
			svc.Version,
			svc.Title,
			svc.Status,
			svc.Server,
			svc.URL,
			strings.Join(svc.Fingerprints, ","),
			svc.FingerprintCategories,
			strings.Join(svc.FingerprintHits, ","),
			svc.FaviconMMH3,
			svc.FaviconMD5,
		}
		for j, val := range values {
			cell, _ := excelize.CoordinatesToCellName(j+1, row)
			x.file.SetCellValue(sheet, cell, val)
		}
	}

	x.file.SetColWidth(sheet, "A", "A", 8)
	x.file.SetColWidth(sheet, "B", "B", 18)
	x.file.SetColWidth(sheet, "C", "C", 10)
	x.file.SetColWidth(sheet, "D", "E", 16)
	x.file.SetColWidth(sheet, "F", "F", 35)
	x.file.SetColWidth(sheet, "G", "H", 16)
	x.file.SetColWidth(sheet, "I", "I", 36)
	x.file.SetColWidth(sheet, "J", "J", 30)
	x.file.SetColWidth(sheet, "K", "K", 36)
	x.file.SetColWidth(sheet, "L", "L", 46)
	x.file.SetColWidth(sheet, "M", "N", 34)
	return nil
}

// getRiskColor 获取风险等级颜色
func getRiskColor(level string) string {
	switch level {
	case "高危", "critical":
		return "#FF0000"
	case "中危", "high":
		return "#FF6600"
	case "低危", "medium":
		return "#FFCC00"
	default:
		return "#00CC00"
	}
}

// getSeverityColor 获取严重程度颜色
func getSeverityColor(severity string) string {
	switch severity {
	case "critical":
		return "#FF0000"
	case "high":
		return "#FF6600"
	case "medium":
		return "#FFCC00"
	case "low":
		return "#00CC00"
	default:
		return "#CCCCCC"
	}
}

// SubnetInfo P14-L8: 网段汇总信息。
type SubnetInfo struct {
	Rank     int
	Prefix   string
	Hosts    int
	Ports    int
	Services int
	Vulns    int
	TopPort  int
}

// ReportData 报告数据
type ReportData struct {
	Incomplete    bool
	Hosts         []HostInfo
	Vulns         []VulnInfo
	HighRiskPorts []HighRiskPortInfo
	Services      []ServiceInfo
	Subnets       []SubnetInfo // P14-L8: /24 网段汇总
	StartTime     time.Time
	EndTime       time.Time
}

// HostInfo 主机信息
type HostInfo struct {
	IP           string
	PortCount    int
	ServiceCount int
	VulnCount    int
	RiskLevel    string
	FirstSeen    time.Time
	LastSeen     time.Time
}

// VulnInfo 漏洞信息
type VulnInfo struct {
	IP         string
	Port       int
	Service    string
	Type       string
	Severity   string
	Detail     string
	Discovered time.Time
}

// HighRiskPortInfo 高危端口信息
type HighRiskPortInfo struct {
	IP         string
	Port       int
	Service    string
	RiskLevel  string
	Remark     string
	Discovered time.Time
}

// ServiceInfo 服务信息
type ServiceInfo struct {
	Name                  string
	Version               string
	Host                  string
	Port                  int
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

type sheetServiceStat struct {
	Name  string
	Count int
}

func countReportPorts(data *ReportData) int {
	count := 0
	for _, host := range data.Hosts {
		count += host.PortCount
	}
	return count
}

func serviceStats(services []ServiceInfo, limit int) []sheetServiceStat {
	counts := make(map[string]int)
	for _, svc := range services {
		name := strings.TrimSpace(svc.Name)
		if name == "" {
			name = "unknown"
		}
		counts[name]++
	}
	stats := make([]sheetServiceStat, 0, len(counts))
	for name, count := range counts {
		stats = append(stats, sheetServiceStat{Name: name, Count: count})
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

func webServices(services []ServiceInfo, limit int) []ServiceInfo {
	var out []ServiceInfo
	for _, svc := range services {
		name := strings.ToLower(svc.Name)
		if strings.Contains(name, "http") || svc.URL != "" || svc.Title != "" || svc.Server != "" {
			out = append(out, svc)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host == out[j].Host {
			return out[i].Port < out[j].Port
		}
		return out[i].Host < out[j].Host
	})
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func formatTimeCell(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format("2006-01-02 15:04:05")
}

func firstNonEmptyCell(values ...string) string {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" {
			return value
		}
	}
	return ""
}
