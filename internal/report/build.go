package report

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"ascan/internal/result"
	"ascan/internal/riskports"
)

// BuildData 从扫描结果构建结构化报告数据（主机/服务/漏洞/高风险端口/网段汇总），
// 并按统一规则排序（原 cmd/ascan buildReportData，ROADMAP 4.5 下沉）。
// startTime/endTime 为零值时分别回退为最早结果时间/当前时间。
func BuildData(results []*result.Result, startTime, endTime time.Time) *ReportData {
	if startTime.IsZero() {
		startTime = firstResultTime(results)
	}
	if startTime.IsZero() {
		startTime = time.Now()
	}
	if endTime.IsZero() {
		endTime = time.Now()
	}
	data := &ReportData{
		StartTime: startTime,
		EndTime:   endTime,
	}

	// 统计主机信息
	hostMap := make(map[string]*HostInfo)
	hostPorts := make(map[string]map[int]bool)
	hostServices := make(map[string]map[int]bool)
	hostHighRiskPorts := make(map[string]bool)
	highRiskPortSeen := make(map[string]bool)
	for _, r := range results {
		if r == nil || r.Host == "" {
			continue
		}
		if _, ok := hostMap[r.Host]; !ok {
			hostMap[r.Host] = &HostInfo{
				IP:        r.Host,
				FirstSeen: r.Time,
				LastSeen:  r.Time,
			}
		}
		if hostPorts[r.Host] == nil {
			hostPorts[r.Host] = make(map[int]bool)
		}
		if hostServices[r.Host] == nil {
			hostServices[r.Host] = make(map[int]bool)
		}
		host := hostMap[r.Host]
		if !r.Time.IsZero() && (host.FirstSeen.IsZero() || r.Time.Before(host.FirstSeen)) {
			host.FirstSeen = r.Time
		}
		if !r.Time.IsZero() && (host.LastSeen.IsZero() || r.Time.After(host.LastSeen)) {
			host.LastSeen = r.Time
		}

		switch r.Type {
		case result.PORT:
			if r.Port > 0 {
				hostPorts[r.Host][r.Port] = true
			}
			if isHighRiskPort(r.Port) && !highRiskPortSeen[fmt.Sprintf("%s:%d", r.Host, r.Port)] {
				highRiskPortSeen[fmt.Sprintf("%s:%d", r.Host, r.Port)] = true
				hostHighRiskPorts[r.Host] = true
				data.HighRiskPorts = append(data.HighRiskPorts, HighRiskPortInfo{
					IP:         r.Host,
					Port:       r.Port,
					Service:    detailString(r.Details, "service"),
					RiskLevel:  highRiskPortLevel(r.Port),
					Remark:     highRiskPortRemark(r.Port),
					Discovered: r.Time,
				})
			}
		case result.SERVICE:
			if r.Port > 0 {
				hostPorts[r.Host][r.Port] = true
				hostServices[r.Host][r.Port] = true
			}
			if isHighRiskPort(r.Port) && !highRiskPortSeen[fmt.Sprintf("%s:%d", r.Host, r.Port)] {
				highRiskPortSeen[fmt.Sprintf("%s:%d", r.Host, r.Port)] = true
				hostHighRiskPorts[r.Host] = true
				data.HighRiskPorts = append(data.HighRiskPorts, HighRiskPortInfo{
					IP:         r.Host,
					Port:       r.Port,
					Service:    detailString(r.Details, "service"),
					RiskLevel:  highRiskPortLevel(r.Port),
					Remark:     highRiskPortRemark(r.Port),
					Discovered: r.Time,
				})
			}
			data.Services = append(data.Services, serviceInfoFromResult(r))
		case result.VULN:
			host.VulnCount++
			data.Vulns = append(data.Vulns, vulnInfoFromResult(r))
		}
	}

	// Fill the standard service hint even if only a port result was available.
	for i := range data.HighRiskPorts {
		if data.HighRiskPorts[i].Service == "" {
			info, _ := riskports.Lookup(data.HighRiskPorts[i].Port)
			data.HighRiskPorts[i].Service = info.Service
		}
	}

	// 转换为主机列表
	for _, host := range hostMap {
		host.PortCount = len(hostPorts[host.IP])
		host.ServiceCount = len(hostServices[host.IP])
		host.RiskLevel = hostRiskLevel(host, hostHighRiskPorts[host.IP])
		if host.FirstSeen.IsZero() {
			host.FirstSeen = data.StartTime
		}
		if host.LastSeen.IsZero() {
			host.LastSeen = data.EndTime
		}
		data.Hosts = append(data.Hosts, *host)
	}

	// P14-L8: /24 网段汇总统计（hostPorts 供热点端口统计）
	data.Subnets = buildSubnetInfos(data.Hosts, hostPorts)

	sortData(data)
	return data
}

// buildSubnetInfos P14-L8: 由主机列表聚合 /24 网段统计（按主机密度降序，rank 从 1 起）。
// hostPorts 为 BuildData 已构建的 host→端口集合，用于热点端口统计。
func buildSubnetInfos(hosts []HostInfo, hostPorts map[string]map[int]bool) []SubnetInfo {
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
		prefix := subnetPrefix(h.IP)
		if prefix == "" {
			continue
		}
		agg, ok := aggs[prefix]
		if !ok {
			agg = &subnetAgg{portDist: make(map[int]int)}
			aggs[prefix] = agg
		}
		agg.hosts++
		agg.ports += h.PortCount
		agg.services += h.ServiceCount
		agg.vulns += h.VulnCount
		// 热点端口：该网段内每台主机开放该端口则 +1
		for port := range hostPorts[h.IP] {
			agg.portDist[port]++
		}
	}
	if len(aggs) <= 1 {
		return nil
	}

	out := make([]SubnetInfo, 0, len(aggs))
	for prefix, agg := range aggs {
		si := SubnetInfo{
			Prefix:   prefix,
			Hosts:    agg.hosts,
			Ports:    agg.ports,
			Services: agg.services,
			Vulns:    agg.vulns,
		}
		si.TopPort = topPortOf(agg.portDist)
		out = append(out, si)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hosts == out[j].Hosts {
			return out[i].Prefix < out[j].Prefix
		}
		return out[i].Hosts > out[j].Hosts
	})
	for i := range out {
		out[i].Rank = i + 1
	}
	return out
}

// subnetPrefix 提取点分 IPv4 的 /24 前缀。
func subnetPrefix(host string) string {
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
	}
	return parts[0] + "." + parts[1] + "." + parts[2]
}

// topPortOf 返回出现最多的端口（并列取较小端口）。
func topPortOf(dist map[int]int) int {
	best, bestCount := 0, 0
	for port, count := range dist {
		if count > bestCount || (count == bestCount && port < best && port > 0) {
			best, bestCount = port, count
		}
	}
	return best
}

func firstResultTime(results []*result.Result) time.Time {
	var first time.Time
	for _, r := range results {
		if r == nil || r.Time.IsZero() {
			continue
		}
		if first.IsZero() || r.Time.Before(first) {
			first = r.Time
		}
	}
	return first
}

// sortData 统一排序：主机按漏洞数>风险>端口数>IP，服务按 host/port，
// 漏洞按严重度>IP/port，高风险端口按风险>IP/port。
func sortData(data *ReportData) {
	if data == nil {
		return
	}
	sort.Slice(data.Hosts, func(i, j int) bool {
		if data.Hosts[i].VulnCount != data.Hosts[j].VulnCount {
			return data.Hosts[i].VulnCount > data.Hosts[j].VulnCount
		}
		if riskValue(data.Hosts[i].RiskLevel) != riskValue(data.Hosts[j].RiskLevel) {
			return riskValue(data.Hosts[i].RiskLevel) > riskValue(data.Hosts[j].RiskLevel)
		}
		if data.Hosts[i].PortCount != data.Hosts[j].PortCount {
			return data.Hosts[i].PortCount > data.Hosts[j].PortCount
		}
		return data.Hosts[i].IP < data.Hosts[j].IP
	})
	sort.Slice(data.Services, func(i, j int) bool {
		if data.Services[i].Host == data.Services[j].Host {
			return data.Services[i].Port < data.Services[j].Port
		}
		return data.Services[i].Host < data.Services[j].Host
	})
	sort.Slice(data.Vulns, func(i, j int) bool {
		if severityRank(data.Vulns[i].Severity) != severityRank(data.Vulns[j].Severity) {
			return severityRank(data.Vulns[i].Severity) > severityRank(data.Vulns[j].Severity)
		}
		if data.Vulns[i].IP == data.Vulns[j].IP {
			return data.Vulns[i].Port < data.Vulns[j].Port
		}
		return data.Vulns[i].IP < data.Vulns[j].IP
	})
	sort.Slice(data.HighRiskPorts, func(i, j int) bool {
		if riskValue(data.HighRiskPorts[i].RiskLevel) != riskValue(data.HighRiskPorts[j].RiskLevel) {
			return riskValue(data.HighRiskPorts[i].RiskLevel) > riskValue(data.HighRiskPorts[j].RiskLevel)
		}
		if data.HighRiskPorts[i].IP == data.HighRiskPorts[j].IP {
			return data.HighRiskPorts[i].Port < data.HighRiskPorts[j].Port
		}
		return data.HighRiskPorts[i].IP < data.HighRiskPorts[j].IP
	})
}

// riskValue 风险等级排序权重（高危 4 > 中危 3 > 低危 2 > 安全 1）。
func riskValue(level string) int {
	switch level {
	case "高危", "critical":
		return 4
	case "中危", "high":
		return 3
	case "低危", "medium":
		return 2
	default:
		return 1
	}
}

func severityRank(severity string) int {
	switch severity {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// hostRiskLevel 主机风险分级：有漏洞=高危，有高风险端口=中危，有端口=低危，否则安全。
func hostRiskLevel(host *HostInfo, hasHighRiskPort bool) string {
	if host == nil {
		return "安全"
	}
	switch {
	case host.VulnCount > 0:
		return "高危"
	case hasHighRiskPort:
		return "中危"
	case host.PortCount > 0:
		return "低危"
	default:
		return "安全"
	}
}

func serviceInfoFromResult(r *result.Result) ServiceInfo {
	return ServiceInfo{
		Name:                  detailString(r.Details, "service"),
		Version:               detailString(r.Details, "version"),
		Host:                  r.Host,
		Port:                  r.Port,
		Title:                 detailString(r.Details, "title"),
		Server:                detailString(r.Details, "server"),
		Status:                firstDetailString(r.Details, "status", "status_code"),
		URL:                   detailString(r.Details, "url"),
		Fingerprints:          detailStringSlice(r.Details, "fingerprints"),
		FingerprintHits:       detailStringSlice(r.Details, "fingerprint_hits"),
		FingerprintCategories: detailCategoryString(r.Details, "fingerprint_categories"),
		FaviconMMH3:           detailString(r.Details, "favicon_mmh3"),
		FaviconMD5:            detailString(r.Details, "favicon_md5"),
	}
}

func vulnInfoFromResult(r *result.Result) VulnInfo {
	return VulnInfo{
		IP:         r.Host,
		Port:       r.Port,
		Service:    firstDetailString(r.Details, "service", "plugin"),
		Type:       firstDetailString(r.Details, "type", "vuln_id", "template_id"),
		Severity:   firstDetailString(r.Details, "severity", "level"),
		Detail:     firstDetailString(r.Details, "detail", "evidence"),
		Discovered: r.Time,
	}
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

func detailStringSlice(details map[string]any, key string) []string {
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

func detailCategoryString(details map[string]any, key string) string {
	if details == nil {
		return ""
	}
	switch v := details[key].(type) {
	case map[string][]string:
		return formatCategoryMap(v)
	case map[string]any:
		out := make(map[string][]string, len(v))
		for cat, raw := range v {
			out[cat] = append(out[cat], detailValueToStringSlice(raw)...)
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

func detailValueToStringSlice(value any) []string {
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
		values := sortedStringSet(grouped[key])
		if len(values) == 0 {
			continue
		}
		parts = append(parts, key+":"+strings.Join(values, ","))
	}
	return strings.Join(parts, "; ")
}

func sortedStringSet(values []string) []string {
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

// isHighRiskPort 高风险服务端口字典（报告分级用）。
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

// OutputPath 将输出文件路径替换为指定扩展名（无扩展名时直接追加）。
// outputPath 为空时返回空串（原 cmd/ascan getReportPath）。
func OutputPath(outputPath, ext string) string {
	if outputPath == "" {
		return ""
	}
	// 替换扩展名
	dir := filepath.Dir(outputPath)
	base := filepath.Base(outputPath)
	// 移除旧扩展名
	for i := len(base) - 1; i >= 0; i-- {
		if base[i] == '.' {
			base = base[:i]
			break
		}
	}
	return filepath.Join(dir, base+ext)
}
