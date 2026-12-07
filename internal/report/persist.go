package report

import (
	"ascan/internal/aggregator"
	"ascan/internal/result"
	"ascan/internal/store"
)

// SaveScanReport 从结果收集器聚合后落库（中断/失败路径使用，原 cmd/ascan saveScanReport）。
func SaveScanReport(db *store.DB, scanID int64, collector *result.Collector, status string) {
	if db == nil || scanID <= 0 || collector == nil {
		return
	}
	SaveReport(db, scanID, aggregator.Aggregate(collector.Results()), status)
}

// SaveReport 将聚合报告写入 SQLite（主机资产 + 漏洞 + 服务明细，批量事务提交），
// 并同步扫描状态（原 cmd/ascan saveReport，ROADMAP 4.5 下沉）。
func SaveReport(db *store.DB, scanID int64, rpt *aggregator.Report, status string) {
	if db == nil || scanID <= 0 || rpt == nil {
		return
	}
	_ = db.UpdateScanStatus(scanID, status, rpt.TotalHosts, rpt.TotalPorts, rpt.TotalVulns)

	// P1: 批量写入 — 将主机和漏洞收集后单事务提交
	hostItems := make([]*store.HostBatchItem, 0, len(rpt.Hosts))
	var vulnItems []*store.VulnBatchItem
	var serviceItems []*store.ServiceBatchItem
	for _, h := range rpt.Hosts {
		hostItems = append(hostItems, &store.HostBatchItem{
			Host:      h.Host,
			Ports:     h.Ports,
			Services:  h.Services,
			RiskScore: h.RiskScore,
		})
		for _, v := range h.Vulns {
			vulnItems = append(vulnItems, &store.VulnBatchItem{
				Host:     h.Host,
				Port:     v.Port,
				Service:  v.Service,
				Type:     v.Type,
				Severity: v.Severity,
				Detail:   v.Detail,
			})
		}
		for _, svc := range h.ServiceDetails {
			serviceItems = append(serviceItems, &store.ServiceBatchItem{
				Host:                  svc.Host,
				Port:                  svc.Port,
				Service:               svc.Service,
				Version:               svc.Version,
				Title:                 svc.Title,
				Server:                svc.Server,
				Status:                svc.Status,
				URL:                   svc.URL,
				Fingerprints:          svc.Fingerprints,
				FingerprintHits:       svc.FingerprintHits,
				FingerprintCategories: svc.FingerprintCategories,
				FaviconMMH3:           svc.FaviconMMH3,
				FaviconMD5:            svc.FaviconMD5,
			})
		}
	}
	_ = db.SaveReport(scanID, hostItems, vulnItems)
	_ = db.SaveServiceDetails(scanID, serviceItems)
}
