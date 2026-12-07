package config

/*
language.go - 多语言支持

解决的问题：
- 日志消息仅支持中文
- 国际化需求

设计原则：
- 基于 Language 配置切换中英文
- 消息键值对存储
- 默认中文
*/

import (
	"fmt"
	"sync"
)

// Messages 消息存储
var (
	messages   map[string]map[string]string
	mu         sync.RWMutex
	currentLang string
)

func init() {
	messages = map[string]map[string]string{
		"zh": {
			// 通用
			"scan_started":           "扫描开始",
			"scan_completed":         "扫描完成",
			"scan_failed":            "扫描失败",
			"no_targets":             "无目标主机",
			"no_alive_hosts":         "无存活主机",
			"no_open_ports":          "无开放端口",
			"no_services":            "无目标服务",
			"no_plugins":             "无可用插件",
			"pipeline_started":       "Pipeline 开始",
			"pipeline_completed":     "Pipeline 完成",
			"stage_started":          "阶段开始: %s",
			"stage_completed":        "阶段完成: %s, 耗时 %v",

			// Discovery
			"alive_detection":        "存活检测中",
			"fast_alive_probing":     "快速探活",
			"icmp_probing":           "ICMP 探测",
			"ping_probing":           "Ping 探测",
			"alive_hosts":            "存活主机: %d/%d",
			"subnet_filter":          "网段预筛: %d 个子网, %d 台主机",
			"subnet_filter_done":     "网段预筛完成: %d 个存活子网, 跳过 %d 个空子网",

			// PortScan
			"port_scan_started":      "端口扫描开始",
			"port_scan_completed":    "端口扫描完成",
			"port_scan_progress":     "端口扫描进度 %s%% (%d/%d)",
			"port_open":              "端口开放 %s",
			"found_open_ports":       "发现 %d 个开放端口",
			"tier_scanning":          "[Tier %d/4] %s 扫描中: %d 端口 × %d 主机",
			"tier_completed":         "[Tier %d/4] %s 完成: %d 个开放端口",
			"tier_skipping":          "[Tier %d/4] %s: 开放端口低于阈值, 跳过后续阶段",

			// ServiceScan
			"service_scan":           "服务识别中",
			"full_service_scan":      "完整服务探测（指纹引擎）",
			"service_identified":     "协议识别完成, 识别 %d/%d 个服务",

			// VulnScan
			"vuln_scan":              "漏洞扫描中",
			"vuln_scan_completed":    "漏洞扫描完成, 执行 %d 个任务",
			"plugin_timeout":         "插件 %s 扫描 %s:%d 超时",
			"plugin_error":           "插件 %s 扫描 %s:%d 错误: %v",
			"plugin_panic":           "插件 %s panic: %v",

			// Scheduler
			"info_collection":        "信息收集",
			"vuln_detection":         "漏洞检测",
			"brute_force":            "弱口令爆破",
			"deep_fingerprint":       "深度探测",
			"tier_tasks":             "[%s] 插件: %d, 任务: %d, 并发: %d",
			"tier_completed_log":     "[%s] 完成",

			// Report
			"report_summary":         "扫描报告摘要",
			"total_hosts":            "主机总数: %d",
			"total_ports":            "端口总数: %d",
			"total_vulns":            "漏洞总数: %d",
			"risk_distribution":      "风险分布",
			"critical":               "严重",
			"high":                   "高危",
			"medium":                 "中危",
			"low":                    "低危",
			"info_level":             "信息",

			// Output
			"results_saved":          "结果已保存: %s",
			"html_report_saved":      "HTML报告已保存: %s",
			"xlsx_report_saved":      "XLSX报告已保存: %s",
			"txt_report_saved":       "TXT报告已保存: %s",
			"scan_paused":            "收到中断信号，保存已扫描结果...",
			"results_preserved":      "结果已保存，退出",

			// Errors
			"param_error":            "参数错误: %v",
			"db_open_failed":         "打开数据库失败: %v",
			"scan_not_found":         "找不到扫描记录 #%d",
			"resume_failed":          "恢复扫描失败: %v",

			// Concurrent Pipeline
			"concurrent_pipeline":    "启用并行流水线: %d 个网段, 并行度=%d",
			"subnet_started":         "[subnet %s] 开始: %d 台主机",
			"subnet_completed":       "[subnet %s] 完成: %d 主机, %d 开放端口, %d 服务, 耗时 %v",
		},
		"en": {
			// General
			"scan_started":           "Scan started",
			"scan_completed":         "Scan completed",
			"scan_failed":            "Scan failed",
			"no_targets":             "No target hosts",
			"no_alive_hosts":         "No alive hosts",
			"no_open_ports":          "No open ports",
			"no_services":            "No target services",
			"no_plugins":             "No available plugins",
			"pipeline_started":       "Pipeline started",
			"pipeline_completed":     "Pipeline completed",
			"stage_started":          "Stage started: %s",
			"stage_completed":        "Stage completed: %s, cost %v",

			// Discovery
			"alive_detection":        "Alive detection",
			"fast_alive_probing":     "Fast alive probing",
			"icmp_probing":           "ICMP probing",
			"ping_probing":           "Ping probing",
			"alive_hosts":            "Alive hosts: %d/%d",
			"subnet_filter":          "Subnet filter: %d subnets, %d hosts",
			"subnet_filter_done":     "Subnet filter done: %d alive subnets, skipped %d empty subnets",

			// PortScan
			"port_scan_started":      "Port scan started",
			"port_scan_completed":    "Port scan completed",
			"port_scan_progress":     "Port scan progress %s%% (%d/%d)",
			"port_open":              "Port open %s",
			"found_open_ports":       "Found %d open ports",
			"tier_scanning":          "[Tier %d/4] %s scanning: %d ports × %d hosts",
			"tier_completed":         "[Tier %d/4] %s completed: %d open ports",
			"tier_skipping":          "[Tier %d/4] %s: open ports below threshold, skipping remaining",

			// ServiceScan
			"service_scan":           "Service identification",
			"full_service_scan":      "Full service detection (fingerprint engine)",
			"service_identified":     "Service identification done, identified %d/%d services",

			// VulnScan
			"vuln_scan":              "Vulnerability scanning",
			"vuln_scan_completed":    "Vuln scan completed, executed %d tasks",
			"plugin_timeout":         "Plugin %s scan %s:%d timeout",
			"plugin_error":           "Plugin %s scan %s:%d error: %v",
			"plugin_panic":           "Plugin %s panic: %v",

			// Scheduler
			"info_collection":        "Info Collection",
			"vuln_detection":         "Vuln Detection",
			"brute_force":            "Brute Force",
			"deep_fingerprint":       "Deep Fingerprint",
			"tier_tasks":             "[%s] plugins: %d, tasks: %d, concurrency: %d",
			"tier_completed_log":     "[%s] completed",

			// Report
			"report_summary":         "Scan Report Summary",
			"total_hosts":            "Total hosts: %d",
			"total_ports":            "Total ports: %d",
			"total_vulns":            "Total vulns: %d",
			"risk_distribution":      "Risk Distribution",
			"critical":               "Critical",
			"high":                   "High",
			"medium":                 "Medium",
			"low":                    "Low",
			"info_level":             "Info",

			// Output
			"results_saved":          "Results saved: %s",
			"html_report_saved":      "HTML report saved: %s",
			"xlsx_report_saved":      "XLSX report saved: %s",
			"txt_report_saved":       "TXT report saved: %s",
			"scan_paused":            "Interrupt received, saving scan results...",
			"results_preserved":      "Results saved, exiting",

			// Errors
			"param_error":            "Parameter error: %v",
			"db_open_failed":         "Failed to open database: %v",
			"scan_not_found":         "Scan record #%d not found",
			"resume_failed":          "Resume scan failed: %v",

			// Concurrent Pipeline
			"concurrent_pipeline":    "Concurrent pipeline enabled: %d subnets, parallelism=%d",
			"subnet_started":         "[subnet %s] started: %d hosts",
			"subnet_completed":       "[subnet %s] completed: %d hosts, %d open_ports, %d services, cost %v",
		},
	}
	currentLang = "zh"
}

// SetLanguage 设置当前语言
func SetLanguage(lang string) {
	mu.Lock()
	defer mu.Unlock()
	if lang == "en" || lang == "zh" {
		currentLang = lang
	}
}

// GetLanguage 获取当前语言
func GetLanguage() string {
	mu.RLock()
	defer mu.RUnlock()
	return currentLang
}

// Msg 获取翻译消息
func Msg(key string, args ...interface{}) string {
	mu.RLock()
	defer mu.RUnlock()

	lang, ok := messages[currentLang]
	if !ok {
		lang = messages["zh"]
	}

	msg, ok := lang[key]
	if !ok {
		// 回退到中文
		if zh, ok := messages["zh"]; ok {
			msg = zh[key]
		}
		if msg == "" {
			return key
		}
	}

	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

// MsgWithLang 使用指定语言获取消息
func MsgWithLang(lang, key string, args ...interface{}) string {
	mu.RLock()
	defer mu.RUnlock()

	langMap, ok := messages[lang]
	if !ok {
		langMap = messages["zh"]
	}

	msg, ok := langMap[key]
	if !ok {
		if zh, ok := messages["zh"]; ok {
			msg = zh[key]
		}
		if msg == "" {
			return key
		}
	}

	if len(args) > 0 {
		return fmt.Sprintf(msg, args...)
	}
	return msg
}

// SupportedLanguages 返回支持的语言列表
func SupportedLanguages() []string {
	return []string{"zh", "en"}
}
