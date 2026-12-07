package pipeline

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/progress"
	"ascan/internal/result"
	"ascan/internal/scanopt"
	"ascan/internal/store"
	"context"
	"errors"
)

var (
	ErrStageTimeout = errors.New("stage timeout")
	ErrScanPaused   = errors.New("scan paused")
	ErrScanStopped  = errors.New("scan stopped")
)

type Stage interface {
	Name() string
	Run(ctx *Context) error
}

type Context struct {
	RunContext context.Context

	Config    *config.ScanConfig
	Logger    *log.Logger
	Collector *result.Collector
	Store     *store.DB
	ScanID    int64

	AliveHosts []string
	OpenPorts  []PortResult
	Services   []ServiceResult
	WebAssets  []WebAsset
	// Updated atomically by plugin workers; nonzero means results are partial.
	IncompleteChecks int64

	// Phase 9: 大规模扫描优化组件
	ConnPool  *scanopt.ConnPool        // TCP 连接池
	DNSCache  *scanopt.DNSCache        // DNS 查询缓存
	Scheduler *scanopt.PluginScheduler // 插件优先级调度器

	// D.4: 代理拨号器
	ProxyDialer scanopt.ProxyDialer // SOCKS5/HTTP 代理拨号器

	// Phase 12: 进度跟踪
	Tracker *progress.Tracker

	// P14-L7: 断点恢复
	SkipDiscovery bool         // 跳过 Discovery（恢复模式，AliveHosts 已从 checkpoint 注入）
	Resume        *ResumeState // PortScan 断点坐标（nil 表示全新扫描）
}

// ResumeState P14-L7: PortScan 断点恢复状态。
// 由 portscan 包写入 checkpoints 表并解析加载；main 注入 Context。
// 坐标语义与 taskIterator 一致：Next() 将从 hosts[IterHostIdx] × ports[IterPortIdx] 继续。
type ResumeState struct {
	Stage            string   `json:"stage"`
	Version          int      `json:"version"`
	Hosts            []string `json:"hosts"`    // 迭代器输入的存活主机列表（预筛后）
	HostsFingerprint string   `json:"hosts_fp"` // 主机列表指纹（FNV-1a）
	PortsFingerprint string   `json:"ports_fp"` // 排序后端口列表指纹（FNV-1a）
	TotalTasks       int64    `json:"total_tasks"`
	IterHostIdx      int      `json:"iter_host_idx"`
	IterPortIdx      int      `json:"iter_port_idx"`
	CompletedTasks   int64    `json:"completed_tasks"`
	OpenPorts        int64    `json:"open_ports"`
	Errors           int64    `json:"errors"`
	Timeouts         int64    `json:"timeouts"`
	Batch            int      `json:"batch"`
	TotalBatch       int      `json:"total_batch"`
}

func (ctx *Context) ControlError() error {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return nil
	}
	status, err := ctx.Store.GetScanStatus(ctx.ScanID)
	if err != nil {
		return nil
	}
	switch status {
	case "paused":
		return ErrScanPaused
	case "stopped":
		return ErrScanStopped
	default:
		return nil
	}
}

func (ctx *Context) BaseContext() context.Context {
	if ctx != nil && ctx.RunContext != nil {
		return ctx.RunContext
	}
	return context.Background()
}

type PortResult struct {
	Host string
	Port int
	// Suspected P14-L9: 深验证发现回显特征（连接成功但无应用层数据），
	// 结果保留但标记，透明代理环境下报告可据此甄别假开放。
	Suspected bool
	// Protocol P14-L10: 结果协议来源，"tcp"（默认）或 "udp"。
	// UDP 开放结果保留在本列表但不进入 ServiceScan TCP 服务探测（service.go 按 protocol 过滤）。
	Protocol string
}

type ServiceResult struct {
	Host    string
	Port    int
	Service string
	Version string
	Banner  string
	Extras  map[string]string
}

// WebAsset 独立的 Web 资产识别结果（P6）
// 由 WebScan 阶段生成，供 WebPocScan 阶段消费，并写入统一 Result/Store/Report。
type WebAsset struct {
	URL                   string
	Host                  string
	Port                  int
	Scheme                string
	Title                 string
	StatusCode            int
	ContentLength         int
	Server                string
	RedirectURL           string
	FaviconMMH3           string
	FaviconMD5            string
	BodyMD5               string
	Fingerprints          []string
	FingerprintHits       []string
	FingerprintCategories map[string][]string
	FingerprintRequests   int
	FingerprintErrors     int
	Source                string // "service" 或 "url"
}
