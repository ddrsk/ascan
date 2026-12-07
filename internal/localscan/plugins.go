package localscan

import (
	"ascan/internal/result"
	"ascan/internal/vuln"
	"fmt"
	"strings"
	"time"
)

// =============================================================================
// 本地原生插件（info 类，默认允许执行）
// =============================================================================

type localPlugin struct {
	name     string
	desc     string
	cap      string
	severity string
	run      func(ctx *vuln.PluginContext) error
}

func (p *localPlugin) Name() string        { return p.name }
func (p *localPlugin) Ports() []int        { return nil }
func (p *localPlugin) Protocols() []string { return nil }
func (p *localPlugin) Types() []string     { return []string{vuln.TypeLocal} }
func (p *localPlugin) Run(ctx *vuln.PluginContext) error {
	if p.run == nil {
		return nil
	}
	return p.run(ctx)
}
func (p *localPlugin) PluginCapability() string { return p.cap }
func (p *localPlugin) Desc() string             { return p.desc }

// LocalInfo 描述已注册本地插件（用于帮助/扫描计划）。
type LocalInfo struct {
	Name       string
	Capability string
	Desc       string
}

// AllLocalInfo 返回当前注册的全部本地插件元数据。
func AllLocalInfo() []LocalInfo {
	var out []LocalInfo
	for _, name := range vuln.GlobalRegistry.All() {
		p, ok := vuln.GlobalRegistry.Get(name)
		if !ok || !isLocalPlugin(p) {
			continue
		}
		info := LocalInfo{Name: p.Name(), Capability: capabilityOf(p)}
		if lp, ok := p.(interface{ Desc() string }); ok {
			info.Desc = lp.Desc()
		}
		out = append(out, info)
	}
	return out
}

// saveLocal 将本地插件发现写入统一 Collector（标记 local 来源与能力类型）。
func saveLocal(ctx *vuln.PluginContext, pluginName, capability, typ, severity, detail string) {
	if ctx == nil || ctx.Collector == nil {
		return
	}
	_ = ctx.Collector.Add(&result.Result{
		Time:   time.Now(),
		Type:   result.VULN,
		Host:   localHostLabel(),
		Status: typ,
		Details: map[string]any{
			"plugin":     pluginName,
			"type":       typ,
			"detail":     detail,
			"severity":   severity,
			"source":     "local",
			"capability": capability,
		},
	})
}

func logLocal(ctx *vuln.PluginContext, format string, args ...any) {
	if ctx != nil && ctx.Logger != nil {
		ctx.Logger.Basef("[%s] %s", ctx.PluginName, fmt.Sprintf(format, args...))
	}
}

// truncateDetail 限制本地采集详情长度，避免报告被撑爆。
func truncateDetail(text string, max int) string {
	text = strings.TrimSpace(text)
	const suffix = " ...(truncated)"
	if len(text) <= max {
		return text
	}
	if len(suffix) >= max {
		return text[:max]
	}
	return text[:max-len(suffix)] + suffix
}

func init() {
	registerLocal(&localPlugin{
		name:     "systeminfo",
		cap:      vuln.CapInfo,
		severity: "info",
		desc:     "操作系统/内核/CPU/内存/运行时长等基础系统信息",
		run: func(ctx *vuln.PluginContext) error {
			lines := collectSystemLines()
			detail := strings.Join(lines, "; ")
			logLocal(ctx, "系统信息: %s", detail)
			saveLocal(ctx, ctx.PluginName, vuln.CapInfo, "local-info", "info", detail)
			return nil
		},
	})
	registerLocal(&localPlugin{
		name:     "netinfo",
		cap:      vuln.CapInfo,
		severity: "info",
		desc:     "网卡/地址/默认网关/DNS 配置",
		run: func(ctx *vuln.PluginContext) error {
			lines := collectNetworkLines()
			detail := strings.Join(lines, "; ")
			logLocal(ctx, "网络信息: %s", detail)
			saveLocal(ctx, ctx.PluginName, vuln.CapInfo, "local-info", "info", detail)
			return nil
		},
	})
	registerLocal(&localPlugin{
		name:     "procinfo",
		cap:      vuln.CapInfo,
		severity: "info",
		desc:     "进程枚举与常见安全软件(EDR/AV/HIDS)识别",
		run: func(ctx *vuln.PluginContext) error {
			display, secHits := collectProcessLines()
			summary := strings.Join(display[:minInt(len(display), 50)], "; ")
			if len(secHits) > 0 {
				summary += "; security_software=" + strings.Join(secHits, ",")
				if ctx.Logger != nil {
					ctx.Logger.Successf("[%s] 发现疑似安全软件进程: %s", ctx.PluginName, strings.Join(secHits, ", "))
				}
			}
			logLocal(ctx, "进程信息: %s", summary)
			saveLocal(ctx, ctx.PluginName, vuln.CapInfo, "local-info", "info", truncateDetail(summary, 4000))
			return nil
		},
	})
}

func registerLocal(p *localPlugin) {
	vuln.Register(p.Name(), p)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
