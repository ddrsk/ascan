package vuln

import (
	"ascan/internal/result"
	"fmt"
	"time"
)

// =============================================================================
// P11: 插件元数据
//
// 可选接口，插件实现后调度器/本地阶段可以据此：
//   - 分类能力（本地：info/credential/persistence/shell/cleanup；服务：detect/credential）
//   - 评估资源权重（默认 1，权重越高越占用时间/连接）
//   - 判断默认是否安全（默认 true；exploit 类必须显式开启）
// =============================================================================

// 本地插件能力类型（P9）。
const (
	CapInfo        = "info"        // 低风险信息收集，默认允许
	CapCredential  = "credential"  // 凭据/敏感信息相关，需显式指定
	CapPersistence = "persistence" // 权限维持，需显式指定
	CapShell       = "shell"       // shell/命令执行，需显式指定
	CapCleanup     = "cleanup"     // 痕迹清理，需显式指定
)

// 服务插件能力类型（P11 元数据）。
const (
	ServiceCapDetect     = "detect"     // 漏洞/未授权检测
	ServiceCapCredential = "credential" // 弱口令/凭据检测
	ServiceCapInfo       = "info"       // 信息收集
)

// CapabilityProvider 可选接口：插件声明能力类型。
type CapabilityProvider interface {
	PluginCapability() string
}

// WeightProvider 可选接口：插件声明资源权重（默认 1）。
type WeightProvider interface {
	PluginWeight() int
}

// RiskProvider 可选接口：插件声明是否属于高风险（默认 false，需显式开关）。
type RiskProvider interface {
	PluginRisky() bool
}

// PluginCapability 读取插件能力，未实现时返回空串。
func PluginCapability(p Plugin) string {
	if cp, ok := p.(CapabilityProvider); ok {
		return cp.PluginCapability()
	}
	return ""
}

// PluginWeight 读取插件权重，未实现时返回 1。
func PluginWeight(p Plugin) int {
	if wp, ok := p.(WeightProvider); ok {
		if w := wp.PluginWeight(); w > 0 {
			return w
		}
	}
	return 1
}

// PluginRisky 读取插件风险标记，未实现时默认 false。
func PluginRisky(p Plugin) bool {
	if rp, ok := p.(RiskProvider); ok {
		return rp.PluginRisky()
	}
	return false
}

// =============================================================================
// P9/P10: 统一结果保存
// =============================================================================

// Finding 通用发现结果（弱口令、未授权、本地信息、利用尝试等）。
type Finding struct {
	Host     string
	Port     int
	Type     string // 结果类型标识：unauthorized / weak-password / local-info / exploit ...
	Detail   string
	Severity string // critical / high / medium / low / info
	Source   string // service / web / local / exploit
	Extra    map[string]any
}

// SaveFinding 通过 PluginContext 保存一条 VULN 结果并输出成功日志。
func SaveFinding(ctx *PluginContext, f Finding) {
	if ctx == nil || ctx.Collector == nil {
		return
	}
	details := map[string]any{
		"plugin": pluginContextName(ctx),
		"type":   f.Type,
		"detail": f.Detail,
	}
	if f.Severity != "" {
		details["severity"] = f.Severity
	}
	if f.Source != "" {
		details["source"] = f.Source
	}
	for k, v := range f.Extra {
		if _, exists := details[k]; !exists {
			details[k] = v
		}
	}
	_ = ctx.Collector.Add(&result.Result{
		Time:    time.Now(),
		Type:    result.VULN,
		Host:    f.Host,
		Port:    f.Port,
		Status:  f.Type,
		Details: details,
	})
	if ctx.Logger != nil {
		ctx.Logger.Successf("%s %s:%d %s", f.Type, f.Host, f.Port, f.Detail)
	}
}

// SaveExploit 保存一次受控利用尝试（P10 审计，P14 回归加固：结构化审计字段）。
// 无论成败都会落库，字段包含 exploit_attempted/exploit_success/evidence/side_effect；
// 同时写一条结构化审计记录到 scan_logs（EXPLOIT 审计通道），可按 scan_id 查询。
func SaveExploit(ctx *PluginContext, exploitID, host string, port int, success bool, evidence, sideEffect string) {
	extra := map[string]any{
		"exploit_id":        exploitID,
		"exploit_attempted": true,
		"exploit_success":   success,
	}
	if sideEffect != "" {
		extra["side_effect"] = sideEffect
	}
	detail := "exploit attempted"
	if success {
		detail = "exploit success"
	}
	severity := "high"
	if success {
		severity = "critical"
	}
	SaveFinding(ctx, Finding{
		Host:     host,
		Port:     port,
		Type:     "exploit-" + exploitID,
		Detail:   detail + " " + evidence,
		Severity: severity,
		Source:   "exploit",
		Extra:    extra,
	})
	// P14 回归加固：结构化审计记录（稳定字段，便于报告与二次处理）。
	LogExploitAudit(ctx, exploitID, host, port, success, evidence, sideEffect)
}

// LogExploitAudit 写一条结构化利用审计日志到 scan_logs。
// 格式固定为 key=value 序列（audit_id/exploit_id/target/success/evidence/side_effect/ts），
// 不依赖插件实现，报告与外部消费方可稳定解析。
func LogExploitAudit(ctx *PluginContext, exploitID, host string, port int, success bool, evidence, sideEffect string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 {
		return
	}
	status := "attempted"
	if success {
		status = "success"
	}
	msg := fmt.Sprintf("audit_id=%d exploit_id=%s target=%s:%d status=%s evidence=%q side_effect=%q",
		time.Now().UnixNano(), exploitID, host, port, status, evidence, sideEffect)
	_ = ctx.Store.AddLog(ctx.ScanID, "WARN", "Exploit", msg)
}
