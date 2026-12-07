// Package localscan 提供本地（本机）插件扫描阶段（P9）。
//
// 设计原则：
//   - 本地插件与远程端口扫描完全分离，只通过 LocalStage 执行。
//   - 每个本地插件声明能力类型：info/credential/persistence/shell/cleanup。
//   - 默认只执行 info 类低风险信息收集；凭据/权限维持/Shell/清理类必须
//     通过 -m 显式指定插件名，执行前输出风险提示。
//   - 结果写入统一 Collector，并在详情中标记 source=local 与 capability。
package localscan

import (
	"ascan/internal/vuln"
	"os"
)

// defaultInfoPlugins 本地模式默认执行的 info 类插件。
var defaultInfoPlugins = []string{"systeminfo", "netinfo", "procinfo"}

// localHostLabel 返回本机标签（主机名优先，fallback 127.0.0.1）。
func localHostLabel() string {
	if host, err := os.Hostname(); err == nil && host != "" {
		return host
	}
	return "127.0.0.1"
}

// infoPluginNames 返回当前注册表中指定插件名的插件对象。
func resolveByName(name string) (vuln.Plugin, bool) {
	return vuln.GlobalRegistry.Get(name)
}

// isLocalPlugin 判断插件是否属于本地类型。
func isLocalPlugin(p vuln.Plugin) bool {
	for _, t := range p.Types() {
		if t == vuln.TypeLocal {
			return true
		}
	}
	return false
}

// capabilityOf 读取插件能力类型。
func capabilityOf(p vuln.Plugin) string {
	return vuln.PluginCapability(p)
}
