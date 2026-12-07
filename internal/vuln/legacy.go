package vuln

import (
	"ascan/internal/pipeline"
	"fmt"
	"strconv"
)

// LegacyPlugin 桥接旧版插件到新接口
// 允许现有 Plugins/ 目录下的函数直接注册使用
type LegacyPlugin struct {
	PluginName      string
	PluginPorts     []int
	PluginProtocols []string
	PluginTypes     []string
	ScanFunc        func(ctx *PluginContext) error
}

func (p *LegacyPlugin) Name() string        { return p.PluginName }
func (p *LegacyPlugin) Ports() []int        { return p.PluginPorts }
func (p *LegacyPlugin) Protocols() []string { return p.PluginProtocols }
func (p *LegacyPlugin) Types() []string     { return p.PluginTypes }

func (p *LegacyPlugin) Run(ctx *PluginContext) error {
	return p.ScanFunc(ctx)
}

// RegisterLegacy 注册旧式插件的便捷方法
func RegisterLegacy(name string, ports []int, protocols []string, types []string, fn func(ctx *PluginContext) error) {
	Register(name, &LegacyPlugin{
		PluginName:      name,
		PluginPorts:     ports,
		PluginProtocols: protocols,
		PluginTypes:     types,
		ScanFunc:        fn,
	})
}

// HostInfoCompat 构建旧版 HostInfo 兼容结构
// 用于在迁移期间将新 pipeline 数据转换为旧插件可用的格式
type HostInfoCompat struct {
	Host  string
	Ports string
}

func NewHostInfoCompat(svc pipeline.ServiceResult) *HostInfoCompat {
	return &HostInfoCompat{
		Host:  svc.Host,
		Ports: strconv.Itoa(svc.Port),
	}
}

func (h *HostInfoCompat) Address() string {
	return fmt.Sprintf("%s:%s", h.Host, h.Ports)
}
