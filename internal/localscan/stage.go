package localscan

import (
	"ascan/Common"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"strings"
	"time"
)

// Stage 本地扫描阶段（P9）。
// 与远程资产扫描完全分离：只在本机执行，且默认只允许 info 类能力。
type Stage struct{}

func NewStage() *Stage { return &Stage{} }

func (s *Stage) Name() string { return "LocalScan" }

// Run 执行本地插件。插件选择：
//   - -m 显式插件名（localinfo、dcinfo、systeminfo...）：执行对应插件，
//     credential/persistence/shell/cleanup 类执行前输出风险提示。
//   - -m 缺省或为 all：只执行默认 info 类插件（systeminfo/netinfo/procinfo）。
func (s *Stage) Run(ctx *pipeline.Context) error {
	if ctx == nil || ctx.Config == nil || !ctx.Config.LocalMode {
		return nil
	}
	if ctx.Logger != nil {
		ctx.Logger.Base("本地扫描阶段开始 (LocalScan)")
	}

	names := selectedPluginNames(ctx)
	if len(names) == 0 {
		if ctx.Logger != nil {
			ctx.Logger.Base("未选择本地插件，跳过（可用 -m systeminfo,netinfo,... 指定）")
		}
		return nil
	}

	executed := 0
	for _, name := range names {
		if err := ctx.ControlError(); err != nil {
			return err
		}
		p, ok := resolveByName(name)
		if !ok {
			if ctx.Logger != nil {
				ctx.Logger.Basef("本地插件 %s 未注册，跳过", name)
			}
			continue
		}
		if !isLocalPlugin(p) {
			if ctx.Logger != nil {
				ctx.Logger.Basef("插件 %s 不是本地插件，本地模式下跳过", name)
			}
			continue
		}
		if err := runLocalPlugin(ctx, p); err != nil {
			if ctx.Logger != nil {
				ctx.Logger.Debugf("本地插件 %s 执行异常: %v", name, err)
			}
		}
		executed++
	}

	if ctx.Logger != nil {
		ctx.Logger.Basef("本地扫描完成，执行 %d 个本地插件", executed)
	}
	return nil
}

// selectedPluginNames 根据 ScanMode 决定要执行的本地插件。
func selectedPluginNames(ctx *pipeline.Context) []string {
	mode := strings.TrimSpace(ctx.Config.ScanMode)
	if mode == "" || mode == "all" {
		return append([]string(nil), defaultInfoPlugins...)
	}
	// 需要注册表全量匹配（含历史本地插件名），只保留本地类型
	var names []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(mode, ",") {
		name := strings.TrimSpace(part)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		if p, ok := resolveByName(name); ok && isLocalPlugin(p) {
			names = append(names, name)
		}
	}
	return names
}

// runLocalPlugin 在独立超时上下文内执行单个本地插件，并做风险提示/panic 隔离。
// P14 回归加固：credential 及以上能力类插件需要二级风险确认（local.allow_high_risk 配置项，
// 默认关闭），仅 -m 显式指定不再足以执行；同时取消上下文贯穿（Common.ScanContext）。
func runLocalPlugin(ctx *pipeline.Context, p vuln.Plugin) error {
	capability := capabilityOf(p)
	if capability != "" && capability != vuln.CapInfo {
		confirmed := ctx.Config.LocalAllowHighRisk
		if !confirmed {
			msg := fmt.Sprintf("本地插件 %s 能力类型=%s：已被二级风险确认拦截（默认仅 info 类执行；确需执行时在配置文件设置 local.allow_high_risk: true）", p.Name(), capability)
			if ctx.Logger != nil {
				ctx.Logger.Basef("[!] %s", msg)
			}
			storeLocalLog(ctx, "WARN", msg)
			return nil // 不算失败，按拦截处理
		}
		if ctx.Logger != nil {
			ctx.Logger.Basef("[!] 本地插件 %s 能力类型=%s：涉及凭据/敏感/写入/执行类动作，必须获得授权；已通过二级风险确认执行",
				p.Name(), capability)
		}
	}

	timeout := 45 * time.Second
	if ctx.Config != nil && ctx.Config.GlobalTimeout > 0 && ctx.Config.GlobalTimeout/2 < timeout {
		timeout = ctx.Config.GlobalTimeout / 2
	}

	// P14 回归加固：优先从扫描级取消上下文派生（暂停/停止贯穿本地插件）。
	parent := Common.ScanContext()
	if parent == context.Background() {
		parent = ctx.BaseContext()
	}
	runCtx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	pctx := &vuln.PluginContext{
		Context:    runCtx,
		Target:     pipeline.ServiceResult{Host: localHostLabel(), Service: "local"},
		Config:     ctx.Config,
		Logger:     ctx.Logger,
		Collector:  ctx.Collector,
		Store:      ctx.Store,
		ScanID:     ctx.ScanID,
		PluginName: p.Name(),
	}

	if ctx.Logger != nil {
		ctx.Logger.Basef("本地插件 %s (capability=%s) 开始", p.Name(), valueOrNA(capability))
	}
	start := time.Now()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("panic: %v", r)
			}
		}()
		done <- p.Run(pctx)
	}()

	select {
	case err := <-done:
		if ctx.Logger != nil {
			if err != nil {
				ctx.Logger.Debugf("本地插件 %s 错误: %v", p.Name(), err)
			} else {
				ctx.Logger.Basef("本地插件 %s 完成 (%v)", p.Name(), time.Since(start).Round(time.Millisecond))
			}
		}
		if err != nil {
			storeLocalLog(ctx, log.LevelError, fmt.Sprintf("本地插件 %s 错误: %v", p.Name(), err))
		}
		return err
	case <-runCtx.Done():
		msg := fmt.Sprintf("本地插件 %s 超时(%v)", p.Name(), timeout)
		if ctx.Logger != nil {
			ctx.Logger.Basef("[!] %s", msg)
		}
		storeLocalLog(ctx, log.LevelError, msg)
		return runCtx.Err()
	}
}

// storeLocalLog 将本地阶段日志写入 scan_logs（存在扫描记录时）。
func storeLocalLog(ctx *pipeline.Context, level, msg string) {
	if ctx == nil || ctx.Store == nil || ctx.ScanID <= 0 || msg == "" {
		return
	}
	_ = ctx.Store.AddLog(ctx.ScanID, level, "LocalScan", msg)
}

func valueOrNA(v string) string {
	if v == "" {
		return "n/a"
	}
	return v
}
