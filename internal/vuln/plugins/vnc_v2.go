package Plugins

/*
vnc_v2.go - VNC 原生插件（PluginContext 驱动）

从 VNC.go（Common 全局变量版）迁移：
- 密码-only 字典爆破（VNC 认证无用户名）
- ctx 全程贯穿：拨号用 ctx 派生超时；go-vnc 不支持 ctx，
  认证操作在 goroutine+select 下收敛，取消时关闭连接立即返回
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"net"
	"time"

	"github.com/mitchellh/go-vnc"
)

// vncConnect 是 VNC 单密码尝试的函数变量，测试中可替换。
var vncConnect = vncConnectV2

// VncScanV2 原生 VNC 弱口令检测插件入口。
func VncScanV2(ctx *vuln.PluginContext) error {
	if ctx == nil || ctx.Config == nil || ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)
	accessor.LogDebug(fmt.Sprintf("开始扫描 %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}

	// VNC 无用户名：直接以密码列表作为凭据序列。
	passwords := ctx.Config.Passwords
	if len(passwords) == 0 {
		accessor.LogDebug("VNC 密码字典为空，跳过爆破")
		return nil
	}
	credentials := buildUserPassCredentials([]string{"vnc"}, passwords, func(_ string, pass string) VncCredential {
		return VncCredential{Password: pass}
	})
	accessor.LogDebug(fmt.Sprintf("开始尝试密码组合 (总密码数: %d)", len(credentials)))

	hit, found := runBrutePool(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred VncCredential) bool {
		ok, err := vncTryCredentialV2(runCtx, ctx, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试密码 %s 失败: %v", cred.Password, err))
		}
		return ok
	})

	if found {
		logAndSaveVncSuccessV2(ctx, target, hit.Password)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个密码，未发现有效凭据", len(credentials)))
	return nil
}

// VncCredential 表示一个VNC凭据（原定义于 VNC.go）。
type VncCredential struct {
	Password string
}

// vncTryCredentialV2 单密码尝试（含可取消重试）。
func vncTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, pass string, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return vncConnect(attemptCtx, pluginCtx, pass, timeout)
	})
}

// vncConnectV2 建立 VNC 连接并尝试密码认证。
func vncConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, pass string, timeout time.Duration) (bool, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%v:%v", pluginCtx.Target.Host, pluginCtx.Target.Port))
	if err != nil {
		return false, err
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}

	doneChan := make(chan struct {
		success bool
		err     error
	}, 1)

	go func() {
		config := &vnc.ClientConfig{
			Auth: []vnc.ClientAuth{
				&vnc.PasswordAuth{Password: pass},
			},
		}
		client, err := vnc.Client(conn, config)
		if err != nil {
			select {
			case <-ctx.Done():
			case doneChan <- struct {
				success bool
				err     error
			}{false, err}:
			}
			return
		}
		defer client.Close()
		select {
		case <-ctx.Done():
		case doneChan <- struct {
			success bool
			err     error
		}{true, nil}:
		}
	}()

	select {
	case result := <-doneChan:
		return result.success, result.err
	case <-ctx.Done():
		// 关闭连接以中断阻塞中的握手。
		conn.Close()
		return false, ctx.Err()
	}
}

// logAndSaveVncSuccessV2 记录并保存命中结果。
func logAndSaveVncSuccessV2(ctx *vuln.PluginContext, target, password string) {
	accessor := NewAccessor(ctx)
	accessor.LogSuccess(fmt.Sprintf("vnc://%s 密码: %s", target, password))
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable",
		fmt.Sprintf("service=vnc;type=weak-password;password=%s", password))
}
