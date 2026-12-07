package Plugins

/*
ftp_v2.go - FTP 原生插件（PluginContext 驱动）

从 FTP.go（Common 全局变量版）迁移：
- 配置/日志/结果全部走 PluginContext（Accessor + vuln.SaveVuln）
- ctx 全程贯穿：匿名登录、爆破工作池、单次连接与目录枚举
- jlaffaye/ftp 的 Dial 不支持 ctx：单次尝试用 goroutine+select 收敛，
  超时/取消后关闭底层连接立即返回
- 语义保持：匿名 → 字典爆破，"Login incorrect" 不重试，
  "too many connections" 等待后重试
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jlaffaye/ftp"
)

// ftpConnect 是 FTP 单凭据尝试的函数变量，测试中可替换。
var ftpConnect = ftpConnectV2

// FtpScanV2 原生 FTP 弱口令/匿名登录检测插件入口。
func FtpScanV2(ctx *vuln.PluginContext) error {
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

	// 匿名登录探测（与旧版一致）。
	anonymous, _, anonErr := ftpTryCredentialV2(parentCtx, ctx, "anonymous", "", ctx.Config.Timeout, 1)
	if anonErr != nil && parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if anonymous {
		logAndSaveFtpSuccessV2(ctx, target, "anonymous", "", true, nil)
		return nil
	}

	users := accessor.Userdict("ftp")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) FtpCredential {
		return FtpCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("FTP 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	type ftpHit struct {
		cred FtpCredential
		dirs []string
	}
	hit, found := runBrutePoolResult(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred FtpCredential) (ftpHit, bool) {
		ok, dirs, err := ftpTryCredentialV2(runCtx, ctx, cred.Username, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return ftpHit{cred: cred, dirs: dirs}, ok
	})
	if found {
		logAndSaveFtpSuccessV2(ctx, target, hit.cred.Username, hit.cred.Password, false, hit.dirs)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// FtpCredential 表示一个FTP凭据（原定义于 FTP.go，迁移后归 ftp_v2.go 所有）。
type FtpCredential struct {
	Username string
	Password string
}

// ftpTryCredentialV2 单凭据尝试（含可取消重试与 FTP 特有错误分类）。
func ftpTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration, maxRetries int) (bool, []string, error) {
	if maxRetries < 1 {
		maxRetries = 1
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var lastErr error
	for retry := 0; retry < maxRetries; retry++ {
		if ctx.Err() != nil {
			return false, nil, ctx.Err()
		}
		if retry > 0 {
			select {
			case <-ctx.Done():
				return false, nil, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		success, dirs, err := ftpConnect(attemptCtx, pluginCtx, user, pass, timeout)
		cancel()

		if success {
			return true, dirs, nil
		}
		if err == nil {
			return false, nil, nil
		}
		lastErr = err
		if err != nil {
			if ctx.Err() != nil {
				return false, nil, ctx.Err()
			}
			msg := err.Error()
			// 登录错误不重试。
			if strings.Contains(msg, "Login incorrect") {
				return false, nil, err
			}
			// 连接数过多：等待后重试。
			if strings.Contains(msg, "too many connections") {
				accessor := NewAccessor(pluginCtx)
				accessor.LogDebug("连接数过多，等待5秒...")
				select {
				case <-ctx.Done():
					return false, nil, ctx.Err()
				case <-time.After(5 * time.Second):
				}
				continue
			}
			if !isNetworkRetryableError(err) {
				return false, nil, err
			}
		}
	}
	return false, nil, lastErr
}

// ftpConnectV2 建立FTP连接并尝试登录，成功时枚举根目录前 6 项。
// jlaffaye/ftp v0.2.0 支持 DialWithContext：整条控制连接随 attemptCtx 取消/超时。
func ftpConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, []string, error) {
	addr := fmt.Sprintf("%v:%v", pluginCtx.Target.Host, pluginCtx.Target.Port)

	// DialWithContext 是 DialOption：Dial(addr, option) 返回 (*ServerConn, error)，
	// 拨号 deadline 由 ctx 派生。
	conn, err := ftp.Dial(addr, ftp.DialWithContext(ctx))
	if err != nil {
		return false, nil, err
	}
	defer conn.Quit()

	if err := conn.Login(user, pass); err != nil {
		return false, nil, err
	}

	var directories []string
	if entries, err := conn.List(""); err == nil && len(entries) > 0 {
		n := len(entries)
		if n > 6 {
			n = 6
		}
		directories = make([]string, 0, n)
		for i := 0; i < n; i++ {
			name := entries[i].Name
			if len(name) > 50 {
				name = name[:50]
			}
			directories = append(directories, name)
		}
	}
	_ = conn.Quit()
	return true, directories, nil
}

// logAndSaveFtpSuccessV2 记录并保存命中结果。
func logAndSaveFtpSuccessV2(ctx *vuln.PluginContext, target, username, password string, anonymous bool, directories []string) {
	accessor := NewAccessor(ctx)
	var detail string
	if anonymous {
		accessor.LogSuccess(fmt.Sprintf("FTP服务 %s 匿名登录成功!", target))
		detail = "service=ftp;type=anonymous-login;username=anonymous"
	} else {
		accessor.LogSuccess(fmt.Sprintf("FTP服务 %s 成功爆破 用户名: %s 密码: %s", target, username, password))
		detail = fmt.Sprintf("service=ftp;type=weak-password;username=%s;password=%s", username, password)
	}
	if len(directories) > 0 {
		detail += fmt.Sprintf(";directories=%v", directories)
	}
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable", detail)
}
