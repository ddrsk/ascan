package Plugins

/*
telnet_v2.go - Telnet 原生插件（PluginContext 驱动）

从 Telnet.go（Common 全局变量版）迁移：
- 协议客户端（TelnetClient：IAC 协商/服务器类型识别/登录判定）整体保留，
  但拨号改用 ctx 派生超时，登录阶段在 attemptCtx 下执行
- 旧版登录流程内的固定 sleep（2s/3s × 每凭据）是拖尾放大的重要来源，
  本版将其替换为可取消的定时等待：取消时立即返回
- 语义保持：NoAuth（无需认证）单独上报，登录成功/失败判定关键词不变
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"
)

// TelnetScanV2 原生 Telnet 弱口令/未授权检测插件入口。
func TelnetScanV2(ctx *vuln.PluginContext) error {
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

	users := accessor.Userdict("telnet")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) TelnetCredential {
		return TelnetCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("Telnet 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	type telnetHit struct {
		cred   TelnetCredential
		noAuth bool
	}
	hit, found := runBrutePoolResult(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred TelnetCredential) (telnetHit, bool) {
		noAuth, err := telnetTryCredentialV2(runCtx, ctx, cred.Username, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil && !noAuth {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return telnetHit{cred: cred, noAuth: noAuth}, noAuth || err == nil
	})

	if found {
		if hit.noAuth {
			logAndSaveTelnetSuccessV2(ctx, target, "", "", true)
		} else {
			logAndSaveTelnetSuccessV2(ctx, target, hit.cred.Username, hit.cred.Password, false)
		}
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// TelnetCredential 表示一个Telnet凭据（原定义于 Telnet.go）。
type TelnetCredential struct {
	Username string
	Password string
}

// telnetAttemptFn 是单次 Telnet 尝试的函数变量，测试中可替换。
var telnetAttemptFn = telnetAttemptV2

// telnetTryCredentialV2 单凭据尝试（含可取消重试）。
// 返回 noAuth=true 表示服务无需认证（视为命中）。
func telnetTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration, maxRetries int) (noAuth bool, err error) {
	lastNoAuth := false // 单凭据串行重试内安全，无跨任务共享
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	hit, err := tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		noAuth, err := telnetAttemptFn(attemptCtx, pluginCtx, user, pass, timeout)
		lastNoAuth = noAuth
		return noAuth || err == nil, err
	})
	if hit && ctx.Err() == nil {
		return lastNoAuth, nil
	}
	return false, err
}

// telnetAttemptV2 单次 Telnet 连接与登录尝试。
func telnetAttemptV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (noAuth bool, err error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%v:%v", pluginCtx.Target.Host, pluginCtx.Target.Port))
	if err != nil {
		return false, err
	}
	defer conn.Close()

	client := &TelnetClient{
		IPAddr:   pluginCtx.Target.Host,
		Port:     fmt.Sprintf("%v", pluginCtx.Target.Port),
		UserName: user,
		Password: pass,
		conn:     conn,
	}
	defer client.Close()

	select {
	case <-ctx.Done():
		return false, ctx.Err()
	default:
	}

	// 初始化连接（读循环启动 + 等待 banner，可取消）。
	if err := client.initWithContext(ctx); err != nil {
		return false, err
	}
	client.ServerType = client.MakeServerType()
	if client.ServerType == UnauthorizedAccess {
		return true, nil
	}
	if err := client.LoginWithContext(ctx); err != nil {
		return false, err
	}
	return false, nil
}

// logAndSaveTelnetSuccessV2 记录并保存命中结果。
func logAndSaveTelnetSuccessV2(ctx *vuln.PluginContext, target, username, password string, noAuth bool) {
	accessor := NewAccessor(ctx)
	var detail string
	if noAuth {
		accessor.LogSuccess(fmt.Sprintf("Telnet服务 %s 无需认证", target))
		detail = "service=telnet;type=unauthorized-access"
	} else {
		accessor.LogSuccess(fmt.Sprintf("Telnet服务 %s 用户名:%s 密码:%s", target, username, password))
		detail = fmt.Sprintf("service=telnet;type=weak-password;username=%s;password=%s", username, password)
	}
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable", detail)
}

// —— TelnetClient 的可取消扩展（协议判定逻辑与旧版一致）——

// sleepCtx 可取消的定时等待，替代旧版固定 time.Sleep。
func sleepCtx(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// initWithContext 初始化连接：启动响应处理循环并等待 banner（可取消）。
func (c *TelnetClient) initWithContext(ctx context.Context) error {
	go func() {
		for {
			buf, err := c.read()
			if err != nil {
				break
			}
			displayBuf, commandList := c.SerializationResponse(buf)
			if len(commandList) > 0 {
				replyBuf := c.MakeReplyFromList(commandList)
				c.LastResponse += string(displayBuf)
				_ = c.write(replyBuf)
			} else {
				c.LastResponse += string(displayBuf)
			}
		}
	}()
	return sleepCtx(ctx, 2*time.Second)
}

// LoginWithContext 按服务器类型执行登录（等待响应全部可取消）。
func (c *TelnetClient) LoginWithContext(ctx context.Context) error {
	switch c.ServerType {
	case Closed:
		return errors.New("service is disabled")
	case UnauthorizedAccess:
		return nil
	case OnlyPassword:
		return c.loginOnlyPasswordCtx(ctx)
	case UsernameAndPassword:
		return c.loginUserPassCtx(ctx)
	default:
		return errors.New("unknown server type")
	}
}

func (c *TelnetClient) loginOnlyPasswordCtx(ctx context.Context) error {
	c.Clear()
	c.WriteContext(c.Password)
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return err
	}
	resp := c.ReadContext()
	if c.isLoginFailed(resp) {
		return errors.New("login failed")
	}
	if c.isLoginSucceedCtx(ctx, resp) {
		return nil
	}
	return errors.New("login failed")
}

func (c *TelnetClient) loginUserPassCtx(ctx context.Context) error {
	c.WriteContext(c.UserName)
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return err
	}
	c.Clear()

	c.WriteContext(c.Password)
	if err := sleepCtx(ctx, 3*time.Second); err != nil {
		return err
	}
	resp := c.ReadContext()
	if c.isLoginFailed(resp) {
		return errors.New("login failed")
	}
	if c.isLoginSucceedCtx(ctx, resp) {
		return nil
	}
	return errors.New("login failed")
}

// isLoginSucceedCtx 与旧版 isLoginSucceed 相同，验证性探测命令的等待可取消。
func (c *TelnetClient) isLoginSucceedCtx(ctx context.Context, responseString string) bool {
	if responseString == "" {
		return false
	}
	lines := strings.Split(responseString, "\n")
	if len(lines) == 0 {
		return false
	}
	lastLine := lines[len(lines)-1]
	if regexp.MustCompile("^[#$>].*").MatchString(lastLine) ||
		regexp.MustCompile("^<[a-zA-Z0-9_]+>.*").MatchString(lastLine) {
		return true
	}
	if regexp.MustCompile("(?:s)last login").MatchString(responseString) {
		return true
	}

	// 发送测试命令验证。
	c.Clear()
	c.WriteContext("?")
	if err := sleepCtx(ctx, 2*time.Second); err != nil {
		return false
	}
	responseString = c.ReadContext()
	if strings.Count(responseString, "\n") > 6 || len([]rune(responseString)) > 100 {
		return true
	}
	return false
}
