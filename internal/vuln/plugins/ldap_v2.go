package Plugins

/*
ldap_v2.go - LDAP 原生插件（PluginContext 驱动）

从 LDAP.go（Common 全局变量版）迁移。旧版是拖尾统计实验中唯一稳定
拖满超时预算的插件（3/3 轮，最长 3.01s），成因：
- context.WithTimeout(context.Background(), ...) 自建超时体系，
  完全脱离调度器的插件超时与扫描取消
- worker pool + 每凭据独立超时 + 重试逻辑叠加

本版修复：
- ctx 全程贯穿：匿名探测、爆破工作池、单次连接全部挂在 PluginContext 下
- go-ldap 的 Bind/Search 不支持 ctx，单次尝试仍用 goroutine+select 收敛，
  但取消后立即返回且连接被关闭（不再等自建全局超时兜底）
- 保留用户提供的 DN/UPN；配置域名时构建域账号，不再硬编码 example.com
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ldapConnect 是 LDAP 单凭据尝试的函数变量，测试中可替换。
var ldapConnect = ldapConnectV2

// LdapScanV2 原生 LDAP 未授权/弱口令检测插件入口。
func LdapScanV2(ctx *vuln.PluginContext) error {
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

	// 匿名访问探测（与旧版一致：匿名命中即返回，不做爆破）。
	anonymous, err := tryLdapCredentialV2(parentCtx, ctx, "", "", ctx.Config.Timeout, 1)
	if err != nil && parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if anonymous {
		logAndSaveLdapSuccessV2(ctx, target, "", "", true)
		return nil
	}

	users := accessor.Userdict("ldap")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) LdapCredential {
		return LdapCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("LDAP 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	cred, hit := runBrutePool(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred LdapCredential) bool {
		ok, err := tryLdapCredentialV2(runCtx, ctx, cred.Username, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return ok
	})
	if hit {
		logAndSaveLdapSuccessV2(ctx, target, cred.Username, cred.Password, false)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// LdapCredential 表示一个LDAP凭据（原定义于 LDAP.go，迁移后归 ldap_v2.go 所有）。
type LdapCredential struct {
	Username string
	Password string
}

// tryLdapCredentialV2 单凭据尝试（含可取消重试）。
func tryLdapCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return ldapConnect(attemptCtx, pluginCtx, user, pass, timeout)
	})
}

// ldapConnectV2 建立LDAP连接并验证凭据（user/pass 均空 = 匿名绑定）。
func ldapConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	address := net.JoinHostPort(pluginCtx.Target.Host, fmt.Sprint(pluginCtx.Target.Port))

	dialer := &net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return false, err
	}
	// 命中取消时关闭连接以中断阻塞中的 Bind/Search。
	closed := false
	defer func() {
		if !closed {
			conn.Close()
		}
	}()

	l := ldap.NewConn(conn, false)
	defer l.Close()
	go l.Start()

	done := make(chan error, 1)
	go func() {
		var bindErr error
		if user != "" {
			bindErr = l.Bind(ldapBindName(user, pluginCtx.Config.Domain), pass)
		} else {
			bindErr = l.UnauthenticatedBind("")
		}
		if bindErr != nil {
			done <- bindErr
			return
		}
		if user != "" {
			// Successful authentication does not imply permission to enumerate a directory.
			done <- nil
			return
		}
		root, err := l.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
			1, 0, false, "(objectClass=*)", []string{"defaultNamingContext", "namingContexts"}, nil))
		if err != nil {
			done <- err
			return
		}
		// Public RootDSE metadata alone is not evidence of anonymous directory access.
		for _, entry := range root.Entries {
			bases := append(entry.GetAttributeValues("namingContexts"), entry.GetAttributeValues("defaultNamingContext")...)
			for _, base := range bases {
				if base == "" {
					continue
				}
				entries, searchErr := l.Search(ldap.NewSearchRequest(base, ldap.ScopeSingleLevel, ldap.NeverDerefAliases,
					1, 0, false, "(objectClass=*)", []string{"1.1"}, nil))
				if entries != nil && len(entries.Entries) > 0 && (searchErr == nil || ldap.IsErrorWithCode(searchErr, ldap.LDAPResultSizeLimitExceeded)) {
					done <- nil
					return
				}
			}
		}
		done <- fmt.Errorf("anonymous bind cannot read directory entries")
	}()

	select {
	case err := <-done:
		if err != nil {
			return false, err
		}
		closed = true // 连接交由 l.Close() 正常关闭
		return true, nil
	case <-ctx.Done():
		return false, ctx.Err()
	}
}

func ldapBindName(user, domain string) string {
	if user == "" || domain == "" || strings.ContainsAny(user, "=@\\") {
		return user
	}
	if strings.Contains(domain, ".") {
		return user + "@" + domain
	}
	return domain + "\\" + user
}

// logAndSaveLdapSuccessV2 记录并保存命中结果。
func logAndSaveLdapSuccessV2(ctx *vuln.PluginContext, target, username, password string, anonymous bool) {
	accessor := NewAccessor(ctx)
	var detail string
	if anonymous || (username == "" && password == "") {
		accessor.LogSuccess(fmt.Sprintf("LDAP服务 %s 匿名访问成功", target))
		detail = "service=ldap;type=anonymous-access"
	} else {
		accessor.LogSuccess(fmt.Sprintf("LDAP服务 %s 爆破成功 用户名: %s 密码: %s", target, username, password))
		detail = fmt.Sprintf("service=ldap;type=weak-password;username=%s;password=%s", username, password)
	}
	status := "weak-password"
	if anonymous {
		status = "unauthorized"
	}
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, status, detail)
}

// 供 oracle_v2 复用：判断认证类错误不重试。
func isAuthDeniedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToUpper(err.Error())
	return strings.Contains(msg, "ORA-01017")
}
