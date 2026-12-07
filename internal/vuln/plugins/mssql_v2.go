package Plugins

/*
mssql_v2.go - MSSQL 原生插件（PluginContext 驱动）

从 MSSQL.go（Common 全局变量版）迁移：
- database/sql（go-mssqldb）完整支持 context：PingContext 随取消/超时立即中断，
  无需旧版 goroutine+channel 包装
- 语义保持：encrypt=disable、单连接、命中即停
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"database/sql"
	"fmt"
	"time"

	_ "github.com/denisenkom/go-mssqldb"
)

// mssqlConnect 是 MSSQL 单凭据尝试的函数变量，测试中可替换。
var mssqlConnect = mssqlConnectV2

// MssqlScanV2 原生 MSSQL 弱口令检测插件入口。
func MssqlScanV2(ctx *vuln.PluginContext) error {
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

	users := accessor.Userdict("mssql")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) MssqlCredential {
		return MssqlCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("MSSQL 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	hit, found := runBrutePool(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred MssqlCredential) bool {
		ok, err := mssqlTryCredentialV2(runCtx, ctx, cred.Username, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return ok
	})

	if found {
		logAndSaveMssqlSuccessV2(ctx, target, hit.Username, hit.Password)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// MssqlCredential 表示一个MSSQL凭据（原定义于 MSSQL.go）。
type MssqlCredential struct {
	Username string
	Password string
}

// mssqlTryCredentialV2 单凭据尝试（含可取消重试）。
func mssqlTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return mssqlConnect(attemptCtx, pluginCtx, user, pass, timeout)
	})
}

// mssqlConnectV2 尝试 MSSQL 连接并验证凭据。
func mssqlConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	connStr := fmt.Sprintf(
		"server=%s;user id=%s;password=%s;port=%v;encrypt=disable;",
		pluginCtx.Target.Host, user, pass, pluginCtx.Target.Port,
	)

	db, err := sql.Open("mssql", connStr)
	if err != nil {
		return false, err
	}
	defer db.Close()

	db.SetConnMaxLifetime(timeout)
	db.SetConnMaxIdleTime(timeout)
	db.SetMaxIdleConns(0)
	db.SetMaxOpenConns(1)

	if err := db.PingContext(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// logAndSaveMssqlSuccessV2 记录并保存命中结果。
func logAndSaveMssqlSuccessV2(ctx *vuln.PluginContext, target, username, password string) {
	accessor := NewAccessor(ctx)
	accessor.LogSuccess(fmt.Sprintf("MSSQL %s %s %s", target, username, password))
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable",
		fmt.Sprintf("service=mssql;type=weak-password;username=%s;password=%s", username, password))
}
