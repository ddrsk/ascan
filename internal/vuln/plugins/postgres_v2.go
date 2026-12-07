package Plugins

/*
postgres_v2.go - PostgreSQL 原生插件（PluginContext 驱动）

从 Postgres.go（Common 全局变量版）迁移：
- lib/pq 支持 ctx：PingContext/QueryRowContext 随取消/超时立即中断
- 语义保持：sslmode=disable、库名 postgres、命中后 SELECT version() 验证
- 修复旧版 connect_timeout 单位错误（旧代码把毫秒当秒拼进 URL）
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"

	_ "github.com/lib/pq"
)

// postgresConnect 是 PostgreSQL 单凭据尝试的函数变量，测试中可替换。
var postgresConnect = postgresConnectV2

// PostgresScanV2 原生 PostgreSQL 弱口令检测插件入口。
func PostgresScanV2(ctx *vuln.PluginContext) error {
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

	users := accessor.Userdict("postgresql")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) PostgresCredential {
		return PostgresCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("PostgreSQL 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	hit, found := runBrutePool(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred PostgresCredential) bool {
		ok, err := postgresTryCredentialV2(runCtx, ctx, cred.Username, cred.Password, ctx.Config.Timeout, ctx.Config.MaxRetries)
		if err != nil && runCtx.Err() == nil {
			accessor.LogDebug(fmt.Sprintf("尝试 %s:%s 失败: %v", cred.Username, cred.Password, err))
		}
		return ok
	})

	if found {
		logAndSavePostgresSuccessV2(ctx, target, hit.Username, hit.Password)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// PostgresCredential 表示一个PostgreSQL凭据（原定义于 Postgres.go）。
type PostgresCredential struct {
	Username string
	Password string
}

// postgresTryCredentialV2 单凭据尝试（含可取消重试）。
func postgresTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool { return isNetworkRetryableError(err) }
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return postgresConnect(attemptCtx, pluginCtx, user, pass, timeout)
	})
}

// postgresConnectV2 尝试 PostgreSQL 连接并验证凭据（version() 查询确认权限可用）。
func postgresConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	// 正确 URL 转义：用户名/密码可能含特殊字符（旧版 fmt.Sprintf 直拼会坏 DSN）。
	dsn := url.URL{
		Scheme: "postgres",
		User:   url.UserPassword(user, pass),
		Host:   net.JoinHostPort(pluginCtx.Target.Host, strconv.Itoa(pluginCtx.Target.Port)),
		Path:   "/postgres",
	}
	q := dsn.Query()
	q.Set("sslmode", "disable")
	q.Set("connect_timeout", strconv.Itoa(int(timeout.Seconds())))
	dsn.RawQuery = q.Encode()

	db, err := sql.Open("postgres", dsn.String())
	if err != nil {
		return false, err
	}
	defer db.Close()

	db.SetConnMaxLifetime(timeout)
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)

	if err := db.PingContext(ctx); err != nil {
		return false, err
	}

	var version string
	if err := db.QueryRowContext(ctx, "SELECT version()").Scan(&version); err != nil {
		return false, err
	}
	return true, nil
}

// logAndSavePostgresSuccessV2 记录并保存命中结果。
func logAndSavePostgresSuccessV2(ctx *vuln.PluginContext, target, username, password string) {
	accessor := NewAccessor(ctx)
	accessor.LogSuccess(fmt.Sprintf("PostgreSQL服务 %s 成功爆破 用户名: %s 密码: %s", target, username, password))
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable",
		fmt.Sprintf("service=postgresql;type=weak-password;username=%s;password=%s", username, password))
}
