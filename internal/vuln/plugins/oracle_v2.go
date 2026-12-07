package Plugins

/*
oracle_v2.go - Oracle 原生插件（PluginContext 驱动）

从 Oracle.go（Common 全局变量版）迁移：
- go-ora 完整支持 context：PingContext 随取消/超时立即中断
- 使用配置字典（含常见默认口令）→ SYSDBA 模式 → 服务名遍历，
  ORA-01017（认证失败）不重试
*/

import (
	"ascan/Common"
	"ascan/internal/vuln"
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	_ "github.com/sijms/go-ora/v2"
)

// oracleConnect 是 Oracle 单凭据尝试的函数变量，测试中可替换。
var oracleConnect = oracleConnectV2

// commonServiceNamesV2 常见Oracle服务名列表（与旧版一致）。
var commonServiceNamesV2 = []string{"XE", "ORCL", "ORCLPDB1", "XEPDB1", "PDBORCL"}

// OracleScanV2 原生 Oracle 弱口令检测插件入口。
func OracleScanV2(ctx *vuln.PluginContext) error {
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

	users := accessor.Userdict("oracle")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) OracleCredential {
		return OracleCredential{Username: strings.ToUpper(user), Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("Oracle 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	type oracleHit struct {
		cred    OracleCredential
		service string
	}
	hit, found := runBrutePoolResult(parentCtx, credentials, ctx.Config.ModuleThreads, func(runCtx context.Context, cred OracleCredential) (oracleHit, bool) {
		ok, svc := oracleTryServiceNamesV2(runCtx, ctx, cred, ctx.Config.Timeout, ctx.Config.MaxRetries)
		return oracleHit{cred: cred, service: svc}, ok
	})

	if found {
		logAndSaveOracleSuccessV2(ctx, target, hit.cred.Username, hit.cred.Password, hit.service)
		return nil
	}
	if parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// OracleCredential 表示一个Oracle凭据（原定义于 Oracle.go）。
type OracleCredential struct {
	Username string
	Password string
}

// oracleTryServiceNamesV2 遍历常见服务名尝试凭据；SYS 用户追加 SYSDBA 模式。
func oracleTryServiceNamesV2(ctx context.Context, pluginCtx *vuln.PluginContext, cred OracleCredential, timeout time.Duration, maxRetries int) (bool, string) {
	for _, svc := range commonServiceNamesV2 {
		ok, err := oracleTryCredentialV2(ctx, pluginCtx, cred.Username, cred.Password, svc, false, timeout, maxRetries)
		if ok {
			return true, svc
		}
		if ctx.Err() != nil {
			return false, ""
		}
		if strings.ToUpper(cred.Username) == "SYS" {
			ok, err = oracleTryCredentialV2(ctx, pluginCtx, cred.Username, cred.Password, svc, true, timeout, maxRetries)
			if ok {
				return true, svc
			}
			_ = err
		}
	}
	return false, ""
}

// oracleTryCredentialV2 单凭据尝试（含可取消重试）。
func oracleTryCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass, serviceName string, asSysdba bool, timeout time.Duration, maxRetries int) (bool, error) {
	retryable := func(err error) bool {
		if isAuthDeniedError(err) {
			return false
		}
		return isNetworkRetryableError(err)
	}
	return tryBruteCredential(ctx, timeout, maxRetries, retryable, func(attemptCtx context.Context) (bool, error) {
		return oracleConnect(attemptCtx, pluginCtx, user, pass, serviceName, asSysdba, timeout)
	})
}

// oracleConnectV2 尝试 Oracle 连接并验证凭据。
func oracleConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass, serviceName string, asSysdba bool, timeout time.Duration) (bool, error) {
	host := pluginCtx.Target.Host
	port := fmt.Sprintf("%v", pluginCtx.Target.Port)

	connStr := fmt.Sprintf("oracle://%s:%s@%s:%s/%s", user, pass, host, port, serviceName)
	if asSysdba {
		connStr += "?sysdba=1"
	}

	db, err := sql.Open("oracle", connStr)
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

// logAndSaveOracleSuccessV2 记录并保存命中结果。
func logAndSaveOracleSuccessV2(ctx *vuln.PluginContext, target, username, password, serviceName string) {
	accessor := NewAccessor(ctx)
	if strings.ToUpper(username) == "SYS" {
		accessor.LogSuccess(fmt.Sprintf("Oracle %s 成功爆破 用户名: %s 密码: %s 服务名: %s (可能需要SYSDBA权限)", target, username, password, serviceName))
	} else {
		accessor.LogSuccess(fmt.Sprintf("Oracle %s 成功爆破 用户名: %s 密码: %s 服务名: %s", target, username, password, serviceName))
	}
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "vulnerable",
		fmt.Sprintf("service=oracle;type=weak-password;username=%s;password=%s;service_name=%s", username, password, serviceName))
}
