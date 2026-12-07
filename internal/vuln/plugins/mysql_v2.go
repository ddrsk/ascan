package Plugins

/*
mysql_v2.go - MySQL 原生插件（PluginContext 驱动）

从 MySQL.go（Common 全局变量版）迁移：
- 配置：Common.Userdict/Passwords/Timeout/MaxRetries/ModuleThreadNum/GlobalTimeout → ctx.Config
- 日志：Common.Log* → ctx.Logger（经 PluginContextAccessor）
- 结果：Common.SaveResult → vuln.SaveVuln
- 取消：ctx.Context 全程贯穿 —— 工作循环、发送循环、重试等待、
  单次连接（go-sql-driver 支持真正的 context 拨号）均可取消
- 行为修复：旧发送循环 select 中的 break 只跳出 select、不退出循环，
  取消后仍会空转遍历剩余凭据；此处改为带标签 break。
- 保持与旧版一致的爆破语义：Access denied 立即放弃该组合不重试、
  重试仅对可重试类网络错误生效。
*/

import (
	"ascan/Common"
	"ascan/internal/credtest"
	"ascan/internal/vuln"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// mysqlConnect 是 MySQL 连接尝试的函数变量，测试中可替换以确定性地验证取消路径。
var mysqlConnect = mysqlConnectV2

// MySQLCredential 表示一个MySQL凭据
// （原定义于 MySQL.go，迁移后归 mysql_v2.go 所有）
type MySQLCredential struct {
	Username string
	Password string
}

// MySQLScanResult 表示MySQL扫描结果
type MySQLScanResult struct {
	Success    bool
	Error      error
	Credential MySQLCredential
}

// MysqlScanV2 原生 MySQL 弱口令爆破插件入口。
func MysqlScanV2(ctx *vuln.PluginContext) error {
	if ctx == nil || ctx.Config == nil {
		return nil
	}
	if ctx.Config.DisableBrute {
		return nil
	}

	accessor := NewAccessor(ctx)
	target := fmt.Sprintf("%v:%v", ctx.Target.Host, ctx.Target.Port)
	accessor.LogDebug(fmt.Sprintf("开始扫描 %s", target))

	parentCtx := ctx.Context
	if parentCtx == nil {
		parentCtx = Common.ScanContext()
	}
	// 全局超时上限（与 ssh_v2 一致：VulnScan 已有单插件超时，这里只在用户
	// 显式配置 GlobalTimeout 时再叠加一层）。
	globalCtx := parentCtx
	globalCancel := func() {}
	if ctx.Config.GlobalTimeout > 0 {
		globalCtx, globalCancel = context.WithTimeout(parentCtx, ctx.Config.GlobalTimeout)
	}
	defer globalCancel()

	users := accessor.Userdict("mysql")
	credentials := buildUserPassCredentials(users, ctx.Config.Passwords, func(user, pass string) MySQLCredential {
		return MySQLCredential{Username: user, Password: pass}
	})
	if len(credentials) == 0 {
		accessor.LogDebug("MySQL 用户名或密码字典为空，跳过爆破")
		return nil
	}
	accessor.LogDebug(fmt.Sprintf("开始尝试用户名密码组合 (总用户数: %d, 总密码数: %d, 总组合数: %d)",
		len(users), len(ctx.Config.Passwords), len(credentials)))

	result := concurrentMysqlScanV2(globalCtx, ctx, credentials, ctx.Config.Timeout, ctx.Config.MaxRetries, ctx.Config.ModuleThreads)
	if result != nil {
		logAndSaveMysqlSuccessV2(ctx, target, result.Credential)
		return nil
	}
	if globalCtx.Err() != nil {
		accessor.LogDebug("MySQL 扫描全局超时")
		return fmt.Errorf("全局超时，扫描未完成")
	}
	accessor.LogDebug(fmt.Sprintf("扫描完成，共尝试 %d 个组合，未发现有效凭据", len(credentials)))
	return nil
}

// concurrentMysqlScanV2 工作池并发爆破（取消贯穿：找到有效凭据后取消其余工作）。
func concurrentMysqlScanV2(ctx context.Context, pluginCtx *vuln.PluginContext, credentials []MySQLCredential, timeout time.Duration, maxRetries, maxThreads int) *MySQLScanResult {
	if maxThreads <= 0 {
		maxThreads = 10
	}
	if maxThreads > len(credentials) {
		maxThreads = len(credentials)
	}
	if maxThreads <= 0 {
		return nil
	}

	accessor := NewAccessor(pluginCtx)
	var wg sync.WaitGroup
	resultChan := make(chan *MySQLScanResult, 1)
	workChan := make(chan MySQLCredential, maxThreads)
	scanCtx, scanCancel := context.WithCancel(ctx)
	workersDone := make(chan struct{})
	defer cancelAndDrainBruteWorkers(scanCancel, workersDone)

	for i := 0; i < maxThreads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for credential := range workChan {
				select {
				case <-scanCtx.Done():
					return
				default:
					result := tryMysqlCredentialV2(scanCtx, pluginCtx, credential, timeout, maxRetries)
					if result.Success {
						select {
						case resultChan <- result:
							scanCancel() // 命中有效凭据，停止其余工作
						default:
						}
						return
					}
				}
			}
		}()
	}

	// 发送工作（带标签 break：取消时立即退出循环，而不是空转剩余凭据）。
	go func() {
	sender:
		for i, cred := range credentials {
			accessor.LogDebug(fmt.Sprintf("[%d/%d] 尝试: %s:%s", i+1, len(credentials), cred.Username, cred.Password))
			select {
			case <-scanCtx.Done():
				break sender
			case workChan <- cred:
			}
		}
		close(workChan)
	}()

	go func() {
		wg.Wait()
		close(resultChan)
		close(workersDone)
	}()

	select {
	case result, ok := <-resultChan:
		if ok {
			return result
		}
		return nil
	case <-ctx.Done():
		accessor.LogDebug("MySQL 并发扫描被取消/超时")
		return nil
	}
}

// tryMysqlCredentialV2 尝试单个凭据（重试等待可取消；父上下文取消立即中止）。
func tryMysqlCredentialV2(ctx context.Context, pluginCtx *vuln.PluginContext, credential MySQLCredential, timeout time.Duration, maxRetries int) *MySQLScanResult {
	if maxRetries < 1 {
		maxRetries = 1
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	accessor := NewAccessor(pluginCtx)
	var lastErr error

	for retry := 0; retry < maxRetries; retry++ {
		if ctx.Err() != nil {
			return &MySQLScanResult{Error: ctx.Err(), Credential: credential}
		}
		if retry > 0 {
			accessor.LogDebug(fmt.Sprintf("第%d次重试: %s:%s", retry+1, credential.Username, credential.Password))
			select {
			case <-ctx.Done():
				return &MySQLScanResult{Success: false, Error: ctx.Err(), Credential: credential}
			case <-time.After(500 * time.Millisecond):
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		success, err := mysqlConnect(attemptCtx, pluginCtx, credential.Username, credential.Password, timeout)
		cancel()

		if success {
			return &MySQLScanResult{Success: true, Credential: credential}
		}

		lastErr = err
		if err == nil {
			break
		}
		if err != nil {
			// 父上下文取消/超时：立即中止，不再重试。
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return &MySQLScanResult{Success: false, Error: err, Credential: credential}
			}
			// Access denied 表示用户名/密码错误，无需重试。
			if strings.Contains(err.Error(), "Access denied") {
				break
			}
			if !isMysqlRetryableError(err) {
				break
			}
		}
	}

	return &MySQLScanResult{Success: false, Error: lastErr, Credential: credential}
}

// isMysqlRetryableError MySQL 语义的可重试错误（对齐旧 Common.CheckErrs 列表）。
func isMysqlRetryableError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, pattern := range []string{
		"too many connections", "bad connection", "invalid connection",
		"closed by the remote host", "connection refused", "connection reset",
		"broken pipe", "connection attempt failed", "established connection failed",
	} {
		if strings.Contains(msg, pattern) {
			return true
		}
	}
	return isRetryableError(err)
}

// mysqlConnectV2 尝试 MySQL 连接并验证凭据。
// go-sql-driver 完整支持 context：db.Conn/PingContext 会随 attemptCtx 取消/超时，
// 无需旧的 goroutine+channel 包装。
func mysqlConnectV2(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	connStr := mysqlAuthDSN(pluginCtx.Target.Host, pluginCtx.Target.Port, user, pass, timeout)

	db, err := sql.Open("mysql", connStr)
	if err != nil {
		return false, err
	}
	defer db.Close()

	db.SetConnMaxLifetime(timeout)
	db.SetConnMaxIdleTime(timeout)
	db.SetMaxIdleConns(0)

	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()

	if err := conn.PingContext(ctx); err != nil {
		return false, err
	}
	return true, nil
}

func mysqlAuthDSN(host string, port int, user, pass string, timeout time.Duration) string {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd = user, pass
	cfg.Net, cfg.Addr = "tcp", net.JoinHostPort(host, fmt.Sprint(port))
	cfg.Timeout, cfg.ReadTimeout, cfg.WriteTimeout = timeout, timeout, timeout
	return cfg.FormatDSN()
}

// logAndSaveMysqlSuccessV2 记录并保存命中结果。
func logAndSaveMysqlSuccessV2(ctx *vuln.PluginContext, target string, credential MySQLCredential) {
	accessor := NewAccessor(ctx)
	accessor.LogSuccess(fmt.Sprintf("MySQL认证成功 %s User:%v Pass:%v", target, credential.Username, credential.Password))
	vuln.SaveVuln(ctx, ctx.Target.Host, ctx.Target.Port, "weak-password",
		fmt.Sprintf("service=mysql;username=%s;password=%s", credential.Username, credential.Password))
}

// buildUserPassCredentials 生成 users×passwords 组合，密码中的 {user} 占位符按用户名替换。
// 通用辅助：所有以“用户名×密码”方式爆破的插件共用。
func buildUserPassCredentials[T any](users, passwords []string, mk func(user, pass string) T) []T {
	pairs := credtest.GenerateCredentialPairs(users, passwords)
	credentials := make([]T, 0, len(pairs))
	for _, pair := range pairs {
		credentials = append(credentials, mk(pair.Username, pair.Password))
	}
	return credentials
}
