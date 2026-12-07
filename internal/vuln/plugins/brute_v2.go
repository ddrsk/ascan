package Plugins

/*
brute_v2.go - 原生爆破插件的共享工作池框架（PluginContext 取消贯穿）

抽象自 ssh_v2/mysql_v2 及本次迁移的 9 个 worker-pool 爆破插件
（ldap/ftp/telnet/vnc/mssql/postgresql/oracle/mongodb/rdp）。

相比旧版（Common 全局变量 + context.Background 自建超时）的关键差异：
- ctx 全程贯穿：调度器插件超时 / Ctrl-C 立即传播到发送循环、工作循环、
  重试等待与单次连接尝试
- 修复旧发送循环 bug：旧代码 select 里 break 只跳出 select，取消后仍
  空转遍历剩余凭据；此处用规范的 select 收发，取消即退出
- 单次尝试超时不再泄漏 goroutine 的"结果通道竞态"：调用方在 attemptCtx
  内直接执行，超时由 ctx 派生的截止时间保证（协议库支持 ctx 时），
  或由外层 select 收敛（协议库不支持 ctx 时）
*/

import (
	"context"
	"errors"
	"sync"
	"time"
)

// bruteAttempt 单凭据连接尝试。attemptCtx 已带单次超时；
// 返回 (命中, 错误)。
type bruteAttempt func(attemptCtx context.Context) (bool, error)

// runBrutePool 工作池并发爆破。
// 任一凭据命中即取消其余工作并返回该凭据；ctx 取消/超时立即停止。
// try 返回 true 表示命中；返回的第二个值表示是否存在命中。
// 返回的凭据为零值 + false 表示未命中（含被取消）。
func runBrutePool[T any](ctx context.Context, credentials []T, maxThreads int, try func(ctx context.Context, cred T) bool) (T, bool) {
	return runBrutePoolResult(ctx, credentials, maxThreads, func(ctx context.Context, cred T) (T, bool) {
		return cred, try(ctx, cred)
	})
}

// Workers publish complete values instead of mutating caller-owned result fields.
func runBrutePoolResult[C, R any](ctx context.Context, credentials []C, maxThreads int, try func(context.Context, C) (R, bool)) (R, bool) {
	var zero R
	if ctx == nil {
		ctx = context.Background()
	}
	if maxThreads <= 0 {
		maxThreads = 10
	}
	if maxThreads > len(credentials) {
		maxThreads = len(credentials)
	}
	if maxThreads <= 0 {
		return zero, false
	}

	var wg sync.WaitGroup
	resultChan := make(chan R, 1)
	workChan := make(chan C, maxThreads)
	scanCtx, scanCancel := context.WithCancel(ctx)
	workersDone := make(chan struct{})
	defer cancelAndDrainBruteWorkers(scanCancel, workersDone)

	for i := 0; i < maxThreads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for cred := range workChan {
				select {
				case <-scanCtx.Done():
					return
				default:
					if result, ok := try(scanCtx, cred); ok {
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

	// 发送循环：取消即退出（修复旧版 break 只跳出 select 的空转 bug）。
	go func() {
		defer close(workChan)
		for _, cred := range credentials {
			select {
			case <-scanCtx.Done():
				return
			case workChan <- cred:
			}
		}
	}()

	go func() {
		wg.Wait()
		close(resultChan)
		close(workersDone)
	}()

	select {
	case cred, ok := <-resultChan:
		if ok {
			return cred, true
		}
		return zero, false
	case <-ctx.Done():
		select {
		case result, ok := <-resultChan:
			return result, ok
		default:
		}
		return zero, false
	}
}

func cancelAndDrainBruteWorkers(cancel context.CancelFunc, done <-chan struct{}) {
	cancel()
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// tryBruteCredential 单凭据尝试 + 可取消重试。
// - 父 ctx 取消/超时：立即中止并返回 ctx.Err()
// - 单次尝试受 timeout 约束（attemptCtx 由本函数派生）
// - retryable 为 nil 时任何错误都不重试；重试等待 500ms 且可被取消
// 语义对齐旧版 Common.CheckErrs 重试列表 + ssh_v2/mysql_v2 的重试模型。
func tryBruteCredential(ctx context.Context, timeout time.Duration, maxRetries int, retryable func(error) bool, fn bruteAttempt) (bool, error) {
	if maxRetries < 1 {
		maxRetries = 1
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var lastErr error
	for retry := 0; retry < maxRetries; retry++ {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if retry > 0 {
			select {
			case <-ctx.Done():
				return false, ctx.Err()
			case <-time.After(500 * time.Millisecond):
			}
		}

		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		success, err := fn(attemptCtx)
		cancel()

		if success {
			return true, nil
		}
		if err == nil {
			return false, nil
		}
		lastErr = err
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				// 父级取消 → 中止；单次尝试自身超时 → 与旧逻辑一致不重试。
				if ctx.Err() != nil {
					return false, ctx.Err()
				}
				return false, err
			}
			if retryable == nil || !retryable(err) {
				return false, err
			}
		}
	}
	return false, lastErr
}

// isNetworkRetryableError 对齐旧 Common.CheckErrs 的可重试网络错误列表
// （供各 v2 插件的 retryable 判断复用/组合）。
func isNetworkRetryableError(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	for _, pattern := range []string{
		"closed by the remote host", "too many connections",
		"connection attempt failed", "established connection failed",
		"unable to read",
		"no connection could be made", "invalid packet size", "bad connection",
	} {
		if containsFold(msg, pattern) {
			return true
		}
	}
	return isRetryableError(err)
}

// containsFold 大小写不敏感的子串匹配（小工具，避免 strings 全小写转换两次）。
func containsFold(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if equalFoldASCII(s[i:i+len(sub)], sub) {
			return true
		}
	}
	return false
}

func equalFoldASCII(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
