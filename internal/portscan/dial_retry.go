package portscan

/*
dial_retry.go - 资源耗尽类拨号错误的带退避重试

解决的问题：
- Windows: WSAEADDRNOTAVAIL(10049)/WSAEMFILE(10024)、临时端口耗尽
- Linux:   EADDRNOTAVAIL/EMFILE，connect: cannot assign requested address
- 连接池额度满（scanopt.ErrPoolFull）
这类错误是瞬时的：退避后重试通常即可恢复，直接判 error 会漏扫。

设计原则：
- 仅对资源耗尽类错误重试（isResourceExhaustionError），普通 refused/unreachable 不重试
- 指数退避 + 抖动，总时长受 scanCtx 取消约束
- retryBudget 上限防止长尾阻塞批次推进
*/

import (
	"context"
	"errors"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"time"

	"ascan/internal/scanopt"
)

const (
	// dialRetryMaxAttempts 单任务最大重试次数（不含首次）。
	dialRetryMaxAttempts = 3

	// dialRetryBaseDelay 首次重试基础退避。
	dialRetryBaseDelay = 100 * time.Millisecond

	// dialRetryMaxDelay 单次退避上限。
	dialRetryMaxDelay = 800 * time.Millisecond
)

// isResourceExhaustionError 判断是否为资源耗尽类瞬时错误（值得退避重试）。
func isResourceExhaustionError(err error) bool {
	if err == nil {
		return false
	}
	// 连接池额度满
	if errors.Is(err, scanopt.ErrPoolFull) {
		return true
	}
	// net.OpError / syscall 错误文本匹配（跨平台：Windows WSA 错误文本与 Linux errno 文本）
	msg := err.Error()
	patterns := []string{
		"cannot assign requested address", // Linux EADDRNOTAVAIL
		"address space exhausted",         // 部分 BSD 栈
		"too many open files",             // EMFILE
		"wsaeaddrnotavail",                // Windows 10049
		"wsaemfile",                       // Windows 10024
		"no buffer space available",       // ENOBUFS
		"only one usage of each socket address",
	}
	lower := strings.ToLower(msg)
	for _, p := range patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// dialWithRetry 带退避重试的拨号：仅对资源耗尽类错误重试。
// dial 为实际拨号函数（由调用方注入代理/直连逻辑），返回 (conn, err)。
// scanCtx 取消时立即返回，保证 Ctrl+C / 暂停不因重试被拖延。
func dialWithRetry(
	scanCtx context.Context,
	host string,
	port int,
	dial func(ctx context.Context, addr string) (net.Conn, error),
) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))

	conn, err := dial(scanCtx, addr)
	if err == nil || !isResourceExhaustionError(err) || scanCtx.Err() != nil {
		return conn, err
	}

	lastErr := err
	for attempt := 1; attempt <= dialRetryMaxAttempts; attempt++ {
		if scanCtx.Err() != nil {
			return nil, scanCtx.Err()
		}

		// 指数退避 + 抖动
		backoff := dialRetryBaseDelay << (attempt - 1)
		if backoff > dialRetryMaxDelay {
			backoff = dialRetryMaxDelay
		}
		jitter := time.Duration(rand.Int63n(int64(backoff) / 2))
		timer := time.NewTimer(backoff + jitter)
		select {
		case <-scanCtx.Done():
			timer.Stop()
			return nil, scanCtx.Err()
		case <-timer.C:
		}

		conn, err = dial(scanCtx, addr)
		if err == nil {
			return conn, nil
		}
		if !isResourceExhaustionError(err) || scanCtx.Err() != nil {
			return nil, err
		}
		lastErr = err
	}
	_ = lastErr
	return nil, err
}
