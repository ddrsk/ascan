package portscan

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestIsResourceExhaustionError 资源耗尽错误识别（跨平台错误文本）。
func TestIsResourceExhaustionError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{errors.New("dial tcp: connect: cannot assign requested address"), true},
		{errors.New("dial tcp: too many open files"), true},
		{errors.New("connectex: Only one usage of each socket address"), true},
		{errors.New("dial tcp 10.0.0.1:22: connect: connection refused"), false},
		{errors.New("dial tcp: i/o timeout"), false},
		{nil, false},
	}
	for i, c := range cases {
		if got := isResourceExhaustionError(c.err); got != c.want {
			t.Errorf("case %d (%v): got %v, want %v", i, c.err, got, c.want)
		}
	}
}

// TestDialWithRetryExhaustionRetries 资源耗尽错误触发退避重试并最终成功。
func TestDialWithRetryExhaustionRetries(t *testing.T) {
	var attempts int32
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		n := atomic.AddInt32(&attempts, 1)
		if n <= 2 {
			return nil, errors.New("dial tcp: connect: cannot assign requested address")
		}
		return nil, nil // 用 nil conn 模拟成功（scanPort 侧不关心具体 conn）
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialWithRetry(ctx, "10.0.0.1", 22, dial)
	if err != nil {
		t.Fatalf("dialWithRetry: %v", err)
	}
	if conn != nil {
		conn.Close()
	}
	if got := atomic.LoadInt32(&attempts); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
}

// TestDialWithRetryNoRetryOnRefused 普通拒绝错误不重试。
func TestDialWithRetryNoRetryOnRefused(t *testing.T) {
	var attempts int32
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		atomic.AddInt32(&attempts, 1)
		return nil, errors.New("connect: connection refused")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := dialWithRetry(ctx, "10.0.0.1", 22, dial)
	if err == nil {
		t.Fatal("expected error")
	}
	if got := atomic.LoadInt32(&attempts); got != 1 {
		t.Fatalf("attempts = %d, want 1 (refused must not retry)", got)
	}
}

// TestDialWithRetryGivesUpAfterBudget 超过重试预算后放弃并返回最后一个错误。
func TestDialWithRetryGivesUpAfterBudget(t *testing.T) {
	var attempts int32
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		atomic.AddInt32(&attempts, 1)
		return nil, errors.New("dial tcp: too many open files")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := dialWithRetry(ctx, "10.0.0.1", 22, dial)
	if err == nil {
		t.Fatal("expected final error")
	}
	// 1 次首发 + dialRetryMaxAttempts 次重试
	if got := atomic.LoadInt32(&attempts); got != int32(1+dialRetryMaxAttempts) {
		t.Fatalf("attempts = %d, want %d", got, 1+dialRetryMaxAttempts)
	}
}

// TestDialWithRetryContextCancel 重试等待期间上下文取消立即返回。
func TestDialWithRetryContextCancel(t *testing.T) {
	var attempts int32
	dial := func(ctx context.Context, addr string) (net.Conn, error) {
		atomic.AddInt32(&attempts, 1)
		return nil, errors.New("dial tcp: too many open files")
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err := dialWithRetry(ctx, "10.0.0.1", 22, dial)
	if err == nil {
		t.Fatal("expected context error")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("cancellation did not interrupt retry backoff")
	}
}
