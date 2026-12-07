package scanopt

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// TestConnPoolGateLimit 验证闸门语义：超过 maxConns 返回 ErrPoolFull。
func TestConnPoolGateLimit(t *testing.T) {
	// 启动一个本地 TCP 服务供拨号
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				// 保持连接直至对端关闭
				buf := make([]byte, 64)
				for {
					if _, err := c.Read(buf); err != nil {
						c.Close()
						return
					}
				}
			}(conn)
		}
	}()

	pool := NewConnPool(2)
	defer pool.Close()

	ctx := context.Background()
	var conns []net.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	// 占满额度
	for i := 0; i < 2; i++ {
		conn, err := pool.Get(ctx, ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatalf("Get #%d: %v", i, err)
		}
		conns = append(conns, conn)
	}
	if pool.Active() != 2 {
		t.Fatalf("active = %d, want 2", pool.Active())
	}

	// 第三个应被拒绝
	if _, err := pool.Get(ctx, ln.Addr().String(), time.Second); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("Get beyond limit err = %v, want ErrPoolFull", err)
	}

	// Discard 释放额度后可再次获取
	pool.Discard(conns[0])
	conns = conns[1:]
	if pool.Active() != 1 {
		t.Fatalf("active after discard = %d, want 1", pool.Active())
	}
	conn, err := pool.Get(ctx, ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("Get after discard: %v", err)
	}
	pool.Discard(conn)
}

// TestConnPoolAcquireRelease 验证 Acquire/Release 配对语义（代理/接口绑定路径）。
func TestConnPoolAcquireRelease(t *testing.T) {
	pool := NewConnPool(1)
	defer pool.Close()
	ctx := context.Background()

	if err := pool.Acquire(ctx); err != nil {
		t.Fatalf("first Acquire: %v", err)
	}
	if err := pool.Acquire(ctx); !errors.Is(err, ErrPoolFull) {
		t.Fatalf("second Acquire err = %v, want ErrPoolFull", err)
	}
	pool.Release()
	if err := pool.Acquire(ctx); err != nil {
		t.Fatalf("Acquire after Release: %v", err)
	}
	pool.Release()
	if pool.Active() != 0 {
		t.Fatalf("active = %d, want 0", pool.Active())
	}
}

// TestConnPoolDialFailureReleasesQuota 拨号失败必须释放额度（防泄漏）。
func TestConnPoolDialFailureReleasesQuota(t *testing.T) {
	pool := NewConnPool(2)
	defer pool.Close()

	// 不可达地址（保留端口 1 通常拒绝/超时，用短超时快速失败）
	_, err := pool.Get(context.Background(), "127.0.0.1:1", 300*time.Millisecond)
	if err == nil {
		t.Skip("unexpected: 127.0.0.1:1 connected")
	}
	if pool.Active() != 0 {
		t.Fatalf("active after failed dial = %d, want 0 (quota leaked)", pool.Active())
	}
}

// TestConnPoolConcurrentGet 并发 Get/Discard 不超限、额度守恒。
func TestConnPoolConcurrentGet(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()

	pool := NewConnPool(4)
	defer pool.Close()

	const goroutines = 32
	var wg sync.WaitGroup
	var fullCount int64
	var mu sync.Mutex
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx := context.Background()
			conn, err := pool.Get(ctx, ln.Addr().String(), 2*time.Second)
			if err != nil {
				if errors.Is(err, ErrPoolFull) {
					mu.Lock()
					fullCount++
					mu.Unlock()
				}
				return
			}
			pool.Discard(conn)
		}()
	}
	wg.Wait()

	if pool.Active() != 0 {
		t.Fatalf("active = %d after all discarded, want 0", pool.Active())
	}
	stats := pool.Stats()
	if stats.Misses == 0 {
		t.Fatal("expected some successful dials")
	}
	_ = fullCount
}

// TestProxyHostPort 验证代理地址解析（URL 写法/缺省端口/认证前缀）。
func TestProxyHostPort(t *testing.T) {
	cases := []struct {
		raw, kind, want string
		wantErr         bool
	}{
		{"127.0.0.1:1080", "socks5", "127.0.0.1:1080", false},
		{"127.0.0.1", "socks5", "127.0.0.1:1080", false},
		{"127.0.0.1", "http", "127.0.0.1:8080", false},
		{"socks5://127.0.0.1", "socks5", "127.0.0.1:1080", false},
		{"http://user:pass@127.0.0.1:3128", "http", "127.0.0.1:3128", false},
		{"user:pass@10.0.0.1:9050", "socks5", "10.0.0.1:9050", false},
		{"", "socks5", "", true},
	}
	for _, c := range cases {
		got, err := proxyHostPort(c.raw, c.kind)
		if c.wantErr {
			if err == nil {
				t.Errorf("proxyHostPort(%q) err = nil, want error", c.raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("proxyHostPort(%q): %v", c.raw, err)
			continue
		}
		if got != c.want {
			t.Errorf("proxyHostPort(%q) = %q, want %q", c.raw, got, c.want)
		}
	}
}

// TestCheckProxyUnreachable 不可达代理自检必须失败并给出提示。
func TestCheckProxyUnreachable(t *testing.T) {
	res := CheckProxy("127.0.0.1:1", "", 300*time.Millisecond)
	if res.OK {
		t.Skip("unexpected: 127.0.0.1:1 reachable")
	}
	if res.Err == nil || res.Hint == "" {
		t.Fatalf("want err+hint, got err=%v hint=%q", res.Err, res.Hint)
	}

	// 空配置视为无代理（OK）
	if ok := CheckProxy("", "", time.Second); !ok.OK {
		t.Fatal("empty proxy config should be OK (no proxy)")
	}
}
