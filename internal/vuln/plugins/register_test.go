package Plugins

import (
	"ascan/Common"
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/vuln"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func newTestCollector(t *testing.T) *result.Collector {
	t.Helper()
	collector, err := result.NewCollector(filepath.Join(t.TempDir(), "result.txt"), "txt")
	if err != nil {
		t.Fatalf("new collector: %v", err)
	}
	t.Cleanup(func() { collector.Close() })
	return collector
}

func newTestCtx(t *testing.T, collector *result.Collector, host string, port int) *vuln.PluginContext {
	t.Helper()
	return &vuln.PluginContext{
		Context:    context.Background(),
		Target:     pipeline.ServiceResult{Host: host, Port: port, Service: "redis"},
		Config:     config.DefaultConfig(),
		Logger:     log.New("ERROR", true, true, io.Discard),
		Collector:  collector,
		PluginName: "redis",
	}
}

// TestLegacyWrapperSyncsConfigEachRunAndCollectsResults 保留旧语义回归：
// 每代（0→1）任务同步配置；结果写统一 Collector 且带插件归属。
func TestLegacyWrapperSyncsConfigEachRunAndCollectsResults(t *testing.T) {
	collector := newTestCollector(t)

	cfg := config.DefaultConfig()
	cfg.Timeout = 7 * time.Second

	fn := wrap(func(info *Common.HostInfo) error {
		if Common.Timeout != 7 {
			t.Fatalf("Common.Timeout = %d, want 7", Common.Timeout)
		}
		return Common.SaveResult(&Common.ScanResult{
			Time:   time.Now(),
			Type:   Common.VULN,
			Target: info.Host + ":" + info.Ports,
			Status: "redis-unauth",
			Details: map[string]interface{}{
				"detail": "unauthorized",
			},
		})
	})

	ctx := newTestCtx(t, collector, "127.0.0.1", 6379)
	ctx.Config = cfg
	if err := fn(ctx); err != nil {
		t.Fatalf("first run: %v", err)
	}

	cfg.Timeout = 11 * time.Second
	ctx.Target = pipeline.ServiceResult{Host: "127.0.0.2", Port: 6379, Service: "redis"}
	if err := wrap(func(*Common.HostInfo) error {
		if Common.Timeout != 11 {
			t.Fatalf("Common.Timeout = %d, want 11", Common.Timeout)
		}
		return nil
	})(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}

	results := collector.Results()
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	got := results[0]
	if got.Type != result.VULN || got.Host != "127.0.0.1" || got.Port != 6379 {
		t.Fatalf("unexpected result: %#v", got)
	}
	if got.Details["plugin"] != "redis" {
		t.Fatalf("plugin detail = %v, want redis", got.Details["plugin"])
	}
}

// TestLegacyBridgeConcurrentTasksNotSerialized 核心修复回归：
// 多个旧插件任务必须真正并发执行，而不是被全局互斥锁串行化。
func TestLegacyBridgeConcurrentTasksNotSerialized(t *testing.T) {
	collector := newTestCollector(t)

	const workers = 8
	const holdMillis = 150

	block := func(info *Common.HostInfo) error {
		time.Sleep(time.Duration(holdMillis) * time.Millisecond)
		return Common.SaveResult(&Common.ScanResult{
			Time:   time.Now(),
			Type:   Common.SERVICE,
			Target: info.Host,
			Status: "ok",
			Details: map[string]interface{}{
				"port":    info.Ports,
				"service": "test",
			},
		})
	}

	var inFlight, maxInFlight int64
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := newTestCtx(t, collector, fmt.Sprintf("10.0.0.%d", i), 6379)
			cur := atomic.AddInt64(&inFlight, 1)
			defer atomic.AddInt64(&inFlight, -1)
			for {
				m := atomic.LoadInt64(&maxInFlight)
				if cur <= m || atomic.CompareAndSwapInt64(&maxInFlight, m, cur) {
					break
				}
			}
			if err := wrap(block)(ctx); err != nil {
				t.Errorf("worker %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	if got := atomic.LoadInt64(&maxInFlight); got < 2 {
		t.Fatalf("max concurrent legacy tasks = %d, want >= 2 (plugins must not be serialized)", got)
	}
	// 8 个任务 × 150ms 串行需 1.2s；真并发下应远小于此。
	if elapsed > time.Duration(holdMillis*workers)*time.Millisecond/2 {
		t.Fatalf("legacy tasks appear serialized: elapsed=%v", elapsed)
	}

	results := collector.Results()
	if len(results) != workers {
		t.Fatalf("results = %d, want %d", len(results), workers)
	}
	seen := make(map[string]bool)
	for _, r := range results {
		if seen[r.Host] {
			t.Fatalf("duplicate result for host %s", r.Host)
		}
		seen[r.Host] = true
		if r.Port != 6379 {
			t.Fatalf("host %s: port = %d, want 6379 (defaulted from task target)", r.Host, r.Port)
		}
	}
}

// TestLegacyBridgeInactiveOutsideTask bridge 未激活时 SaveResult 必须报错，
// 而不是把结果静默丢进未初始化的旧输出链路。
func TestLegacyBridgeInactiveOutsideTask(t *testing.T) {
	err := Common.SaveResult(&Common.ScanResult{
		Time:   time.Now(),
		Type:   Common.SERVICE,
		Target: "1.2.3.4",
		Status: "x",
		Details: map[string]interface{}{},
	})
	if err == nil {
		t.Fatal("SaveResult outside bridged task should return error")
	}
}

// TestLegacyBridgeHashSync SMB2 哈希爆破依赖 Common.HashBytes，
// cfg.Hashes 必须被同步（此前完全缺失，哈希爆破静默失效）。
func TestLegacyBridgeHashSync(t *testing.T) {
	collector := newTestCollector(t)

	hash := make([]byte, 16)
	for i := range hash {
		hash[i] = byte(i)
	}
	cfg := config.DefaultConfig()
	cfg.Hashes = [][]byte{hash}

	var gotLen int
	var gotHashValue string
	ctx := newTestCtx(t, collector, "10.1.1.1", 445)
	ctx.Config = cfg
	if err := wrap(func(*Common.HostInfo) error {
		gotLen = len(Common.HashBytes)
		gotHashValue = Common.HashValue
		return nil
	})(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}

	if gotLen != 1 {
		t.Fatalf("Common.HashBytes len = %d, want 1", gotLen)
	}
	want := fmt.Sprintf("%032x", hash)
	if gotHashValue != want {
		t.Fatalf("Common.HashValue = %q, want %q", gotHashValue, want)
	}
}

// TestLegacyBridgeLogRouting 插件日志必须路由到 ctx.Logger 而不是全局打印。
func TestLegacyBridgeLogRouting(t *testing.T) {
	collector := newTestCollector(t)

	ctx := newTestCtx(t, collector, "10.2.2.2", 6379)
	if err := wrap(func(*Common.HostInfo) error {
		Common.LogSuccess("bridge-routed-success")
		Common.LogError("bridge-routed-error")
		return nil
	})(ctx); err != nil {
		t.Fatalf("run: %v", err)
	}
	// 日志路由失败时 Common 会向 stderr 打印且测试无法断言；
	// 这里至少确保调用路径不 panic 且任务正常结束。
	// 更强的断言（内容捕获）由 routeCommonLog 单元测试覆盖。
}
