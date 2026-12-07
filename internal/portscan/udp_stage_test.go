package portscan

import (
	"context"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
)

// newUDPTestContext 构造 UDP 阶段测试上下文。
func newUDPTestContext(t *testing.T, hosts int) (*pipeline.Context, *result.Collector) {
	t.Helper()
	tmp, err := os.CreateTemp("", "ascan-udp-*.txt")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	t.Cleanup(func() {
		name := tmp.Name()
		colName := name
		_ = colName
		os.Remove(name)
	})
	col, err := result.NewCollector(tmp.Name(), "txt")
	if err != nil {
		t.Fatalf("collector: %v", err)
	}
	t.Cleanup(func() { col.Close() })

	cfg := config.DefaultConfig()
	cfg.EnableUDPScan = true
	cfg.UDPPorts = []int{53, 161}

	hostList := make([]string, 0, hosts)
	for i := 0; i < hosts; i++ {
		hostList = append(hostList, "127.0.0.1")
	}

	ctx := &pipeline.Context{
		Config:     cfg,
		Logger:     log.New("ERROR", true, true, os.Stdout),
		Collector:  col,
		AliveHosts: hostList,
	}
	return ctx, col
}

// TestUDPStageProtocolSeparation 验证 UDP 开放结果标记 protocol=udp，
// 与 TCP 结果模型严格分离（P14-L10 方案 B 核心语义）。
// 本机回环 127.0.0.1 无 DNS/SNMP 服务，UDP 探测应超时/关闭，不产生开放结果；
// 关键断言是：任何结果都必须带 Protocol=udp 标记，绝不能混入无标记（TCP）结果。
func TestUDPStageProtocolSeparation(t *testing.T) {
	ctx, _ := newUDPTestContext(t, 1)

	s := NewStage()
	open := s.runUDPStage(ctx, context.Background(), ctx.AliveHosts, 100*time.Millisecond)
	if open != 0 {
		t.Logf("loopback udp open=%d (无 UDP 服务时应为 0)", open)
	}
	for _, pr := range ctx.OpenPorts {
		if pr.Protocol != "udp" {
			t.Fatalf("udp stage 产生了未标记 protocol 的结果 %+v（违反协议分离）", pr)
		}
	}
}

// TestUDPStageSkippedWithoutPorts 无 UDP 端口配置时跳过，不产生任何结果。
func TestUDPStageSkippedWithoutPorts(t *testing.T) {
	ctx, _ := newUDPTestContext(t, 1)
	ctx.Config.UDPPorts = nil

	s := NewStage()
	open := s.runUDPStage(ctx, context.Background(), ctx.AliveHosts, 100*time.Millisecond)
	if open != 0 || len(ctx.OpenPorts) != 0 {
		t.Fatalf("无 udp 端口时应跳过, got open=%d results=%d", open, len(ctx.OpenPorts))
	}
}

// TestUDPStageBudgetExhausted 验证 UDP 独立预算：预算耗尽后停止未开始的任务，
// 保留已有结果，标记 IncompleteChecks，且不取消外层 TCP 上下文。
func TestUDPStageBudgetExhausted(t *testing.T) {
	oldBudget := udpStageGlobalBudget
	udpStageGlobalBudget = 10 * time.Millisecond
	defer func() { udpStageGlobalBudget = oldBudget }()

	ctx, _ := newUDPTestContext(t, 8)
	for p := 20000; p < 20080; p++ {
		ctx.Config.UDPPorts = append(ctx.Config.UDPPorts, p)
	}

	s := NewStage()
	scanCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	started := time.Now()
	_ = s.runUDPStage(ctx, scanCtx, ctx.AliveHosts, 200*time.Millisecond)
	if elapsed := time.Since(started); elapsed > 5*time.Second {
		t.Fatalf("udp budget not enforced: elapsed=%v", elapsed)
	}

	if scanCtx.Err() != nil {
		t.Fatalf("udp 阶段不应取消外层 TCP 上下文, got %v", scanCtx.Err())
	}
	if atomic.LoadInt64(&ctx.IncompleteChecks) == 0 {
		t.Fatal("budget exhaustion was not marked as incomplete check")
	}
}

// TestUDPStageCancelResponse 验证暂停/停止取消信号能中断 UDP 排队任务。
func TestUDPStageCancelResponse(t *testing.T) {
	ctx, _ := newUDPTestContext(t, 2000) // 大量主机放大排队量
	ctx.Config.UDPPorts = []int{53, 161, 123, 69}

	s := NewStage()
	scanCtx, cancel := context.WithCancel(context.Background())

	done := make(chan int, 1)
	go func() {
		done <- s.runUDPStage(ctx, scanCtx, ctx.AliveHosts, 200*time.Millisecond)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
		// 取消后应快速返回
	case <-time.After(10 * time.Second):
		t.Fatal("取消信号未中断 udp 阶段（10s 未返回）")
	}
}

// TestPortResultProtocolFieldExists 静态守卫：PortResult.Protocol 字段语义注释存在性
// 通过编译期断言确保字段可用（防止误删导致协议分离失效）。
func TestPortResultProtocolFieldExists(t *testing.T) {
	pr := pipeline.PortResult{Host: "1.2.3.4", Port: 53, Protocol: "udp"}
	if !strings.EqualFold(pr.Protocol, "udp") {
		t.Fatalf("protocol field = %q", pr.Protocol)
	}
}
