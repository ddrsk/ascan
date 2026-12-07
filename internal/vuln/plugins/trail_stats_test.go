package Plugins

import (
	"ascan/Common"
	"ascan/internal/pipeline"
	"ascan/internal/vuln"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// newTrailTestCtx 基于现有测试 helper 构造指定插件名/目标的上下文。
func newTrailTestCtx(t *testing.T, host string, port int, name string) *vuln.PluginContext {
	t.Helper()
	ctx := newTestCtx(t, newTestCollector(t), host, port)
	ctx.PluginName = name
	ctx.Target = pipeline.ServiceResult{Host: host, Port: port, Service: name}
	return ctx
}

func findTrailStat(t *testing.T, plugin string) *LegacyTrailStat {
	t.Helper()
	for _, s := range LegacyTrailSnapshot() {
		if s.Plugin == plugin {
			copied := s
			return &copied
		}
	}
	return nil
}

// waitForTrail 轮询等待断言条件成立（worker defer 与测试 goroutine 之间无同步点）。
func waitForTrail(t *testing.T, cond func(*LegacyTrailStat) bool) *LegacyTrailStat {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s := findTrailStat(t, "ftp"); s != nil && cond(s) {
			return s
		}
		if s := findTrailStat(t, "mysql"); s != nil && cond(s) {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// TestTrailAbandonedCountedOnCancel：ctx 超时后任务进入 drain 表，Abandoned+1，
// worker goroutine 结束后 TrailEnded+1 且 MaxOverrun 被记录。
func TestTrailAbandonedCountedOnCancel(t *testing.T) {
	ResetLegacyTrailStats()

	release := make(chan struct{})
	var workerDone sync.WaitGroup
	workerDone.Add(1)

	fn := wrap(func(*Common.HostInfo) error {
		<-release // 模拟阻塞中的网络调用：感知不到 ctx 取消
		// 拖尾阶段继续运行一段时间：Windows 单调时钟粒度粗（可达 ~15ms），
		// 需保证 overrun 跨过多个时钟 tick 才能断言 > 0。
		time.Sleep(100 * time.Millisecond)
		workerDone.Done()
		return nil
	})

	ctx := newTrailTestCtx(t, "10.0.0.1", 21, "ftp")
	deadlineCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ctx.Context = deadlineCtx

	if err := fn(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}

	stat := findTrailStat(t, "ftp")
	if stat == nil || stat.Abandoned != 1 {
		t.Fatalf("after abandon: stat = %+v, want Abandoned=1", stat)
	}

	close(release)
	workerDone.Wait()

	stat = waitForTrail(t, func(s *LegacyTrailStat) bool { return s.TrailEnded == 1 })
	if stat == nil {
		t.Fatal("worker finished but TrailEnded never recorded")
	}
	if stat.MaxOverrun < 50*time.Millisecond {
		t.Fatalf("MaxOverrun = %v, want >= 50ms（worker 拖尾期实际运行了 ~100ms）", stat.MaxOverrun)
	}
}

// TestTrailNormalExitNoStat：正常完成（未超时）不产生拖尾统计。
func TestTrailNormalExitNoStat(t *testing.T) {
	ResetLegacyTrailStats()

	fn := wrap(func(*Common.HostInfo) error { return nil })
	ctx := newTrailTestCtx(t, "10.0.0.2", 23, "telnet")
	if err := fn(ctx); err != nil {
		t.Fatalf("normal run: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	if stat := findTrailStat(t, "telnet"); stat != nil {
		t.Fatalf("normal exit should not create trail stat, got %+v", stat)
	}
}

// TestTrailLateResultAttribution：超时放弃后拖尾 goroutine 写入的结果仍精确归属
// 到本任务（drain 表 goid 命中），落库成功并计入 LateResults。
func TestTrailLateResultAttribution(t *testing.T) {
	ResetLegacyTrailStats()

	release := make(chan struct{})
	lateSaved := make(chan error, 1)

	fn := wrap(func(*Common.HostInfo) error {
		<-release
		// 拖尾阶段：wrap 已返回 ctx.Err()，任务应已进入 drain 表
		lateSaved <- Common.SaveResult(&Common.ScanResult{
			Time:   time.Now(),
			Type:   Common.VULN,
			Target: "10.0.0.9:3306",
			Status: "mysql-weakpass",
		})
		return nil
	})

	ctx := newTrailTestCtx(t, "10.0.0.9", 3306, "mysql")
	deadlineCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ctx.Context = deadlineCtx

	if err := fn(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	close(release)
	if err := <-lateSaved; err != nil {
		t.Fatalf("late SaveResult should be accepted and routed, got: %v", err)
	}

	stat := waitForTrail(t, func(s *LegacyTrailStat) bool { return s.LateResults >= 1 })
	if stat == nil {
		t.Fatal("late result never counted")
	}
}

// TestTrailReportRendering：有统计时报告包含插件名与计数；Reset 后为空。
func TestTrailReportRendering(t *testing.T) {
	ResetLegacyTrailStats()
	if FormatLegacyTrailReport() != "" {
		t.Fatal("empty stats should render empty report")
	}

	recordTrailEnd("telnet", 1500*time.Millisecond)
	recordTrailLateResult("telnet")
	recordTrailEnd("telnet", 500*time.Millisecond)

	rep := FormatLegacyTrailReport()
	if !strings.Contains(rep, "telnet") {
		t.Fatalf("report missing plugin name: %q", rep)
	}

	ResetLegacyTrailStats()
	if FormatLegacyTrailReport() != "" {
		t.Fatal("report should be empty after reset")
	}
}
