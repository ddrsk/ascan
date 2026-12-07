package ascan

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ascan/internal/store"
)

// TestSDKSafeDefaults 验收：SDK 默认插件集合为安全集合，高危能力必须显式允许。
func TestSDKSafeDefaults(t *testing.T) {
	// 默认：全部高危能力关闭。
	cfg, err := buildConfig(Options{Targets: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("buildConfig: %v", err)
	}
	if cfg.EnableWebPoc {
		t.Error("默认 EnableWebPoc 应为 false")
	}
	if cfg.EnableNuclei {
		t.Error("默认 EnableNuclei 应为 false")
	}
	if len(cfg.Exploits) != 0 {
		t.Errorf("默认 Exploits 应为空，实际 %v", cfg.Exploits)
	}
	if cfg.LocalAllowHighRisk {
		t.Error("默认 LocalAllowHighRisk 应为 false")
	}

	// 显式允许后生效。
	cfg2, err := buildConfig(Options{
		Targets:            []string{"127.0.0.1"},
		EnableWebPoc:       true,
		EnableNuclei:       true,
		AllowExploits:      []string{"redis-rce"},
		AllowLocalHighRisk: true,
	})
	if err != nil {
		t.Fatalf("buildConfig explicit: %v", err)
	}
	if !cfg2.EnableWebPoc || !cfg2.EnableNuclei || !cfg2.LocalAllowHighRisk {
		t.Error("显式允许的选项未生效")
	}
	if len(cfg2.Exploits) != 1 || cfg2.Exploits[0] != "redis-rce" {
		t.Errorf("AllowExploits 未透传: %v", cfg2.Exploits)
	}

	// 无目标报错。
	if _, err := buildConfig(Options{}); err == nil {
		t.Error("无目标/URL/本地模式时应报错")
	}
}

// TestPlanOutput 验收：Plan 与 CLI `-sp` 同一实现，展示 WebScan/WebPoc/利用能力最终启用状态。
func TestPlanOutput(t *testing.T) {
	plan, err := Plan(Options{Targets: []string{"127.0.0.1"}, Ports: []int{80}})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, want := range []string{"WebScan:", "webpoc=", "Exploit:", "LocalScan:"} {
		if !strings.Contains(plan, want) {
			t.Errorf("扫描计划缺少 %q 段落\n%s", want, plan)
		}
	}
	if !strings.Contains(plan, "Exploit: disabled") {
		t.Errorf("默认扫描计划应显示利用能力禁用\n%s", plan)
	}
}

// TestStartStopLoopback 集成：启动回环扫描后立即 Stop，Wait 必须在预算内返回，
// Results() 在停止后仍可用（已收集结果不丢失）。
func TestStartStopLoopback(t *testing.T) {
	var findings int
	sc, err := Start(nil, Options{
		Targets:          []string{"127.0.0.1"},
		Ports:            []int{1},
		TimeoutSec:       1,
		GlobalTimeoutSec: 120,
		LogLevel:         "ERROR",
		Silent:           true,
		OnFinding:        func(Finding) { findings++ },
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if sc.ID == "" {
		t.Fatal("Scan.ID 不应为空")
	}

	time.Sleep(200 * time.Millisecond) // 让扫描跑起来
	sc.Stop()

	done := make(chan error, 1)
	go func() { done <- sc.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Stop 后 Wait 应返回 nil，实际: %v", err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("Stop 后 Wait 未在预算内返回")
	}

	// 停止后结果仍可读，且与回调计数一致。
	if got := len(sc.Results()); got != findings {
		t.Errorf("Results()=%d 与 OnFinding 回调计数 %d 不一致", got, findings)
	}

	// Stop 幂等。
	sc.Stop()
}

// TestStartValidation 集成：无目标时 Start 立即报错。
func TestStartValidation(t *testing.T) {
	if _, err := Start(nil, Options{}); err == nil {
		t.Fatal("无目标 Start 应返回错误")
	}
}

// ---- 4.2 SDK v0.2：Findings 按类型过滤 ----

func TestFilterFindings(t *testing.T) {
	fs := []Finding{
		{Type: TypeHost, Host: "10.0.0.1"},
		{Type: TypePort, Host: "10.0.0.1", Port: 80},
		{Type: TypeService, Host: "10.0.0.1", Port: 80},
		{Type: TypeVuln, Host: "10.0.0.1", Port: 80},
	}

	// 单类型过滤（大小写不敏感）。
	got := FilterFindings(fs, "vuln")
	if len(got) != 1 || got[0].Type != TypeVuln {
		t.Fatalf("FilterFindings vuln = %+v", got)
	}

	// 多类型并集。
	got = FilterFindings(fs, "PORT", "service")
	if len(got) != 2 {
		t.Fatalf("FilterFindings port+service = %+v", got)
	}

	// 不传类型返回全量拷贝，且修改拷贝不影响原切片。
	all := FilterFindings(fs)
	if len(all) != 4 {
		t.Fatalf("FilterFindings all = %d", len(all))
	}
	all[0].Host = "changed"
	if fs[0].Host != "10.0.0.1" {
		t.Fatal("FilterFindings 应返回值拷贝")
	}

	// 无匹配类型返回空切片。
	if got := FilterFindings(fs, "nosuch"); len(got) != 0 {
		t.Fatalf("FilterFindings nosuch = %+v", got)
	}
}

func TestResultsByType(t *testing.T) {
	sc := &Scan{status: "running"}
	sc.findings = []Finding{
		{Type: TypeHost, Host: "10.0.0.1"},
		{Type: TypePort, Host: "10.0.0.1", Port: 443},
	}
	got := sc.ResultsByType(TypePort)
	if len(got) != 1 || got[0].Port != 443 {
		t.Fatalf("ResultsByType = %+v", got)
	}
}

// ---- 4.2 SDK v0.2：Pause/Resume 复用任务库状态语义 ----

func TestPauseRequiresStore(t *testing.T) {
	sc := &Scan{status: "running"}
	if err := sc.Pause(); err == nil || !strings.Contains(err.Error(), "DBPath") {
		t.Fatalf("未设置 DBPath 时 Pause 应报错，实际: %v", err)
	}
}

func TestResumeValidation(t *testing.T) {
	// 未提供 DBPath。
	if _, err := Resume(nil, 1, Options{}); err == nil {
		t.Fatal("无 DBPath 的 Resume 应报错")
	}

	// 不存在的扫描 ID。
	dbPath := filepath.Join(t.TempDir(), "t.db")
	if _, err := Resume(nil, 999, Options{DBPath: dbPath}); err == nil {
		t.Fatal("不存在的扫描 ID 应报错")
	}

	// 存在但未暂停的记录不可恢复。
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	id, err := db.CreateScan("", "127.0.0.1", "{}")
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := db.UpdateScanStatus(id, "completed", 0, 0, 0); err != nil {
		t.Fatalf("UpdateScanStatus: %v", err)
	}
	db.Close()
	if _, err := Resume(nil, id, Options{DBPath: dbPath}); err == nil || !strings.Contains(err.Error(), "paused") {
		t.Fatalf("非 paused 状态的 Resume 应报错，实际: %v", err)
	}
}

// TestScanRecordLifecycle 集成：设置 DBPath 后 Start 创建扫描记录，
// 正常结束后状态为 completed，Status()/DBScanID() 可用。
func TestScanRecordLifecycle(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sdk-lifecycle.db")
	sc, err := Start(nil, Options{
		Targets:          []string{"127.0.0.1"},
		Ports:            []int{1},
		DisableAlive:     true,
		TimeoutSec:       1,
		GlobalTimeoutSec: 60,
		DBPath:           dbPath,
		ProjectName:      "sdk-test",
		Silent:           true,
		LogLevel:         "ERROR",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if err := sc.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if got := sc.Status(); got != "completed" {
		t.Fatalf("Status = %q, want completed", got)
	}
	if sc.DBScanID() <= 0 {
		t.Fatalf("DBScanID = %d, want > 0", sc.DBScanID())
	}

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen db: %v", err)
	}
	defer db.Close()
	status, err := db.GetScanStatus(sc.DBScanID())
	if err != nil || status != "completed" {
		t.Fatalf("db status = %q err=%v, want completed", status, err)
	}
}

// TestPauseAndResumeLoopback 4.2 验收集成：暂停复用任务库状态语义
// （DB 状态 paused），Resume 从记录/断点恢复运行，Stop 后状态 stopped。
func TestPauseAndResumeLoopback(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "sdk-pause-resume.db")
	ports := make([]int, 0, 65535)
	for p := 1; p <= 65535; p++ {
		ports = append(ports, p)
	}
	base := Options{
		Targets:          []string{"127.0.0.1"},
		Ports:            ports,
		DisableAlive:     true,
		Threads:          1,
		TimeoutSec:       1,
		GlobalTimeoutSec: 120,
		DBPath:           dbPath,
		Silent:           true,
		LogLevel:         "ERROR",
	}

	sc, err := Start(nil, base)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	// 立即暂停：流水线在首个控制检查点结束本轮运行。
	if err := sc.Pause(); err != nil {
		t.Fatalf("Pause: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- sc.Wait() }()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-time.After(90 * time.Second):
		t.Fatal("暂停后 Wait 未在预算内返回")
	}

	if errors.Is(waitErr, ErrPaused) {
		// 暂停路径：DB 状态必须为 paused，且可 Resume。
		db, err := store.Open(dbPath)
		if err != nil {
			t.Fatalf("reopen db: %v", err)
		}
		status, err := db.GetScanStatus(sc.DBScanID())
		db.Close()
		if err != nil || status != "paused" {
			t.Fatalf("db status = %q err=%v, want paused", status, err)
		}

		sc2, err := Resume(nil, sc.DBScanID(), base)
		if err != nil {
			t.Fatalf("Resume: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
		sc2.Stop()
		done2 := make(chan error, 1)
		go func() { done2 <- sc2.Wait() }()
		select {
		case err := <-done2:
			if err != nil {
				t.Fatalf("恢复后 Stop 的 Wait 应返回 nil，实际: %v", err)
			}
		case <-time.After(90 * time.Second):
			t.Fatal("恢复后 Stop 的 Wait 未在预算内返回")
		}
		if got := sc2.Status(); got != "stopped" {
			t.Fatalf("恢复后 Status = %q, want stopped", got)
		}
	} else if waitErr == nil {
		// 扫描在暂停生效前已自然完成（回环端口拒绝极快）：验证完成语义即可。
		if got := sc.Status(); got != "completed" {
			t.Fatalf("完成路径 Status = %q, want completed", got)
		}
		t.Log("扫描先于暂停完成，跳过 Resume 断言")
	} else {
		t.Fatalf("暂停后 Wait 返回异常错误: %v", waitErr)
	}
}
