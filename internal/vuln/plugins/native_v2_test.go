package Plugins

import (
	"ascan/internal/config"
	"ascan/internal/log"
	"ascan/internal/pipeline"
	"ascan/internal/result"
	"ascan/internal/vuln"
	"context"
	"errors"
	"io"
	"path/filepath"
	"testing"
	"time"
)

func newNativeTestCtx(t *testing.T, collector *result.Collector, host string, port int) *vuln.PluginContext {
	t.Helper()
	return &vuln.PluginContext{
		Context:    context.Background(),
		Target:     pipeline.ServiceResult{Host: host, Port: port, Service: "test"},
		Config:     config.DefaultConfig(),
		Logger:     log.New("ERROR", true, true, io.Discard),
		Collector:  collector,
		PluginName: "test",
	}
}

func newNativeTestCollector(t *testing.T) *result.Collector {
	t.Helper()
	collector, err := result.NewCollector(filepath.Join(t.TempDir(), "result.txt"), "txt")
	if err != nil {
		t.Fatalf("new collector: %v", err)
	}
	t.Cleanup(func() { collector.Close() })
	return collector
}

// TestMysqlScanV2SkipsWhenBruteDisabled DisableBrute 时必须直接返回，不做任何连接。
func TestMysqlScanV2SkipsWhenBruteDisabled(t *testing.T) {
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 3306)
	ctx.Config.DisableBrute = true

	done := make(chan error, 1)
	go func() { done <- MysqlScanV2(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DisableBrute should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MysqlScanV2 hung with DisableBrute=true")
	}
}

// TestMysqlScanV2EmptyUserdictSkips 无 mysql 用户字典时跳过。
func TestMysqlScanV2EmptyUserdictSkips(t *testing.T) {
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 3306)
	ctx.Config.Usernames = map[string][]string{}

	done := make(chan error, 1)
	go func() { done <- MysqlScanV2(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("empty userdict should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MysqlScanV2 hung with empty userdict")
	}
}

// TestMysqlScanV2CancelsOnContextTimeout 插件必须尊重 ctx.Context 超时：
// 用阻塞的连接桩模拟慢速网络，ctx 取消后插件必须立即返回超时错误，
// 而不是等待单次连接超时（2s）。
func TestMysqlScanV2CancelsOnContextTimeout(t *testing.T) {
	collector := newNativeTestCollector(t)
	ctx := newNativeTestCtx(t, collector, "10.255.255.1", 3306)
	ctx.Config.Timeout = 2 * time.Second
	ctx.Config.MaxRetries = 3
	ctx.Config.ModuleThreads = 10
	ctx.Config.Passwords = []string{"123456"}
	ctx.Config.GlobalTimeout = 0
	runCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	ctx.Context = runCtx

	restore := mysqlConnect
	mysqlConnect = func(ctx context.Context, _ *vuln.PluginContext, _, _ string, _ time.Duration) (bool, error) {
		<-ctx.Done() // 模拟慢速/不可达网络：直到 attemptCtx 取消才返回
		return false, ctx.Err()
	}
	defer func() { mysqlConnect = restore }()

	start := time.Now()
	err := MysqlScanV2(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation not propagated: elapsed=%v (must return near ctx deadline)", elapsed)
	}
}

// TestSmbScanV2SkipsWhenBruteDisabled DisableBrute 时直接返回。
func TestSmbScanV2SkipsWhenBruteDisabled(t *testing.T) {
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 445)
	ctx.Config.DisableBrute = true

	done := make(chan error, 1)
	go func() { done <- SmbScanV2(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("DisableBrute should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SmbScanV2 hung with DisableBrute=true")
	}
}

// TestSmbScanV2EmptyUserdictSkips 无 smb 用户字典时跳过。
func TestSmbScanV2EmptyUserdictSkips(t *testing.T) {
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 445)
	ctx.Config.Usernames = map[string][]string{}

	done := make(chan error, 1)
	go func() { done <- SmbScanV2(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("empty userdict should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SmbScanV2 hung with empty userdict")
	}
}

// TestSmbScanV2CancelsOnContextTimeout 插件必须尊重 ctx.Context 超时（连接桩模拟慢网络）。
func TestSmbScanV2CancelsOnContextTimeout(t *testing.T) {
	collector := newNativeTestCollector(t)
	ctx := newNativeTestCtx(t, collector, "10.255.255.1", 445)
	ctx.Config.Timeout = 2 * time.Second
	ctx.Config.ModuleThreads = 10
	ctx.Config.Passwords = []string{"123456"}
	ctx.Config.GlobalTimeout = 0
	runCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	ctx.Context = runCtx

	restore := smb2Connect
	smb2Connect = func(ctx context.Context, _ *vuln.PluginContext, _ Smb2Credential) (bool, []string, error) {
		<-ctx.Done() // 模拟慢速/不可达网络
		return false, nil, ctx.Err()
	}
	defer func() { smb2Connect = restore }()

	start := time.Now()
	err := SmbScanV2(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation not propagated: elapsed=%v", elapsed)
	}
}

// TestBuildUserPassCredentials {user} 占位符按用户名替换，组合数 = users×passwords。
func TestBuildUserPassCredentials(t *testing.T) {
	users := []string{"root", "admin"}
	passwords := []string{"123456", "{user}123"}

	creds := buildUserPassCredentials(users, passwords, func(user, pass string) MySQLCredential {
		return MySQLCredential{Username: user, Password: pass}
	})

	if len(creds) != 4 {
		t.Fatalf("credentials = %d, want 4", len(creds))
	}
	byUser := map[string][]string{}
	for _, c := range creds {
		byUser[c.Username] = append(byUser[c.Username], c.Password)
	}
	wantAdmin := []string{"123456", "admin123"}
	if byUser["admin"][1] != wantAdmin[1] {
		t.Fatalf("{user} substitution failed: admin passwords = %v", byUser["admin"])
	}
	if byUser["root"][0] != "123456" {
		t.Fatalf("unexpected root password: %v", byUser["root"])
	}
}

// TestClassifySmb2Error NTStatus → 稳定中文文案（账号锁定检测依赖这些文案）。
func TestClassifySmb2Error(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"NT Status Error: STATUS_LOGON_FAILURE", "密码错误"},
		{"NT Status Error: STATUS_ACCOUNT_LOCKED_OUT", "账号锁定"},
		{"NT Status Error: STATUS_ACCESS_DENIED", "拒绝访问"},
		{"NT Status Error: STATUS_ACCOUNT_DISABLED", "账号禁用"},
		{"NT Status Error: STATUS_PASSWORD_EXPIRED", "密码过期"},
		{"some weird failure\nwith newline", "认证失败: some weird failure with newline"},
	}
	for _, tc := range cases {
		got := classifySmb2Error(errors.New(tc.in))
		if got.Error() != tc.want {
			t.Errorf("classifySmb2Error(%q) = %q, want %q", tc.in, got.Error(), tc.want)
		}
	}
	// context 错误原样透传（重试逻辑依赖 errors.Is 判定）。
	if got := classifySmb2Error(context.Canceled); !errors.Is(got, context.Canceled) {
		t.Errorf("context.Canceled should pass through, got %v", got)
	}
}

// TestIsSmbAccountLocked 锁定文案判定。
func TestIsSmbAccountLocked(t *testing.T) {
	locked := []string{
		"账号锁定",
		"NT Status Error: STATUS_ACCOUNT_LOCKED_OUT",
		"user account has been automatically locked",
		"account has been locked after too many attempts",
	}
	for _, msg := range locked {
		if !isSmbAccountLocked(errors.New(msg)) {
			t.Errorf("isSmbAccountLocked(%q) = false, want true", msg)
		}
	}
	if isSmbAccountLocked(errors.New("密码错误")) {
		t.Error("logon failure must not be treated as account locked")
	}
	if isSmbAccountLocked(nil) {
		t.Error("nil must not be treated as locked")
	}
}

// TestSmbHashLabel 哈希 hex 标签。
func TestSmbHashLabel(t *testing.T) {
	hash := []byte{0xde, 0xad, 0xbe, 0xef}
	if got := smbHashLabel(hash); got != "deadbeef" {
		t.Fatalf("smbHashLabel = %q, want deadbeef", got)
	}
	if got := smbHashLabel(nil); got != "" {
		t.Fatalf("empty hash label = %q, want empty", got)
	}
}

// TestMysqlScanV2SuccessSavesResult 连接桩返回成功时，必须记录 weak-password 漏洞结果。
func TestMysqlScanV2SuccessSavesResult(t *testing.T) {
	collector := newNativeTestCollector(t)
	ctx := newNativeTestCtx(t, collector, "10.1.1.1", 3306)
	ctx.PluginName = "mysql"
	ctx.Config.Timeout = 2 * time.Second
	ctx.Config.MaxRetries = 1
	ctx.Config.ModuleThreads = 4
	ctx.Config.Passwords = []string{"123456"}

	restore := mysqlConnect
	mysqlConnect = func(ctx context.Context, _ *vuln.PluginContext, user, pass string, _ time.Duration) (bool, error) {
		if user == "root" && pass == "123456" {
			return true, nil
		}
		return false, errors.New("Access denied for user")
	}
	defer func() { mysqlConnect = restore }()

	err := MysqlScanV2(ctx)
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}

	results := collector.Results()
	if len(results) != 1 {
		t.Fatalf("results = %d, want 1", len(results))
	}
	r := results[0]
	if r.Type != result.VULN || r.Host != "10.1.1.1" || r.Port != 3306 {
		t.Fatalf("unexpected result: %#v", r)
	}
	if r.Status != "weak-password" {
		t.Fatalf("status = %q, want weak-password", r.Status)
	}
	if r.Details["plugin"] != "mysql" {
		t.Fatalf("plugin detail = %v, want mysql", r.Details["plugin"])
	}
}

// TestSmbScanV2HashModeEmptyPasswordsSkips 哈希模式但用户字典为空 → 跳过。
func TestSmbScanV2HashModeEmptyPasswordsSkips(t *testing.T) {
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 445)
	ctx.Config.Usernames = map[string][]string{}
	ctx.Config.Hashes = [][]byte{make([]byte, 16)}

	done := make(chan error, 1)
	go func() { done <- SmbScanV2(ctx) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("empty userdict hash mode should return nil, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SmbScanV2 hung in hash mode with empty userdict")
	}
}
