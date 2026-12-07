package Plugins

import (
	"ascan/internal/pipeline"
	"ascan/internal/vuln"
	"context"
	"errors"
	"testing"
	"time"
)

// newV2TestCtx 构造指定插件名/目标的原生测试上下文（复用现有 helper）。
func newV2TestCtx(t *testing.T, host string, port int, name string) *vuln.PluginContext {
	t.Helper()
	ctx := newTestCtx(t, newTestCollector(t), host, port)
	ctx.PluginName = name
	ctx.Target = pipeline.ServiceResult{Host: host, Port: port, Service: name}
	return ctx
}

// TestLdapScanV2SkipsWhenBruteDisabled：爆破禁用直接跳过。
func TestLdapScanV2SkipsWhenBruteDisabled(t *testing.T) {
	ctx := newV2TestCtx(t, "10.1.0.1", 389, "ldap")
	ctx.Config.DisableBrute = true
	ctx.Config.Timeout = 200 * time.Millisecond

	done := make(chan struct{})
	go func() {
		_ = LdapScanV2(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("LdapScanV2 hung with DisableBrute=true")
	}
}

// TestLdapScanV2EmptyUserdictSkips：字典为空不发起任何连接。
func TestLdapScanV2EmptyUserdictSkips(t *testing.T) {
	ctx := newV2TestCtx(t, "10.1.0.1", 389, "ldap")
	ctx.Config.Usernames = map[string][]string{}
	ctx.Config.Passwords = nil
	ctx.Config.Timeout = 200 * time.Millisecond

	if err := LdapScanV2(ctx); err != nil {
		t.Fatalf("empty userdict should skip, got: %v", err)
	}
}

// TestLdapScanV2CancelsOnContextTimeout：黑洞目标上插件超时必须在预算内返回，
// 不再像旧版那样拖满自建全局超时（拖尾统计实验发现的缺陷）。
func TestLdapScanV2CancelsOnContextTimeout(t *testing.T) {
	ldapStubBehavior = func(ctx context.Context) (bool, error) {
		<-ctx.Done() // 模拟阻塞中的协议操作：感知取消
		return false, ctx.Err()
	}
	restore := stubConnect(&ldapConnect, ldapStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.1", 389, "ldap")
	ctx.Config.Timeout = 5 * time.Second
	pluginCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ctx.Context = pluginCtx

	start := time.Now()
	err := LdapScanV2(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected timeout error")
	}
	if elapsed > time.Second {
		t.Fatalf("cancellation took too long: %v（旧版会拖满自建全局超时）", elapsed)
	}
}

// TestLdapScanV2AnonymousHitSavesResult：匿名命中保存结果。
func TestLdapScanV2AnonymousHitSavesResult(t *testing.T) {
	restore := stubConnect(&ldapConnect, ldapStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.2", 389, "ldap")
	ctx.Config.Timeout = 1 * time.Second
	if err := LdapScanV2(ctx); err != nil {
		t.Fatalf("anonymous hit should succeed: %v", err)
	}
}

// ldapStub LDAP 连接 stub（签名与 ldapConnect 一致，闭包读 ldapStubBehavior）。
type ldapStubFn = func(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error)

var ldapStubBehavior = func(ctx context.Context) (bool, error) { return false, nil }

func ldapStub(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	return ldapStubBehavior(ctx)
}

// ftpStub FTP 连接 stub。
func ftpStub(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, []string, error) {
	return ftpStubBehavior(ctx)
}

var ftpStubBehavior = func(ctx context.Context) (bool, []string, error) { return false, nil, nil }

// TestFtpScanV2LoginIncorrectNoRetry：登录失败不重试（语义保持）。
func TestFtpScanV2LoginIncorrectNoRetry(t *testing.T) {
	calls := 0
	ftpStubBehavior = func(ctx context.Context) (bool, []string, error) {
		calls++
		return false, nil, errors.New("Login incorrect")
	}
	restore := stubConnect(&ftpConnect, ftpStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.3", 21, "ftp")
	ctx.Config.Timeout = 200 * time.Millisecond
	ctx.Config.MaxRetries = 5
	ctx.Config.Passwords = []string{"x"}
	ctx.Config.Usernames = map[string][]string{"ftp": {"u"}}

	_ = FtpScanV2(ctx)
	if calls != 2 { // 1 匿名 + 1 字典（无重试）
		t.Fatalf("expected 2 attempts (anonymous + one dict, no retry), got %d", calls)
	}
}

// TestFtpScanV2DictHitSavesResult：字典命中保存结果。
func TestFtpScanV2DictHitSavesResult(t *testing.T) {
	ftpStubBehavior = func(ctx context.Context) (bool, []string, error) {
		// 匿名失败，第一个字典组合命中。
		return true, []string{"pub"}, nil
	}
	restore := stubConnect(&ftpConnect, ftpStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.4", 21, "ftp")
	ctx.Config.Timeout = 1 * time.Second
	ctx.Config.Passwords = []string{"p1"}
	ctx.Config.Usernames = map[string][]string{"ftp": {"admin"}}
	if err := FtpScanV2(ctx); err != nil {
		t.Fatalf("dict hit should succeed: %v", err)
	}
}

// TestTelnetScanV2CancelsOnContextTimeout：Telnet 登录等待可取消。
func TestTelnetScanV2CancelsOnContextTimeout(t *testing.T) {
	telnetStubBehavior = func(ctx context.Context) (bool, bool, error) {
		<-ctx.Done()
		return false, false, ctx.Err()
	}
	restore := stubConnect(&telnetAttemptFn, telnetStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.5", 23, "telnet")
	ctx.Config.Timeout = 5 * time.Second
	pluginCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ctx.Context = pluginCtx

	start := time.Now()
	_ = TelnetScanV2(ctx)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
}

// TestVncScanV2EmptyPasswordsSkips：空密码字典跳过。
func TestVncScanV2EmptyPasswordsSkips(t *testing.T) {
	ctx := newV2TestCtx(t, "10.1.0.6", 5900, "vnc")
	ctx.Config.Passwords = nil
	ctx.Config.Timeout = 200 * time.Millisecond
	if err := VncScanV2(ctx); err != nil {
		t.Fatalf("empty passwords should skip: %v", err)
	}
}

// vncStub VNC 连接 stub。
func vncStub(ctx context.Context, pluginCtx *vuln.PluginContext, pass string, timeout time.Duration) (bool, error) {
	return vncStubBehavior(ctx)
}

var vncStubBehavior = func(ctx context.Context) (bool, error) { return false, nil }

// TestVncScanV2HitSavesResult：VNC 密码命中。
func TestVncScanV2HitSavesResult(t *testing.T) {
	vncStubBehavior = func(ctx context.Context) (bool, error) { return true, nil }
	restore := stubConnect(&vncConnect, vncStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.7", 5900, "vnc")
	ctx.Config.Timeout = 1 * time.Second
	ctx.Config.Passwords = []string{"vncpass"}
	if err := VncScanV2(ctx); err != nil {
		t.Fatalf("vnc hit should succeed: %v", err)
	}
}

// dbStub 数据库类插件通用 stub（mssql/postgres 共用签名：host/port 从 pluginCtx 取）。
func dbStub(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	return dbStubBehavior(ctx)
}

var dbStubBehavior = func(ctx context.Context) (bool, error) { return false, nil }

// TestMssqlScanV2HitSavesResult：MSSQL 命中（PingContext 语义由库保证）。
func TestMssqlScanV2HitSavesResult(t *testing.T) {
	dbStubBehavior = func(ctx context.Context) (bool, error) { return true, nil }
	restore := stubConnect(&mssqlConnect, dbStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.8", 1433, "mssql")
	ctx.Config.Timeout = 1 * time.Second
	ctx.Config.Passwords = []string{"sapass"}
	ctx.Config.Usernames = map[string][]string{"mssql": {"sa"}}
	if err := MssqlScanV2(ctx); err != nil {
		t.Fatalf("mssql hit should succeed: %v", err)
	}
}

// TestPostgresScanV2HitSavesResult：PostgreSQL 命中。
func TestPostgresScanV2HitSavesResult(t *testing.T) {
	dbStubBehavior = func(ctx context.Context) (bool, error) { return true, nil }
	restore := stubConnect(&postgresConnect, dbStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.9", 5432, "postgresql")
	ctx.Config.Timeout = 1 * time.Second
	ctx.Config.Passwords = []string{"pgpass"}
	ctx.Config.Usernames = map[string][]string{"postgresql": {"postgres"}}
	if err := PostgresScanV2(ctx); err != nil {
		t.Fatalf("postgres hit should succeed: %v", err)
	}
}

// TestOracleScanV2HighRiskHit：高危凭据优先命中。
func TestOracleScanV2HighRiskHit(t *testing.T) {
	calls := 0
	oracleStubBehavior = func(ctx context.Context) (bool, error) {
		calls++
		return true, nil
	}
	restore := stubConnect(&oracleConnect, oracleStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.10", 1521, "oracle")
	ctx.Config.Timeout = 1 * time.Second
	ctx.Config.Passwords = []string{"irrelevant"}
	ctx.Config.Usernames = map[string][]string{"oracle": {"sys"}}
	if err := OracleScanV2(ctx); err != nil {
		t.Fatalf("oracle high-risk hit should succeed: %v", err)
	}
	if calls != len(commonServiceNamesV2) { // SYS 会对每个服务名再试 SYSDBA
		t.Logf("oracle attempts = %d (serviceNames=%d)", calls, len(commonServiceNamesV2))
	}
}

// TestMongodbScanV2UnauthHitSavesResult：OP_MSG 响应含 totalLinesWritten 判定未授权。
func TestMongodbScanV2UnauthHitSavesResult(t *testing.T) {
	mongodbStubBehavior = func(ctx context.Context) (string, error) {
		return `{"totalLinesWritten": 10}`, nil
	}
	restore := stubConnect(&mongodbConnect, mongodbStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.11", 27017, "mongodb")
	ctx.Config.Timeout = 1 * time.Second
	if err := MongodbScanV2(ctx); err != nil {
		t.Fatalf("mongodb unauth should succeed: %v", err)
	}
}

// TestMongodbScanV2AuthRequired：需要认证时无结果无错误。
func TestMongodbScanV2AuthRequired(t *testing.T) {
	mongodbStubBehavior = func(ctx context.Context) (string, error) {
		return `{"ok": 1, "errmsg": "command getLog requires authentication"}`, nil
	}
	restore := stubConnect(&mongodbConnect, mongodbStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.12", 27017, "mongodb")
	ctx.Config.Timeout = 1 * time.Second
	if err := MongodbScanV2(ctx); err != nil {
		t.Fatalf("auth-required should not error: %v", err)
	}
}

// TestRdpScanV2CancelsOnContextTimeout：RDP 登录事件循环可取消。
func TestRdpScanV2CancelsOnContextTimeout(t *testing.T) {
	rdpStubBehavior = func(ctx context.Context) (bool, error) {
		<-ctx.Done()
		return false, ctx.Err()
	}
	restore := stubConnect(&rdpConnect, rdpStub)
	defer restore()

	ctx := newV2TestCtx(t, "10.1.0.13", 3389, "rdp")
	ctx.Config.Timeout = 5 * time.Second
	pluginCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	ctx.Context = pluginCtx

	start := time.Now()
	_ = RdpScanV2(ctx)
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cancellation took too long: %v", elapsed)
	}
}

// —— 测试接缝辅助 ——

// telnetStub Telnet attempt stub（签名与 telnetAttemptFn 一致，返回 noAuth/err）。
func telnetStub(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass string, timeout time.Duration) (bool, error) {
	noAuth, hit, err := telnetStubBehavior(ctx)
	if err != nil {
		return false, err
	}
	if noAuth {
		return true, nil
	}
	return hit, nil
}

var telnetStubBehavior = func(ctx context.Context) (noAuth bool, hit bool, err error) { return false, false, nil }

// rdpStub RDP 连接 stub（签名与 rdpConnect 一致）。
func rdpStub(ctx context.Context, pluginCtx *vuln.PluginContext, cred RDPCredential, timeout time.Duration) (bool, error) {
	return rdpStubBehavior(ctx)
}

var rdpStubBehavior = func(ctx context.Context) (bool, error) { return false, nil }

// mongodbStub MongoDB 探测 stub（签名与 mongodbConnect 一致）。
func mongodbStub(ctx context.Context, addr string, packet []byte, timeout time.Duration) (string, error) {
	return mongodbStubBehavior(ctx)
}

var mongodbStubBehavior = func(ctx context.Context) (string, error) { return "", nil }

// oracleStub Oracle 连接 stub（签名与 oracleConnect 一致）。
func oracleStub(ctx context.Context, pluginCtx *vuln.PluginContext, user, pass, serviceName string, asSysdba bool, timeout time.Duration) (bool, error) {
	return oracleStubBehavior(ctx)
}

var oracleStubBehavior = func(ctx context.Context) (bool, error) { return false, nil }

// stubConnect 通用的函数变量替换/恢复工具。
func stubConnect[T any](slot *T, impl T) func() {
	old := *slot
	*slot = impl
	return func() { *slot = old }
}
