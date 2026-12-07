package Plugins

import (
	"ascan/internal/vuln"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

func TestDefinitiveCredentialMissIsNotRetried(t *testing.T) {
	for _, retries := range []int{0, 1, 5} {
		calls := 0
		ok, err := tryBruteCredential(context.Background(), 0, retries, func(error) bool { return true }, func(ctx context.Context) (bool, error) {
			calls++
			if ctx.Err() != nil {
				t.Fatal("zero timeout produced expired attempt")
			}
			return false, nil
		})
		if ok || err != nil || calls != 1 {
			t.Fatalf("retries=%d calls=%d err=%v", retries, calls, err)
		}
	}
	if isNetworkRetryableError(errors.New("no pg_hba.conf entry")) {
		t.Fatal("permanent access policy error should not be retried")
	}
}

func TestBrutePoolPublishesConsistentWinningResult(t *testing.T) {
	type hit struct {
		ID     int
		Detail string
	}
	credentials := []int{1, 2, 3, 4, 5, 6, 7, 8}
	var wg sync.WaitGroup
	ready, release := make(chan struct{}, len(credentials)), make(chan struct{})
	wg.Add(len(credentials))
	go func() {
		for range credentials {
			<-ready
		}
		close(release)
	}()
	result, ok := runBrutePoolResult(context.Background(), credentials, len(credentials), func(_ context.Context, id int) (hit, bool) {
		defer wg.Done()
		ready <- struct{}{}
		<-release
		return hit{id, fmt.Sprint(id)}, true
	})
	wg.Wait()
	if !ok || result.Detail != fmt.Sprint(result.ID) {
		t.Fatal("winning result metadata mismatched")
	}
}

func TestLdapCredentialHitIsSaved(t *testing.T) {
	original := ldapConnect
	defer func() { ldapConnect = original }()
	ldapConnect = func(_ context.Context, _ *vuln.PluginContext, user, pass string, _ time.Duration) (bool, error) {
		return user == "operator" && pass == "custom", nil
	}
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 389)
	ctx.PluginName = "ldap"
	ctx.Config.Usernames = map[string][]string{"ldap": {"operator"}}
	ctx.Config.Passwords = []string{"custom"}
	ctx.Config.ModuleThreads = 1
	if err := LdapScanV2(ctx); err != nil {
		t.Fatal(err)
	}
	results := ctx.Collector.Results()
	if len(results) != 1 || results[0].Status != "weak-password" || results[0].Details["plugin"] != "ldap" {
		t.Fatal("LDAP credential finding not saved")
	}
}

func TestMysqlAuthDSNRoundTrip(t *testing.T) {
	password := " p@ss:/?#&=;word "
	cfg, err := mysql.ParseDSN(mysqlAuthDSN("::1", 3306, "operator", password, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Passwd != password || cfg.User != "operator" || cfg.Addr != "[::1]:3306" || cfg.DBName != "" {
		t.Fatal("credential DSN changed password, IPv6 address, or required system database permission")
	}
}

func TestLdapBindNamePreservesExplicitIdentity(t *testing.T) {
	for _, tc := range []struct{ user, domain, want string }{
		{"operator", "corp.example", "operator@corp.example"},
		{"operator", "CORP", "CORP\\operator"},
		{"uid=operator,ou=People,dc=corp,dc=example", "corp.example", "uid=operator,ou=People,dc=corp,dc=example"},
		{"operator@elsewhere.example", "corp.example", "operator@elsewhere.example"},
		{"CORP\\operator", "other", "CORP\\operator"},
		{"operator", "", "operator"},
	} {
		if got := ldapBindName(tc.user, tc.domain); got != tc.want {
			t.Fatalf("bind identity = %q, want %q", got, tc.want)
		}
	}
}

func TestSSHHandshakeCancelledClosesSocket(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted, closed := make(chan struct{}), make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		close(accepted)
		buf := make([]byte, 256)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(closed)
				return
			}
		}
	}()
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", listener.Addr().(*net.TCPAddr).Port)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx.Context = parent
	done := make(chan struct{})
	go func() { _, _ = sshConnectV2(ctx, "test", "test", 10*time.Second); close(done) }()
	select {
	case <-accepted:
	case <-time.After(time.Second):
		t.Fatal("loopback connection did not arrive")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SSH handshake ignored cancellation")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("SSH socket remained open")
	}
}

func TestOracleOnlyUsesConfiguredCredentials(t *testing.T) {
	original := oracleConnect
	defer func() { oracleConnect = original }()
	calls := 0
	oracleConnect = func(_ context.Context, _ *vuln.PluginContext, user, pass, _ string, _ bool, _ time.Duration) (bool, error) {
		calls++
		if user != "CUSTOM" || pass != "only-this" {
			t.Fatal("Oracle tried unconfigured credentials")
		}
		return true, nil
	}
	ctx := newNativeTestCtx(t, newNativeTestCollector(t), "127.0.0.1", 1521)
	ctx.Config.Usernames = map[string][]string{"oracle": {"custom"}}
	ctx.Config.Passwords = []string{"only-this"}
	ctx.Config.ModuleThreads = 1
	if err := OracleScanV2(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("attempts = %d, want 1", calls)
	}
}
