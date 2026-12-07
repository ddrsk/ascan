package credtest

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestGeneratedPairsDeduplicateAfterExpansion(t *testing.T) {
	pairs := GenerateCredentialPairs([]string{"admin", "admin", "root"}, []string{"admin123", "{user}123", "", "", "Admin123"})
	seen := map[Credential]bool{}
	for _, c := range pairs {
		if seen[c] {
			t.Fatal("duplicate expanded credential")
		}
		seen[c] = true
	}
	if len(pairs) != 7 || pairs[0].Username != "admin" || pairs[1].Username != "root" {
		t.Fatalf("unexpected unique pairs/order: %d", len(pairs))
	}
	if !seen[Credential{"admin", ""}] || !seen[Credential{"admin", "Admin123"}] {
		t.Fatal("empty password or case-sensitive candidate lost")
	}
}

type closeSignal struct {
	closed chan struct{}
	calls  atomic.Int32
}

func (c *closeSignal) Close() error {
	if c.calls.Add(1) == 1 {
		close(c.closed)
	}
	return nil
}

func TestLateAuthenticationResultAlwaysClosesConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	started, release, done := make(chan struct{}), make(chan struct{}), make(chan *AuthResult, 1)
	conn := &closeSignal{closed: make(chan struct{})}
	go func() {
		done <- TestSingleCredential(ctx, Credential{}, func(context.Context, Credential) *AuthResult {
			close(started)
			<-release
			return &AuthResult{Success: true, Conn: conn}
		})
	}()
	<-started
	cancel()
	select {
	case r := <-done:
		if r.Success || r.Error != context.Canceled {
			t.Fatal("canceled authentication reported success")
		}
	case <-time.After(time.Second):
		t.Fatal("authentication did not return on cancellation")
	}
	close(release)
	select {
	case <-conn.closed:
	case <-time.After(time.Second):
		t.Fatal("late connection leaked")
	}
}
