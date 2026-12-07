package credtest

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestClassifyError(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		expected ErrorType
	}{
		{"nil error", nil, ErrorTypeUnknown},
		{"auth failed", fmt.Errorf("authentication failed"), ErrorTypeAuth},
		{"permission denied", fmt.Errorf("permission denied"), ErrorTypeAuth},
		{"invalid credentials", fmt.Errorf("invalid credentials"), ErrorTypeAuth},
		{"connection refused", fmt.Errorf("connection refused"), ErrorTypeNetwork},
		{"timeout", fmt.Errorf("i/o timeout"), ErrorTypeNetwork},
		{"connection reset", fmt.Errorf("connection reset by peer"), ErrorTypeNetwork},
		{"unknown error", fmt.Errorf("something weird happened"), ErrorTypeUnknown},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ClassifyError(tt.err, nil, nil)
			if result != tt.expected {
				t.Errorf("ClassifyError() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestClassifyErrorWithExtraKeywords(t *testing.T) {
	err := fmt.Errorf("custom auth error")
	result := ClassifyError(err, []string{"custom auth"}, nil)
	if result != ErrorTypeAuth {
		t.Errorf("ClassifyError() = %v, want ErrorTypeAuth", result)
	}
}

func TestGenerateCredentialPairs(t *testing.T) {
	users := []string{"admin", "root"}
	passwords := []string{"123456", "password"}

	creds := GenerateCredentialPairs(users, passwords)
	if len(creds) != 4 {
		t.Fatalf("expected 4 credentials, got %d", len(creds))
	}

	// 验证组合
	expected := map[string]bool{
		"admin:123456":     true,
		"admin:password":   true,
		"root:123456":      true,
		"root:password":    true,
	}
	for _, c := range creds {
		key := c.Username + ":" + c.Password
		if !expected[key] {
			t.Errorf("unexpected credential: %s", key)
		}
	}
}

func TestGenerateCredentialPairsWithUserPlaceholder(t *testing.T) {
	users := []string{"admin"}
	passwords := []string{"{user}123"}

	creds := GenerateCredentialPairs(users, passwords)
	if len(creds) != 1 {
		t.Fatalf("expected 1 credential, got %d", len(creds))
	}
	if creds[0].Password != "admin123" {
		t.Errorf("expected password 'admin123', got '%s'", creds[0].Password)
	}
}

func TestGeneratePasswordOnly(t *testing.T) {
	passwords := []string{"123456", "password", "admin"}

	creds := GeneratePasswordOnly(passwords)
	if len(creds) != 3 {
		t.Fatalf("expected 3 credentials, got %d", len(creds))
	}
	for _, c := range creds {
		if c.Username != "" {
			t.Errorf("expected empty username, got '%s'", c.Username)
		}
	}
}

func TestTestSingleCredential(t *testing.T) {
	// 测试成功场景
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		if cred.Password == "correct" {
			return &AuthResult{Success: true}
		}
		return &AuthResult{Success: false, ErrorType: ErrorTypeAuth}
	}

	result := TestSingleCredential(context.Background(), Credential{Username: "admin", Password: "correct"}, authFn)
	if !result.Success {
		t.Error("expected success")
	}

	// 测试失败场景
	result = TestSingleCredential(context.Background(), Credential{Username: "admin", Password: "wrong"}, authFn)
	if result.Success {
		t.Error("expected failure")
	}
	if result.ErrorType != ErrorTypeAuth {
		t.Errorf("expected ErrorTypeAuth, got %v", result.ErrorType)
	}
}

func TestTestSingleCredentialContextCancel(t *testing.T) {
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		// 模拟慢速认证
		select {
		case <-ctx.Done():
			return &AuthResult{Success: false, ErrorType: ErrorTypeNetwork, Error: ctx.Err()}
		case <-time.After(5 * time.Second):
			return &AuthResult{Success: true}
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	result := TestSingleCredential(ctx, Credential{Username: "admin", Password: "test"}, authFn)
	if result.Success {
		t.Error("expected failure due to context cancel")
	}
}

func TestTestSingleCredentialNilAuthFn(t *testing.T) {
	result := TestSingleCredential(context.Background(), Credential{}, nil)
	if result.Success {
		t.Error("expected failure with nil auth function")
	}
	if result.ErrorType != ErrorTypeUnknown {
		t.Errorf("expected ErrorTypeUnknown, got %v", result.ErrorType)
	}
}

func TestTestCredentialsConcurrently(t *testing.T) {
	// 测试找到成功凭据
	var attempts int32
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		atomic.AddInt32(&attempts, 1)
		if cred.Password == "correct" {
			return &AuthResult{Success: true}
		}
		return &AuthResult{Success: false, ErrorType: ErrorTypeAuth}
	}

	credentials := GenerateCredentialPairs(
		[]string{"admin", "root"},
		[]string{"wrong1", "wrong2", "correct", "wrong3"},
	)

	result := TestCredentialsConcurrently(
		context.Background(),
		credentials,
		authFn,
		"test",
		ConcurrentTestConfig{Concurrency: 2},
	)

	if !result.Success {
		t.Errorf("expected success, got error: %v", result.Error)
	}
	if result.Password != "correct" {
		t.Errorf("expected password 'correct', got '%s'", result.Password)
	}

	totalAttempts := atomic.LoadInt32(&attempts)
	t.Logf("Total attempts before finding correct password: %d", totalAttempts)
}

func TestTestCredentialsConcurrentlyNoSuccess(t *testing.T) {
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		return &AuthResult{Success: false, ErrorType: ErrorTypeAuth}
	}

	credentials := GenerateCredentialPairs(
		[]string{"admin"},
		[]string{"wrong1", "wrong2"},
	)

	result := TestCredentialsConcurrently(
		context.Background(),
		credentials,
		authFn,
		"test",
		ConcurrentTestConfig{Concurrency: 2},
	)

	if result.Success {
		t.Error("expected failure")
	}
}

func TestTestCredentialsConcurrentlyEmpty(t *testing.T) {
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		return &AuthResult{Success: false}
	}

	result := TestCredentialsConcurrently(
		context.Background(),
		[]Credential{},
		authFn,
		"test",
		ConcurrentTestConfig{},
	)

	if result.Success {
		t.Error("expected failure with empty credentials")
	}
	if result.Error == nil {
		t.Error("expected non-nil error")
	}
}

func TestTestCredentialsConcurrentlyContextCancel(t *testing.T) {
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		// 模拟慢速认证
		select {
		case <-ctx.Done():
			return &AuthResult{Success: false, ErrorType: ErrorTypeNetwork, Error: ctx.Err()}
		case <-time.After(10 * time.Second):
			return &AuthResult{Success: false, ErrorType: ErrorTypeAuth}
		}
	}

	// 生成大量凭据，确保不会立即完成
	var credentials []Credential
	for i := 0; i < 100; i++ {
		credentials = append(credentials, Credential{
			Username: "admin",
			Password: fmt.Sprintf("pass%d", i),
		})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	result := TestCredentialsConcurrently(
		ctx,
		credentials,
		authFn,
		"test",
		ConcurrentTestConfig{Concurrency: 5},
	)

	if result.Success {
		t.Error("expected failure due to context cancel")
	}
}

func TestTestCredentialsConcurrentlyNetworkErrorThreshold(t *testing.T) {
	var attempts int32
	authFn := func(ctx context.Context, cred Credential) *AuthResult {
		atomic.AddInt32(&attempts, 1)
		// 所有凭据都返回网络错误
		return &AuthResult{Success: false, ErrorType: ErrorTypeNetwork}
	}

	// 使用大量凭据和低并发，确保能观察到提前退出
	credentials := GenerateCredentialPairs(
		[]string{"admin"},
		[]string{"pass1", "pass2", "pass3", "pass4", "pass5", "pass6", "pass7", "pass8", "pass9", "pass10",
			"pass11", "pass12", "pass13", "pass14", "pass15", "pass16", "pass17", "pass18", "pass19", "pass20"},
	)

	result := TestCredentialsConcurrently(
		context.Background(),
		credentials,
		authFn,
		"test",
		ConcurrentTestConfig{
			Concurrency:             1,
			MaxConsecutiveNetErrors: 3,
		},
	)

	if result.Success {
		t.Error("expected failure")
	}

	totalAttempts := atomic.LoadInt32(&attempts)
	// 应该在达到阈值后提前退出，不会尝试所有凭据
	if int(totalAttempts) >= len(credentials) {
		t.Errorf("expected early exit, but tried all %d credentials (attempts: %d)", len(credentials), totalAttempts)
	}
	t.Logf("Attempts before early exit: %d / %d", totalAttempts, len(credentials))
}

func TestNormalizeConfig(t *testing.T) {
	cfg := normalizeConfig(ConcurrentTestConfig{})
	if cfg.Concurrency != 10 {
		t.Errorf("expected default concurrency 10, got %d", cfg.Concurrency)
	}
	if cfg.MaxRetries != 3 {
		t.Errorf("expected default max retries 3, got %d", cfg.MaxRetries)
	}
	if cfg.RetryDelay != time.Second {
		t.Errorf("expected default retry delay 1s, got %v", cfg.RetryDelay)
	}
	if cfg.MaxConsecutiveNetErrors != 5 {
		t.Errorf("expected default max consecutive net errors 5, got %d", cfg.MaxConsecutiveNetErrors)
	}
}

func TestContainsIgnoreCase(t *testing.T) {
	tests := []struct {
		s, substr string
		expected  bool
	}{
		{"Hello World", "hello", true},
		{"Hello World", "WORLD", true},
		{"Hello World", "xyz", false},
		{"", "", true},
		{"Hello", "", true},
	}

	for _, tt := range tests {
		result := strings.Contains(strings.ToLower(tt.s), strings.ToLower(tt.substr))
		if result != tt.expected {
			t.Errorf("contains(%q, %q) = %v, want %v", tt.s, tt.substr, result, tt.expected)
		}
	}
}
