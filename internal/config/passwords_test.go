package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestDefaultPasswordsCoverageAndUniqueness(t *testing.T) {
	seen := make(map[string]bool)
	for _, p := range DefaultPasswords {
		if seen[p] {
			t.Fatalf("duplicate password template")
		}
		seen[p] = true
	}
	if len(seen) < 450 {
		t.Fatalf("dictionary too small: %d", len(seen))
	}
	for _, p := range []string{"", "change_on_install", "manager", "tiger", "foobared", "s3cret", "{user}@2026", "Password1!"} {
		if !seen[p] {
			t.Fatalf("missing expected common/default candidate")
		}
	}
	t.Logf("unique built-in password templates: %d", len(seen))
}

func TestPasswordFilePreservesExactValues(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwords.txt")
	if err := os.WriteFile(path, []byte("\xef\xbb\xbfsecret\r\n<empty>\r\n  spaced  \r\n#literal\r\nsecret\r\n\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := parsePasswordListChecked("", path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"secret", "", "  spaced  ", "#literal"}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("password file values were changed or not deduplicated")
	}
}

func TestBadCustomPasswordFileDoesNotEnableBuiltins(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	got, err := parsePasswordListChecked("", path)
	if err == nil || len(got) != 0 {
		t.Fatal("unreadable custom dictionary silently enabled built-ins")
	}
	got, err = parsePasswordListChecked("explicit,<empty>", path)
	if err == nil || !reflect.DeepEqual(got, []string{"explicit", ""}) {
		t.Fatal("explicit candidates must be preserved without fallback")
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	got, err = parsePasswordListChecked("", path)
	if err == nil || len(got) != 0 {
		t.Fatal("empty custom dictionary silently enabled built-ins")
	}
}

func TestAuthTimeoutFileConfig(t *testing.T) {
	cfg := DefaultConfig()
	fc := &fileConfig{}
	fc.Auth.Timeout = 120
	applyFileConfig(cfg, &configInputs{}, fc)
	if cfg.CredentialTimeout() != 120*time.Second || !fileHasAuth(fc) {
		t.Fatal("auth timeout was not applied or tracked")
	}
}
