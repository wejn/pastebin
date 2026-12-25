package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigLoadValidation(t *testing.T) {
	t.Run("rejects short secret_key", func(t *testing.T) {
		p := writeTempConfig(t, `
secret_key: "too-short"
users:
  - username: alice
    password_hash: "$2a$10$hash"
`)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "32 characters") {
			t.Fatalf("expected length error, got %v", err)
		}
	})

	t.Run("rejects example placeholder secret_key", func(t *testing.T) {
		p := writeTempConfig(t, `
secret_key: "replace-with-random-64-char-string"
users:
  - username: alice
    password_hash: "$2a$10$hash"
`)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("expected placeholder error, got %v", err)
		}
	})

	t.Run("valid config defaults SessionTTL to 7 days", func(t *testing.T) {
		p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$hash"
`)
		cfg, err := Load(p)
		if err != nil {
			t.Fatalf("Load failed: %v", err)
		}
		if cfg.SessionTTLDays != 7 || cfg.SessionTTL() != 7*24*time.Hour {
			t.Errorf("unexpected SessionTTL: days=%d dur=%v", cfg.SessionTTLDays, cfg.SessionTTL())
		}
	})

	t.Run("rejects invalid usernames", func(t *testing.T) {
		for _, bad := range []string{"../evil", "a/b", "foo bar", "a..b", ".hidden"} {
			if ValidUsername(bad) {
				t.Errorf("expected ValidUsername(%q) = false", bad)
			}
			p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: "`+bad+`"
    password_hash: "$2a$10$hash"
`)
			if _, err := Load(p); err == nil {
				t.Errorf("expected Load to reject username %q", bad)
			}
		}
		for _, good := range []string{"alice", "bob_1", "user.name-2"} {
			if !ValidUsername(good) {
				t.Errorf("expected ValidUsername(%q) = true", good)
			}
		}
	})
}
