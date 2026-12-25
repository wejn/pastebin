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

	t.Run("rejects placeholder and short tokens", func(t *testing.T) {
		pPlaceholder := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$hash"
    token: "alice-api-token-replace-me"
`)
		if _, err := Load(pPlaceholder); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("expected placeholder token error, got %v", err)
		}

		pShort := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$hash"
    inbox_token: "tooshort"
`)
		if _, err := Load(pShort); err == nil || !strings.Contains(err.Error(), "16 characters") {
			t.Fatalf("expected short token error, got %v", err)
		}
	})

	t.Run("rejects case-insensitive duplicate usernames", func(t *testing.T) {
		p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$hash"
  - username: Alice
    password_hash: "$2a$10$hash"
`)
		if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate username error, got %v", err)
		}
	})

	t.Run("validates trusted_proxies and defaults limits", func(t *testing.T) {
		pBad := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
trusted_proxies: ["not-a-cidr"]
users:
  - username: alice
    password_hash: "$2a$10$hash"
`)
		if _, err := Load(pBad); err == nil || !strings.Contains(err.Error(), "trusted_proxies") {
			t.Fatalf("expected trusted_proxies error, got %v", err)
		}

		pGood := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
trusted_proxies: ["172.17.0.0/16", "10.0.0.1"]
users:
  - username: alice
    token: "0123456789abcdef0123456789abcdef"
`)
		cfg, err := Load(pGood)
		if err != nil {
			t.Fatalf("expected valid token-only user config, got %v", err)
		}
		if cfg.SessionMaxAge() != 30*24*time.Hour {
			t.Errorf("SessionMaxAge = %v, want 30d", cfg.SessionMaxAge())
		}
		if cfg.MaxRevisionsLimit() != 50 {
			t.Errorf("MaxRevisionsLimit = %d, want 50", cfg.MaxRevisionsLimit())
		}
		if cfg.InboxRateLimit() != 30 {
			t.Errorf("InboxRateLimit = %d, want 30", cfg.InboxRateLimit())
		}
	})
}
