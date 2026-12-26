package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
    token: "alice-api-token-replace-me"
`)
		if _, err := Load(pPlaceholder); err == nil || !strings.Contains(err.Error(), "placeholder") {
			t.Fatalf("expected placeholder token error, got %v", err)
		}

		pShort := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
  - username: Alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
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

	t.Run("rejects negative max_file_size, excessive session days, placeholder password_hash, and URL-unsafe inbox_token", func(t *testing.T) {
		pNeg := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
max_file_size: -1
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
`)
		if _, err := Load(pNeg); err == nil || !strings.Contains(err.Error(), "negative") {
			t.Fatalf("expected negative max_file_size error, got %v", err)
		}

		pTTL := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
session_ttl_days: 999999
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
`)
		if _, err := Load(pTTL); err == nil || !strings.Contains(err.Error(), "session_ttl_days") {
			t.Fatalf("expected session_ttl_days error, got %v", err)
		}

		pMaxAge := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
session_max_age_days: 999999
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
`)
		if _, err := Load(pMaxAge); err == nil || !strings.Contains(err.Error(), "session_max_age_days") {
			t.Fatalf("expected session_max_age_days error, got %v", err)
		}

		pHash := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$placeholder_replace_me"
`)
		if _, err := Load(pHash); err == nil || !strings.Contains(err.Error(), "password_hash") {
			t.Fatalf("expected placeholder password_hash error, got %v", err)
		}

		for _, badTok := range []string{"abcd/efgh/12345678", "abcd?efgh=12345678", "abcd#efgh12345678"} {
			pInbox := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
    inbox_token: "`+badTok+`"
`)
			if _, err := Load(pInbox); err == nil || !strings.Contains(err.Error(), "URL-safe") {
				t.Fatalf("expected URL-safe inbox_token error for %q, got %v", badTok, err)
			}
		}
	})

	t.Run("raw_inline_html defaults to false and respects true", func(t *testing.T) {
		pDef := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
`)
		cfgDef, err := Load(pDef)
		if err != nil {
			t.Fatalf("Load default failed: %v", err)
		}
		if cfgDef.AllowRawInlineHTML() {
			t.Errorf("AllowRawInlineHTML() = true, want false by default")
		}

		pTrue := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
raw_inline_html: true
users:
  - username: alice
    password_hash: "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
`)
		cfgTrue, err := Load(pTrue)
		if err != nil {
			t.Fatalf("Load true failed: %v", err)
		}
		if !cfgTrue.AllowRawInlineHTML() {
			t.Errorf("AllowRawInlineHTML() = false, want true")
		}
	})

	t.Run("validates sandbox_base_url and sandbox_listen_addr", func(t *testing.T) {
		const validHash = "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
		for _, bad := range []string{
			"sandbox.example.com",
			"javascript:alert(1)",
			"https://raw.example.com/preview",
			"https://raw.example.com?x=1",
			"https://raw.example.com#frag",
		} {
			p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
sandbox_base_url: "`+bad+`"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "sandbox_base_url") {
				t.Errorf("expected sandbox_base_url error for %q, got %v", bad, err)
			}
		}

		pSame := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "https://paste.example.com:443"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pSame); err == nil || !strings.Contains(err.Error(), "different origin") {
			t.Errorf("expected same-origin error, got %v", err)
		}

		pSameHostScheme := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "http://paste.example.com"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pSameHostScheme); err == nil || !strings.Contains(err.Error(), "different origin") {
			t.Errorf("expected same-hostname different-scheme error, got %v", err)
		}

		pSameHostPort := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "https://paste.example.com:8443"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pSameHostPort); err == nil || !strings.Contains(err.Error(), "different origin") {
			t.Errorf("expected same-hostname different-port error, got %v", err)
		}

		pNoBase := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
sandbox_base_url: "https://raw.pbin-usercontent.example"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pNoBase); err == nil || !strings.Contains(err.Error(), "requires base_url") {
			t.Errorf("expected requires base_url error, got %v", err)
		}

		pSameDot := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "https://paste.example.com."
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pSameDot); err == nil || !strings.Contains(err.Error(), "different origin") {
			t.Errorf("expected trailing-dot same-origin error, got %v", err)
		}

		pListenOnly := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
sandbox_listen_addr: "127.0.0.1:8081"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pListenOnly); err == nil || !strings.Contains(err.Error(), "sandbox_listen_addr") {
			t.Errorf("expected sandbox_listen_addr requires sandbox_base_url error, got %v", err)
		}

		pGood := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "https://raw.pbin-usercontent.example"
sandbox_listen_addr: "127.0.0.1:8081"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pGood); err != nil {
			t.Errorf("expected valid sandbox config accepted, got %v", err)
		}

		pTrailingSlash := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
sandbox_base_url: "https://raw.pbin-usercontent.example/"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pTrailingSlash); err != nil {
			t.Errorf("expected trailing-slash sandbox_base_url accepted, got %v", err)
		}
	})

	t.Run("validates base_url, negative settings, bcrypt password_hash, and duplicate tokens", func(t *testing.T) {
		const validHash = "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
		for _, badURL := range []string{"paste.example.com", "javascript:alert(1)", "https://"} {
			p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "`+badURL+`"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "base_url") {
				t.Errorf("expected base_url error for %q, got %v", badURL, err)
			}
		}
		pGoodURL := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
base_url: "https://paste.example.com"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		if _, err := Load(pGoodURL); err != nil {
			t.Errorf("expected valid base_url accepted, got %v", err)
		}

		for _, field := range []string{"session_ttl_days", "session_max_age_days", "inbox_max_per_minute", "max_revisions"} {
			p := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
`+field+`: -1
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
			if _, err := Load(p); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("expected error for negative %s, got %v", field, err)
			}
		}

		pBadHash := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "not-a-bcrypt-hash"
`)
		if _, err := Load(pBadHash); err == nil || !strings.Contains(err.Error(), "bcrypt") {
			t.Errorf("expected bcrypt error, got %v", err)
		}

		pDupAcross := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    token: "shared-token-value-12345"
  - username: bob
    token: "shared-token-value-12345"
`)
		if _, err := Load(pDupAcross); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("expected duplicate token across users error, got %v", err)
		}

		pDupSame := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    token: "same-token-value-123456"
    inbox_token: "same-token-value-123456"
`)
		if _, err := Load(pDupSame); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Errorf("expected duplicate token/inbox_token error, got %v", err)
		}
	})

	t.Run("validates inbox_max_per_token_per_day and min_free_disk_mb", func(t *testing.T) {
		const validHash = "$2a$10$6zLTE5WjHCWokj9zwpCre.z6lQg7pWQ7cwzAEpPwZyZ2EKy7E2hhq"
		pDef := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		cfgDef, err := Load(pDef)
		if err != nil {
			t.Fatalf("Load default failed: %v", err)
		}
		if cfgDef.InboxTokenDailyLimit() != 200 {
			t.Errorf("InboxTokenDailyLimit() = %d, want 200", cfgDef.InboxTokenDailyLimit())
		}
		if cfgDef.MinFreeDiskBytes() != 100*1024*1024 {
			t.Errorf("MinFreeDiskBytes() = %d, want 100MB", cfgDef.MinFreeDiskBytes())
		}

		pZero := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
inbox_max_per_token_per_day: 25
min_free_disk_mb: 0
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		cfgZero, err := Load(pZero)
		if err != nil {
			t.Fatalf("Load custom failed: %v", err)
		}
		if cfgZero.InboxTokenDailyLimit() != 25 {
			t.Errorf("InboxTokenDailyLimit() = %d, want 25", cfgZero.InboxTokenDailyLimit())
		}
		if cfgZero.MinFreeDiskBytes() != 0 {
			t.Errorf("MinFreeDiskBytes() = %d, want 0 (disabled)", cfgZero.MinFreeDiskBytes())
		}

		pCustom := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
min_free_disk_mb: 256
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
		cfgCustom, err := Load(pCustom)
		if err != nil {
			t.Fatalf("Load custom min_free_disk_mb failed: %v", err)
		}
		if cfgCustom.MinFreeDiskBytes() != 256*1024*1024 {
			t.Errorf("MinFreeDiskBytes() = %d, want 256MB", cfgCustom.MinFreeDiskBytes())
		}

		for _, field := range []string{"inbox_max_per_token_per_day", "min_free_disk_mb"} {
			pNeg := writeTempConfig(t, `
secret_key: "0123456789abcdef0123456789abcdef"
`+field+`: -1
users:
  - username: alice
    password_hash: "`+validHash+`"
`)
			if _, err := Load(pNeg); err == nil || !strings.Contains(err.Error(), field) {
				t.Errorf("expected error for negative %s, got %v", field, err)
			}
		}
	})
}

func TestUserCheckPasswordRejectsOver72Bytes(t *testing.T) {
	pw72 := strings.Repeat("p", 72)
	hash, err := bcrypt.GenerateFromPassword([]byte(pw72), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Username: "alice", PasswordHash: string(hash)}
	if !u.CheckPassword(pw72) {
		t.Errorf("expected exact 72-byte password to match")
	}
	if u.CheckPassword(pw72 + "X") {
		t.Errorf("expected 73-byte password sharing 72-byte prefix to be rejected")
	}
}

func TestCheckFilePermissions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte("secret_key: test\n"), 0600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		mode os.FileMode
		want string
	}{
		{0o644, "0644"},
		{0o640, "0640"},
	} {
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		warn := CheckFilePermissions(p)
		if warn == "" || !strings.Contains(warn, tc.want) {
			t.Errorf("mode %04o: CheckFilePermissions = %q, want warning containing %q", tc.mode, warn, tc.want)
		}
	}

	if err := os.Chmod(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if warn := CheckFilePermissions(p); warn != "" {
		t.Errorf("mode 0600: CheckFilePermissions = %q, want empty", warn)
	}
}
