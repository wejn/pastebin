package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

var (
	validUsernameRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)
	validInboxTokenRe = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
)

// ValidUsername reports whether s is a safe username (alphanumeric, '.', '_', '-',
// 1-32 chars, no path separators or '..').
func ValidUsername(s string) bool {
	return validUsernameRe.MatchString(s) && !strings.Contains(s, "..")
}

type User struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	IsAdmin      bool   `yaml:"admin"`
	Disabled     bool   `yaml:"-"`
	Token        string `yaml:"token"`
	InboxToken   string `yaml:"inbox_token"`
}

type Config struct {
	ListenAddr        string   `yaml:"listen_addr"`
	BaseURL           string   `yaml:"base_url"`
	SandboxBaseURL    string   `yaml:"sandbox_base_url"`
	SandboxListenAddr string   `yaml:"sandbox_listen_addr"`
	DatabasePath      string   `yaml:"database_path"`
	UploadsDir        string   `yaml:"uploads_dir"`
	MaxFileSize       int64    `yaml:"max_file_size"`
	SessionTTLDays         int      `yaml:"session_ttl_days"`
	SessionMaxAgeDays      int      `yaml:"session_max_age_days"`
	InboxMaxPerMinute      int      `yaml:"inbox_max_per_minute"`
	InboxMaxPerTokenPerDay int      `yaml:"inbox_max_per_token_per_day"`
	MinFreeDiskMB          *int     `yaml:"min_free_disk_mb"`
	MaxRevisions           int      `yaml:"max_revisions"`
	RawInlineHTML          *bool    `yaml:"raw_inline_html"`
	TrustedProxies         []string `yaml:"trusted_proxies"`
	SecretKey              string   `yaml:"secret_key"`
	Users                  []User   `yaml:"users"`
}

// AllowRawInlineHTML reports whether HTML/XHTML/XML/SVG pastes are rendered inline
// on /p/{id}/raw under a script-less CSP sandbox. Defaults to false.
func (c *Config) AllowRawInlineHTML() bool {
	return c.RawInlineHTML != nil && *c.RawInlineHTML
}

// SessionTTL returns the configured sliding session duration, defaulting to 7 days.
func (c *Config) SessionTTL() time.Duration {
	if c.SessionTTLDays > 0 {
		return time.Duration(c.SessionTTLDays) * 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

// SessionMaxAge returns the absolute maximum session lifetime, defaulting to
// max(30 days, SessionTTL()). Always returns at least SessionTTL().
func (c *Config) SessionMaxAge() time.Duration {
	ttl := c.SessionTTL()
	if c.SessionMaxAgeDays > 0 {
		d := time.Duration(c.SessionMaxAgeDays) * 24 * time.Hour
		if d < ttl {
			return ttl
		}
		return d
	}
	def := 30 * 24 * time.Hour
	if ttl > def {
		return ttl
	}
	return def
}

// MaxRevisionsLimit returns the maximum archived revisions kept per paste, defaulting to 50.
func (c *Config) MaxRevisionsLimit() int {
	if c.MaxRevisions > 0 {
		return c.MaxRevisions
	}
	return 50
}

// InboxRateLimit returns the max inbox uploads per IP per minute, defaulting to 30.
func (c *Config) InboxRateLimit() int {
	if c.InboxMaxPerMinute > 0 {
		return c.InboxMaxPerMinute
	}
	return 30
}

// InboxTokenDailyLimit returns the max inbox uploads per token per 24 hours, defaulting to 200.
func (c *Config) InboxTokenDailyLimit() int {
	if c.InboxMaxPerTokenPerDay > 0 {
		return c.InboxMaxPerTokenPerDay
	}
	return 200
}

// MinFreeDiskBytes returns the minimum free disk space required on uploads_dir
// before accepting writes, defaulting to 100 MB. An explicit value <= 0 disables the guard.
func (c *Config) MinFreeDiskBytes() uint64 {
	if c.MinFreeDiskMB == nil {
		return 100 * 1024 * 1024
	}
	if *c.MinFreeDiskMB <= 0 {
		return 0
	}
	return uint64(*c.MinFreeDiskMB) * 1024 * 1024
}

// ParseTrustedProxies parses a list of IP addresses or CIDR prefixes.
func ParseTrustedProxies(list []string) ([]netip.Prefix, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: %w", raw, err)
			}
			out = append(out, p)
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies entry %q: %w", raw, err)
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out, nil
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	var cfg Config
	if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}
	if cfg.DatabasePath == "" {
		cfg.DatabasePath = "/data/pbin.db"
	}
	if cfg.UploadsDir == "" {
		cfg.UploadsDir = "/data/uploads"
	}
	if cfg.BaseURL != "" {
		u, err := url.Parse(cfg.BaseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("base_url must be a valid http:// or https:// URL")
		}
	}
	if cfg.SandboxBaseURL != "" {
		su, err := url.Parse(cfg.SandboxBaseURL)
		if err != nil || (su.Scheme != "http" && su.Scheme != "https") || su.Host == "" || (su.Path != "" && su.Path != "/") || su.RawQuery != "" || su.Fragment != "" {
			return nil, fmt.Errorf("sandbox_base_url must be a valid http:// or https:// URL without path, query, or fragment")
		}
		if cfg.BaseURL == "" {
			return nil, fmt.Errorf("sandbox_base_url requires base_url")
		}
		bu, _ := url.Parse(cfg.BaseURL)
		if canonicalOrigin(bu) == canonicalOrigin(su) || canonicalHostname(bu) == canonicalHostname(su) {
			return nil, fmt.Errorf("sandbox_base_url must use a different origin and hostname than base_url")
		}
	}
	if cfg.SandboxListenAddr != "" && cfg.SandboxBaseURL == "" {
		return nil, fmt.Errorf("sandbox_listen_addr requires sandbox_base_url")
	}
	if cfg.MaxFileSize < 0 {
		return nil, fmt.Errorf("max_file_size must not be negative")
	}
	if cfg.MaxFileSize == 0 {
		cfg.MaxFileSize = 25 * 1024 * 1024
	}
	if cfg.SessionTTLDays < 0 {
		return nil, fmt.Errorf("session_ttl_days must not be negative")
	}
	if cfg.SessionTTLDays > 3650 {
		return nil, fmt.Errorf("session_ttl_days must be at most 3650")
	}
	if cfg.SessionTTLDays == 0 {
		cfg.SessionTTLDays = 7
	}
	if cfg.SessionMaxAgeDays < 0 {
		return nil, fmt.Errorf("session_max_age_days must not be negative")
	}
	if cfg.SessionMaxAgeDays > 3650 {
		return nil, fmt.Errorf("session_max_age_days must be at most 3650")
	}
	if cfg.InboxMaxPerMinute < 0 {
		return nil, fmt.Errorf("inbox_max_per_minute must not be negative")
	}
	if cfg.InboxMaxPerTokenPerDay < 0 {
		return nil, fmt.Errorf("inbox_max_per_token_per_day must not be negative")
	}
	if cfg.MinFreeDiskMB != nil && *cfg.MinFreeDiskMB < 0 {
		return nil, fmt.Errorf("min_free_disk_mb must not be negative")
	}
	if cfg.MaxRevisions < 0 {
		return nil, fmt.Errorf("max_revisions must not be negative")
	}
	if cfg.SecretKey == "" {
		return nil, fmt.Errorf("secret_key is required")
	}
	if cfg.SecretKey == "replace-with-random-64-char-string" {
		return nil, fmt.Errorf("secret_key must not use the example placeholder")
	}
	if len(cfg.SecretKey) < 32 {
		return nil, fmt.Errorf("secret_key must be at least 32 characters")
	}
	if _, err := ParseTrustedProxies(cfg.TrustedProxies); err != nil {
		return nil, err
	}
	if len(cfg.Users) == 0 {
		return nil, fmt.Errorf("at least one user is required")
	}

	seenUsers := make(map[string]bool, len(cfg.Users))
	seenTokens := make(map[string]string)
	for i := range cfg.Users {
		u := &cfg.Users[i]
		if u.Username == "" {
			return nil, fmt.Errorf("user missing username")
		}
		if !ValidUsername(u.Username) {
			return nil, fmt.Errorf("invalid username %q", u.Username)
		}
		lower := strings.ToLower(u.Username)
		if seenUsers[lower] {
			return nil, fmt.Errorf("duplicate username %q (case-insensitive)", u.Username)
		}
		seenUsers[lower] = true
		if u.PasswordHash == "" && u.Token == "" {
			return nil, fmt.Errorf("user %q needs password_hash or token", u.Username)
		}
		if u.PasswordHash != "" {
			lowerHash := strings.ToLower(u.PasswordHash)
			if strings.Contains(lowerHash, "replace_me") || strings.Contains(lowerHash, "replace-me") {
				return nil, fmt.Errorf("user %q password_hash must not use an example placeholder", u.Username)
			}
			if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
				return nil, fmt.Errorf("user %q password_hash is not a valid bcrypt hash: %w", u.Username, err)
			}
		}
		for _, tok := range []struct {
			kind string
			val  string
		}{
			{"token", u.Token},
			{"inbox_token", u.InboxToken},
		} {
			if tok.val == "" {
				continue
			}
			if strings.Contains(strings.ToLower(tok.val), "replace-me") {
				return nil, fmt.Errorf("user %q %s must not use an example placeholder", u.Username, tok.kind)
			}
			if len(tok.val) < 16 {
				return nil, fmt.Errorf("user %q %s must be at least 16 characters", u.Username, tok.kind)
			}
			if tok.kind == "inbox_token" && !validInboxTokenRe.MatchString(tok.val) {
				return nil, fmt.Errorf("user %q inbox_token must contain only URL-safe characters (A-Z, a-z, 0-9, '.', '_', '~', '-')", u.Username)
			}
			if prev, dup := seenTokens[tok.val]; dup {
				return nil, fmt.Errorf("duplicate %s value (already assigned to %s)", tok.kind, prev)
			}
			seenTokens[tok.val] = u.Username + " (" + tok.kind + ")"
		}
	}

	return &cfg, nil
}

func (u *User) CheckPassword(password string) bool {
	if u.PasswordHash == "" || len(password) > 72 {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
}

func canonicalOrigin(u *url.URL) string {
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(strings.TrimSpace(u.Host))
	if name, port, err := net.SplitHostPort(host); err == nil {
		name = strings.TrimRight(name, ".")
		if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
			if strings.Contains(name, ":") {
				host = "[" + name + "]"
			} else {
				host = name
			}
		} else {
			host = net.JoinHostPort(name, port)
		}
	} else {
		host = strings.TrimRight(host, ".")
	}
	return scheme + "://" + host
}

func canonicalHostname(u *url.URL) string {
	return strings.ToLower(strings.TrimRight(u.Hostname(), "."))
}

// CheckFilePermissions returns a warning message if path is a regular file
// readable/writable/executable by group or others (mode & 0077 != 0).
func CheckFilePermissions(path string) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	perm := fi.Mode().Perm()
	if perm&0o077 != 0 {
		return fmt.Sprintf("config file %q has permissive mode %04o; consider chmod 600 %q", path, perm, path)
	}
	return ""
}
