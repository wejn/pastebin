package config

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$`)

// ValidUsername reports whether s is a safe username (alphanumeric, '.', '_', '-',
// 1-32 chars, no path separators or '..').
func ValidUsername(s string) bool {
	return validUsernameRe.MatchString(s) && !strings.Contains(s, "..")
}

type User struct {
	Username     string `yaml:"username"`
	PasswordHash string `yaml:"password_hash"`
	IsAdmin      bool   `yaml:"admin"`
	Token        string `yaml:"token"`
	InboxToken   string `yaml:"inbox_token"`
}

type Config struct {
	ListenAddr     string `yaml:"listen_addr"`
	BaseURL        string `yaml:"base_url"`
	DatabasePath   string `yaml:"database_path"`
	UploadsDir     string `yaml:"uploads_dir"`
	MaxFileSize    int64  `yaml:"max_file_size"`
	SessionTTLDays int    `yaml:"session_ttl_days"`
	SecretKey      string `yaml:"secret_key"`
	Users          []User `yaml:"users"`
}

// SessionTTL returns the configured sliding session duration, defaulting to 7 days.
func (c *Config) SessionTTL() time.Duration {
	if c.SessionTTLDays > 0 {
		return time.Duration(c.SessionTTLDays) * 24 * time.Hour
	}
	return 7 * 24 * time.Hour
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
	if cfg.MaxFileSize == 0 {
		cfg.MaxFileSize = 25 * 1024 * 1024
	}
	if cfg.SessionTTLDays <= 0 {
		cfg.SessionTTLDays = 7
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
	if len(cfg.Users) == 0 {
		return nil, fmt.Errorf("at least one user is required")
	}

	for i := range cfg.Users {
		u := &cfg.Users[i]
		if u.Username == "" {
			return nil, fmt.Errorf("user missing username")
		}
		if !ValidUsername(u.Username) {
			return nil, fmt.Errorf("invalid username %q", u.Username)
		}
		if u.PasswordHash == "" && u.Token == "" {
			return nil, fmt.Errorf("user %q needs password_hash or token", u.Username)
		}
	}

	return &cfg, nil
}

func (u *User) CheckPassword(password string) bool {
	if u.PasswordHash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)) == nil
}
