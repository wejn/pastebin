package config

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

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

	// derived
	UsersByName   map[string]*User
	UsersByToken  map[string]*User
	InboxByToken  map[string]*User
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
	if len(cfg.Users) == 0 {
		return nil, fmt.Errorf("at least one user is required")
	}

	cfg.UsersByName = make(map[string]*User, len(cfg.Users))
	cfg.UsersByToken = make(map[string]*User, len(cfg.Users))
	cfg.InboxByToken = make(map[string]*User, len(cfg.Users))
	for i := range cfg.Users {
		u := &cfg.Users[i]
		if u.Username == "" {
			return nil, fmt.Errorf("user missing username")
		}
		if u.PasswordHash == "" && u.Token == "" {
			return nil, fmt.Errorf("user %q needs password_hash or token", u.Username)
		}
		cfg.UsersByName[u.Username] = u
		if u.Token != "" {
			cfg.UsersByToken[u.Token] = u
		}
		if u.InboxToken != "" {
			cfg.InboxByToken[u.InboxToken] = u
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
