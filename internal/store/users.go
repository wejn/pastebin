package store

import (
	"database/sql"
	"errors"

	"golang.org/x/crypto/bcrypt"

	"github.com/yourname/pbin/internal/config"
)

type UserStore struct {
	db *sql.DB
}

func NewUserStore(db *sql.DB) *UserStore {
	return &UserStore{db: db}
}

// Create inserts a new user. Returns ErrNotFound-equivalent if username already exists.
func (s *UserStore) Create(username, passwordHash string, isAdmin bool) error {
	admin := 0
	if isAdmin {
		admin = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO users (username, password_hash, admin)
		VALUES (?, ?, ?)`, username, nullableStr(passwordHash), admin)
	return err
}

// Upsert inserts a user if they don't exist yet (seed from config).
func (s *UserStore) Upsert(username, passwordHash string, isAdmin bool) error {
	admin := 0
	if isAdmin {
		admin = 1
	}
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO users (username, password_hash, admin)
		VALUES (?, ?, ?)`, username, nullableStr(passwordHash), admin)
	return err
}

// Get returns a config.User populated from DB. Returns ErrNotFound if missing.
// Returns a user with empty PasswordHash if the account is disabled (null hash).
func (s *UserStore) Get(username string) (*config.User, error) {
	var u config.User
	var hash sql.NullString
	var admin int
	err := s.db.QueryRow(`
		SELECT username, password_hash, admin FROM users WHERE username=?`, username).
		Scan(&u.Username, &hash, &admin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if hash.Valid {
		u.PasswordHash = hash.String
	}
	u.IsAdmin = admin == 1
	return &u, nil
}

type UserRow struct {
	Username  string
	IsAdmin   bool
	Disabled  bool
	CreatedAt string
}

func (s *UserStore) List() ([]UserRow, error) {
	rows, err := s.db.Query(`
		SELECT username, admin, password_hash IS NULL, created_at
		FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserRow
	for rows.Next() {
		var r UserRow
		var admin, disabled int
		if err := rows.Scan(&r.Username, &admin, &disabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.IsAdmin = admin == 1
		r.Disabled = disabled == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *UserStore) SetPassword(username, newHash string) error {
	res, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE username=?`, newHash, username)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *UserStore) SetAdmin(username string, isAdmin bool) error {
	admin := 0
	if isAdmin {
		admin = 1
	}
	res, err := s.db.Exec(`UPDATE users SET admin=? WHERE username=?`, admin, username)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Disable nulls the password (disables login) and wipes all user data.
// Paste files are NOT deleted here — caller must handle file cleanup.
func (s *UserStore) Disable(username string) ([]string, error) {
	// Collect file paths before deleting pastes
	rows, err := s.db.Query(`
		SELECT file_path FROM pastes WHERE owner=? AND file_path IS NOT NULL`, username)
	if err != nil {
		return nil, err
	}
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil && p != "" {
			paths = append(paths, p)
		}
	}
	rows.Close()

	// Wipe all user data (paste_shares cascade from pastes)
	if _, err := s.db.Exec(`DELETE FROM pastes WHERE owner=?`, username); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM paste_shares WHERE username=?`, username); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`DELETE FROM tokens WHERE owner=?`, username); err != nil {
		return nil, err
	}
	// Null the password — disables login, row persists as tombstone
	if _, err := s.db.Exec(`UPDATE users SET password_hash=NULL WHERE username=?`, username); err != nil {
		return nil, err
	}
	return paths, nil
}

// HashPassword generates a bcrypt hash for a plaintext password.
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", err
	}
	return string(h), nil
}

func nullableStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}
