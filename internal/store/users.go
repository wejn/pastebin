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
	res, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE username=? AND password_hash IS NOT NULL`, newHash, username)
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
	res, err := s.db.Exec(`UPDATE users SET admin=? WHERE username=? AND password_hash IS NOT NULL`, admin, username)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Disable nulls the password (disables login), clears admin privilege, soft-revokes
// tokens, and wipes all user data inside a transaction.
// Paste and archived revision files are NOT deleted here — caller must remove them.
func (s *UserStore) Disable(username string) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	// Collect current paste files and archived revision files before deleting pastes.
	rows, err := tx.Query(`
		SELECT file_path FROM pastes WHERE owner=? AND file_path IS NOT NULL
		UNION ALL
		SELECT r.file_path FROM paste_revisions r JOIN pastes p ON p.id = r.paste_id
		WHERE p.owner=? AND r.file_path IS NOT NULL`, username, username)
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
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// Wipe all user data (paste_shares and paste_revisions cascade from pastes)
	if _, err := tx.Exec(`DELETE FROM pastes WHERE owner=?`, username); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM paste_shares WHERE username=?`, username); err != nil {
		return nil, err
	}
	// Soft-revoke tokens so config-seeded tokens do not resurrect on restart.
	if _, err := tx.Exec(`UPDATE tokens SET revoked_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE owner=? AND revoked_at IS NULL`, username); err != nil {
		return nil, err
	}
	// Null the password and drop admin privilege — row persists as tombstone.
	if _, err := tx.Exec(`UPDATE users SET password_hash=NULL, admin=0 WHERE username=?`, username); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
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
