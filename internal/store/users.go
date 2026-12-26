package store

import (
	"database/sql"
	"errors"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/wejn/pastebin/internal/config"
)

type UserStore struct {
	db *sql.DB
}

func NewUserStore(db *sql.DB) *UserStore {
	return &UserStore{db: db}
}

// Create inserts a new user. Returns an error if username already exists (case-insensitively).
func (s *UserStore) Create(username, passwordHash string, isAdmin bool) error {
	admin := 0
	if isAdmin {
		admin = 1
	}
	_, err := s.db.Exec(`
		INSERT INTO users (username, password_hash, admin, disabled)
		VALUES (?, ?, ?, 0)`, username, nullableStr(passwordHash), admin)
	return err
}

// Upsert inserts a user if they don't exist yet (seed from config).
func (s *UserStore) Upsert(username, passwordHash string, isAdmin bool) error {
	admin := 0
	if isAdmin {
		admin = 1
	}
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO users (username, password_hash, admin, disabled)
		VALUES (?, ?, ?, 0)`, username, nullableStr(passwordHash), admin)
	return err
}

// Get returns a config.User populated from DB. Returns ErrNotFound if missing.
// Sets u.Disabled=true if the account has been disabled.
func (s *UserStore) Get(username string) (*config.User, error) {
	var u config.User
	var hash sql.NullString
	var admin, disabled int
	err := s.db.QueryRow(`
		SELECT username, password_hash, admin, disabled FROM users WHERE username=?`, username).
		Scan(&u.Username, &hash, &admin, &disabled)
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
	u.Disabled = disabled == 1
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
		SELECT username, admin, disabled, created_at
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
	res, err := s.db.Exec(`UPDATE users SET password_hash=? WHERE username=? AND disabled=0`, newHash, username)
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
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var curAdmin, curDisabled int
	err = tx.QueryRow(`SELECT admin, disabled FROM users WHERE username=?`, username).Scan(&curAdmin, &curDisabled)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && curDisabled == 1) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !isAdmin && curAdmin == 1 {
		var otherAdmins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE admin=1 AND disabled=0 AND username != ?`, username).Scan(&otherAdmins); err != nil {
			return err
		}
		if otherAdmins == 0 {
			return ErrLastAdmin
		}
	}

	admin := 0
	if isAdmin {
		admin = 1
	}
	res, err := tx.Exec(`UPDATE users SET admin=? WHERE username=? AND disabled=0`, admin, username)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

// Disable marks the user disabled, nulls the password, clears admin privilege,
// soft-revokes tokens, and wipes all user data inside a transaction.
// Paste and archived revision files are NOT deleted here — caller must remove them.
func (s *UserStore) Disable(username string) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var curAdmin, curDisabled int
	err = tx.QueryRow(`SELECT admin, disabled FROM users WHERE username=?`, username).Scan(&curAdmin, &curDisabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if curAdmin == 1 && curDisabled == 0 {
		var otherAdmins int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE admin=1 AND disabled=0 AND username != ?`, username).Scan(&otherAdmins); err != nil {
			return nil, err
		}
		if otherAdmins == 0 {
			return nil, ErrLastAdmin
		}
	}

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
	// Mark disabled, null the password, and drop admin privilege — row persists as tombstone.
	res, err := tx.Exec(`UPDATE users SET password_hash=NULL, admin=0, disabled=1 WHERE username=?`, username)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return paths, nil
}

// RevokeSession records a logged-out session JTI until it naturally expires.
func (s *UserStore) RevokeSession(jti string, expiresAt int64) error {
	if jti == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO revoked_sessions (jti, expires_at) VALUES (?, ?)`, jti, expiresAt)
	return err
}

// IsSessionRevoked reports whether a session JTI has been revoked server-side.
func (s *UserStore) IsSessionRevoked(jti string) (bool, error) {
	if jti == "" {
		return false, nil
	}
	var exists int
	err := s.db.QueryRow(`SELECT 1 FROM revoked_sessions WHERE jti=?`, jti).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// PurgeRevokedSessions removes expired session revocation records.
func (s *UserStore) PurgeRevokedSessions() error {
	_, err := s.db.Exec(`DELETE FROM revoked_sessions WHERE expires_at < ?`, time.Now().Unix())
	return err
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
