package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

type TokenKind string

const (
	TokenKindAPI   TokenKind = "api"
	TokenKindInbox TokenKind = "inbox"
)

type Token struct {
	ID        int64
	Owner     string
	Value     string
	Kind      TokenKind
	Label     sql.NullString
	ExpiresAt sql.NullString
	CreatedAt string
}

func (t *Token) IsExpired() bool {
	if !t.ExpiresAt.Valid {
		return false
	}
	exp, err := time.Parse(time.RFC3339, t.ExpiresAt.String)
	if err != nil {
		return false
	}
	return time.Now().After(exp)
}

type TokenStore struct {
	db *sql.DB
}

func NewTokenStore(db *sql.DB) *TokenStore {
	return &TokenStore{db: db}
}

// Lookup finds a valid (non-revoked, non-expired) token. Returns ErrNotFound if missing, revoked, or expired.
func (s *TokenStore) Lookup(value string) (*Token, error) {
	var t Token
	var kind string
	err := s.db.QueryRow(`
		SELECT id, owner, token, kind, label, expires_at, created_at
		FROM tokens WHERE token=? AND revoked_at IS NULL`, value).
		Scan(&t.ID, &t.Owner, &t.Value, &kind, &t.Label, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Kind = TokenKind(kind)
	if t.IsExpired() {
		return nil, ErrNotFound
	}
	return &t, nil
}

func (s *TokenStore) ListByOwner(owner string) ([]Token, error) {
	rows, err := s.db.Query(`
		SELECT id, owner, token, kind, label, expires_at, created_at
		FROM tokens WHERE owner=? AND revoked_at IS NULL ORDER BY created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var kind string
		if err := rows.Scan(&t.ID, &t.Owner, &t.Value, &kind, &t.Label, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Kind = TokenKind(kind)
		out = append(out, t)
	}
	return out, rows.Err()
}

// ListAll returns all non-revoked tokens, admin use only.
func (s *TokenStore) ListAll() ([]Token, error) {
	rows, err := s.db.Query(`
		SELECT id, owner, token, kind, label, expires_at, created_at
		FROM tokens WHERE revoked_at IS NULL ORDER BY owner, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		var t Token
		var kind string
		if err := rows.Scan(&t.ID, &t.Owner, &t.Value, &kind, &t.Label, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Kind = TokenKind(kind)
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *TokenStore) Create(owner string, kind TokenKind, label string, expiresAt *time.Time) (*Token, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	value := base64.RawURLEncoding.EncodeToString(b)

	var exp interface{}
	if expiresAt != nil {
		exp = expiresAt.UTC().Format(time.RFC3339)
	}
	var lbl interface{}
	if label != "" {
		lbl = label
	}
	_, err := s.db.Exec(`
		INSERT INTO tokens (owner, token, kind, label, expires_at)
		VALUES (?, ?, ?, ?, ?)`, owner, value, string(kind), lbl, exp)
	if err != nil {
		return nil, err
	}
	return s.Lookup(value)
}

func (s *TokenStore) Revoke(id int64, owner string, isAdmin bool) error {
	var res sql.Result
	var err error
	if isAdmin {
		res, err = s.db.Exec(`UPDATE tokens SET revoked_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=? AND revoked_at IS NULL`, id)
	} else {
		res, err = s.db.Exec(`UPDATE tokens SET revoked_at=strftime('%Y-%m-%dT%H:%M:%SZ','now') WHERE id=? AND owner=? AND revoked_at IS NULL`, id, owner)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	// Clear attribution on pastes that referenced this token
	s.db.Exec(`UPDATE pastes SET source_token_id=NULL WHERE source_token_id=?`, id)
	return nil
}

// SetExpiredAt marks a token as expired one hour in the past. For testing only.
func (s *TokenStore) SetExpiredAt(value string) error {
	exp := time.Now().Add(-1 * time.Hour).UTC().Format(time.RFC3339)
	_, err := s.db.Exec(`UPDATE tokens SET expires_at=? WHERE token=?`, exp, value)
	return err
}

// Upsert inserts a token with a specific value if it doesn't already exist.
// Used to seed config-file tokens into the DB at startup.
func (s *TokenStore) Upsert(owner string, kind TokenKind, label, value string) error {
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO tokens (owner, token, kind, label)
		VALUES (?, ?, ?, ?)`, owner, value, string(kind), label)
	return err
}
