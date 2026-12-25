package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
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
	Value     string // plaintext only for inbox tokens and freshly returned Create() result
	Prefix    string // short non-secret prefix for masked display of API tokens
	Kind      TokenKind
	Label     sql.NullString
	ExpiresAt sql.NullString
	CreatedAt string
}

// HashToken returns the salted-scheme SHA-256 digest stored for API tokens.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func tokenPrefix(raw string) string {
	if len(raw) > 6 {
		return raw[:6]
	}
	return raw
}

func (t *Token) IsExpired() bool {
	if !t.ExpiresAt.Valid {
		return false
	}
	exp, err := time.Parse(time.RFC3339, t.ExpiresAt.String)
	if err != nil {
		return true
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
		SELECT id, owner, COALESCE(token_prefix, ''), kind, label, expires_at, created_at
		FROM tokens
		WHERE revoked_at IS NULL AND ((kind='api' AND token=?) OR (kind='inbox' AND token=?))`,
		HashToken(value), value).
		Scan(&t.ID, &t.Owner, &t.Prefix, &kind, &t.Label, &t.ExpiresAt, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Kind = TokenKind(kind)
	if t.Kind == TokenKindInbox {
		t.Value = value
	}
	if t.IsExpired() {
		return nil, ErrNotFound
	}
	return &t, nil
}

func (s *TokenStore) ListByOwner(owner string) ([]Token, error) {
	rows, err := s.db.Query(`
		SELECT id, owner, token, COALESCE(token_prefix, ''), kind, label, expires_at, created_at
		FROM tokens WHERE owner=? AND revoked_at IS NULL ORDER BY created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTokenRows(rows)
}

// ListAll returns all non-revoked tokens, admin use only.
func (s *TokenStore) ListAll() ([]Token, error) {
	rows, err := s.db.Query(`
		SELECT id, owner, token, COALESCE(token_prefix, ''), kind, label, expires_at, created_at
		FROM tokens WHERE revoked_at IS NULL ORDER BY owner, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanTokenRows(rows)
}

func scanTokenRows(rows *sql.Rows) ([]Token, error) {
	var out []Token
	for rows.Next() {
		var t Token
		var storedVal, kind string
		if err := rows.Scan(&t.ID, &t.Owner, &storedVal, &t.Prefix, &kind, &t.Label, &t.ExpiresAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Kind = TokenKind(kind)
		if t.Kind == TokenKindInbox {
			t.Value = storedVal
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *TokenStore) Create(owner string, kind TokenKind, label string, expiresAt *time.Time) (*Token, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	rawValue := base64.RawURLEncoding.EncodeToString(b)
	storedValue := rawValue
	prefix := ""
	if kind == TokenKindAPI {
		storedValue = HashToken(rawValue)
		prefix = tokenPrefix(rawValue)
	}

	var exp interface{}
	var expNS sql.NullString
	if expiresAt != nil {
		formatted := expiresAt.UTC().Format(time.RFC3339)
		exp = formatted
		expNS = sql.NullString{String: formatted, Valid: true}
	}
	var lbl interface{}
	var lblNS sql.NullString
	if label != "" {
		lbl = label
		lblNS = sql.NullString{String: label, Valid: true}
	}
	var pfx interface{}
	if prefix != "" {
		pfx = prefix
	}
	res, err := s.db.Exec(`
		INSERT INTO tokens (owner, token, token_prefix, kind, label, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`, owner, storedValue, pfx, string(kind), lbl, exp)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &Token{
		ID:        id,
		Owner:     owner,
		Value:     rawValue,
		Prefix:    prefix,
		Kind:      kind,
		Label:     lblNS,
		ExpiresAt: expNS,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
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
	_, err := s.db.Exec(`UPDATE tokens SET expires_at=? WHERE token=? OR token=?`, exp, value, HashToken(value))
	return err
}

// Upsert inserts a token with a specific value if it doesn't already exist.
// Used to seed config-file tokens into the DB at startup.
func (s *TokenStore) Upsert(owner string, kind TokenKind, label, value string) error {
	storedValue := value
	var pfx interface{}
	if kind == TokenKindAPI {
		storedValue = HashToken(value)
		pfx = tokenPrefix(value)
	}
	_, err := s.db.Exec(`
		INSERT OR IGNORE INTO tokens (owner, token, token_prefix, kind, label)
		VALUES (?, ?, ?, ?, ?)`, owner, storedValue, pfx, string(kind), label)
	return err
}
