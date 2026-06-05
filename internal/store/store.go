package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

var ErrNotFound = errors.New("not found")
var ErrForbidden = errors.New("forbidden")
var ErrExpired = errors.New("expired")

type Paste struct {
	ID          string
	Owner       string
	Title       string
	Body        sql.NullString
	Filename    sql.NullString
	ContentType sql.NullString
	FilePath    sql.NullString
	FileSize    sql.NullInt64
	Public      bool
	ExpiresAt   sql.NullString
	CreatedAt   string
}

type CreateParams struct {
	ID          string
	Owner       string
	Title       string
	Body        string
	Filename    string
	ContentType string
	FilePath    string
	FileSize    int64
	Public      bool
	ExpiresAt   time.Time // zero = no expiry
}

type Store struct {
	db *sql.DB
}

func New(db *sql.DB) *Store {
	return &Store{db: db}
}

func (s *Store) Create(p CreateParams) error {
	var expiresAt interface{}
	if !p.ExpiresAt.IsZero() {
		expiresAt = p.ExpiresAt.UTC().Format(time.RFC3339)
	}

	nullStr := func(v string) interface{} {
		if v == "" {
			return nil
		}
		return v
	}
	nullInt := func(v int64) interface{} {
		if v == 0 {
			return nil
		}
		return v
	}

	_, err := s.db.Exec(`
		INSERT INTO pastes (id, owner, title, body, filename, content_type, file_path, file_size, public, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Owner, nullStr(p.Title), nullStr(p.Body),
		nullStr(p.Filename), nullStr(p.ContentType), nullStr(p.FilePath),
		nullInt(p.FileSize), boolToInt(p.Public), expiresAt,
	)
	return err
}

// Get returns a paste visible to the given owner (or any public paste if owner=="").
// Admin callers should use GetAdmin.
func (s *Store) Get(id, owner string) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if p.Owner != owner && !p.Public {
		return nil, ErrForbidden
	}
	return checkExpiry(p)
}

// GetPublic returns a paste only if it is public (used for unauthenticated viewing).
func (s *Store) GetPublic(id string) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if !p.Public {
		return nil, ErrForbidden
	}
	return checkExpiry(p)
}

// GetAdmin returns any paste regardless of owner or visibility.
func (s *Store) GetAdmin(id string) (*Paste, error) {
	return s.getByID(id)
}

// GetOwned returns a paste belonging to owner, regardless of public flag.
func (s *Store) GetOwned(id, owner string) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if p.Owner != owner {
		return nil, ErrForbidden
	}
	return p, nil
}

type ListParams struct {
	Owner  string // empty = all (admin)
	Limit  int
	Offset int
}

type PasteRow struct {
	ID          string
	Owner       string
	Title       sql.NullString
	Filename    sql.NullString
	ContentType sql.NullString
	FileSize    sql.NullInt64
	Public      bool
	ExpiresAt   sql.NullString
	CreatedAt   string
}

func (s *Store) List(p ListParams) ([]PasteRow, error) {
	if p.Limit == 0 {
		p.Limit = 50
	}
	var rows *sql.Rows
	var err error
	if p.Owner == "" {
		rows, err = s.db.Query(`
			SELECT id, owner, title, filename, content_type, file_size, public, expires_at, created_at
			FROM pastes ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			p.Limit, p.Offset)
	} else {
		rows, err = s.db.Query(`
			SELECT id, owner, title, filename, content_type, file_size, public, expires_at, created_at
			FROM pastes WHERE owner=? ORDER BY created_at DESC LIMIT ? OFFSET ?`,
			p.Owner, p.Limit, p.Offset)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PasteRow
	for rows.Next() {
		var r PasteRow
		var pub int
		if err := rows.Scan(&r.ID, &r.Owner, &r.Title, &r.Filename, &r.ContentType,
			&r.FileSize, &pub, &r.ExpiresAt, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Public = pub == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetPublic(id, owner string, public bool, isAdmin bool) error {
	var res sql.Result
	var err error
	if isAdmin {
		res, err = s.db.Exec(`UPDATE pastes SET public=? WHERE id=?`, boolToInt(public), id)
	} else {
		res, err = s.db.Exec(`UPDATE pastes SET public=? WHERE id=? AND owner=?`, boolToInt(public), id, owner)
	}
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) Delete(id, owner string, isAdmin bool) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if !isAdmin && p.Owner != owner {
		return nil, ErrForbidden
	}
	_, err = s.db.Exec(`DELETE FROM pastes WHERE id=?`, id)
	return p, err
}

func (s *Store) PurgeExpired() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM pastes WHERE expires_at IS NOT NULL AND expires_at < strftime('%Y-%m-%dT%H:%M:%SZ','now')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) getByID(id string) (*Paste, error) {
	var p Paste
	var pub int
	err := s.db.QueryRow(`
		SELECT id, owner, title, body, filename, content_type, file_path, file_size, public, expires_at, created_at
		FROM pastes WHERE id=?`, id).
		Scan(&p.ID, &p.Owner, &p.Title, &p.Body, &p.Filename, &p.ContentType,
			&p.FilePath, &p.FileSize, &pub, &p.ExpiresAt, &p.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Public = pub == 1
	return &p, nil
}

func checkExpiry(p *Paste) (*Paste, error) {
	if !p.ExpiresAt.Valid {
		return p, nil
	}
	exp, err := time.Parse(time.RFC3339, p.ExpiresAt.String)
	if err != nil {
		return p, nil
	}
	if time.Now().After(exp) {
		return nil, ErrExpired
	}
	return p, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// CountByOwner returns total paste count for an owner (or all if empty).
func (s *Store) Count(owner string) (int, error) {
	var n int
	var err error
	if owner == "" {
		err = s.db.QueryRow(`SELECT COUNT(*) FROM pastes`).Scan(&n)
	} else {
		err = s.db.QueryRow(`SELECT COUNT(*) FROM pastes WHERE owner=?`, owner).Scan(&n)
	}
	return n, err
}

// FileInfo is a minimal struct for cleaning up files on delete.
type FileInfo struct {
	Path string
	Name string
}

func (p *Paste) FileInfo() *FileInfo {
	if !p.FilePath.Valid {
		return nil
	}
	return &FileInfo{
		Path: p.FilePath.String,
		Name: p.Filename.String,
	}
}

func (p *Paste) FormattedSize() string {
	if !p.FileSize.Valid {
		return ""
	}
	b := p.FileSize.Int64
	switch {
	case b < 1024:
		return fmt.Sprintf("%dB", b)
	case b < 1_048_576:
		return fmt.Sprintf("%.1fK", float64(b)/1024)
	default:
		return fmt.Sprintf("%.1fM", float64(b)/1_048_576)
	}
}
