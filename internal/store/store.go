package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"
)

var ErrNotFound = errors.New("not found")
var ErrForbidden = errors.New("forbidden")
var ErrExpired = errors.New("expired")

type Paste struct {
	ID          string
	Owner       string
	Title       sql.NullString
	Body        sql.NullString
	Filename    sql.NullString
	ContentType sql.NullString
	FilePath    sql.NullString
	FileSize    sql.NullInt64
	Public      bool
	ExpiresAt   sql.NullString
	CreatedAt   string
	// FileContent is populated on demand when file is text and rendered inline.
	FileContent sql.NullString
	// IsHexDump is true when FileContent contains an xxd-style hex dump.
	IsHexDump bool
	// IsBinaryBody is true when the body was binary and is being hex-dumped.
	IsBinaryBody bool
	// IsZipListing is true when FileContent contains a zip directory listing.
	IsZipListing bool
	// Attribution
	SourceTokenID  sql.NullInt64
	SourceTokenKind sql.NullString
	SourceTokenLabel sql.NullString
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
	Public         bool
	ExpiresAt      time.Time // zero = no expiry
	SourceTokenID  *int64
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

	var srcToken interface{}
	if p.SourceTokenID != nil {
		srcToken = *p.SourceTokenID
	}

	_, err := s.db.Exec(`
		INSERT INTO pastes (id, owner, title, body, filename, content_type, file_path, file_size, public, expires_at, source_token_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Owner, nullStr(p.Title), nullStr(p.Body),
		nullStr(p.Filename), nullStr(p.ContentType), nullStr(p.FilePath),
		nullInt(p.FileSize), boolToInt(p.Public), expiresAt, srcToken,
	)
	return err
}

// Get returns a paste visible to the given user: owner, public, or explicitly shared.
func (s *Store) Get(id, username string) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if p.Owner == username || p.Public {
		return checkExpiry(p)
	}
	// Check share grant
	var count int
	s.db.QueryRow(`SELECT COUNT(*) FROM paste_shares WHERE paste_id=? AND username=?`, id, username).Scan(&count)
	if count == 0 {
		return nil, ErrForbidden
	}
	return checkExpiry(p)
}

// AddShare grants read access on a paste to a user. Only the owner or an admin may call this.
func (s *Store) AddShare(pasteID, requester, grantee string, isAdmin bool) error {
	p, err := s.getByID(pasteID)
	if err != nil {
		return err
	}
	if !isAdmin && p.Owner != requester {
		return ErrForbidden
	}
	_, err = s.db.Exec(
		`INSERT OR IGNORE INTO paste_shares (paste_id, username) VALUES (?, ?)`,
		pasteID, grantee,
	)
	return err
}

// RemoveShare revokes read access. Only the owner or an admin may call this.
func (s *Store) RemoveShare(pasteID, requester, grantee string, isAdmin bool) error {
	p, err := s.getByID(pasteID)
	if err != nil {
		return err
	}
	if !isAdmin && p.Owner != requester {
		return ErrForbidden
	}
	_, err = s.db.Exec(
		`DELETE FROM paste_shares WHERE paste_id=? AND username=?`,
		pasteID, grantee,
	)
	return err
}

// ListShares returns usernames that have been granted access to a paste.
func (s *Store) ListShares(pasteID string) ([]string, error) {
	rows, err := s.db.Query(
		`SELECT username FROM paste_shares WHERE paste_id=? ORDER BY username`,
		pasteID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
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
	Owner      string // empty = all (admin)
	SharedWith string // show pastes owned by OR shared with this user
	Limit      int
	Offset     int
}

type PasteRow struct {
	ID               string
	Owner            string
	Title            sql.NullString
	Body             sql.NullString
	Filename         sql.NullString
	ContentType      sql.NullString
	FilePath         sql.NullString
	FileSize         sql.NullInt64
	Public           bool
	ExpiresAt        sql.NullString
	CreatedAt        string
	ShareCount       int
	SourceTokenKind  sql.NullString
	SourceTokenLabel sql.NullString
}

func (s *Store) List(p ListParams) ([]PasteRow, error) {
	if p.Limit == 0 {
		p.Limit = 50
	}
	base := `
		SELECT p.id, p.owner, p.title, p.body, p.filename, p.content_type, p.file_path, p.file_size,
		       p.public, p.expires_at, p.created_at,
		       (SELECT COUNT(*) FROM paste_shares WHERE paste_id = p.id) AS share_count,
		       t.kind, t.label
		FROM pastes p LEFT JOIN tokens t ON t.id = p.source_token_id`
	var rows *sql.Rows
	var err error
	switch {
	case p.Owner == "" && p.SharedWith == "":
		rows, err = s.db.Query(base+` ORDER BY p.created_at DESC LIMIT ? OFFSET ?`, p.Limit, p.Offset)
	case p.SharedWith != "":
		rows, err = s.db.Query(base+`
			WHERE p.owner=?
			   OR EXISTS (SELECT 1 FROM paste_shares WHERE paste_id=p.id AND username=?)
			ORDER BY p.created_at DESC LIMIT ? OFFSET ?`,
			p.SharedWith, p.SharedWith, p.Limit, p.Offset)
	default:
		rows, err = s.db.Query(base+` WHERE p.owner=? ORDER BY p.created_at DESC LIMIT ? OFFSET ?`, p.Owner, p.Limit, p.Offset)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []PasteRow
	for rows.Next() {
		var r PasteRow
		var pub int
		if err := rows.Scan(&r.ID, &r.Owner, &r.Title, &r.Body, &r.Filename, &r.ContentType,
			&r.FilePath, &r.FileSize, &pub, &r.ExpiresAt, &r.CreatedAt, &r.ShareCount,
			&r.SourceTokenKind, &r.SourceTokenLabel); err != nil {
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
	// Fetch file paths before deleting so we can clean up disk
	rows, err := s.db.Query(`
		SELECT file_path FROM pastes
		WHERE expires_at IS NOT NULL
		  AND expires_at < strftime('%Y-%m-%dT%H:%M:%SZ','now')
		  AND file_path IS NOT NULL`)
	if err != nil {
		return 0, err
	}
	var paths []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil && p != "" {
			paths = append(paths, p)
		}
	}
	rows.Close()

	res, err := s.db.Exec(`
		DELETE FROM pastes
		WHERE expires_at IS NOT NULL
		  AND expires_at < strftime('%Y-%m-%dT%H:%M:%SZ','now')`)
	if err != nil {
		return 0, err
	}
	for _, p := range paths {
		os.Remove(p)
	}
	return res.RowsAffected()
}

// SetExpiry directly sets the expiry time on a paste. Primarily for testing.
func (s *Store) SetExpiry(id string, t time.Time) error {
	_, err := s.db.Exec(`UPDATE pastes SET expires_at=? WHERE id=?`,
		t.UTC().Format(time.RFC3339), id)
	return err
}

// ExtendExpiry sets or extends the expiry of a paste by the given number of days.
// If the paste already has a future expiry, days are added to that; if it has
// no expiry or has already expired, the new expiry is set from now.
func (s *Store) ExtendExpiry(id, owner string, days int, isAdmin bool) error {
	p, err := s.getByID(id)
	if err != nil {
		return err
	}
	if !isAdmin && p.Owner != owner {
		return ErrForbidden
	}

	base := time.Now().UTC()
	if p.ExpiresAt.Valid {
		if exp, err := time.Parse(time.RFC3339, p.ExpiresAt.String); err == nil && exp.After(base) {
			base = exp
		}
	}
	newExpiry := base.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)

	_, err = s.db.Exec(`UPDATE pastes SET expires_at=? WHERE id=?`, newExpiry, id)
	return err
}

func (s *Store) ClearExpiry(id, owner string, isAdmin bool) error {
	p, err := s.getByID(id)
	if err != nil {
		return err
	}
	if !isAdmin && p.Owner != owner {
		return ErrForbidden
	}
	_, err = s.db.Exec(`UPDATE pastes SET expires_at=NULL WHERE id=?`, id)
	return err
}

func (s *Store) getByID(id string) (*Paste, error) {
	var p Paste
	var pub int
	err := s.db.QueryRow(`
		SELECT p.id, p.owner, p.title, p.body, p.filename, p.content_type, p.file_path,
		       p.file_size, p.public, p.expires_at, p.created_at, t.kind, t.label
		FROM pastes p LEFT JOIN tokens t ON t.id = p.source_token_id
		WHERE p.id=?`, id).
		Scan(&p.ID, &p.Owner, &p.Title, &p.Body, &p.Filename, &p.ContentType,
			&p.FilePath, &p.FileSize, &pub, &p.ExpiresAt, &p.CreatedAt,
			&p.SourceTokenKind, &p.SourceTokenLabel)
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
func (s *Store) Count(owner, sharedWith string) (int, error) {
	var n int
	var err error
	switch {
	case owner == "" && sharedWith == "":
		err = s.db.QueryRow(`SELECT COUNT(*) FROM pastes`).Scan(&n)
	case sharedWith != "":
		err = s.db.QueryRow(`SELECT COUNT(*) FROM pastes WHERE owner=? OR id IN (SELECT paste_id FROM paste_shares WHERE username=?)`, sharedWith, sharedWith).Scan(&n)
	default:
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
