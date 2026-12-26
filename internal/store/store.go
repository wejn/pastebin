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
var ErrInvalid = errors.New("invalid request")
var ErrLastAdmin = errors.New("cannot remove the last active admin")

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
	UpdatedAt   sql.NullString
	UpdatedBy   sql.NullString
	// FileContent is populated on demand when file is text and rendered inline.
	FileContent sql.NullString
	// IsHexDump is true when FileContent contains an xxd-style hex dump.
	IsHexDump bool
	// IsBinaryBody is true when the body was binary and is being hex-dumped.
	IsBinaryBody bool
	// IsZipListing is true when FileContent contains a zip directory listing.
	IsZipListing bool
	// Attribution
	SourceTokenID    sql.NullInt64
	SourceTokenKind  sql.NullString
	SourceTokenLabel sql.NullString
	// RevisionFiles is populated by Delete with archived revision files to remove.
	RevisionFiles []string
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

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var disabled int
	err = tx.QueryRow(`SELECT disabled FROM users WHERE username=?`, p.Owner).Scan(&disabled)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && disabled == 1) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}

	var fileSize interface{}
	if p.FilePath != "" {
		fileSize = p.FileSize
	} else {
		fileSize = nullInt(p.FileSize)
	}

	_, err = tx.Exec(`
		INSERT INTO pastes (id, owner, title, body, filename, content_type, file_path, file_size, public, expires_at, source_token_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Owner, nullStr(p.Title), nullStr(p.Body),
		nullStr(p.Filename), nullStr(p.ContentType), nullStr(p.FilePath),
		fileSize, boolToInt(p.Public), expiresAt, srcToken,
	)
	if err != nil {
		return err
	}
	return tx.Commit()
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
	if grantee == p.Owner {
		return ErrInvalid
	}
	if !isAdmin {
		if _, err := checkExpiry(p); err != nil {
			return err
		}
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

// CountShares returns the number of users granted access to a paste.
func (s *Store) CountShares(pasteID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM paste_shares WHERE paste_id=?`, pasteID).Scan(&n)
	return n, err
}

// GetPublic returns a paste only if it is public (used for unauthenticated viewing).
func (s *Store) GetPublic(id string) (*Paste, error) {
	p, err := s.getByID(id)
	if err != nil {
		return nil, err
	}
	if !p.Public {
		return nil, ErrNotFound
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
	UpdatedAt        sql.NullString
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
		       p.public, p.expires_at, p.created_at, p.updated_at,
		       (SELECT COUNT(*) FROM paste_shares WHERE paste_id = p.id) AS share_count,
		       t.kind, t.label
		FROM pastes p LEFT JOIN tokens t ON t.id = p.source_token_id`
	var rows *sql.Rows
	var err error
	switch {
	case p.Owner == "" && p.SharedWith == "":
		rows, err = s.db.Query(base+` ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`, p.Limit, p.Offset)
	case p.SharedWith != "":
		now := time.Now().UTC().Format(time.RFC3339)
		rows, err = s.db.Query(base+`
			WHERE p.owner=?
			   OR (EXISTS (SELECT 1 FROM paste_shares WHERE paste_id=p.id AND username=?)
			       AND (p.expires_at IS NULL OR p.expires_at >= ?))
			ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`,
			p.SharedWith, p.SharedWith, now, p.Limit, p.Offset)
	default:
		rows, err = s.db.Query(base+` WHERE p.owner=? ORDER BY p.created_at DESC, p.id DESC LIMIT ? OFFSET ?`, p.Owner, p.Limit, p.Offset)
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
			&r.FilePath, &r.FileSize, &pub, &r.ExpiresAt, &r.CreatedAt, &r.UpdatedAt, &r.ShareCount,
			&r.SourceTokenKind, &r.SourceTokenLabel); err != nil {
			return nil, err
		}
		r.Public = pub == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetPublic(id, owner string, public bool, isAdmin bool) error {
	if isAdmin {
		res, err := s.db.Exec(`UPDATE pastes SET public=? WHERE id=?`, boolToInt(public), id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var p Paste
	err = tx.QueryRow(`SELECT id, owner, expires_at FROM pastes WHERE id=?`, id).Scan(&p.ID, &p.Owner, &p.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if p.Owner != owner {
		return ErrForbidden
	}
	if _, err := checkExpiry(&p); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE pastes SET public=? WHERE id=?`, boolToInt(public), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Delete(id, owner string, isAdmin bool) (*Paste, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var p Paste
	var pub int
	err = tx.QueryRow(`
		SELECT id, owner, title, body, filename, content_type, file_path, file_size, public, expires_at, created_at, updated_at, updated_by
		FROM pastes WHERE id=?`, id).
		Scan(&p.ID, &p.Owner, &p.Title, &p.Body, &p.Filename, &p.ContentType,
			&p.FilePath, &p.FileSize, &pub, &p.ExpiresAt, &p.CreatedAt, &p.UpdatedAt, &p.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	p.Public = pub == 1
	if !isAdmin && p.Owner != owner {
		return nil, ErrForbidden
	}

	// Grab archived revision files before the cascade drops their rows.
	rows, err := tx.Query(`SELECT file_path FROM paste_revisions WHERE paste_id=? AND file_path IS NOT NULL`, id)
	if err != nil {
		return nil, err
	}
	var revFiles []string
	for rows.Next() {
		var fp string
		if err := rows.Scan(&fp); err == nil && fp != "" {
			revFiles = append(revFiles, fp)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	p.RevisionFiles = revFiles

	if _, err := tx.Exec(`DELETE FROM pastes WHERE id=?`, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (s *Store) PurgeExpired() (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	cutoff := time.Now().UTC().Format(time.RFC3339)
	idRows, err := tx.Query(`
		SELECT id FROM pastes
		WHERE expires_at IS NOT NULL
		  AND expires_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	var ids []string
	for idRows.Next() {
		var id string
		if err := idRows.Scan(&id); err != nil {
			idRows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := idRows.Err(); err != nil {
		idRows.Close()
		return 0, err
	}
	idRows.Close()

	if len(ids) == 0 {
		return 0, tx.Commit()
	}

	// Collect file paths and delete in chunks so we never hit SQLite bind parameter limits.
	var paths []string
	var totalDeleted int64
	const chunkSize = 200
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]byte, 0, len(chunk)*2)
		args := make([]interface{}, len(chunk))
		for i, id := range chunk {
			if i > 0 {
				placeholders = append(placeholders, ',')
			}
			placeholders = append(placeholders, '?')
			args[i] = id
		}
		ph := string(placeholders)

		doubleArgs := make([]interface{}, 0, len(args)*2)
		doubleArgs = append(doubleArgs, args...)
		doubleArgs = append(doubleArgs, args...)
		pRows, err := tx.Query(`
			SELECT file_path FROM pastes WHERE id IN (`+ph+`) AND file_path IS NOT NULL
			UNION ALL
			SELECT file_path FROM paste_revisions WHERE paste_id IN (`+ph+`) AND file_path IS NOT NULL`,
			doubleArgs...)
		if err != nil {
			return 0, err
		}
		for pRows.Next() {
			var p string
			if err := pRows.Scan(&p); err == nil && p != "" {
				paths = append(paths, p)
			}
		}
		if err := pRows.Err(); err != nil {
			pRows.Close()
			return 0, err
		}
		pRows.Close()

		res, err := tx.Exec(`DELETE FROM pastes WHERE id IN (`+ph+`)`, args...)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		totalDeleted += n
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	for _, p := range paths {
		os.Remove(p)
	}
	return totalDeleted, nil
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
	if days <= 0 || days > 3650 {
		return fmt.Errorf("days must be between 1 and 3650")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var pOwner string
	var pExpires sql.NullString
	err = tx.QueryRow(`SELECT owner, expires_at FROM pastes WHERE id=?`, id).Scan(&pOwner, &pExpires)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !isAdmin && pOwner != owner {
		return ErrForbidden
	}

	now := time.Now().UTC()
	base := now
	if pExpires.Valid {
		if exp, err := time.Parse(time.RFC3339, pExpires.String); err == nil && exp.After(base) {
			base = exp
		}
	}
	target := base.Add(time.Duration(days) * 24 * time.Hour)
	maxExpiry := now.AddDate(100, 0, 0)
	if target.After(maxExpiry) {
		target = maxExpiry
	}
	newExpiry := target.Format(time.RFC3339)

	res, err := tx.Exec(`UPDATE pastes SET expires_at=? WHERE id=?`, newExpiry, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

func (s *Store) ClearExpiry(id, owner string, isAdmin bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var pOwner string
	err = tx.QueryRow(`SELECT owner FROM pastes WHERE id=?`, id).Scan(&pOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if !isAdmin && pOwner != owner {
		return ErrForbidden
	}
	res, err := tx.Exec(`UPDATE pastes SET expires_at=NULL WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return tx.Commit()
}

type Revision struct {
	ID          int64
	PasteID     string
	Rev         int
	Title       sql.NullString
	Filename    sql.NullString
	ContentType sql.NullString
	Body        string
	// FilePath/FileSize are set for binary (image) revisions, whose content
	// lives in an archived file on disk rather than in Body.
	FilePath  sql.NullString
	FileSize  sql.NullInt64
	EditedBy  string
	CreatedAt string
}

type RevisionMeta struct {
	Rev         int    `json:"rev"`
	Title       string `json:"title"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	EditedBy    string `json:"edited_by"`
	CreatedAt   string `json:"created_at"`
	Size        int    `json:"size"`
	IsFile      bool   `json:"is_file"`
}

type UpdateParams struct {
	Title        string
	Filename     string
	ContentType  string
	FileSize     int64
	Body         *string // non-nil only for legacy body-column pastes
	PrevBody     string
	EditedBy     string
	SaveRevision bool
	// FilePath, when non-nil, replaces the paste's current file_path.
	FilePath *string
	// PrevFilePath/PrevFileSize archive the previous content as a file-backed
	// revision (binary edits). When set, PrevBody is ignored.
	PrevFilePath string
	PrevFileSize int64
	// MaxRevisions, when > 0, prunes the oldest revisions beyond this count.
	MaxRevisions int
	// PrunedFiles, when non-nil, receives on-disk archive paths of pruned revisions
	// so the caller can remove them after commit.
	PrunedFiles *[]string
	// PreserveFileSize, when Body is nil, keeps the existing file_size column intact.
	PreserveFileSize bool
}

// Update updates a paste's metadata (and body for legacy rows), optionally
// archiving the previous state as a revision in paste_revisions.
// Returns the resulting latest revision number (1 if never revised).
func (s *Store) Update(id, requester string, isAdmin bool, params UpdateParams) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var owner, createdAt string
	var curTitle, curFilename, curContentType, updatedAt, updatedBy sql.NullString
	err = tx.QueryRow(`
		SELECT owner, title, filename, content_type, created_at, updated_at, updated_by
		FROM pastes WHERE id=?`, id).
		Scan(&owner, &curTitle, &curFilename, &curContentType, &createdAt, &updatedAt, &updatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if !isAdmin && owner != requester {
		return 0, ErrForbidden
	}

	var maxRev int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(rev), 0) FROM paste_revisions WHERE paste_id=?`, id).Scan(&maxRev); err != nil {
		return 0, err
	}

	var pruned []string
	if params.SaveRevision {
		prevCreated := createdAt
		if updatedAt.Valid && updatedAt.String != "" {
			prevCreated = updatedAt.String
		}
		prevAuthor := owner
		if updatedBy.Valid && updatedBy.String != "" {
			prevAuthor = updatedBy.String
		}
		nextRev := maxRev + 1
		var revFilePath, revFileSize, revBodySize interface{}
		prevBody := params.PrevBody
		if params.PrevFilePath != "" {
			revFilePath = params.PrevFilePath
			revFileSize = params.PrevFileSize
			prevBody = ""
			revBodySize = 0
		} else {
			revBodySize = len(prevBody)
		}
		_, err = tx.Exec(`
			INSERT INTO paste_revisions (paste_id, rev, title, filename, content_type, body, edited_by, created_at, file_path, file_size, body_size)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, nextRev, curTitle, curFilename, curContentType, prevBody, prevAuthor, prevCreated, revFilePath, revFileSize, revBodySize,
		)
		if err != nil {
			return 0, err
		}
		maxRev = nextRev

		if params.MaxRevisions > 0 {
			rows, err := tx.Query(`
				SELECT id, file_path FROM paste_revisions
				WHERE paste_id=?
				ORDER BY rev DESC
				LIMIT -1 OFFSET ?`, id, params.MaxRevisions)
			if err != nil {
				return 0, err
			}
			var dropIDs []int64
			for rows.Next() {
				var rid int64
				var fp sql.NullString
				if err := rows.Scan(&rid, &fp); err != nil {
					rows.Close()
					return 0, err
				}
				dropIDs = append(dropIDs, rid)
				if fp.Valid && fp.String != "" {
					pruned = append(pruned, fp.String)
				}
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return 0, err
			}
			rows.Close()
			for _, rid := range dropIDs {
				if _, err := tx.Exec(`DELETE FROM paste_revisions WHERE id=?`, rid); err != nil {
					return 0, err
				}
			}
		}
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
	now := time.Now().UTC().Format(time.RFC3339)

	if params.Body != nil {
		_, err = tx.Exec(`
			UPDATE pastes
			SET title=?, body=?, filename=?, content_type=?, file_size=?, updated_at=?, updated_by=?
			WHERE id=?`,
			nullStr(params.Title), *params.Body, nullStr(params.Filename), nullStr(params.ContentType),
			nullInt(params.FileSize), now, params.EditedBy, id,
		)
	} else if params.PreserveFileSize {
		_, err = tx.Exec(`
			UPDATE pastes
			SET title=?, filename=?, content_type=?, updated_at=?, updated_by=?
			WHERE id=?`,
			nullStr(params.Title), nullStr(params.Filename), nullStr(params.ContentType),
			now, params.EditedBy, id,
		)
	} else {
		_, err = tx.Exec(`
			UPDATE pastes
			SET title=?, filename=?, content_type=?, file_size=?, updated_at=?, updated_by=?
			WHERE id=?`,
			nullStr(params.Title), nullStr(params.Filename), nullStr(params.ContentType),
			params.FileSize, now, params.EditedBy, id,
		)
	}
	if err != nil {
		return 0, err
	}
	if params.FilePath != nil {
		if _, err = tx.Exec(`UPDATE pastes SET file_path=? WHERE id=?`, *params.FilePath, id); err != nil {
			return 0, err
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, err
	}
	if params.PrunedFiles != nil && len(pruned) > 0 {
		*params.PrunedFiles = append(*params.PrunedFiles, pruned...)
	}
	return maxRev + 1, nil
}

// DeleteRevisions removes all archived revisions for a paste inside a transaction.
// Archived on-disk files are returned so the caller can remove them after commit.
func (s *Store) DeleteRevisions(pasteID, requester string, isAdmin bool) ([]string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var owner string
	err = tx.QueryRow(`SELECT owner FROM pastes WHERE id=?`, pasteID).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !isAdmin && owner != requester {
		return nil, ErrForbidden
	}

	rows, err := tx.Query(`SELECT file_path FROM paste_revisions WHERE paste_id=? AND file_path IS NOT NULL`, pasteID)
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

	if _, err := tx.Exec(`DELETE FROM paste_revisions WHERE paste_id=?`, pasteID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return paths, nil
}

// ListRevisions returns metadata for all archived revisions of a paste, newest first.
func (s *Store) ListRevisions(pasteID string) ([]RevisionMeta, error) {
	rows, err := s.db.Query(`
		SELECT rev, title, filename, content_type, edited_by, created_at,
		       COALESCE(file_size, body_size, length(CAST(body AS BLOB))), file_path IS NOT NULL
		FROM paste_revisions
		WHERE paste_id=?
		ORDER BY rev DESC`, pasteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []RevisionMeta
	for rows.Next() {
		var m RevisionMeta
		var title, filename, ct sql.NullString
		if err := rows.Scan(&m.Rev, &title, &filename, &ct, &m.EditedBy, &m.CreatedAt, &m.Size, &m.IsFile); err != nil {
			return nil, err
		}
		m.Title = title.String
		m.Filename = filename.String
		m.ContentType = ct.String
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetRevision returns a specific archived revision of a paste.
func (s *Store) GetRevision(pasteID string, rev int) (*Revision, error) {
	var r Revision
	err := s.db.QueryRow(`
		SELECT id, paste_id, rev, title, filename, content_type, body, file_path, file_size, edited_by, created_at
		FROM paste_revisions
		WHERE paste_id=? AND rev=?`, pasteID, rev).
		Scan(&r.ID, &r.PasteID, &r.Rev, &r.Title, &r.Filename, &r.ContentType, &r.Body, &r.FilePath, &r.FileSize, &r.EditedBy, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// RevisionFilePaths returns the on-disk archive files of a paste's
// file-backed revisions, so callers can clean them up when deleting.
func (s *Store) RevisionFilePaths(pasteID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT file_path FROM paste_revisions WHERE paste_id=? AND file_path IS NOT NULL`, pasteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err == nil && p != "" {
			out = append(out, p)
		}
	}
	return out, rows.Err()
}

// CountRevisions returns the number of archived revisions for a paste.
func (s *Store) CountRevisions(pasteID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM paste_revisions WHERE paste_id=?`, pasteID).Scan(&n)
	return n, err
}

// MaxRevision returns the highest archived revision number for a paste (0 if none).
func (s *Store) MaxRevision(pasteID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(rev), 0) FROM paste_revisions WHERE paste_id=?`, pasteID).Scan(&n)
	return n, err
}

func (s *Store) getByID(id string) (*Paste, error) {
	var p Paste
	var pub int
	err := s.db.QueryRow(`
		SELECT p.id, p.owner, p.title, p.body, p.filename, p.content_type, p.file_path,
		       p.file_size, p.public, p.expires_at, p.created_at, p.updated_at, p.updated_by,
		       t.kind, t.label
		FROM pastes p LEFT JOIN tokens t ON t.id = p.source_token_id
		WHERE p.id=?`, id).
		Scan(&p.ID, &p.Owner, &p.Title, &p.Body, &p.Filename, &p.ContentType,
			&p.FilePath, &p.FileSize, &pub, &p.ExpiresAt, &p.CreatedAt, &p.UpdatedAt, &p.UpdatedBy,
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
		return nil, ErrExpired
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
		now := time.Now().UTC().Format(time.RFC3339)
		err = s.db.QueryRow(`
			SELECT COUNT(*) FROM pastes p
			WHERE p.owner=?
			   OR (EXISTS (SELECT 1 FROM paste_shares WHERE paste_id=p.id AND username=?)
			       AND (p.expires_at IS NULL OR p.expires_at >= ?))`,
			sharedWith, sharedWith, now).Scan(&n)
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
