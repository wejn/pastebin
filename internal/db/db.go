package db

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

func Open(path string) (*sql.DB, error) {
	isFile := path != "" && path != ":memory:" && !strings.HasPrefix(path, "file:")
	if isFile {
		if dir := filepath.Dir(path); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, fmt.Errorf("create db dir: %w", err)
			}
		}
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-64000)&_pragma=temp_store(MEMORY)&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", path)
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1) // SQLite write concurrency
	if _, err := d.Exec(`PRAGMA foreign_keys = ON`); err != nil {
		return nil, err
	}
	if err := migrate(d); err != nil {
		return nil, err
	}
	if isFile {
		_ = os.Chmod(path, 0600)
		for _, suffix := range []string{"-wal", "-shm"} {
			if _, err := os.Stat(path + suffix); err == nil {
				_ = os.Chmod(path+suffix, 0600)
			}
		}
	}
	return d, nil
}

func migrate(d *sql.DB) error {
	_, err := d.Exec(`
		CREATE TABLE IF NOT EXISTS pastes (
			id           TEXT PRIMARY KEY,
			owner        TEXT NOT NULL,
			title        TEXT,
			body         TEXT,
			filename     TEXT,
			content_type TEXT,
			file_path    TEXT,
			file_size    INTEGER,
			public       INTEGER NOT NULL DEFAULT 0,
			expires_at   TEXT,
			created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
		);
		CREATE INDEX IF NOT EXISTS idx_pastes_owner   ON pastes (owner);
		CREATE INDEX IF NOT EXISTS idx_pastes_created ON pastes (created_at);
		CREATE INDEX IF NOT EXISTS idx_pastes_expires ON pastes (expires_at);

		CREATE TABLE IF NOT EXISTS paste_shares (
			paste_id   TEXT NOT NULL REFERENCES pastes(id) ON DELETE CASCADE,
			username   TEXT NOT NULL,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
			PRIMARY KEY (paste_id, username)
		);
		CREATE INDEX IF NOT EXISTS idx_shares_username ON paste_shares (username);

		CREATE TABLE IF NOT EXISTS paste_revisions (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			paste_id     TEXT NOT NULL REFERENCES pastes(id) ON DELETE CASCADE,
			rev          INTEGER NOT NULL,
			title        TEXT,
			filename     TEXT,
			content_type TEXT,
			body         TEXT NOT NULL,
			edited_by    TEXT NOT NULL,
			created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now')),
			UNIQUE(paste_id, rev)
		);
		CREATE INDEX IF NOT EXISTS idx_revisions_paste ON paste_revisions (paste_id, rev);

		CREATE TABLE IF NOT EXISTS tokens (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			owner      TEXT NOT NULL,
			token      TEXT NOT NULL UNIQUE,
			kind       TEXT NOT NULL CHECK(kind IN ('api','inbox')),
			label      TEXT,
			expires_at TEXT,
			created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
		);
		CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens (owner);
		CREATE INDEX IF NOT EXISTS idx_tokens_token ON tokens (token);

		CREATE TABLE IF NOT EXISTS users (
			username      TEXT PRIMARY KEY,
			password_hash TEXT,
			admin         INTEGER NOT NULL DEFAULT 0,
			created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
		);

		CREATE TABLE IF NOT EXISTS revoked_sessions (
			jti        TEXT PRIMARY KEY,
			expires_at INTEGER NOT NULL
		);
		CREATE INDEX IF NOT EXISTS idx_revoked_sessions_exp ON revoked_sessions (expires_at);
	`)
	if err != nil {
		return err
	}

	// Additive migrations — safe to run repeatedly (ALTER TABLE ignores duplicate column error).
	addedDisabled := false
	for _, stmt := range []string{
		`ALTER TABLE pastes ADD COLUMN source_token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL`,
		`ALTER TABLE pastes ADD COLUMN updated_at TEXT`,
		`ALTER TABLE pastes ADD COLUMN updated_by TEXT`,
		// Binary (image) revisions archive the previous file on disk instead of in body.
		`ALTER TABLE paste_revisions ADD COLUMN file_path TEXT`,
		`ALTER TABLE paste_revisions ADD COLUMN file_size INTEGER`,
		`ALTER TABLE paste_revisions ADD COLUMN body_size INTEGER`,
		// Soft-revoke tokens so config-seeded tokens do not resurrect on restart.
		`ALTER TABLE tokens ADD COLUMN revoked_at TEXT`,
		// Short non-secret prefix for masked display of hashed API tokens.
		`ALTER TABLE tokens ADD COLUMN token_prefix TEXT`,
		// Explicit disabled flag so token-only users (NULL password_hash) remain active.
		`ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			if !isDuplicateColumn(err) {
				return fmt.Errorf("migration %q: %w", stmt, err)
			}
		} else if strings.Contains(stmt, "ADD COLUMN disabled") {
			addedDisabled = true
		}
	}

	// One-time backfill: preserve legacy tombstones (password_hash IS NULL with no active tokens) as disabled.
	if addedDisabled {
		if _, err := d.Exec(`
			UPDATE users SET disabled = 1
			WHERE password_hash IS NULL
			  AND NOT EXISTS (SELECT 1 FROM tokens WHERE owner = users.username AND revoked_at IS NULL)`); err != nil {
			return fmt.Errorf("backfill users.disabled: %w", err)
		}
	}

	// Enforce case-insensitive unique usernames (prevents uploads/ collisions on case-insensitive FS).
	if _, err := d.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_lower ON users (lower(username))`); err != nil {
		return fmt.Errorf("create idx_users_username_lower: %w", err)
	}

	// Hash any existing plaintext API tokens in-place.
	if err := migratePlaintextAPITokens(d); err != nil {
		return fmt.Errorf("migrate api tokens: %w", err)
	}

	return nil
}

func migratePlaintextAPITokens(d *sql.DB) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	rows, err := tx.Query(`SELECT id, token FROM tokens WHERE kind = 'api' AND token NOT LIKE 'sha256:%'`)
	if err != nil {
		return err
	}
	type tokRow struct {
		id  int64
		raw string
	}
	var pending []tokRow
	for rows.Next() {
		var r tokRow
		if err := rows.Scan(&r.id, &r.raw); err != nil {
			rows.Close()
			return err
		}
		pending = append(pending, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	for _, r := range pending {
		prefix := r.raw
		if len(prefix) > 6 {
			prefix = prefix[:6]
		}
		sum := sha256.Sum256([]byte(r.raw))
		hashed := "sha256:" + hex.EncodeToString(sum[:])
		if _, err := tx.Exec(`UPDATE tokens SET token=?, token_prefix=? WHERE id=?`, hashed, prefix, r.id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func isDuplicateColumn(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "duplicate column") ||
		strings.Contains(msg, "already exists") ||
		strings.Contains(msg, "duplicate column name")
}

