package db

import (
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

func Open(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=cache_size(-64000)&_pragma=temp_store(MEMORY)&_pragma=foreign_keys(1)", path)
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
	`)
	if err != nil {
		return err
	}

	// Additive migrations — safe to run repeatedly (ALTER TABLE ignores duplicate column error).
	for _, stmt := range []string{
		`ALTER TABLE pastes ADD COLUMN source_token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL`,
		`ALTER TABLE pastes ADD COLUMN updated_at TEXT`,
		`ALTER TABLE pastes ADD COLUMN updated_by TEXT`,
		// Binary (image) revisions archive the previous file on disk instead of in body.
		`ALTER TABLE paste_revisions ADD COLUMN file_path TEXT`,
		`ALTER TABLE paste_revisions ADD COLUMN file_size INTEGER`,
		// Soft-revoke tokens so config-seeded tokens do not resurrect on restart.
		`ALTER TABLE tokens ADD COLUMN revoked_at TEXT`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			if !isDuplicateColumn(err) {
				return fmt.Errorf("migration %q: %w", stmt, err)
			}
		}
	}
	return nil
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

