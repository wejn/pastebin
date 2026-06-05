package db

import (
	"database/sql"
	"fmt"

	_ "modernc.org/sqlite"
)

func Open(path string) (*sql.DB, error) {
	dsn := fmt.Sprintf("file:%s?_journal_mode=WAL&_synchronous=NORMAL&_cache_size=-64000&_temp_store=MEMORY", path)
	d, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	d.SetMaxOpenConns(1) // SQLite write concurrency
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
	} {
		if _, err := d.Exec(stmt); err != nil {
			// Ignore "duplicate column" error — means migration already ran.
			if !isDuplicateColumn(err) {
				return fmt.Errorf("migration: %w", err)
			}
		}
	}
	return nil
}

func isDuplicateColumn(err error) bool {
	return err != nil && (contains(err.Error(), "duplicate column") || contains(err.Error(), "already exists"))
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsStr(s, sub))
}

func containsStr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
