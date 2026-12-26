package server

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/wejn/pastebin/internal/config"
	"github.com/wejn/pastebin/internal/db"
	"github.com/wejn/pastebin/internal/store"
)

func TestBcryptSemaphoreContention(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sem.db")
	database, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })

	st := store.New(database)
	ts := store.NewTokenStore(database)
	us := store.NewUserStore(database)
	hash, err := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := us.Upsert("alice", string(hash), true); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		DatabasePath: dbPath,
		UploadsDir:   filepath.Join(dir, "uploads"),
		MaxFileSize:  1 << 20,
		SecretKey:    "test-secret-key-32-bytes-minimum!",
	}
	srv, err := New(cfg, st, ts, us)
	if err != nil {
		t.Fatal(err)
	}
	srv.SetLogger(log.New(io.Discard, "", 0))

	// Shrink semaphore to 1 slot and occupy it to test contention deterministically.
	srv.bcryptSem = make(chan struct{}, 1)
	srv.bcryptSem <- struct{}{}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	reqBusy := httptest.NewRequest("POST", "http://paste.local/admin/login", strings.NewReader("username=alice&password=alicepw")).WithContext(ctx)
	reqBusy.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recBusy := httptest.NewRecorder()
	srv.ServeHTTP(recBusy, reqBusy)
	if recBusy.Code != http.StatusTooManyRequests {
		t.Errorf("login while bcryptSem full status=%d, want 429", recBusy.Code)
	}

	// Release slot and verify login succeeds again.
	<-srv.bcryptSem
	reqOK := httptest.NewRequest("POST", "http://paste.local/admin/login", strings.NewReader("username=alice&password=alicepw"))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusFound {
		t.Errorf("login after releasing bcryptSem status=%d, want 302", recOK.Code)
	}
}
