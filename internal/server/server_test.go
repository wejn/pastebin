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

func TestRenderAndEditSemaphoreContention(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "rsem.db")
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
	tok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Create(store.CreateParams{
		ID:          "mdtest1234",
		Owner:       "alice",
		Body:        "# Hello\n\nworld",
		Filename:    "doc.md",
		ContentType: "text/markdown; charset=utf-8",
		Public:      true,
	}); err != nil {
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

	// Saturate renderSem -> markdown pasteShow and pasteQR return 503.
	srv.renderSem = make(chan struct{}, 1)
	srv.renderSem <- struct{}{}

	for _, p := range []string{"/p/mdtest1234", "/p/mdtest1234/qr"} {
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		req := httptest.NewRequest("GET", "http://paste.local"+p, nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		cancel()
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s while renderSem full status=%d, want 503", p, rec.Code)
		}
	}

	// Release renderSem -> both return 200.
	<-srv.renderSem
	for _, p := range []string{"/p/mdtest1234", "/p/mdtest1234/qr"} {
		req := httptest.NewRequest("GET", "http://paste.local"+p, nil)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s after releasing renderSem status=%d, want 200", p, rec.Code)
		}
	}

	// Saturate uploadSem -> apiUpdate returns 503.
	srv.uploadSem = make(chan struct{}, 1)
	srv.uploadSem <- struct{}{}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	reqBusy := httptest.NewRequest("PUT", "http://paste.local/api/paste/mdtest1234", strings.NewReader("body=updated")).WithContext(ctx)
	reqBusy.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqBusy.Header.Set("Authorization", "Bearer "+tok.Value)
	recBusy := httptest.NewRecorder()
	srv.ServeHTTP(recBusy, reqBusy)
	cancel()
	if recBusy.Code != http.StatusServiceUnavailable {
		t.Errorf("PUT apiUpdate while uploadSem full status=%d, want 503", recBusy.Code)
	}

	<-srv.uploadSem
	reqOK := httptest.NewRequest("PUT", "http://paste.local/api/paste/mdtest1234", strings.NewReader("body=updated"))
	reqOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOK.Header.Set("Authorization", "Bearer "+tok.Value)
	recOK := httptest.NewRecorder()
	srv.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Errorf("PUT apiUpdate after releasing uploadSem status=%d, want 200", recOK.Code)
	}
}

func TestFormatContentDispositionAndExtractLeadingURL(t *testing.T) {
	got := formatContentDisposition("attachment", "foo\tbar\x1bbaz\x7f.txt")
	want := `attachment; filename="foobarbaz.txt"`
	if got != want {
		t.Errorf("formatContentDisposition = %q, want %q", got, want)
	}

	for _, bad := range []string{"http://", "https://", "http:// not-a-host", "https:///only-path"} {
		if u, _, ok := extractLeadingURL(bad); ok {
			t.Errorf("extractLeadingURL(%q) unexpectedly accepted %q", bad, u)
		}
	}
	if u, rest, ok := extractLeadingURL("https://example.com/path trailing"); !ok || u != "https://example.com/path" || rest != " trailing" {
		t.Errorf("extractLeadingURL valid got (%q, %q, %v)", u, rest, ok)
	}
}
