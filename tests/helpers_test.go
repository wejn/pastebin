package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/yourname/pbin/internal/config"
	"github.com/yourname/pbin/internal/db"
	"github.com/yourname/pbin/internal/server"
	"github.com/yourname/pbin/internal/store"
)

// ----------------------------------------------------------------------------
// Harness
// ----------------------------------------------------------------------------

type harness struct {
	t   *testing.T
	srv *httptest.Server
	db  interface{ Close() error }
	st  *store.Store
	ts  *store.TokenStore
	us  *store.UserStore

	aliceToken string
	bobToken   string
	inboxToken string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	return newHarnessWithSessionTTL(t, 0)
}

func newHarnessWithSessionTTL(t *testing.T, sessionTTLDays int) *harness {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")

	hash := func(pw string) string {
		h, err := bcrypt.GenerateFromPassword([]byte(pw), 4)
		if err != nil {
			t.Fatalf("bcrypt: %v", err)
		}
		return string(h)
	}

	cfg := &config.Config{
		ListenAddr:     ":0",
		DatabasePath:   dbPath,
		UploadsDir:     filepath.Join(dir, "uploads"),
		MaxFileSize:    1 * 1024 * 1024,
		SessionTTLDays: sessionTTLDays,
		SecretKey:      "test-secret-key-32-bytes-minimum!",
		Users: []config.User{
			{Username: "alice", PasswordHash: hash("alicepw"), IsAdmin: true},
			{Username: "bob", PasswordHash: hash("bobpw"), IsAdmin: false},
		},
	}
	cfg.UsersByName = map[string]*config.User{}
	cfg.UsersByToken = map[string]*config.User{}
	cfg.InboxByToken = map[string]*config.User{}
	for i := range cfg.Users {
		u := &cfg.Users[i]
		cfg.UsersByName[u.Username] = u
	}

	database, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { database.Close() })

	st := store.New(database)
	ts := store.NewTokenStore(database)
	us := store.NewUserStore(database)

	for _, u := range cfg.Users {
		if err := us.Upsert(u.Username, u.PasswordHash, u.IsAdmin); err != nil {
			t.Fatalf("seed user %q: %v", u.Username, err)
		}
	}

	aliceTok, err := ts.Create("alice", store.TokenKindAPI, "test", nil)
	if err != nil {
		t.Fatalf("seed alice token: %v", err)
	}
	bobTok, err := ts.Create("bob", store.TokenKindAPI, "test", nil)
	if err != nil {
		t.Fatalf("seed bob token: %v", err)
	}
	inboxTok, err := ts.Create("alice", store.TokenKindInbox, "test-inbox", nil)
	if err != nil {
		t.Fatalf("seed inbox token: %v", err)
	}

	srv, err := server.New(cfg, st, ts, us)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	srv.SetLogger(log.New(io.Discard, "", 0))

	hs := httptest.NewServer(srv)
	t.Cleanup(hs.Close)

	cfg.BaseURL = hs.URL

	return &harness{
		t:          t,
		srv:        hs,
		st:         st,
		ts:         ts,
		us:         us,
		aliceToken: aliceTok.Value,
		bobToken:   bobTok.Value,
		inboxToken: inboxTok.Value,
	}
}

func (h *harness) url(path string) string {
	return h.srv.URL + path
}

func (h *harness) client() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (h *harness) loginAs(username string) *http.Client {
	h.t.Helper()
	pw := map[string]string{"alice": "alicepw", "bob": "bobpw"}
	c := h.client()
	body := strings.NewReader(fmt.Sprintf("username=%s&password=%s", username, pw[username]))
	resp, err := c.Post(h.url("/admin/login"), "application/x-www-form-urlencoded", body)
	if err != nil {
		h.t.Fatalf("login: %v", err)
	}
	resp.Body.Close()
	return c
}

type pasteOpts struct {
	body        string
	filename    string
	fileContent []byte
	fileType    string
	title       string
	public      bool
	ttlDays     int
}

type pasteResp struct {
	ID    string `json:"id"`
	URL   string `json:"url"`
	Error string `json:"error"`
}

func (h *harness) createPasteAPI(token string, opts pasteOpts) (*http.Response, pasteResp) {
	h.t.Helper()
	return h.doCreatePaste("/api/paste", token, opts)
}

func (h *harness) createPasteInbox(inboxToken string, opts pasteOpts) (*http.Response, pasteResp) {
	h.t.Helper()
	return h.doCreatePaste("/inbox/"+inboxToken, "", opts)
}

func (h *harness) doCreatePaste(path, bearerToken string, opts pasteOpts) (*http.Response, pasteResp) {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	if opts.title != "" {
		mw.WriteField("title", opts.title)
	}
	if opts.public {
		mw.WriteField("public", "true")
	}
	if opts.ttlDays > 0 {
		mw.WriteField("ttl_days", fmt.Sprintf("%d", opts.ttlDays))
	}
	if opts.fileContent != nil {
		header := make(textproto.MIMEHeader)
		header.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, opts.filename))
		ct := opts.fileType
		if ct == "" {
			ct = "application/octet-stream"
		}
		header.Set("Content-Type", ct)
		fw, _ := mw.CreatePart(header)
		fw.Write(opts.fileContent)
	} else if opts.body != "" {
		mw.WriteField("body", opts.body)
		if opts.filename != "" {
			mw.WriteField("filename", opts.filename)
		}
	}
	mw.Close()

	req, _ := http.NewRequest("POST", h.url(path), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("createPaste %s: %v", path, err)
	}
	defer resp.Body.Close()
	var pr pasteResp
	json.NewDecoder(resp.Body).Decode(&pr)
	return resp, pr
}

func (h *harness) get(client *http.Client, path string) *http.Response {
	h.t.Helper()
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Get(h.url(path))
	if err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func (h *harness) getBearer(token, path string) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest("GET", h.url(path), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

func (h *harness) postForm(client *http.Client, path, body string) *http.Response {
	h.t.Helper()
	resp, err := client.Post(h.url(path), "application/x-www-form-urlencoded", strings.NewReader(body))
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	return resp
}

func (h *harness) deleteBearer(token, path string) *http.Response {
	h.t.Helper()
	req, _ := http.NewRequest("DELETE", h.url(path), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("DELETE %s: %v", path, err)
	}
	return resp
}

// assertStatus fails if resp.StatusCode != want, printing truncated body.
func (h *harness) assertStatus(resp *http.Response, want int) {
	h.t.Helper()
	if resp.StatusCode != want {
		body, _ := io.ReadAll(resp.Body)
		h.t.Errorf("status %d, want %d\nbody: %s", resp.StatusCode, want, truncate(string(body), 300))
	}
}

func (h *harness) assertHeader(resp *http.Response, key, wantContains string) {
	h.t.Helper()
	got := resp.Header.Get(key)
	if !strings.Contains(got, wantContains) {
		h.t.Errorf("header %q = %q, want to contain %q", key, got, wantContains)
	}
}

func (h *harness) assertBodyContains(resp *http.Response, want string) {
	h.t.Helper()
	b, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(b), want) {
		h.t.Errorf("body does not contain %q\ngot: %s", want, truncate(string(b), 400))
	}
}

func (h *harness) assertFileGone(path string) {
	h.t.Helper()
	if _, err := os.Stat(path); err == nil {
		h.t.Errorf("expected file to be deleted: %s", path)
	}
}

func (h *harness) assertRedirect(resp *http.Response) {
	h.t.Helper()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		h.t.Errorf("expected redirect, got %d", resp.StatusCode)
	}
}

// seedExpiredToken inserts an already-expired token directly and returns its value.
func (h *harness) seedExpiredToken(owner string, kind store.TokenKind) string {
	h.t.Helper()
	value := fmt.Sprintf("expired-test-token-%s-%s", owner, kind)
	// Upsert with a known value, then manually set expires_at in the past
	if err := h.ts.Upsert(owner, kind, "expired", value); err != nil {
		h.t.Fatalf("upsert expired token: %v", err)
	}
	// Set expiry directly via store
	if err := h.ts.SetExpiredAt(value); err != nil {
		h.t.Fatalf("set expires_at: %v", err)
	}
	return value
}

func readBody(resp *http.Response) string {
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func isPNG(b []byte) bool {
	return len(b) >= 8 &&
		b[0] == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G'
}
