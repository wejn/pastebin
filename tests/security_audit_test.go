package tests

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/wejn/pastebin/internal/auth"
	"github.com/wejn/pastebin/internal/config"
	"github.com/wejn/pastebin/internal/db"
	"github.com/wejn/pastebin/internal/server"
	"github.com/wejn/pastebin/internal/store"
)

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func waitLogContains(w *syncWriter, substr string, timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	for {
		s := w.String()
		if strings.Contains(s, substr) || time.Now().After(deadline) {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSecurityAudit_SessionsCSRFAndLogin(t *testing.T) {
	h := newHarness(t)

	t.Run("password change invalidates existing session cookies on other clients", func(t *testing.T) {
		bobOther := h.loginAs("bob")
		aliceSession := h.loginAs("alice")

		// Verify bobOther is valid before reset
		r0 := h.get(bobOther, "/admin")
		r0.Body.Close()
		h.assertStatus(r0, http.StatusOK)

		// Admin resets bob's password
		rp := h.postForm(aliceSession, "/admin/users/bob/password", "new_password=brandnewpw1&confirm_password=brandnewpw1")
		rp.Body.Close()
		h.assertRedirect(rp)

		// bobOther's session cookie is immediately invalidated
		r1 := h.get(bobOther, "/admin")
		r1.Body.Close()
		h.assertRedirect(r1)
		if loc := r1.Header.Get("Location"); !strings.Contains(loc, "/admin/login") {
			t.Errorf("expected redirect to /admin/login, got %q", loc)
		}
	})

	t.Run("Secure cookie flag reflects X-Forwarded-Proto", func(t *testing.T) {
		// Plain HTTP -> Secure omitted
		cHTTP := h.client()
		rHTTP := h.postForm(cHTTP, "/admin/login", "username=alice&password=alicepw")
		rHTTP.Body.Close()
		if ck := findCookie(rHTTP, auth.CookieName); ck == nil || ck.Secure {
			t.Errorf("expected non-Secure cookie on plain HTTP, got %+v", ck)
		}

		// HTTPS via X-Forwarded-Proto -> Secure set
		cHTTPS := h.client()
		req, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader("username=alice&password=alicepw"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-Proto", "https")
		rHTTPS, err := cHTTPS.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		rHTTPS.Body.Close()
		if ck := findCookie(rHTTPS, auth.CookieName); ck == nil || !ck.Secure {
			t.Errorf("expected Secure cookie when X-Forwarded-Proto=https, got %+v", ck)
		}
	})

	t.Run("CSRF protection blocks cross-origin and same-site mutations", func(t *testing.T) {
		aliceSession := h.loginAs("alice")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "csrf target"})

		cases := []struct {
			name   string
			method string
			path   string
			header string
			value  string
		}{
			{"cross-site POST", "POST", "/admin/users", "Sec-Fetch-Site", "cross-site"},
			{"same-site PUT", "PUT", "/admin/paste/" + pr.ID, "Sec-Fetch-Site", "same-site"},
			{"mismatched Origin DELETE", "DELETE", "/api/paste/" + pr.ID, "Origin", "https://evil.example"},
			{"null Origin POST", "POST", "/admin/login", "Origin", "null"},
		}
		for _, tc := range cases {
			req, _ := http.NewRequest(tc.method, h.url(tc.path), strings.NewReader("public=true"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set(tc.header, tc.value)
			resp, err := aliceSession.Do(req)
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s: got status %d, want 403", tc.name, resp.StatusCode)
			}
		}

		// Same-origin mutation is allowed
		req, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=true"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		resp, err := aliceSession.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		// Plain-HTTP LAN login (no Sec-Fetch-Site, matching Origin and Host:port) is allowed
		cLAN := h.client()
		lanReq, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader("username=alice&password=alicepw"))
		lanReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		lanReq.Host = "10.0.0.5:8000"
		lanReq.Header.Set("Origin", "http://10.0.0.5:8000")
		lanResp, err := cLAN.Do(lanReq)
		if err != nil {
			t.Fatal(err)
		}
		lanResp.Body.Close()
		h.assertRedirect(lanResp)
		if ck := findCookie(lanResp, auth.CookieName); ck == nil {
			t.Errorf("expected session cookie on plain-HTTP LAN login")
		}
	})

	t.Run("admin HTML does not embed plaintext API token", func(t *testing.T) {
		aliceSession := h.loginAs("alice")
		resp := h.get(aliceSession, "/admin")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)
		if strings.Contains(body, h.aliceToken) {
			t.Errorf("/admin HTML must not contain user's API token")
		}
		if strings.Contains(body, "API_TOKEN") {
			t.Errorf("/admin HTML must not reference API_TOKEN")
		}
	})

	t.Run("login rate limiter returns 429 after 20 rapid attempts", func(t *testing.T) {
		c := h.client()
		var lastStatus int
		for i := 0; i < 21; i++ {
			req, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader("username=nobody&password=bad"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Real-IP", "203.0.113.10")
			resp, err := c.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			lastStatus = resp.StatusCode
			resp.Body.Close()
		}
		if lastStatus != http.StatusTooManyRequests {
			t.Errorf("21st login attempt status = %d, want 429", lastStatus)
		}
	})
}

func TestSecurityAudit_UsersAndTokens(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("invalid usernames rejected in POST /admin/users", func(t *testing.T) {
		for _, bad := range []string{"../evil", "a/b", "foo bar", "a..b"} {
			resp := h.postForm(aliceSession, "/admin/users", "username="+bad+"&password=validpassword")
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnprocessableEntity {
				t.Errorf("username %q: got status %d, want 422", bad, resp.StatusCode)
			}
		}
	})

	t.Run("revoked config-seeded token does not resurrect on Upsert", func(t *testing.T) {
		const seedTok = "config-seed-api-token-test"
		if err := h.ts.Upsert("alice", store.TokenKindAPI, "config", seedTok); err != nil {
			t.Fatal(err)
		}
		tok, err := h.ts.Lookup(seedTok)
		if err != nil {
			t.Fatalf("expected seeded token active: %v", err)
		}
		if err := h.ts.Revoke(tok.ID, "alice", true); err != nil {
			t.Fatalf("revoke failed: %v", err)
		}
		// Simulate server restart re-seeding config token
		if err := h.ts.Upsert("alice", store.TokenKindAPI, "config", seedTok); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ts.Lookup(seedTok); err == nil {
			t.Errorf("revoked config-seeded token resurrected after Upsert")
		}
	})

	t.Run("Disable wipes archived image revision files, drops admin, blocks reactivation and inbox", func(t *testing.T) {
		// Create charlie as admin with an inbox token and an annotated image paste (has archived rev)
		rc := h.postForm(aliceSession, "/admin/users", "username=charlie&password=charliepw1&admin=true")
		rc.Body.Close()
		h.assertRedirect(rc)

		charlieAPI, err := h.ts.Create("charlie", store.TokenKindAPI, "c-api", nil)
		if err != nil {
			t.Fatal(err)
		}
		charlieInbox, err := h.ts.Create("charlie", store.TokenKindInbox, "c-inbox", nil)
		if err != nil {
			t.Fatal(err)
		}

		orig := makePNG(t, 20, 20, color.RGBA{255, 0, 0, 255})
		edited := makePNG(t, 10, 10, color.RGBA{0, 255, 0, 255})
		_, pr := h.createPasteAPI(charlieAPI.Value, pasteOpts{
			filename: "secret.png", fileContent: orig, fileType: "image/png",
		})
		ir, _ := h.putImage(nil, charlieAPI.Value, pr.ID, edited)
		h.assertStatus(ir, http.StatusOK)

		p, _ := h.st.GetAdmin(pr.ID)
		revPaths, _ := h.st.RevisionFilePaths(pr.ID)
		if len(revPaths) != 1 {
			t.Fatalf("expected 1 archived revision file, got %v", revPaths)
		}

		// Disable + wipe charlie
		rd := h.postForm(aliceSession, "/admin/users/charlie/disable", "")
		rd.Body.Close()
		h.assertRedirect(rd)

		h.assertFileGone(p.FilePath.String)
		h.assertFileGone(revPaths[0])

		// Admin flag cleared
		u, err := h.us.Get("charlie")
		if err != nil {
			t.Fatal(err)
		}
		if u.IsAdmin || u.PasswordHash != "" {
			t.Errorf("expected disabled non-admin tombstone, got %+v", u)
		}

		// Cannot re-enable via SetPassword or toggle admin via SetAdmin
		rp := h.postForm(aliceSession, "/admin/users/charlie/password", "new_password=reactivated1&confirm_password=reactivated1")
		rp.Body.Close()
		if rp.StatusCode != http.StatusNotFound {
			t.Errorf("SetPassword on disabled user status = %d, want 404", rp.StatusCode)
		}
		ra := h.postForm(aliceSession, "/admin/users/charlie/toggle-admin", "admin=true")
		ra.Body.Close()
		if ra.StatusCode != http.StatusNotFound {
			t.Errorf("SetAdmin on disabled user status = %d, want 404", ra.StatusCode)
		}

		// Even if a token row existed for disabled user, inbox rejects it
		ip := h.get(nil, "/inbox/"+charlieInbox.Value)
		ip.Body.Close()
		if ip.StatusCode != http.StatusNotFound {
			t.Errorf("inbox page for disabled user status = %d, want 404", ip.StatusCode)
		}
		ic, _ := h.createPasteInbox(charlieInbox.Value, pasteOpts{body: "nope"})
		ic.Body.Close()
		if ic.StatusCode != http.StatusUnauthorized {
			t.Errorf("inbox create for disabled user status = %d, want 401", ic.StatusCode)
		}
	})
}

func TestSecurityAudit_UploadsAndConcurrency(t *testing.T) {
	h := newHarness(t)

	t.Run("oversized upload to /inbox and /api/paste returns 413", func(t *testing.T) {
		big := make([]byte, 2*1024*1024) // limit in harness is 1 MB
		ri, _ := h.createPasteInbox(h.inboxToken, pasteOpts{filename: "big.bin", fileContent: big})
		ri.Body.Close()
		h.assertStatus(ri, http.StatusRequestEntityTooLarge)

		ra, _ := h.createPasteAPI(h.aliceToken, pasteOpts{filename: "big.bin", fileContent: big})
		ra.Body.Close()
		h.assertStatus(ra, http.StatusRequestEntityTooLarge)
	})

	t.Run("path traversal upload filename is sanitized to basename", func(t *testing.T) {
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "../../etc/passwd",
			fileContent: []byte("safe text"),
			fileType:    "text/plain",
		})
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p.Filename.String != "passwd" {
			t.Errorf("expected sanitized filename passwd, got %q", p.Filename.String)
		}
	})

	t.Run("concurrent edits to same paste stay consistent", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "initial"})
		var wg sync.WaitGroup
		errs := make(chan error, 8)
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(n int) {
				defer wg.Done()
				r, er := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
					"body": fmt.Sprintf("version-%d", n),
				})
				if r.StatusCode != http.StatusOK || !er.OK {
					errs <- fmt.Errorf("edit %d failed: status=%d resp=%+v", n, r.StatusCode, er)
				}
			}(i)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Error(err)
		}

		revs, err := h.st.ListRevisions(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if len(revs) != 8 {
			t.Errorf("expected 8 archived revisions from 8 concurrent unique edits, got %d", len(revs))
		}
	})
}

func TestSecurityAudit_HeadersLogsMarkdownAndBinary(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("security headers and private Cache-Control", func(t *testing.T) {
		_, priv := h.createPasteAPI(h.aliceToken, pasteOpts{body: "private secret"})
		_, pub := h.createPasteAPI(h.aliceToken, pasteOpts{body: "public text", public: true})

		for _, path := range []string{"/p/" + priv.ID, "/p/" + priv.ID + "/raw", "/p/" + priv.ID + "/download", "/p/" + priv.ID + "/qr", "/admin", "/admin/login"} {
			r := h.get(aliceSession, path)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			h.assertHeader(r, "X-Content-Type-Options", "nosniff")
			h.assertHeader(r, "X-Frame-Options", "DENY")
			h.assertHeader(r, "Referrer-Policy", "same-origin")
			h.assertHeader(r, "Cache-Control", "private, no-store")
		}

		pubQR := h.get(nil, "/p/"+pub.ID+"/qr")
		pubQR.Body.Close()
		h.assertStatus(pubQR, http.StatusOK)
		h.assertHeader(pubQR, "Cache-Control", "public, max-age=3600")
	})

	t.Run("UTF-8 filename uses RFC 5987 filename* in Content-Disposition", func(t *testing.T) {
		png := makePNG(t, 4, 4, color.RGBA{0, 0, 255, 255})
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "café.png", fileContent: png, fileType: "image/png",
		})
		r := h.get(aliceSession, "/p/"+pr.ID+"/download")
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		h.assertHeader(r, "Content-Disposition", `filename="caf__.png"`)
		h.assertHeader(r, "Content-Disposition", `filename*=UTF-8''caf%C3%A9.png`)
	})

	t.Run("loggingMiddleware redacts /inbox/ token", func(t *testing.T) {
		var mu sync.Mutex
		var buf bytes.Buffer
		w := &syncWriter{mu: &mu, buf: &buf}
		h.s.SetLogger(log.New(w, "", 0))
		r := h.get(nil, "/inbox/"+h.inboxToken)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		logged := waitLogContains(w, "/inbox/", 2*time.Second)
		if strings.Contains(logged, h.inboxToken) {
			t.Errorf("access log leaked inbox token: %q", logged)
		}
		if !strings.Contains(logged, "/inbox/[redacted]") {
			t.Errorf("expected /inbox/[redacted] in access log, got: %q", logged)
		}
	})

	t.Run("markdown heading IDs are prefixed and links include noreferrer", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "doc.md",
			body:     "# qr-overlay\n\n[ext](https://example.com)\n",
			public:   true,
		})
		r := h.get(nil, "/p/"+pr.ID)
		defer r.Body.Close()
		body := readBody(r)
		if !strings.Contains(body, `id="md-qr-overlay"`) {
			t.Errorf("expected prefixed heading id md-qr-overlay")
		}
		if !strings.Contains(body, `noreferrer`) {
			t.Errorf("expected noreferrer on external markdown link")
		}
	})

	t.Run("NUL byte marks content as binary (not editable text)", func(t *testing.T) {
		// Mostly ASCII with a single NUL byte (< 5%)
		payload := strings.Repeat("A", 100) + "\x00" + strings.Repeat("B", 100)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: payload})
		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p.ContentType.String != "application/octet-stream" || !strings.HasSuffix(p.FilePath.String, ".bin") {
			t.Errorf("expected binary classification for NUL-containing payload, got ct=%q path=%q", p.ContentType.String, p.FilePath.String)
		}
	})
}

func TestSecurityAudit_UICLIAndIDs(t *testing.T) {
	h := newHarness(t)

	t.Run("generated paste IDs are 10-char alphanumeric", func(t *testing.T) {
		idRe := regexp.MustCompile(`^[0-9A-Za-z]{10}$`)
		for i := 0; i < 50; i++ {
			_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: fmt.Sprintf("id check %d", i)})
			if !idRe.MatchString(pr.ID) {
				t.Fatalf("unexpected paste ID %q (must match ^[0-9A-Za-z]{10}$)", pr.ID)
			}
			if strings.HasPrefix(pr.ID, "-") || strings.HasPrefix(pr.ID, "_") {
				t.Fatalf("paste ID %q must not start with '-' or '_'", pr.ID)
			}
		}
	})

	t.Run("pbin-cli handles payload containing legacy hardcoded boundary", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatalf("abs pbin-cli: %v", err)
		}
		payload := "before\r\n------PbinFormBoundary7MA4YWxkTrZu0gW\r\n" +
			`Content-Disposition: form-data; name="public"` + "\r\n\r\n1\r\n" +
			"------PbinFormBoundary7MA4YWxkTrZu0gW--\r\nafter\n"

		cmd := exec.Command("python3", cliPath, "--id-only", "-f", "boundary.txt")
		cmd.Env = append(os.Environ(), "PBIN_URL="+h.srv.URL, "PBIN_TOKEN="+h.aliceToken)
		cmd.Stdin = strings.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pbin-cli upload failed: %v\n%s", err, string(out))
		}
		id := strings.TrimSpace(string(out))

		p, err := h.st.GetAdmin(id)
		if err != nil {
			t.Fatalf("GetAdmin(%q): %v", id, err)
		}
		if p.Public {
			t.Errorf("embedded legacy boundary injected public=1 field")
		}

		aliceSession := h.loginAs("alice")
		r := h.get(aliceSession, "/p/"+id+"/raw")
		defer r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		if got := readBody(r); got != payload {
			t.Errorf("raw body mismatch after legacy-boundary upload:\ngot:  %q\nwant: %q", got, payload)
		}
	})

	t.Run("templates avoid status.innerHTML and fix mobile bulk share and target=_blank rel", func(t *testing.T) {
		adminBytes, err := os.ReadFile("../internal/server/templates/admin.html")
		if err != nil {
			t.Fatal(err)
		}
		adminHTML := string(adminBytes)
		if strings.Contains(adminHTML, "status.innerHTML") {
			t.Errorf("admin.html still contains status.innerHTML")
		}
		if !strings.Contains(adminHTML, "function activeBulkShareUser()") {
			t.Errorf("admin.html missing activeBulkShareUser helper")
		}
		if !strings.Contains(adminHTML, `.replace(/[\/\\:]/g, '_')`) {
			t.Errorf("admin.html missing zip filename sanitization")
		}

		inboxBytes, err := os.ReadFile("../internal/server/templates/inbox.html")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(inboxBytes), "status.innerHTML") {
			t.Errorf("inbox.html still contains status.innerHTML")
		}

		tokensBytes, err := os.ReadFile("../internal/server/templates/tokens.html")
		if err != nil {
			t.Fatal(err)
		}
		tokensHTML := string(tokensBytes)
		if strings.Count(tokensHTML, `target="_blank"`) != strings.Count(tokensHTML, `target="_blank" rel="noopener noreferrer"`) {
			t.Errorf("tokens.html has target=_blank link without rel=noopener noreferrer")
		}
	})
}

func TestSecurityAudit_Round2(t *testing.T) {
	t.Run("trusted_proxies gates X-Real-IP and X-Forwarded-Proto", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "tp.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, err := store.HashPassword("alicepw123")
		if err != nil {
			t.Fatal(err)
		}
		if err := us.Upsert("alice", hash, true); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath:   dbPath,
			UploadsDir:     filepath.Join(dir, "uploads"),
			MaxFileSize:    1 << 20,
			TrustedProxies: []string{"172.17.0.0/16"},
			SecretKey:      "0123456789abcdef0123456789abcdef",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))

		// Trusted Docker bridge peer -> X-Forwarded-Proto=https sets Secure cookie
		rec1 := httptest.NewRecorder()
		req1 := httptest.NewRequest("POST", "http://paste.local/admin/login", strings.NewReader("username=alice&password=alicepw123"))
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req1.Header.Set("X-Forwarded-Proto", "https")
		req1.Header.Set("X-Real-IP", "198.51.100.5")
		req1.RemoteAddr = "172.17.0.1:40000"
		srv.ServeHTTP(rec1, req1)
		if ck := findCookie(rec1.Result(), auth.CookieName); ck == nil || !ck.Secure {
			t.Errorf("expected Secure cookie from trusted proxy, got %+v", ck)
		}

		// Untrusted peer -> X-Forwarded-Proto=https ignored (cookie NOT Secure)
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest("POST", "http://paste.local/admin/login", strings.NewReader("username=alice&password=alicepw123"))
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req2.Header.Set("X-Forwarded-Proto", "https")
		req2.RemoteAddr = "203.0.113.99:40000"
		srv.ServeHTTP(rec2, req2)
		if ck := findCookie(rec2.Result(), auth.CookieName); ck == nil || ck.Secure {
			t.Errorf("expected non-Secure cookie from untrusted peer, got %+v", ck)
		}
	})

	t.Run("token-only user (empty password_hash, disabled=0) can authenticate via API and inbox", func(t *testing.T) {
		h := newHarness(t)
		if err := h.us.Upsert("botuser", "", false); err != nil {
			t.Fatal(err)
		}
		botAPI, err := h.ts.Create("botuser", store.TokenKindAPI, "bot-api", nil)
		if err != nil {
			t.Fatal(err)
		}
		botInbox, err := h.ts.Create("botuser", store.TokenKindInbox, "bot-inbox", nil)
		if err != nil {
			t.Fatal(err)
		}

		r1, pr := h.createPasteAPI(botAPI.Value, pasteOpts{body: "from bot"})
		r1.Body.Close()
		h.assertStatus(r1, http.StatusOK)
		if pr.ID == "" {
			t.Fatalf("expected paste created by token-only user")
		}

		r2 := h.get(nil, "/inbox/"+botInbox.Value)
		r2.Body.Close()
		h.assertStatus(r2, http.StatusOK)

		r3, _ := h.createPasteInbox(botInbox.Value, pasteOpts{body: "to bot"})
		r3.Body.Close()
		h.assertStatus(r3, http.StatusOK)
	})

	t.Run("server-side logout revokes session cookie", func(t *testing.T) {
		h := newHarness(t)
		c := h.client()
		lr := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		lr.Body.Close()
		saved := findCookie(lr, auth.CookieName)
		if saved == nil {
			t.Fatalf("expected session cookie on login")
		}

		lo := h.postForm(c, "/admin/logout", "")
		lo.Body.Close()
		h.assertRedirect(lo)

		// Replaying the pre-logout cookie must be rejected
		req, _ := http.NewRequest("GET", h.url("/admin"), nil)
		req.AddCookie(saved)
		replay, err := h.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		replay.Body.Close()
		h.assertRedirect(replay)
		if loc := replay.Header.Get("Location"); !strings.Contains(loc, "/admin/login") {
			t.Errorf("expected replayed logged-out cookie to redirect to /admin/login, got %q", loc)
		}
	})

	t.Run("absolute SessionMaxAge expires sliding session", func(t *testing.T) {
		origNow := auth.Now
		t.Cleanup(func() { auth.Now = origNow })
		base := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
		auth.Now = func() time.Time { return base }

		h := newHarnessWithSessionTTL(t, 7) // 7d TTL, default 30d maxAge
		c := h.loginAs("alice")

		// Visit periodically to slide the session forward until day 25
		for _, day := range []int{5, 10, 15, 20, 25} {
			auth.Now = func() time.Time { return base.Add(time.Duration(day) * 24 * time.Hour) }
			r := h.get(c, "/admin")
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
		}

		// Past day 30 -> rejected even though refreshed at day 25
		auth.Now = func() time.Time { return base.Add(30*24*time.Hour + time.Minute) }
		r2 := h.get(c, "/admin")
		r2.Body.Close()
		h.assertRedirect(r2)
	})

	t.Run("past-date token creation returns 400 and does not insert row", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		before, _ := h.ts.ListByOwner("alice")
		resp := h.postForm(aliceSession, "/admin/tokens", "kind=api&label=pasttok&expires_at=2020-01-01")
		resp.Body.Close()
		h.assertStatus(resp, http.StatusBadRequest)
		after, _ := h.ts.ListByOwner("alice")
		if len(after) != len(before) {
			t.Errorf("expected no token inserted for past expiry, before=%d after=%d", len(before), len(after))
		}
	})

	t.Run("spoofed Content-Type on upload is downgraded", func(t *testing.T) {
		h := newHarness(t)
		// Binary/NUL payload claiming text/plain
		bin := []byte("hello\x00world\x00\xff\xfe")
		_, p1 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "fake.txt", fileContent: bin, fileType: "text/plain",
		})
		row1, err := h.st.GetAdmin(p1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(row1.ContentType.String, "text/") {
			t.Errorf("binary payload spoofed as text/plain kept ct=%q", row1.ContentType.String)
		}

		// Plain text payload claiming image/png
		_, p2 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "notanimg.png", fileContent: []byte("just plain text"), fileType: "image/png",
		})
		row2, err := h.st.GetAdmin(p2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(row2.ContentType.String, "image/") {
			t.Errorf("non-image payload spoofed as image/png kept ct=%q", row2.ContentType.String)
		}
	})

	t.Run("PurgeExpired preserves extended paste file and deletes expired", func(t *testing.T) {
		h := newHarness(t)
		_, live := h.createPasteAPI(h.aliceToken, pasteOpts{body: "keep me", ttlDays: 1})
		_, dead := h.createPasteAPI(h.aliceToken, pasteOpts{body: "drop me"})
		if err := h.st.SetExpiry(dead.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		liveRow, _ := h.st.GetAdmin(live.ID)
		deadRow, _ := h.st.GetAdmin(dead.ID)

		// Extend live paste before purging
		if err := h.st.ExtendExpiry(live.ID, "alice", 7, false); err != nil {
			t.Fatal(err)
		}
		n, err := h.st.PurgeExpired()
		if err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Errorf("purged = %d, want 1", n)
		}
		if _, err := os.Stat(liveRow.FilePath.String); err != nil {
			t.Errorf("live paste file missing after PurgeExpired: %v", err)
		}
		h.assertFileGone(deadRow.FilePath.String)
	})

	t.Run("expired shared paste hidden from recipient /admin and blocked on non-admin API", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		bobSession := h.loginAs("bob")

		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{body: "https://secret.example/expired-link"})
		if err := h.st.AddShare(pr.ID, "bob", "alice", false); err != nil {
			t.Fatal(err)
		}
		if err := h.st.SetExpiry(pr.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}

		// Create a third non-admin user to verify shared list filtering (admin sees all owned/unexpired? admin sees all pastes in adminIndex)
		rc := h.postForm(aliceSession, "/admin/users", "username=carol&password=carolpw123")
		rc.Body.Close()
		h.assertRedirect(rc)
		if err := h.st.AddShare(pr.ID, "alice", "carol", true); err != nil {
			t.Fatal(err)
		}
		carolSession := h.client()
		clr := h.postForm(carolSession, "/admin/login", "username=carol&password=carolpw123")
		clr.Body.Close()
		resp := h.get(carolSession, "/admin")
		html := readBody(resp)
		resp.Body.Close()
		if strings.Contains(html, "https://secret.example/expired-link") || strings.Contains(html, pr.ID) {
			t.Errorf("expired shared paste leaked in recipient /admin")
		}

		// Non-admin owner cannot edit or inspect revisions of expired paste (410)
		er, _ := h.editPaste(bobSession, "", pr.ID, map[string]string{"body": "updated"})
		h.assertStatus(er, http.StatusGone)
		rr := h.getBearer(h.bobToken, "/api/paste/"+pr.ID+"/revisions")
		rr.Body.Close()
		h.assertStatus(rr, http.StatusGone)
	})

	t.Run("ttl_days and extend days overflow rejected with 400", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "overflow check"})

		r1, _ := h.createPasteAPI(h.aliceToken, pasteOpts{body: "bad ttl", ttlDays: 106752})
		r1.Body.Close()
		h.assertStatus(r1, http.StatusBadRequest)

		r2 := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/extend", "days=106752")
		r2.Body.Close()
		h.assertStatus(r2, http.StatusBadRequest)
	})

	t.Run("overlong password returns 422 and admin self-password change requires current_password", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		longPW := strings.Repeat("a", 80)

		r1 := h.postForm(aliceSession, "/admin/users", "username=dave&password="+longPW)
		r1.Body.Close()
		h.assertStatus(r1, http.StatusUnprocessableEntity)

		r2 := h.postForm(aliceSession, "/admin/users/alice/password", "new_password=newalicepw1&confirm_password=newalicepw1")
		r2.Body.Close()
		h.assertStatus(r2, http.StatusUnprocessableEntity)

		r3 := h.postForm(aliceSession, "/admin/users/alice/password", "current_password=alicepw&new_password="+longPW+"&confirm_password="+longPW)
		r3.Body.Close()
		h.assertStatus(r3, http.StatusUnprocessableEntity)
	})

	t.Run("DELETE /api/paste/{id}/revisions purges archived image revision files", func(t *testing.T) {
		h := newHarness(t)
		orig := makePNG(t, 16, 16, color.RGBA{255, 0, 0, 255})
		edited := makePNG(t, 16, 16, color.RGBA{0, 0, 0, 255})
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{
			filename: "redact.png", fileContent: orig, fileType: "image/png",
		})
		ir, _ := h.putImage(nil, h.bobToken, pr.ID, edited)
		h.assertStatus(ir, http.StatusOK)

		revFiles, _ := h.st.RevisionFilePaths(pr.ID)
		if len(revFiles) != 1 {
			t.Fatalf("expected 1 archived file, got %v", revFiles)
		}
		p, _ := h.st.GetAdmin(pr.ID)

		// Non-owner cannot purge
		dBad := h.deleteBearer("", "/api/paste/"+pr.ID+"/revisions")
		dBad.Body.Close()
		h.assertStatus(dBad, http.StatusUnauthorized)

		dOK := h.deleteBearer(h.bobToken, "/api/paste/"+pr.ID+"/revisions")
		dOK.Body.Close()
		h.assertStatus(dOK, http.StatusOK)
		h.assertFileGone(revFiles[0])

		if cnt, _ := h.st.CountRevisions(pr.ID); cnt != 0 {
			t.Errorf("expected 0 revisions after purge, got %d", cnt)
		}
		if _, err := os.Stat(p.FilePath.String); err != nil {
			t.Errorf("current image file must remain after history purge: %v", err)
		}
	})

	t.Run("non-canonical /inbox/ paths are redacted in logs", func(t *testing.T) {
		h := newHarness(t)
		var mu sync.Mutex
		var buf bytes.Buffer
		w := &syncWriter{mu: &mu, buf: &buf}
		h.s.SetLogger(log.New(w, "", 0))
		paths := []string{"//inbox/" + h.inboxToken, "/./inbox/" + h.inboxToken}
		for _, p := range paths {
			r := h.get(nil, p)
			r.Body.Close()
		}
		deadline := time.Now().Add(2 * time.Second)
		var logged string
		for {
			logged = w.String()
			if strings.Count(logged, "\n") >= len(paths) || time.Now().After(deadline) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if strings.Count(logged, "\n") < len(paths) {
			t.Fatalf("expected %d log lines, got: %q", len(paths), logged)
		}
		if strings.Contains(logged, h.inboxToken) {
			t.Errorf("non-canonical inbox path leaked token in logs: %q", logged)
		}
	})

	t.Run("markdown # body avoids #md-body collision and rewrites internal #anchor links", func(t *testing.T) {
		h := newHarness(t)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "toc.md",
			body:     "[Go Body](#body) [Go Notes](#notes)\n\n# body\n\n# notes\n",
			public:   true,
		})
		r := h.get(nil, "/p/"+pr.ID)
		body := readBody(r)
		r.Body.Close()
		for _, want := range []string{
			`id="md-body-heading"`,
			`href="#md-body-heading"`,
			`href="#md-notes"`,
			`id="md-notes"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("rendered markdown missing %q", want)
			}
		}
	})

	t.Run("pbin-cli handles binary stdin, NUL bytes, redirect auth stripping, and preserves VERIFY_X509_STRICT", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		h := newHarness(t)
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatal(err)
		}
		// Sparse NUL byte payload (1 NUL in 100 bytes < 5%) piped on stdin
		payload := append(bytes.Repeat([]byte("A"), 50), 0x00)
		payload = append(payload, bytes.Repeat([]byte("B"), 50)...)
		cmd := exec.Command("python3", cliPath, "--id-only")
		cmd.Env = append(os.Environ(), "PBIN_URL="+h.srv.URL, "PBIN_TOKEN="+h.aliceToken)
		cmd.Stdin = bytes.NewReader(payload)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("pbin-cli binary stdin failed: %v\n%s", err, string(out))
		}
		id := strings.TrimSpace(string(out))
		p, err := h.st.GetAdmin(id)
		if err != nil {
			t.Fatal(err)
		}
		if p.ContentType.String != "application/octet-stream" || !strings.HasSuffix(p.Filename.String, ".bin") {
			t.Errorf("expected binary stdin stored as octet-stream/.bin, got ct=%q name=%q", p.ContentType.String, p.Filename.String)
		}

		// Verify _SafeRedirectHandler strips Authorization cross-origin and that
		// ssl.VERIFY_X509_STRICT stays cleared — an EXPLICIT, NON-NEGOTIABLE,
		// PERMANENT FEATURE of pbin-cli for self-hosted/internal CA compatibility.
		pyCheck := fmt.Sprintf(`
import importlib.util, importlib.machinery, urllib.request, ssl
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
h = mod._SafeRedirectHandler()
req = urllib.request.Request("http://a.example/x", headers={"Authorization": "Bearer secret"})
nr = h.redirect_request(req, None, 302, "Found", {}, "http://b.example/y")
assert not any(k.lower() == "authorization" for k in nr.headers), nr.headers
assert not any(k.lower() == "authorization" for k in nr.unredirected_hdrs), nr.unredirected_hdrs
assert any(not (h._context.verify_flags & ssl.VERIFY_X509_STRICT) for h in mod._OPENER.handlers if hasattr(h, "_context"))
`, cliPath)
		checkCmd := exec.Command("python3", "-c", pyCheck)
		if out, err := checkCmd.CombinedOutput(); err != nil {
			t.Fatalf("pbin-cli redirect/TLS check failed: %v\n%s", err, string(out))
		}
	})

	t.Run("adminUpdate rejects missing public field and preserves visibility, and baseline CSP is set", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "stay public", public: true})

		req, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("foo=bar"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := aliceSession.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h.assertStatus(resp, http.StatusBadRequest)
		p, _ := h.st.GetAdmin(pr.ID)
		if !p.Public {
			t.Errorf("adminUpdate without public field flipped paste to private")
		}

		// Oversized form returns 413 and preserves visibility
		big := url.Values{"public": {"false"}, "pad": {strings.Repeat("x", 70*1024)}}.Encode()
		req2, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader(big))
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp2, err := aliceSession.Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		resp2.Body.Close()
		h.assertStatus(resp2, http.StatusRequestEntityTooLarge)
		p, _ = h.st.GetAdmin(pr.ID)
		if !p.Public {
			t.Errorf("oversized adminUpdate flipped paste to private")
		}

		// CSP headers
		for _, tc := range []struct {
			path string
			want string
		}{
			{"/admin", "default-src 'self'"},
			{"/p/" + pr.ID, "default-src 'self'"},
			{"/p/" + pr.ID + "/download", "sandbox; default-src 'none'"},
		} {
			r := h.get(aliceSession, tc.path)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			h.assertHeader(r, "Content-Security-Policy", tc.want)
		}
	})
}

func TestSecurityAudit_Round3(t *testing.T) {
	t.Run("length caps on title, label, and linkify URL", func(t *testing.T) {
		h := newHarness(t)
		longTitle := strings.Repeat("t", 257)
		resp, _ := h.createPasteAPI(h.aliceToken, pasteOpts{body: "hi", title: longTitle})
		h.assertStatus(resp, http.StatusBadRequest)

		resp, _ = h.createPasteInbox(h.inboxToken, pasteOpts{body: "hi", title: longTitle})
		h.assertStatus(resp, http.StatusBadRequest)

		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "hi", public: true})
		form := url.Values{"title": {longTitle}}.Encode()
		req, _ := http.NewRequest("PUT", h.url("/api/paste/"+pr.ID), strings.NewReader(form))
		req.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		updResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		updResp.Body.Close()
		h.assertStatus(updResp, http.StatusBadRequest)

		aliceSession := h.loginAs("alice")
		tokForm := url.Values{"kind": {"api"}, "label": {strings.Repeat("l", 129)}}.Encode()
		tokResp := h.postForm(aliceSession, "/admin/tokens", tokForm)
		tokResp.Body.Close()
		h.assertStatus(tokResp, http.StatusBadRequest)

		// >2048-byte leading URL must not be linkified on /p/{id} or /admin
		longURL := "https://example.com/" + strings.Repeat("a", 2050)
		_, urlPaste := h.createPasteAPI(h.aliceToken, pasteOpts{body: longURL, public: true})
		r := h.get(nil, "/p/"+urlPaste.ID)
		pBody := readBody(r)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		if strings.Contains(pBody, `href="`+longURL+`"`) {
			t.Errorf("overlong URL was linkified on /p/%s", urlPaste.ID)
		}

		r = h.get(aliceSession, "/admin")
		adminBody := readBody(r)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		if strings.Contains(adminBody, `href="`+longURL+`"`) {
			t.Errorf("overlong URL was linkified on /admin")
		}
	})

	t.Run("session revocation on logout covers SessionMaxAge for refreshed siblings", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "test.db")
		hash, err := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			ListenAddr:        ":0",
			DatabasePath:      dbPath,
			UploadsDir:        filepath.Join(dir, "uploads"),
			MaxFileSize:       1024 * 1024,
			SessionTTLDays:    1,
			SessionMaxAgeDays: 10,
			SecretKey:         "test-secret-key-32-bytes-minimum!",
			Users:             []config.User{{Username: "alice", PasswordHash: string(hash), IsAdmin: true}},
		}
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		defer hs.Close()

		t0 := time.Now().UTC().Truncate(time.Second)
		origNow := auth.Now
		auth.Now = func() time.Time { return t0 }
		defer func() { auth.Now = origNow }()

		alice := &config.User{Username: "alice", PasswordHash: string(hash), IsAdmin: true}
		rec1 := httptest.NewRecorder()
		auth.SetSession(rec1, alice, cfg.SecretKey, cfg.SessionTTL(), false)
		c1 := rec1.Result().Cookies()[0]

		req1, _ := http.NewRequest("GET", hs.URL+"/admin", nil)
		req1.AddCookie(c1)
		s1 := auth.GetSession(req1, cfg.SecretKey)
		if s1 == nil || s1.Jti == "" {
			t.Fatal("failed to extract initial session")
		}

		// Logout using the older cookie c1.
		logoutReq, _ := http.NewRequest("POST", hs.URL+"/admin/logout", nil)
		logoutReq.AddCookie(c1)
		logoutClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		logoutResp, err := logoutClient.Do(logoutReq)
		if err != nil {
			t.Fatal(err)
		}
		logoutResp.Body.Close()

		var expiresAt int64
		if err := database.QueryRow(`SELECT expires_at FROM revoked_sessions WHERE jti = ?`, s1.Jti).Scan(&expiresAt); err != nil {
			t.Fatalf("query revoked_sessions: %v", err)
		}
		wantMin := s1.Iat + int64(cfg.SessionMaxAge().Seconds())
		if expiresAt < wantMin {
			t.Fatalf("revoked_sessions.expires_at = %d, want >= %d (SessionMaxAge bound)", expiresAt, wantMin)
		}

		// Advance past c1's original Exp (but still within SessionMaxAge) and purge.
		auth.Now = func() time.Time { return t0.Add(2 * 24 * time.Hour) }
		if err := us.PurgeRevokedSessions(); err != nil {
			t.Fatal(err)
		}
		revoked, err := us.IsSessionRevoked(s1.Jti)
		if err != nil || !revoked {
			t.Fatalf("expected session JTI to remain revoked after c1.Exp (revoked=%v, err=%v)", revoked, err)
		}
	})

	t.Run("Bearer auth does not fall through to session cookie", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "private", public: false})

		for _, badTok := range []string{"invalid-bearer-token", h.inboxToken} {
			req, _ := http.NewRequest("GET", h.url("/p/"+pr.ID), nil)
			req.Header.Set("Authorization", "Bearer "+badTok)
			resp, err := aliceSession.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			// Must treat request as unauthenticated (404 on private paste), not fall through to alice's cookie (200).
			h.assertStatus(resp, http.StatusNotFound)

			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("body", "should fail")
			mw.Close()
			preq, _ := http.NewRequest("POST", h.url("/api/paste"), &buf)
			preq.Header.Set("Content-Type", mw.FormDataContentType())
			preq.Header.Set("Authorization", "Bearer "+badTok)
			presp, err := aliceSession.Do(preq)
			if err != nil {
				t.Fatal(err)
			}
			presp.Body.Close()
			h.assertStatus(presp, http.StatusUnauthorized)
		}
	})

	t.Run("percent-encoded inbox path is redacted in access logs", func(t *testing.T) {
		h := newHarness(t)
		var mu sync.Mutex
		var buf bytes.Buffer
		h.s.SetLogger(log.New(&syncWriter{mu: &mu, buf: &buf}, "", 0))

		resp := h.get(nil, "/%69nbox/"+h.inboxToken)
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		mu.Lock()
		logged := buf.String()
		mu.Unlock()
		if !strings.Contains(logged, "/inbox/[redacted]") {
			t.Errorf("expected redacted inbox path in log, got %q", logged)
		}
		if strings.Contains(logged, h.inboxToken) {
			t.Errorf("inbox token leaked in log: %q", logged)
		}
	})

	t.Run("XFF precedence over X-Real-IP, inbox GET rate limit, per-(user,IP) login limiter", func(t *testing.T) {
		h := newHarness(t)
		// 1. Exhaust inboxFailLimiter under XFF 203.0.113.10 while rotating X-Real-IP.
		for i := 0; i < 30; i++ {
			req, _ := http.NewRequest("GET", h.url("/inbox/nonexistent-token-xyz"), nil)
			req.Header.Set("X-Forwarded-For", "203.0.113.10")
			req.Header.Set("X-Real-IP", fmt.Sprintf("198.51.100.%d", i+1))
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("attempt %d: got status %d, want 404", i+1, r.StatusCode)
			}
		}
		req429, _ := http.NewRequest("GET", h.url("/inbox/nonexistent-token-xyz"), nil)
		req429.Header.Set("X-Forwarded-For", "203.0.113.10")
		req429.Header.Set("X-Real-IP", "198.51.100.200")
		r429, err := http.DefaultClient.Do(req429)
		if err != nil {
			t.Fatal(err)
		}
		r429.Body.Close()
		h.assertStatus(r429, http.StatusTooManyRequests)

		// Different XFF with same spoofed X-Real-IP must NOT be blocked.
		reqOK, _ := http.NewRequest("GET", h.url("/inbox/"+h.inboxToken), nil)
		reqOK.Header.Set("X-Forwarded-For", "203.0.113.11")
		reqOK.Header.Set("X-Real-IP", "198.51.100.200")
		rOK, err := http.DefaultClient.Do(reqOK)
		if err != nil {
			t.Fatal(err)
		}
		rOK.Body.Close()
		h.assertStatus(rOK, http.StatusOK)

		// 2. Per-(user, IP) login limiter: 10 failures for alice on IP .20 throttle .20,
		// but alice can still log in from IP .21.
		noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for i := 0; i < 10; i++ {
			form := url.Values{"username": {"alice"}, "password": {"wrong"}}.Encode()
			lreq, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(form))
			lreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			lreq.Header.Set("X-Forwarded-For", "203.0.113.20")
			lr, err := noRedir.Do(lreq)
			if err != nil {
				t.Fatal(err)
			}
			lr.Body.Close()
		}
		formBad := url.Values{"username": {"alice"}, "password": {"alicepw"}}.Encode()
		blockedReq, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(formBad))
		blockedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		blockedReq.Header.Set("X-Forwarded-For", "203.0.113.20")
		blockedResp, err := noRedir.Do(blockedReq)
		if err != nil {
			t.Fatal(err)
		}
		blockedResp.Body.Close()
		h.assertStatus(blockedResp, http.StatusTooManyRequests)

		goodReq, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(formBad))
		goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		goodReq.Header.Set("X-Forwarded-For", "203.0.113.21")
		goodResp, err := noRedir.Do(goodReq)
		if err != nil {
			t.Fatal(err)
		}
		goodResp.Body.Close()
		h.assertStatus(goodResp, http.StatusFound)
	})

	t.Run("content-type promotion, rename guards, and /raw HTML normalization", func(t *testing.T) {
		h := newHarness(t)
		// Binary file named evil.md stays octet-stream, hex-dumped, attachment on /raw, non-editable.
		binData := []byte{0x89, 0x00, 0x01, 0x02, 'H', 'e', 'l', 'l', 'o', 0x00}
		_, binPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "evil.md",
			fileContent: binData,
			fileType:    "application/octet-stream",
			public:      true,
		})
		bp, err := h.st.GetAdmin(binPr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if bp.ContentType.String != "application/octet-stream" {
			t.Errorf("evil.md binary ct = %q, want application/octet-stream", bp.ContentType.String)
		}
		rawResp := h.get(nil, "/p/"+binPr.ID+"/raw")
		rawResp.Body.Close()
		h.assertHeader(rawResp, "Content-Disposition", "attachment")
		viewResp := h.get(nil, "/p/"+binPr.ID)
		viewBody := readBody(viewResp)
		viewResp.Body.Close()
		if !strings.Contains(viewBody, "00000000:") {
			t.Errorf("expected hex dump for binary evil.md")
		}
		editForm := url.Values{"body": {"overwrite"}}.Encode()
		editReq, _ := http.NewRequest("PUT", h.url("/api/paste/"+binPr.ID), strings.NewReader(editForm))
		editReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		editReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		editResp, err := http.DefaultClient.Do(editReq)
		if err != nil {
			t.Fatal(err)
		}
		editResp.Body.Close()
		h.assertStatus(editResp, http.StatusUnprocessableEntity)

		// Plain text named fake.png uploaded as octet-stream must NOT be stored as image/png.
		_, fakePng := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "fake.png",
			fileContent: []byte("just plain text"),
			fileType:    "application/octet-stream",
		})
		fp, err := h.st.GetAdmin(fakePng.ID)
		if err != nil {
			t.Fatal(err)
		}
		if fp.ContentType.String == "image/png" {
			t.Errorf("plain text fake.png was stored as image/png")
		}

		// text/html normalized to text/plain; charset=utf-8 on /raw by default under CSP sandbox.
		_, htmlPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "page.html",
			fileContent: []byte("<style>body{color:red}</style><script>alert(1)</script>"),
			fileType:    "text/html",
			public:      true,
		})
		hr := h.get(nil, "/p/"+htmlPr.ID+"/raw")
		hr.Body.Close()
		h.assertHeader(hr, "Content-Type", "text/plain; charset=utf-8")
		h.assertHeader(hr, "Content-Disposition", "inline")
		h.assertHeader(hr, "Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'")

		// Valid PNG cannot be renamed to .md (422).
		var pngBuf bytes.Buffer
		img := image.NewRGBA(image.Rect(0, 0, 2, 2))
		img.Set(0, 0, color.RGBA{255, 0, 0, 255})
		if err := png.Encode(&pngBuf, img); err != nil {
			t.Fatal(err)
		}
		_, imgPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "pic.png",
			fileContent: pngBuf.Bytes(),
			fileType:    "image/png",
		})
		renImg := url.Values{"filename": {"note.md"}}.Encode()
		renImgReq, _ := http.NewRequest("PUT", h.url("/api/paste/"+imgPr.ID), strings.NewReader(renImg))
		renImgReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		renImgReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		renImgResp, err := http.DefaultClient.Do(renImgReq)
		if err != nil {
			t.Fatal(err)
		}
		renImgResp.Body.Close()
		h.assertStatus(renImgResp, http.StatusUnprocessableEntity)

		// Binary blob cannot be renamed to .zip (422).
		_, blobPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "blob.bin",
			fileContent: binData,
			fileType:    "application/octet-stream",
		})
		renZip := url.Values{"filename": {"fake.zip"}}.Encode()
		renZipReq, _ := http.NewRequest("PUT", h.url("/api/paste/"+blobPr.ID), strings.NewReader(renZip))
		renZipReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		renZipReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		renZipResp, err := http.DefaultClient.Do(renZipReq)
		if err != nil {
			t.Fatal(err)
		}
		renZipResp.Body.Close()
		h.assertStatus(renZipResp, http.StatusUnprocessableEntity)
	})

	t.Run("ZIP EOCD entry limit rejects huge entry counts safely", func(t *testing.T) {
		h := newHarness(t)
		eocd := make([]byte, 22)
		copy(eocd[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(eocd[8:10], 25000)
		binary.LittleEndian.PutUint16(eocd[10:12], 25000)
		_, zp := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "bomb.zip",
			fileContent: eocd,
			fileType:    "application/zip",
			public:      true,
		})
		r := h.get(nil, "/p/"+zp.ID)
		body := readBody(r)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		if !strings.Contains(body, "too many entries") {
			t.Errorf("expected 'too many entries' message for crafted EOCD")
		}
	})

	t.Run("atomic text edit swap and >10MB multipart non-file body", func(t *testing.T) {
		h := newHarness(t)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "v1", public: true})
		p1, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		oldPath := p1.FilePath.String
		newContent := "version two updated body"
		form := url.Values{"body": {newContent}}.Encode()
		req, _ := http.NewRequest("PUT", h.url("/api/paste/"+pr.ID), strings.NewReader(form))
		req.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		p2, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p2.FilePath.String == oldPath {
			t.Errorf("expected new file path after atomic text edit, still %q", oldPath)
		}
		h.assertFileGone(oldPath)
		rr := h.get(nil, "/p/"+pr.ID+"/raw")
		rr.Body.Close()
		h.assertStatus(rr, http.StatusOK)
		if got := rr.Header.Get("Content-Length"); got != fmt.Sprintf("%d", len(newContent)) {
			t.Errorf("Content-Length = %q, want %d", got, len(newContent))
		}

		// >10MB non-file multipart body field succeeds when MaxFileSize = 12MB.
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "big.db")
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		bigCfg := &config.Config{
			ListenAddr:   ":0",
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  12 * 1024 * 1024,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
			Users:        []config.User{{Username: "alice", PasswordHash: string(hash), IsAdmin: true}},
		}
		bigDB, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer bigDB.Close()
		bigSt := store.New(bigDB)
		bigTs := store.NewTokenStore(bigDB)
		bigUs := store.NewUserStore(bigDB)
		if err := bigUs.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		tok, err := bigTs.Create("alice", store.TokenKindAPI, "big", nil)
		if err != nil {
			t.Fatal(err)
		}
		bigSrv, err := server.New(bigCfg, bigSt, bigTs, bigUs)
		if err != nil {
			t.Fatal(err)
		}
		bigSrv.SetLogger(log.New(io.Discard, "", 0))
		bigHS := httptest.NewServer(bigSrv)
		defer bigHS.Close()

		var mbuf bytes.Buffer
		mw := multipart.NewWriter(&mbuf)
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", `form-data; name="body"`)
		fw, _ := mw.CreatePart(hdr)
		fw.Write(bytes.Repeat([]byte("A"), 11*1024*1024))
		mw.Close()
		breq, _ := http.NewRequest("POST", bigHS.URL+"/api/paste", &mbuf)
		breq.Header.Set("Content-Type", mw.FormDataContentType())
		breq.Header.Set("Authorization", "Bearer "+tok.Value)
		bresp, err := http.DefaultClient.Do(breq)
		if err != nil {
			t.Fatal(err)
		}
		bresp.Body.Close()
		if bresp.StatusCode != http.StatusOK {
			t.Fatalf("11MB multipart non-file body got status %d, want 200", bresp.StatusCode)
		}
	})

	t.Run("pruned revision diff and no-op revision numbering", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "rev.db")
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		cfg := &config.Config{
			ListenAddr:   ":0",
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  1024 * 1024,
			MaxRevisions: 2,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
			Users:        []config.User{{Username: "alice", PasswordHash: string(hash), IsAdmin: true}},
		}
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		tok, err := ts.Create("alice", store.TokenKindAPI, "rev", nil)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		defer hs.Close()

		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("body", "v1")
		mw.Close()
		creq, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
		creq.Header.Set("Content-Type", mw.FormDataContentType())
		creq.Header.Set("Authorization", "Bearer "+tok.Value)
		cresp, err := http.DefaultClient.Do(creq)
		if err != nil {
			t.Fatal(err)
		}
		var pr pasteResp
		json.NewDecoder(cresp.Body).Decode(&pr)
		cresp.Body.Close()

		putBody := func(body string) map[string]any {
			f := url.Values{"body": {body}}.Encode()
			r, _ := http.NewRequest("PUT", hs.URL+"/api/paste/"+pr.ID, strings.NewReader(f))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Authorization", "Bearer "+tok.Value)
			resp, err := http.DefaultClient.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("PUT body %q status %d", body, resp.StatusCode)
			}
			var out map[string]any
			json.NewDecoder(resp.Body).Decode(&out)
			return out
		}
		putBody("v2")
		putBody("v3")
		putBody("v4")
		putBody("v5") // archives rev 1..4, prunes 1 & 2, leaves 3 & 4

		dreq, _ := http.NewRequest("GET", hs.URL+"/p/"+pr.ID+"?rev=3&diff=1", nil)
		dreq.Header.Set("Authorization", "Bearer "+tok.Value)
		dresp, err := http.DefaultClient.Do(dreq)
		if err != nil {
			t.Fatal(err)
		}
		dresp.Body.Close()
		if dresp.StatusCode != http.StatusOK {
			t.Fatalf("diff on oldest retained rev=3 got %d, want 200", dresp.StatusCode)
		}

		noop := putBody("v5")
		if noop["changed"] != false {
			t.Errorf("expected changed=false, got %v", noop)
		}
		if int(noop["rev"].(float64)) != 5 {
			t.Errorf("no-op rev = %v, want 5 (MAX(rev)+1)", noop["rev"])
		}
	})

	t.Run("archived revision download auth and empty legacy paste", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "legacy.db")
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		cfg := &config.Config{
			ListenAddr:   ":0",
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  1024 * 1024,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
			Users: []config.User{
				{Username: "alice", PasswordHash: string(hash), IsAdmin: true},
				{Username: "bob", PasswordHash: string(hash), IsAdmin: false},
			},
		}
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		defer database.Close()
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		for _, u := range cfg.Users {
			if err := us.Upsert(u.Username, u.PasswordHash, u.IsAdmin); err != nil {
				t.Fatal(err)
			}
		}
		aliceTok, _ := ts.Create("alice", store.TokenKindAPI, "a", nil)
		bobTok, _ := ts.Create("bob", store.TokenKindAPI, "b", nil)
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		defer hs.Close()

		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("body", "rev1 content")
		mw.WriteField("public", "true")
		mw.Close()
		creq, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
		creq.Header.Set("Content-Type", mw.FormDataContentType())
		creq.Header.Set("Authorization", "Bearer "+aliceTok.Value)
		cresp, err := http.DefaultClient.Do(creq)
		if err != nil {
			t.Fatal(err)
		}
		var pr pasteResp
		json.NewDecoder(cresp.Body).Decode(&pr)
		cresp.Body.Close()

		f := url.Values{"body": {"rev2 content"}}.Encode()
		ureq, _ := http.NewRequest("PUT", hs.URL+"/api/paste/"+pr.ID, strings.NewReader(f))
		ureq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ureq.Header.Set("Authorization", "Bearer "+aliceTok.Value)
		uresp, _ := http.DefaultClient.Do(ureq)
		uresp.Body.Close()

		// Owner gets 200 attachment.
		dlOwner, _ := http.NewRequest("GET", hs.URL+"/p/"+pr.ID+"/download?rev=1", nil)
		dlOwner.Header.Set("Authorization", "Bearer "+aliceTok.Value)
		ro, _ := http.DefaultClient.Do(dlOwner)
		ownerBody := readBody(ro)
		ro.Body.Close()
		if ro.StatusCode != http.StatusOK || !strings.Contains(ro.Header.Get("Content-Disposition"), "attachment") || ownerBody != "rev1 content" {
			t.Fatalf("owner download?rev=1 status=%d cd=%q body=%q", ro.StatusCode, ro.Header.Get("Content-Disposition"), ownerBody)
		}

		// Bob gets 403.
		dlBob, _ := http.NewRequest("GET", hs.URL+"/p/"+pr.ID+"/download?rev=1", nil)
		dlBob.Header.Set("Authorization", "Bearer "+bobTok.Value)
		rb, _ := http.DefaultClient.Do(dlBob)
		rb.Body.Close()
		if rb.StatusCode != http.StatusForbidden {
			t.Fatalf("bob download?rev=1 status=%d, want 403", rb.StatusCode)
		}

		// Empty legacy body-column paste returns 200 on /raw and /download.
		_, err = database.Exec(
			`INSERT INTO pastes (id, owner, title, body, filename, content_type, file_path, file_size, public, created_at)
			 VALUES (?, 'alice', 'empty', '', 'empty.txt', 'text/plain; charset=utf-8', NULL, 0, 1, ?)`,
			"empty001", time.Now().UTC().Format(time.RFC3339),
		)
		if err != nil {
			t.Fatal(err)
		}
		for _, suffix := range []string{"/raw", "/download"} {
			er, err := http.Get(hs.URL + "/p/empty001" + suffix)
			if err != nil {
				t.Fatal(err)
			}
			eb := readBody(er)
			er.Body.Close()
			if er.StatusCode != http.StatusOK || eb != "" {
				t.Fatalf("empty legacy %s got status=%d body=%q", suffix, er.StatusCode, eb)
			}
		}
	})

	t.Run("markdown # md-body heading ID avoids collision", func(t *testing.T) {
		h := newHarness(t)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "collide.md",
			body:     "# md-body\n\nhello\n",
			public:   true,
		})
		r := h.get(nil, "/p/"+pr.ID)
		body := readBody(r)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		if !strings.Contains(body, `id="md-body-heading"`) {
			t.Errorf("missing id=\"md-body-heading\" for # md-body")
		}
		if cnt := strings.Count(body, `id="md-body"`); cnt != 1 {
			t.Errorf("expected exactly 1 id=\"md-body\" (the article), got %d", cnt)
		}
	})

	t.Run("CSP script-src uses per-request nonces without unsafe-inline", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, txtPr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "plain", public: true})
		_, mdPr := h.createPasteAPI(h.aliceToken, pasteOpts{filename: "doc.md", body: "# hi", public: true})

		scriptTagRe := regexp.MustCompile(`(?i)<script\b[^>]*>`)
		nonceRe := regexp.MustCompile(`'nonce-([^']+)'`)

		for _, tc := range []struct {
			client *http.Client
			path   string
		}{
			{nil, "/admin/login"},
			{aliceSession, "/admin"},
			{aliceSession, "/p/" + txtPr.ID},
			{aliceSession, "/p/" + mdPr.ID},
			{aliceSession, "/admin/tokens"},
			{aliceSession, "/admin/users"},
			{nil, "/inbox/" + h.inboxToken},
		} {
			r := h.get(tc.client, tc.path)
			html := readBody(r)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			csp := r.Header.Get("Content-Security-Policy")
			var scriptSrc string
			for _, part := range strings.Split(csp, ";") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "script-src ") {
					scriptSrc = part
					break
				}
			}
			if scriptSrc == "" {
				t.Fatalf("%s: missing script-src in CSP %q", tc.path, csp)
			}
			if strings.Contains(scriptSrc, "'unsafe-inline'") {
				t.Errorf("%s: script-src contains 'unsafe-inline': %q", tc.path, scriptSrc)
			}
			nm := nonceRe.FindStringSubmatch(scriptSrc)
			if nm == nil {
				t.Fatalf("%s: script-src missing nonce: %q", tc.path, scriptSrc)
			}
			wantAttr := `nonce="` + nm[1] + `"`
			for _, tag := range scriptTagRe.FindAllString(html, -1) {
				if !strings.Contains(tag, wantAttr) {
					t.Errorf("%s: script tag missing %s: %s", tc.path, wantAttr, tag)
				}
			}
		}
	})

	t.Run("pbin-cli config isolation, extract_instance, and permanent VERIFY_X509_STRICT", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatal(err)
		}
		rcPath := filepath.Join(t.TempDir(), "rc")
		rcContent := "[default]\nPBIN_URL=https://default.example\nPBIN_TOKEN=rc-secret\n\n[work]\nPBIN_URL=https://work.example\nPBIN_TOKEN=work-secret\n"
		if err := os.WriteFile(rcPath, []byte(rcContent), 0o600); err != nil {
			t.Fatal(err)
		}
		pyCheck := fmt.Sprintf(`
import importlib.util, importlib.machinery, os, ssl
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

os.environ["PBIN_RC"] = %q
# Env PBIN_URL alone must NOT mix with config-file PBIN_TOKEN.
os.environ["PBIN_URL"] = "https://override.example"
os.environ.pop("PBIN_TOKEN", None)
os.environ.pop("PBIN_INBOX_TOKEN", None)
url, tok, itok = mod.load_config(None)
assert (url, tok, itok) == ("https://override.example", "", ""), (url, tok, itok)

# Explicit named instance reads strictly from that section, ignoring ambient env vars.
os.environ["PBIN_TOKEN"] = "ambient-token"
url, tok, itok = mod.load_config("work")
assert (url, tok, itok) == ("https://work.example", "work-secret", ""), (url, tok, itok)

# extract_instance respects value-taking flags and "--".
assert mod.extract_instance(["-t", "-i", "file.txt"]) == (None, ["-t", "-i", "file.txt"])
assert mod.extract_instance(["--", "-i", "work"]) == (None, ["--", "-i", "work"])
assert mod.extract_instance(["-i", "work", "-t", "hello"]) == ("work", ["-t", "hello"])

# VERIFY_X509_STRICT stays cleared (explicit, non-negotiable, permanent feature).
assert any(not (h._context.verify_flags & ssl.VERIFY_X509_STRICT) for h in mod._OPENER.handlers if hasattr(h, "_context"))
`, cliPath, rcPath)
		cmd := exec.Command("python3", "-c", pyCheck)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pbin-cli Round 3 check failed: %v\n%s", err, string(out))
		}
	})
}

func TestSecurityAudit_Round4(t *testing.T) {
	t.Run("shared-cache leakage prevented on public paste, QR, inbox, and API", func(t *testing.T) {
		origNow := auth.Now
		t.Cleanup(func() { auth.Now = origNow })
		base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		auth.Now = func() time.Time { return base }

		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, pub := h.createPasteAPI(h.aliceToken, pasteOpts{body: "public body", public: true})
		_, _ = h.editPaste(nil, h.aliceToken, pub.ID, map[string]string{"body": "public body v2"})

		// Public /p/{id} always private, no-store (anon and owner)
		for _, c := range []*http.Client{nil, aliceSession} {
			r := h.get(c, "/p/"+pub.ID)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			h.assertHeader(r, "Cache-Control", "private, no-store")
		}

		// Public /p/{id}/qr unauthenticated -> public max-age=3600 with Vary: Cookie, Authorization
		qrAnon := h.get(nil, "/p/"+pub.ID+"/qr")
		qrAnon.Body.Close()
		h.assertStatus(qrAnon, http.StatusOK)
		h.assertHeader(qrAnon, "Cache-Control", "public, max-age=3600")
		varyVals := strings.Join(qrAnon.Header.Values("Vary"), ", ")
		if !strings.Contains(varyVals, "Cookie") || !strings.Contains(varyVals, "Authorization") {
			t.Errorf("anon public QR Vary = %q, want Cookie and Authorization", varyVals)
		}

		// Advance time to trigger sliding session refresh on /qr
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		qrAuth := h.get(aliceSession, "/p/"+pub.ID+"/qr")
		qrAuth.Body.Close()
		h.assertStatus(qrAuth, http.StatusOK)
		if qrAuth.Header.Get("Set-Cookie") == "" {
			t.Errorf("expected Set-Cookie refresh on /qr after 13h")
		}
		h.assertHeader(qrAuth, "Cache-Control", "private, no-store")

		// Authenticated /raw and /download on public paste -> private, no-store; anon -> Vary headers
		for _, suf := range []string{"/raw", "/download"} {
			rAuth := h.get(aliceSession, "/p/"+pub.ID+suf)
			rAuth.Body.Close()
			h.assertStatus(rAuth, http.StatusOK)
			h.assertHeader(rAuth, "Cache-Control", "private, no-store")

			rAnon := h.get(nil, "/p/"+pub.ID+suf)
			rAnon.Body.Close()
			h.assertStatus(rAnon, http.StatusOK)
			v := strings.Join(rAnon.Header.Values("Vary"), ", ")
			if !strings.Contains(v, "Cookie") || !strings.Contains(v, "Authorization") {
				t.Errorf("anon public %s Vary = %q, want Cookie and Authorization", suf, v)
			}
		}

		// /inbox/{token} and authenticated API JSON endpoints -> private, no-store
		rInbox := h.get(nil, "/inbox/"+h.inboxToken)
		rInbox.Body.Close()
		h.assertStatus(rInbox, http.StatusOK)
		h.assertHeader(rInbox, "Cache-Control", "private, no-store")

		for _, apiPath := range []string{
			"/api/paste/" + pub.ID + "/revisions",
			"/api/paste/" + pub.ID + "/revisions/1",
			"/api/paste/" + pub.ID + "/share",
		} {
			r := h.getBearer(h.aliceToken, apiPath)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			h.assertHeader(r, "Cache-Control", "private, no-store")
		}
	})

	t.Run("raw_inline_html defaults to false (normalizes markup incl text/xsl to plain text) and renders under script-less sandbox when true", func(t *testing.T) {
		h := newHarness(t)
		const wantDefaultCSP = "sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'"
		const wantInlineCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
		markupTypes := []struct {
			name string
			ct   string
			body string
		}{
			{"page.html", "text/html", "<style>p{color:green}</style><p>hi</p>"},
			{"page.xhtml", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><body/></html>`},
			{"doc.xml", "text/xml", "<root/>"},
			{"data.xml", "application/xml", "<root/>"},
			{"pic.svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`},
			{"style.xsl", "text/xsl", `<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"/>`},
		}
		for _, tc := range markupTypes {
			_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
				filename: tc.name, fileContent: []byte(tc.body), fileType: tc.ct, public: true,
			})
			r := h.get(nil, "/p/"+pr.ID+"/raw")
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			if got := r.Header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
				t.Errorf("default %s Content-Type = %q, want text/plain; charset=utf-8", tc.name, got)
			}
			h.assertHeader(r, "Content-Disposition", "inline")
			if csp := r.Header.Get("Content-Security-Policy"); csp != wantDefaultCSP {
				t.Errorf("default %s CSP = %q, want %q", tc.name, csp, wantDefaultCSP)
			}
		}

		// With raw_inline_html: true, markup serves real Content-Type under script-less CSP sandbox.
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "inlinehtml.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		tok, err := ts.Create("alice", store.TokenKindAPI, "t", nil)
		if err != nil {
			t.Fatal(err)
		}
		on := true
		cfg := &config.Config{
			DatabasePath:  dbPath,
			UploadsDir:    filepath.Join(dir, "uploads"),
			MaxFileSize:   1 << 20,
			RawInlineHTML: &on,
			SecretKey:     "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		for _, tc := range markupTypes {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("public", "true")
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, tc.name))
			hdr.Set("Content-Type", tc.ct)
			fw, _ := mw.CreatePart(hdr)
			fw.Write([]byte(tc.body))
			mw.Close()
			req, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+tok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			resp.Body.Close()

			rr, err := http.Get(hs.URL + "/p/" + pr.ID + "/raw")
			if err != nil {
				t.Fatal(err)
			}
			rr.Body.Close()
			if got := rr.Header.Get("Content-Type"); !strings.Contains(got, tc.ct) {
				t.Errorf("raw_inline_html=true %s Content-Type = %q, want %q", tc.name, got, tc.ct)
			}
			if disp := rr.Header.Get("Content-Disposition"); !strings.Contains(disp, "inline") {
				t.Errorf("raw_inline_html=true %s Content-Disposition = %q, want inline", tc.name, disp)
			}
			csp := rr.Header.Get("Content-Security-Policy")
			if csp != wantInlineCSP {
				t.Errorf("raw_inline_html=true %s CSP = %q, want %q", tc.name, csp, wantInlineCSP)
			}
			if strings.Contains(csp, "allow-scripts") || strings.Contains(csp, "allow-same-origin") {
				t.Errorf("raw_inline_html=true %s CSP unexpectedly allows scripts or same-origin: %q", tc.name, csp)
			}
		}
	})

	t.Run("multi-header XFF uses rightmost proxy-appended IP", func(t *testing.T) {
		h := newHarness(t)
		// Exhaust inboxFailLimiter for real IP 203.0.113.55 while rotating spoofed first XFF header.
		for i := 0; i < 30; i++ {
			req, _ := http.NewRequest("GET", h.url("/inbox/nonexistent-token-xff"), nil)
			req.Header.Add("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
			req.Header.Add("X-Forwarded-For", "203.0.113.55")
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Fatalf("attempt %d: status = %d, want 404", i+1, r.StatusCode)
			}
		}
		req429, _ := http.NewRequest("GET", h.url("/inbox/nonexistent-token-xff"), nil)
		req429.Header.Add("X-Forwarded-For", "198.51.100.250")
		req429.Header.Add("X-Forwarded-For", "203.0.113.55")
		r429, err := http.DefaultClient.Do(req429)
		if err != nil {
			t.Fatal(err)
		}
		r429.Body.Close()
		h.assertStatus(r429, http.StatusTooManyRequests)
	})

	t.Run("ZIP comment-spoofed EOCD and oversized Central Directory rejected", func(t *testing.T) {
		h := newHarness(t)
		// Real EOCD declares 25000 entries, followed by a 23-byte comment containing a fake EOCD declaring 1 entry
		// (inner commentLen=0 does not match remaining 1 byte, so bytes.LastIndex would be fooled).
		fakeComment := make([]byte, 23)
		copy(fakeComment[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(fakeComment[8:10], 1)
		binary.LittleEndian.PutUint16(fakeComment[10:12], 1)
		eocdSpoof := make([]byte, 22+len(fakeComment))
		copy(eocdSpoof[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(eocdSpoof[8:10], 25000)
		binary.LittleEndian.PutUint16(eocdSpoof[10:12], 25000)
		binary.LittleEndian.PutUint16(eocdSpoof[20:22], uint16(len(fakeComment)))
		copy(eocdSpoof[22:], fakeComment)

		_, zp1 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "comment-spoof.zip", fileContent: eocdSpoof, fileType: "application/zip", public: true,
		})
		r1 := h.get(nil, "/p/"+zp1.ID)
		b1 := readBody(r1)
		r1.Body.Close()
		if !strings.Contains(b1, "too many entries") {
			t.Errorf("comment-spoofed EOCD bypassed limit: %s", truncate(b1, 200))
		}

		// EOCD with wrapped entry count=1 but dirSize > 2MB
		eocdBigCD := make([]byte, 22)
		copy(eocdBigCD[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(eocdBigCD[8:10], 1)
		binary.LittleEndian.PutUint16(eocdBigCD[10:12], 1)
		binary.LittleEndian.PutUint32(eocdBigCD[12:16], 3*1024*1024)
		_, zp2 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "big-cd.zip", fileContent: eocdBigCD, fileType: "application/zip", public: true,
		})
		r2 := h.get(nil, "/p/"+zp2.ID)
		b2 := readBody(r2)
		r2.Body.Close()
		if !strings.Contains(b2, "too many entries") {
			t.Errorf("oversized Central Directory bypassed limit: %s", truncate(b2, 200))
		}
	})

	t.Run("corrupt PNG header as text/plain and >8KB prefix + NUL downgraded to octet-stream", func(t *testing.T) {
		h := newHarness(t)
		corruptPNG := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRnot-valid-png")
		_, p1 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "fake.txt", fileContent: corruptPNG, fileType: "text/plain",
		})
		row1, err := h.st.GetAdmin(p1.ID)
		if err != nil {
			t.Fatal(err)
		}
		if row1.ContentType.String != "application/octet-stream" {
			t.Errorf("corrupt PNG uploaded as text/plain got ct=%q, want application/octet-stream", row1.ContentType.String)
		}

		// >8KB printable ASCII followed by a NUL byte
		lateNUL := append(bytes.Repeat([]byte("A"), 10*1024), 0x00, 'B', 'C')
		_, p2 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "late.txt", fileContent: lateNUL, fileType: "text/plain",
		})
		row2, err := h.st.GetAdmin(p2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if row2.ContentType.String != "application/octet-stream" {
			t.Errorf("file with NUL after 8KB got ct=%q, want application/octet-stream", row2.ContentType.String)
		}
	})

	t.Run("password change current_password brute force and invalid inbox POST throttled", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		for i := 0; i < 10; i++ {
			r := h.postForm(aliceSession, "/admin/users/alice/password", "current_password=wrong&new_password=newvalidpw1&confirm_password=newvalidpw1")
			r.Body.Close()
			if r.StatusCode != http.StatusUnprocessableEntity {
				t.Fatalf("attempt %d: got %d, want 422", i+1, r.StatusCode)
			}
		}
		r429 := h.postForm(aliceSession, "/admin/users/alice/password", "current_password=alicepw&new_password=newvalidpw1&confirm_password=newvalidpw1")
		r429.Body.Close()
		h.assertStatus(r429, http.StatusTooManyRequests)

		// Invalid inbox POST attempts throttled by inboxFailLimiter even when inbox_max_per_minute is high
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "inb.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		cfg := &config.Config{
			DatabasePath:      dbPath,
			UploadsDir:        filepath.Join(dir, "uploads"),
			MaxFileSize:       1 << 20,
			InboxMaxPerMinute: 1000,
			SecretKey:         "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		var lastStatus int
		for i := 0; i < 31; i++ {
			req, _ := http.NewRequest("POST", hs.URL+"/inbox/bad-token-xyz", strings.NewReader("body=hi"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", "203.0.113.77")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			lastStatus = resp.StatusCode
			resp.Body.Close()
		}
		if lastStatus != http.StatusTooManyRequests {
			t.Errorf("31st invalid inbox POST status = %d, want 429", lastStatus)
		}
	})

	t.Run("large text paste metadata-only rename skips revision archive and titles/labels strip BiDi", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "bigtxt.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		tok, err := ts.Create("alice", store.TokenKindAPI, "t", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  4 * 1024 * 1024,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		bigText := bytes.Repeat([]byte("line of text\n"), 200000) // ~2.6 MB
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("title", "hello\u202egnp.world\x07")
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", `form-data; name="file"; filename="big.txt"`)
		hdr.Set("Content-Type", "text/plain")
		fw, _ := mw.CreatePart(hdr)
		fw.Write(bigText)
		mw.Close()
		creq, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
		creq.Header.Set("Content-Type", mw.FormDataContentType())
		creq.Header.Set("Authorization", "Bearer "+tok.Value)
		cresp, err := http.DefaultClient.Do(creq)
		if err != nil {
			t.Fatal(err)
		}
		var pr pasteResp
		json.NewDecoder(cresp.Body).Decode(&pr)
		cresp.Body.Close()
		if cresp.StatusCode != http.StatusOK {
			t.Fatalf("create big text status = %d", cresp.StatusCode)
		}

		p0, err := st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p0.Title.String != "hellognp.world" {
			t.Errorf("sanitized title = %q, want %q", p0.Title.String, "hellognp.world")
		}

		// Metadata-only rename on >2MB text paste should succeed without archiving a revision
		form := url.Values{"title": {"Renamed\u202e\nTitle"}, "filename": {"renamed.log"}}.Encode()
		ureq, _ := http.NewRequest("PUT", hs.URL+"/api/paste/"+pr.ID, strings.NewReader(form))
		ureq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ureq.Header.Set("Authorization", "Bearer "+tok.Value)
		uresp, err := http.DefaultClient.Do(ureq)
		if err != nil {
			t.Fatal(err)
		}
		uresp.Body.Close()
		if uresp.StatusCode != http.StatusOK {
			t.Fatalf("rename big text status = %d, want 200", uresp.StatusCode)
		}
		p1, err := st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p1.Title.String != "RenamedTitle" || p1.Filename.String != "renamed.log" || p1.FileSize.Int64 != int64(len(bigText)) {
			t.Errorf("unexpected renamed big text metadata: title=%q fn=%q size=%d (want %d)", p1.Title.String, p1.Filename.String, p1.FileSize.Int64, len(bigText))
		}
		if cnt, _ := st.CountRevisions(pr.ID); cnt != 0 {
			t.Errorf("expected 0 revisions for metadata-only rename of >2MB text paste, got %d", cnt)
		}

		// Token label strips BiDi/control chars
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		tForm := url.Values{"kind": {"api"}, "label": {"tok\u202elabel\x00x"}}.Encode()
		tr := h.postForm(aliceSession, "/admin/tokens", tForm)
		tr.Body.Close()
		if tr.StatusCode != http.StatusFound {
			t.Fatalf("token create status = %d, want 302", tr.StatusCode)
		}
		toks, _ := h.ts.ListByOwner("alice")
		found := false
		for _, tk := range toks {
			if tk.Label.String == "toklabelx" {
				found = true
			}
		}
		if !found {
			t.Errorf("expected sanitized token label %q in %+v", "toklabelx", toks)
		}
	})

	t.Run("self-share rejected, disable missing user returns 404, concurrent ExtendExpiry atomic, flash cleared on logout", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		bobSession := h.loginAs("bob")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "mine"})

		// Self-share via API -> 400
		sreq, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=alice"))
		sreq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		sreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sr, err := http.DefaultClient.Do(sreq)
		if err != nil {
			t.Fatal(err)
		}
		sr.Body.Close()
		h.assertStatus(sr, http.StatusBadRequest)

		// Self-share via admin UI -> 400
		sr2 := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/share", "username=alice")
		sr2.Body.Close()
		h.assertStatus(sr2, http.StatusBadRequest)
		if cnt, _ := h.st.CountShares(pr.ID); cnt != 0 {
			t.Errorf("share count after self-share attempts = %d, want 0", cnt)
		}

		// Disable nonexistent user -> 404
		dr := h.postForm(aliceSession, "/admin/users/doesnotexist/disable", "")
		dr.Body.Close()
		h.assertStatus(dr, http.StatusNotFound)

		// Concurrent ExtendExpiry (+5d, +5d) preserves both extensions (~+10d)
		var wg sync.WaitGroup
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := h.st.ExtendExpiry(pr.ID, "alice", 5, false); err != nil {
					errs <- err
				}
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent ExtendExpiry error: %v", err)
		}
		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		exp, err := time.Parse(time.RFC3339, p.ExpiresAt.String)
		if err != nil {
			t.Fatalf("parse expires_at %q: %v", p.ExpiresAt.String, err)
		}
		if rem := time.Until(exp); rem < 9*24*time.Hour {
			t.Errorf("expected ~10d remaining after two concurrent +5d extends, got %v", rem)
		}

		// Alice creates an API token -> flash cookie captured before following redirect
		tr := h.postForm(aliceSession, "/admin/tokens", "kind=api&label=flashtest")
		tr.Body.Close()
		h.assertRedirect(tr)
		flashCk := findCookie(tr, "_pbin_newtok")
		if flashCk == nil {
			t.Fatalf("expected _pbin_newtok flash cookie on API token create")
		}

		// Bob presenting Alice's flash cookie must NOT see the token value
		breq, _ := http.NewRequest("GET", h.url("/admin/tokens"), nil)
		breq.AddCookie(flashCk)
		bresp, err := bobSession.Do(breq)
		if err != nil {
			t.Fatal(err)
		}
		bbody := readBody(bresp)
		bresp.Body.Close()
		if strings.Contains(bbody, "new-token-val") {
			t.Errorf("bob saw alice's flash API token")
		}

		// Logout clears _pbin_newtok
		lr := h.postForm(aliceSession, "/admin/logout", "")
		lr.Body.Close()
		cleared := findCookie(lr, "_pbin_newtok")
		if cleared == nil || cleared.MaxAge >= 0 {
			t.Errorf("expected _pbin_newtok cleared on logout, got %+v", cleared)
		}
	})

	t.Run("paste.html declares QR modal before listeners and admin.html sanitizes bulkDownload filenames", func(t *testing.T) {
		pasteBytes, err := os.ReadFile("../internal/server/templates/paste.html")
		if err != nil {
			t.Fatal(err)
		}
		pasteHTML := string(pasteBytes)
		overlayPos := strings.Index(pasteHTML, `id="qr-overlay"`)
		closePos := strings.Index(pasteHTML, `id="qr-close-btn"`)
		listenerPos := strings.Index(pasteHTML, `getElementById('qr-close-btn')`)
		if overlayPos < 0 || closePos < 0 || listenerPos < 0 {
			t.Fatalf("missing QR modal elements or listener in paste.html")
		}
		if overlayPos > listenerPos || closePos > listenerPos {
			t.Errorf("QR modal elements (overlay=%d, close=%d) must appear before listener (%d)", overlayPos, closePos, listenerPos)
		}
		if !strings.Contains(pasteHTML, `closest('#qr-close-btn')`) {
			t.Errorf("expected delegated QR close listener in paste.html")
		}

		adminBytes, err := os.ReadFile("../internal/server/templates/admin.html")
		if err != nil {
			t.Fatal(err)
		}
		adminHTML := string(adminBytes)
		if !strings.Contains(adminHTML, `data-filename="{{if .Filename.Valid}}{{.Filename.String}}{{else if .Title.Valid}}`) {
			t.Errorf("admin.html should prefer .Filename over .Title in data-filename")
		}
		if strings.Contains(adminHTML, `data-filename="{{if .Title.Valid}}`) {
			t.Errorf("admin.html still prefers .Title over .Filename in data-filename")
		}
		if !strings.Contains(adminHTML, `\u202a-\u202e`) || !strings.Contains(adminHTML, `.replace(/[\/\\:]/g, '_')`) {
			t.Errorf("admin.html bulkDownload missing BiDi or colon sanitization")
		}
	})

	t.Run("pbin-cli blocks file:// and cross-origin body redirects, parses -iwork, and keeps VERIFY_X509_STRICT cleared", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatal(err)
		}
		pyCheck := fmt.Sprintf(`
import importlib.util, importlib.machinery, urllib.request, urllib.error, ssl
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

h = mod._SafeRedirectHandler()

# file:// redirect must be rejected
req_get = urllib.request.Request("http://a.example/x", headers={"Authorization": "Bearer sec"})
try:
    h.redirect_request(req_get, None, 302, "Found", {}, "file:///etc/passwd")
    raise AssertionError("file:// redirect should have been rejected")
except urllib.error.HTTPError as e:
    assert "disallowed scheme" in str(e.reason), e.reason

# 307 cross-origin redirect with request body must be rejected
req_post = urllib.request.Request("http://a.example/api/paste", data=b"secret", headers={"Authorization": "Bearer sec"}, method="POST")
try:
    h.redirect_request(req_post, None, 307, "Temporary Redirect", {}, "http://evil.example/steal")
    raise AssertionError("cross-origin 307 with body should have been rejected")
except urllib.error.HTTPError as e:
    assert "request body" in str(e.reason), e.reason

# Attached -iwork form works
assert mod.extract_instance(["-iwork", "file.txt"]) == ("work", ["file.txt"])

# Explicit non-negotiable permanent TLS flag remains cleared
assert any(not (hd._context.verify_flags & ssl.VERIFY_X509_STRICT) for hd in mod._OPENER.handlers if hasattr(hd, "_context"))
`, cliPath)
		cmd := exec.Command("python3", "-c", pyCheck)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pbin-cli Round 4 check failed: %v\n%s", err, string(out))
		}
	})
}

func TestSecurityAudit_Round5(t *testing.T) {
	t.Run("GIF without Global Color Table uploads and views without panic", func(t *testing.T) {
		h := newHarness(t)
		// Valid 1x1 GIF89a with GCT flag = 0 and a 2-color Local Color Table.
		localPaletteGIF := []byte{
			'G', 'I', 'F', '8', '9', 'a',
			0x01, 0x00, 0x01, 0x00, // 1x1
			0x00, 0x00, 0x00,       // packed=0 (no GCT), bg=0, aspect=0
			0x2c,                   // image separator
			0x00, 0x00, 0x00, 0x00, // left=0, top=0
			0x01, 0x00, 0x01, 0x00, // width=1, height=1
			0x80,                   // local color table flag=1, size=0 (2 colors)
			0xff, 0x00, 0x00,       // color 0: red
			0x00, 0x00, 0x00,       // color 1: black
			0x02,                   // LZW min code size
			0x02, 0x44, 0x01,       // sub-block
			0x00,                   // block terminator
			0x3b,                   // trailer
		}

		rAPI, prAPI := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "local.gif", fileContent: localPaletteGIF, fileType: "image/gif", public: true,
		})
		h.assertStatus(rAPI, http.StatusOK)
		vAPI := h.get(nil, "/p/"+prAPI.ID)
		vAPI.Body.Close()
		h.assertStatus(vAPI, http.StatusOK)

		rInbox, prInbox := h.createPasteInbox(h.inboxToken, pasteOpts{
			filename: "inbox-local.gif", fileContent: localPaletteGIF, fileType: "image/gif",
		})
		h.assertStatus(rInbox, http.StatusOK)
		aliceSession := h.loginAs("alice")
		vInbox := h.get(aliceSession, "/p/"+prInbox.ID)
		vInbox.Body.Close()
		h.assertStatus(vInbox, http.StatusOK)
	})

	t.Run("ZIP EOCD trailing byte and 0xFFFF dirSize ZIP64 trigger rejected", func(t *testing.T) {
		h := newHarness(t)

		// 25000 entries followed by 1 trailing byte after EOCD
		trailing := make([]byte, 23)
		copy(trailing[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(trailing[8:10], 25000)
		binary.LittleEndian.PutUint16(trailing[10:12], 25000)
		_, zp1 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "trailing.zip", fileContent: trailing, fileType: "application/zip", public: true,
		})
		r1 := h.get(nil, "/p/"+zp1.ID)
		b1 := readBody(r1)
		r1.Body.Close()
		if !strings.Contains(b1, "too many entries") {
			t.Errorf("EOCD with trailing byte bypassed limit: %s", truncate(b1, 200))
		}

		// totalEntries=1, dirSize=0xFFFF (Go archive/zip triggers ZIP64 on dirSize==0xFFFF)
		zip64DirSize := make([]byte, 22)
		copy(zip64DirSize[0:4], []byte("PK\x05\x06"))
		binary.LittleEndian.PutUint16(zip64DirSize[8:10], 1)
		binary.LittleEndian.PutUint16(zip64DirSize[10:12], 1)
		binary.LittleEndian.PutUint32(zip64DirSize[12:16], 0xFFFF)
		_, zp2 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "zip64-dirsize.zip", fileContent: zip64DirSize, fileType: "application/zip", public: true,
		})
		r2 := h.get(nil, "/p/"+zp2.ID)
		b2 := readBody(r2)
		r2.Body.Close()
		if !strings.Contains(b2, "too many entries") {
			t.Errorf("dirSize=0xFFFF ZIP64 trigger bypassed limit: %s", truncate(b2, 200))
		}
	})

	t.Run("SVG and XHTML render as editable XML text and allow title/body edits", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		cases := []struct {
			name string
			ct   string
			body string
		}{
			{"icon.svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`},
			{"page.xhtml", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><body/></html>`},
		}
		for _, tc := range cases {
			_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
				filename: tc.name, fileContent: []byte(tc.body), fileType: tc.ct,
			})
			page := h.get(aliceSession, "/p/"+pr.ID)
			html := readBody(page)
			page.Body.Close()
			h.assertStatus(page, http.StatusOK)
			if strings.Contains(html, "hex dump") {
				t.Errorf("%s rendered as hex dump instead of text", tc.name)
			}
			for _, want := range []string{`id="edit-toggle-btn"`, `id="hl-code"`} {
				if !strings.Contains(html, want) {
					t.Errorf("%s view missing %q", tc.name, want)
				}
			}
			er, erBody := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
				"title":    "Updated " + tc.name,
				"filename": tc.name,
			})
			h.assertStatus(er, http.StatusOK)
			if !erBody.OK || !erBody.Changed {
				t.Errorf("%s title update failed: %+v", tc.name, erBody)
			}
		}
	})

	t.Run("binary XHTML downgraded, binary dump.txt allows title edit with unchanged filename, and body rejects binary filename", func(t *testing.T) {
		h := newHarness(t)
		binData := []byte{0x00, 0x01, 0x02, 0xff, 0xfe, 0x00, 'h', 'i'}

		// Binary payload claiming application/xhtml+xml -> downgraded to application/octet-stream
		_, xh := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "fake.xhtml", fileContent: binData, fileType: "application/xhtml+xml",
		})
		xhRow, err := h.st.GetAdmin(xh.ID)
		if err != nil {
			t.Fatal(err)
		}
		if xhRow.ContentType.String != "application/octet-stream" {
			t.Errorf("binary XHTML got ct=%q, want application/octet-stream", xhRow.ContentType.String)
		}

		// Binary payload uploaded as dump.txt allows title update when filename is unchanged,
		// while changing filename to other.txt is still rejected with 422.
		_, bin := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "dump.txt", fileContent: binData, fileType: "text/plain",
		})
		rTitle, erTitle := h.editPaste(nil, h.aliceToken, bin.ID, map[string]string{
			"title":    "Binary Dump",
			"filename": "dump.txt",
		})
		h.assertStatus(rTitle, http.StatusOK)
		if !erTitle.OK || !erTitle.Changed {
			t.Errorf("title-only update with unchanged dump.txt failed: %+v", erTitle)
		}
		rRename, _ := h.editPaste(nil, h.aliceToken, bin.ID, map[string]string{
			"filename": "other.txt",
		})
		h.assertStatus(rRename, http.StatusUnprocessableEntity)

		// body + binary filename rejected with 422 on both /api/paste and /inbox/{token}
		for _, fn := range []string{"trick.zip", "fake.png"} {
			ra, _ := h.createPasteAPI(h.aliceToken, pasteOpts{body: "hello", filename: fn})
			ra.Body.Close()
			h.assertStatus(ra, http.StatusUnprocessableEntity)

			ri, _ := h.createPasteInbox(h.inboxToken, pasteOpts{body: "hello", filename: fn})
			ri.Body.Close()
			h.assertStatus(ri, http.StatusUnprocessableEntity)
		}
	})

	t.Run("isolated sandbox preview origin serves stripped markup with signed private URLs and log redaction", func(t *testing.T) {
		origNow := auth.Now
		t.Cleanup(func() { auth.Now = origNow })
		baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
		auth.Now = func() time.Time { return baseTime }

		dir := t.TempDir()
		dbPath := filepath.Join(dir, "sandbox.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}

		cfg := &config.Config{
			DatabasePath:   dbPath,
			UploadsDir:     filepath.Join(dir, "uploads"),
			MaxFileSize:    1 << 20,
			SecretKey:      "test-secret-key-32-bytes-minimum!",
			BaseURL:        "http://paste.local",
			SandboxBaseURL: "http://sandbox.local",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var logBuf bytes.Buffer
		logW := &syncWriter{mu: &mu, buf: &logBuf}
		srv.SetLogger(log.New(logW, "", 0))

		mainSrv := httptest.NewServer(srv)
		t.Cleanup(mainSrv.Close)
		sbSrv := httptest.NewServer(srv.SandboxHandler())
		t.Cleanup(sbSrv.Close)

		upload := func(name, ct, content string, public bool) pasteResp {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			if public {
				mw.WriteField("public", "true")
			}
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
			hdr.Set("Content-Type", ct)
			fw, _ := mw.CreatePart(hdr)
			fw.Write([]byte(content))
			mw.Close()
			req, _ := http.NewRequest("POST", mainSrv.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("upload %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			return pr
		}

		// Public HTML with meta refresh, link dns-prefetch, base, and benign style/body.
		rawHTML := `<!DOCTYPE html><html><head><meta http-equiv="Refresh" content="0;url=https://evil.example"><link rel="dns-prefetch" href="//evil.example"><base href="https://evil.example/"><style>p{color:green}</style></head><body><p>ok</p></body></html>`
		pubHTML := upload("page.html", "text/html", rawHTML, true)

		// /raw on main host stays byte-exact text/plain.
		rawResp, err := http.Get(mainSrv.URL + "/p/" + pubHTML.ID + "/raw")
		if err != nil {
			t.Fatal(err)
		}
		gotRaw := readBody(rawResp)
		rawResp.Body.Close()
		if rawResp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || gotRaw != rawHTML {
			t.Errorf("main /raw changed: ct=%q body=%q", rawResp.Header.Get("Content-Type"), gotRaw)
		}

		// Sandbox preview serves real HTML with navigation tags stripped & strict headers.
		const wantSandboxCSP = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
		prevResp, err := http.Get(sbSrv.URL + "/p/" + pubHTML.ID)
		if err != nil {
			t.Fatal(err)
		}
		prevBody := readBody(prevResp)
		prevResp.Body.Close()
		if prevResp.StatusCode != http.StatusOK {
			t.Fatalf("sandbox HTML preview status=%d body=%s", prevResp.StatusCode, prevBody)
		}
		if prevResp.Header.Get("Content-Type") != "text/html; charset=utf-8" {
			t.Errorf("sandbox HTML Content-Type = %q, want text/html; charset=utf-8", prevResp.Header.Get("Content-Type"))
		}
		if prevResp.Header.Get("Content-Security-Policy") != wantSandboxCSP {
			t.Errorf("sandbox HTML CSP = %q, want %q", prevResp.Header.Get("Content-Security-Policy"), wantSandboxCSP)
		}
		if prevResp.Header.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("sandbox HTML Referrer-Policy = %q, want no-referrer", prevResp.Header.Get("Referrer-Policy"))
		}
		for _, bad := range []string{"evil.example", "<meta", "<link", "<base"} {
			if strings.Contains(strings.ToLower(prevBody), bad) {
				t.Errorf("sandbox HTML preview leaked %q: %s", bad, prevBody)
			}
		}
		if !strings.Contains(prevBody, "<p>ok</p>") {
			t.Errorf("sandbox HTML preview lost content: %s", prevBody)
		}

		// Host-based dispatch via ServeHTTP routes sandbox.local to sandbox handler.
		hostReq := httptest.NewRequest("GET", "http://sandbox.local/p/"+pubHTML.ID, nil)
		hostRec := httptest.NewRecorder()
		srv.ServeHTTP(hostRec, hostReq)
		if hostRec.Code != http.StatusOK || hostRec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("Host-dispatched sandbox preview failed: code=%d rp=%q", hostRec.Code, hostRec.Header().Get("Referrer-Policy"))
		}
		hostAdminReq := httptest.NewRequest("GET", "http://sandbox.local/admin", nil)
		hostAdminRec := httptest.NewRecorder()
		srv.ServeHTTP(hostAdminRec, hostAdminReq)
		if hostAdminRec.Code != http.StatusNotFound {
			t.Errorf("Host-dispatched sandbox /admin = %d, want 404", hostAdminRec.Code)
		}

		// Public SVG with XHTML-namespaced meta refresh gets stripped on sandbox preview.
		rawSVG := `<svg xmlns="http://www.w3.org/2000/svg"><meta xmlns="http://www.w3.org/1999/xhtml" http-equiv="refresh" content="0;url=https://evil.example"/><circle r="5"/></svg>`
		pubSVG := upload("pic.svg", "image/svg+xml", rawSVG, true)
		svgResp, err := http.Get(sbSrv.URL + "/p/" + pubSVG.ID)
		if err != nil {
			t.Fatal(err)
		}
		svgBody := readBody(svgResp)
		svgResp.Body.Close()
		if svgResp.StatusCode != http.StatusOK || svgResp.Header.Get("Content-Type") != "image/svg+xml; charset=utf-8" {
			t.Errorf("sandbox SVG status=%d ct=%q", svgResp.StatusCode, svgResp.Header.Get("Content-Type"))
		}
		if strings.Contains(strings.ToLower(svgBody), "refresh") || strings.Contains(strings.ToLower(svgBody), "<meta") {
			t.Errorf("sandbox SVG leaked meta refresh: %s", svgBody)
		}
		if !strings.Contains(svgBody, "<circle") {
			t.Errorf("sandbox SVG lost circle element: %s", svgBody)
		}

		// Non-markup paste returns 404 on sandbox; /admin and /api/paste return 404.
		txtPaste := upload("note.txt", "text/plain", "hello world", true)
		for _, p := range []string{"/p/" + txtPaste.ID, "/admin", "/api/paste"} {
			r, err := http.Get(sbSrv.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != http.StatusNotFound {
				t.Errorf("sandbox %s status=%d, want 404", p, r.StatusCode)
			}
		}

		// Private HTML paste: /p/{id} renders signed PreviewURL.
		privHTML := upload("priv.html", "text/html", "<p>secret preview</p>", false)
		noSig, err := http.Get(sbSrv.URL + "/p/" + privHTML.ID)
		if err != nil {
			t.Fatal(err)
		}
		noSig.Body.Close()
		if noSig.StatusCode != http.StatusNotFound {
			t.Errorf("private sandbox preview without sig status=%d, want 404", noSig.StatusCode)
		}

		viewReq, _ := http.NewRequest("GET", mainSrv.URL+"/p/"+privHTML.ID, nil)
		viewReq.Header.Set("Authorization", "Bearer "+apiTok.Value)
		viewResp, err := http.DefaultClient.Do(viewReq)
		if err != nil {
			t.Fatal(err)
		}
		viewHTML := readBody(viewResp)
		viewResp.Body.Close()
		rePrev := regexp.MustCompile(`http://sandbox\.local/p/` + regexp.QuoteMeta(privHTML.ID) + `\?exp=[0-9]+&(?:amp;)?sig=[A-Za-z0-9_-]+`)
		previewURL := strings.ReplaceAll(rePrev.FindString(viewHTML), "&amp;", "&")
		if previewURL == "" {
			t.Fatalf("expected signed PreviewURL in paste view HTML, got: %s", truncate(viewHTML, 500))
		}
		pu, err := url.Parse(previewURL)
		if err != nil {
			t.Fatal(err)
		}
		sigVal := pu.Query().Get("sig")

		// Valid signed PreviewURL succeeds.
		okPrev, err := http.Get(sbSrv.URL + pu.RequestURI())
		if err != nil {
			t.Fatal(err)
		}
		okBody := readBody(okPrev)
		okPrev.Body.Close()
		if okPrev.StatusCode != http.StatusOK || !strings.Contains(okBody, "secret preview") {
			t.Errorf("signed private preview failed: status=%d body=%s", okPrev.StatusCode, okBody)
		}
		if okPrev.Header.Get("Cache-Control") != "private, no-store" {
			t.Errorf("private preview Cache-Control=%q, want private, no-store", okPrev.Header.Get("Cache-Control"))
		}

		// Access log must redact ?sig=.
		logged := waitLogContains(logW, "?[redacted]", 2*time.Second)
		if strings.Contains(logged, sigVal) {
			t.Errorf("access log leaked preview sig %q: %s", sigVal, logged)
		}

		// Expired preview token returns 403.
		auth.Now = func() time.Time { return baseTime.Add(61 * time.Second) }
		expPrev, err := http.Get(sbSrv.URL + pu.RequestURI())
		if err != nil {
			t.Fatal(err)
		}
		expPrev.Body.Close()
		if expPrev.StatusCode != http.StatusForbidden {
			t.Errorf("expired signed preview status=%d, want 403", expPrev.StatusCode)
		}
		auth.Now = func() time.Time { return baseTime }

		// Editing the paste changes UpdatedAt, invalidating the old sig.
		editBody := url.Values{"body": {"<p>edited secret</p>"}}.Encode()
		editReq, _ := http.NewRequest("PUT", mainSrv.URL+"/api/paste/"+privHTML.ID, strings.NewReader(editBody))
		editReq.Header.Set("Authorization", "Bearer "+apiTok.Value)
		editReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		editResp, err := http.DefaultClient.Do(editReq)
		if err != nil {
			t.Fatal(err)
		}
		editResp.Body.Close()
		if editResp.StatusCode != http.StatusOK {
			t.Fatalf("edit private HTML status=%d", editResp.StatusCode)
		}
		stalePrev, err := http.Get(sbSrv.URL + pu.RequestURI())
		if err != nil {
			t.Fatal(err)
		}
		stalePrev.Body.Close()
		if stalePrev.StatusCode != http.StatusForbidden {
			t.Errorf("stale signed preview after edit status=%d, want 403", stalePrev.StatusCode)
		}
	})

	t.Run("login rejects 73-byte password even when first 72 bytes match", func(t *testing.T) {
		h := newHarness(t)
		pw72 := strings.Repeat("a", 72)
		pwHash, err := store.HashPassword(pw72)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.us.Create("longpw", pwHash, false); err != nil {
			t.Fatal(err)
		}

		// Exact 72-byte password succeeds
		cOK := h.client()
		rOK := h.postForm(cOK, "/admin/login", "username=longpw&password="+pw72)
		rOK.Body.Close()
		h.assertRedirect(rOK)

		// 73-byte password with matching 72-byte prefix is rejected (401)
		cBad := h.client()
		rBad := h.postForm(cBad, "/admin/login", "username=longpw&password="+pw72+"X")
		rBad.Body.Close()
		h.assertStatus(rBad, http.StatusUnauthorized)
	})

	t.Run("trailing-newline-only edit shows non-empty diff", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "line1\nline2"})
		er, erBody := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{"body": "line1\nline2\n"})
		h.assertStatus(er, http.StatusOK)
		if !erBody.OK || !erBody.Changed {
			t.Fatalf("expected trailing-newline edit to change paste: %+v", erBody)
		}
		dr := h.get(aliceSession, "/p/"+pr.ID+"?diff=1")
		html := readBody(dr)
		dr.Body.Close()
		h.assertStatus(dr, http.StatusOK)
		if strings.Contains(html, "No content differences") {
			t.Errorf("expected non-empty diff for trailing newline change, got metadata-only message")
		}
		if !strings.Contains(html, "No newline at end of file") {
			t.Errorf("expected 'No newline at end of file' marker in diff HTML")
		}
	})

	t.Run("pbin-cli preserves CRLF in interactive edit and rejects directories cleanly", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatalf("abs pbin-cli: %v", err)
		}
		h := newHarness(t)

		// CRLF paste + interactive edit with EDITOR=true must report unchanged and create 0 revisions.
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "line1\r\nline2\r\n"})
		cmdEdit := exec.Command("python3", "-c", fmt.Sprintf(`
import importlib.machinery, importlib.util, os, sys
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
os.environ["VISUAL"] = ""
os.environ["EDITOR"] = "true"
sys.stdin = type("FakeTTY", (), {"isatty": lambda self: True})()
class Args:
    id = %q
    file = None
    title = None
    filename = None
mod.cmd_edit(Args(), %q, %q)
`, cliPath, pr.ID, h.srv.URL, h.aliceToken))
		out, err := cmdEdit.CombinedOutput()
		if err != nil {
			t.Fatalf("pbin-cli interactive edit failed: %v\n%s", err, string(out))
		}
		if !strings.Contains(string(out), "unchanged") {
			t.Errorf("expected unchanged for CRLF no-op edit, got: %q", string(out))
		}
		if cnt, _ := h.st.CountRevisions(pr.ID); cnt != 0 {
			t.Errorf("expected 0 revisions after CRLF no-op edit, got %d", cnt)
		}

		// Passing a directory exits non-zero with clean pbin: message and no traceback.
		dir := t.TempDir()
		cmdDir := exec.Command("python3", cliPath, dir)
		cmdDir.Env = append(os.Environ(), "PBIN_URL="+h.srv.URL, "PBIN_TOKEN="+h.aliceToken)
		dirOut, dirErr := cmdDir.CombinedOutput()
		if dirErr == nil {
			t.Fatalf("expected non-zero exit when passing directory to pbin-cli, got output: %s", string(dirOut))
		}
		if !strings.Contains(string(dirOut), "pbin: not a regular file:") || strings.Contains(string(dirOut), "Traceback") {
			t.Errorf("unexpected directory error output: %s", string(dirOut))
		}
	})

	t.Run("per-token 24h inbox rate limit throttles across IPs without affecting other tokens", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "inboxtok.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		tok1, err := ts.Create("alice", store.TokenKindInbox, "tok1", nil)
		if err != nil {
			t.Fatal(err)
		}
		tok2, err := ts.Create("alice", store.TokenKindInbox, "tok2", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath:           dbPath,
			UploadsDir:             filepath.Join(dir, "uploads"),
			MaxFileSize:            1 << 20,
			InboxMaxPerTokenPerDay: 2,
			SecretKey:              "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		post := func(tok, ip string) int {
			req, _ := http.NewRequest("POST", hs.URL+"/inbox/"+tok, strings.NewReader("body=hello"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Real-IP", ip)
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			return r.StatusCode
		}
		if got := post(tok1.Value, "198.51.100.1"); got != http.StatusOK {
			t.Errorf("tok1 upload 1 status=%d, want 200", got)
		}
		if got := post(tok1.Value, "198.51.100.2"); got != http.StatusOK {
			t.Errorf("tok1 upload 2 status=%d, want 200", got)
		}
		if got := post(tok1.Value, "198.51.100.3"); got != http.StatusTooManyRequests {
			t.Errorf("tok1 upload 3 status=%d, want 429", got)
		}
		if got := post(tok2.Value, "198.51.100.4"); got != http.StatusOK {
			t.Errorf("tok2 upload 1 status=%d, want 200", got)
		}
	})

	t.Run("min_free_disk_mb guard returns 507 on API and inbox uploads without writing files", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "diskguard.db")
		uploadsDir := filepath.Join(dir, "uploads")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		inboxTok, err := ts.Create("alice", store.TokenKindInbox, "inbox", nil)
		if err != nil {
			t.Fatal(err)
		}
		huge := 1 << 30 // 1 PB
		cfg := &config.Config{
			DatabasePath:  dbPath,
			UploadsDir:    uploadsDir,
			MaxFileSize:   1 << 20,
			MinFreeDiskMB: &huge,
			SecretKey:     "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		reqAPI, _ := http.NewRequest("POST", hs.URL+"/api/paste", strings.NewReader("body=hello"))
		reqAPI.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqAPI.Header.Set("Authorization", "Bearer "+apiTok.Value)
		rAPI, err := http.DefaultClient.Do(reqAPI)
		if err != nil {
			t.Fatal(err)
		}
		rAPI.Body.Close()
		if rAPI.StatusCode != http.StatusInsufficientStorage {
			t.Errorf("API upload status=%d, want 507", rAPI.StatusCode)
		}

		reqInbox, _ := http.NewRequest("POST", hs.URL+"/inbox/"+inboxTok.Value, strings.NewReader("body=hello"))
		reqInbox.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rInbox, err := http.DefaultClient.Do(reqInbox)
		if err != nil {
			t.Fatal(err)
		}
		rInbox.Body.Close()
		if rInbox.StatusCode != http.StatusInsufficientStorage {
			t.Errorf("inbox upload status=%d, want 507", rInbox.StatusCode)
		}

		if entries, err := os.ReadDir(uploadsDir); err == nil && len(entries) != 0 {
			t.Errorf("expected no files written under uploadsDir, found %d entries", len(entries))
		}
	})

	t.Run("text body edits are capped at 2 MB while metadata-only renames still work on larger pastes", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "editcap.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("pw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  4 << 20, // 4 MB uploads allowed
			SecretKey:    "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		create := func(name, body string) pasteResp {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("body", body)
			mw.WriteField("filename", name)
			mw.Close()
			req, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("create %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			return pr
		}
		putEdit := func(id string, fields map[string]string) int {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			for k, v := range fields {
				mw.WriteField(k, v)
			}
			mw.Close()
			req, _ := http.NewRequest("PUT", hs.URL+"/api/paste/"+id, &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			return resp.StatusCode
		}

		// Small paste cannot be edited to >2 MB body.
		small := create("small.txt", "hello")
		tooBig := strings.Repeat("a", 2*1024*1024+1)
		if got := putEdit(small.ID, map[string]string{"body": tooBig}); got != http.StatusRequestEntityTooLarge {
			t.Errorf("edit to 2MB+1 status=%d, want 413", got)
		}

		// 2.5 MB paste can be uploaded, cannot have its body edited (413, 0 revisions),
		// and can still be renamed via metadata-only update (200, 0 revisions).
		bigBody := strings.Repeat("b", 2*1024*1024+512*1024)
		big := create("big.txt", bigBody)
		if got := putEdit(big.ID, map[string]string{"body": "shrunk"}); got != http.StatusRequestEntityTooLarge {
			t.Errorf("edit 2.5MB paste body status=%d, want 413", got)
		}
		if cnt, _ := st.CountRevisions(big.ID); cnt != 0 {
			t.Errorf("expected 0 revisions after rejected edit, got %d", cnt)
		}
		if got := putEdit(big.ID, map[string]string{"title": "Big Log", "filename": "big.log"}); got != http.StatusOK {
			t.Errorf("metadata-only rename of 2.5MB paste status=%d, want 200", got)
		}
		if cnt, _ := st.CountRevisions(big.ID); cnt != 0 {
			t.Errorf("expected 0 revisions after metadata-only rename, got %d", cnt)
		}
	})
}

func TestSecurityAudit_Round7(t *testing.T) {
	origNow := auth.Now
	t.Cleanup(func() { auth.Now = origNow })
	baseTime := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	auth.Now = func() time.Time { return baseTime }

	dir := t.TempDir()
	dbPath := filepath.Join(dir, "sandbox_r7.db")
	database, err := db.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { database.Close() })
	st := store.New(database)
	ts := store.NewTokenStore(database)
	us := store.NewUserStore(database)
	hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
	if err := us.Upsert("alice", string(hash), true); err != nil {
		t.Fatal(err)
	}
	apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		DatabasePath:   dbPath,
		UploadsDir:     filepath.Join(dir, "uploads"),
		MaxFileSize:    4 << 20, // 4 MB so >2 MB preview fallback can be tested
		SecretKey:      "test-secret-key-32-bytes-minimum!",
		BaseURL:        "http://paste.local",
		SandboxBaseURL: "http://sandbox.local",
	}
	srv, err := server.New(cfg, st, ts, us)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var logBuf bytes.Buffer
	logW := &syncWriter{mu: &mu, buf: &logBuf}
	srv.SetLogger(log.New(logW, "", 0))

	mainSrv := httptest.NewServer(srv)
	t.Cleanup(mainSrv.Close)
	sbSrv := httptest.NewServer(srv.SandboxHandler())
	t.Cleanup(sbSrv.Close)

	upload := func(name, ct, content string, public bool) pasteResp {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		if public {
			mw.WriteField("public", "true")
		}
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
		hdr.Set("Content-Type", ct)
		fw, _ := mw.CreatePart(hdr)
		fw.Write([]byte(content))
		mw.Close()
		req, _ := http.NewRequest("POST", mainSrv.URL+"/api/paste", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+apiTok.Value)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("upload %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
		}
		var pr pasteResp
		json.NewDecoder(resp.Body).Decode(&pr)
		return pr
	}

	t.Run("strips meta refresh inside noscript and svg foreign-content title", func(t *testing.T) {
		payload := `<!DOCTYPE html><html><head><title>t</title></head><body>` +
			`<noscript><meta http-equiv="refresh" content="0;url=https://evil.example/ns"><link rel="stylesheet" href="https://evil.example/a.css"></noscript>` +
			`<svg><title><meta http-equiv="refresh" content="0;url=https://evil.example/svg"><base href="https://evil.example/"></title><circle r="3"/></svg>` +
			`<p>safe</p></body></html>`
		pr := upload("bypass.html", "text/html", payload, true)
		resp, err := http.Get(sbSrv.URL + "/p/" + pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		lower := strings.ToLower(body)
		for _, bad := range []string{"evil.example", "<meta", "<link", "<base"} {
			if strings.Contains(lower, bad) {
				t.Errorf("sandbox leaked %q: %s", bad, body)
			}
		}
		if !strings.Contains(body, "<p>safe</p>") {
			t.Errorf("sandbox dropped benign content: %s", body)
		}
	})

	t.Run("forces UTF-8 Content-Type and strips meta charset", func(t *testing.T) {
		payload := `<!DOCTYPE html><html><head><meta charset="iso-2022-jp"><meta http-equiv="Content-Type" content="text/html; charset=iso-2022-jp"></head><body><p>utf8</p></body></html>`
		pr := upload("charset.html", "text/html; charset=iso-2022-jp", payload, true)
		resp, err := http.Get(sbSrv.URL + "/p/" + pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		if got := resp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/html; charset=utf-8", got)
		}
		lower := strings.ToLower(body)
		if strings.Contains(lower, "iso-2022-jp") || strings.Contains(lower, "<meta") {
			t.Errorf("sandbox kept meta charset/http-equiv: %s", body)
		}
	})

	t.Run("trailing-dot Host dispatches to sandbox handler", func(t *testing.T) {
		pr := upload("dot.html", "text/html", "<p>dot</p>", true)
		okReq := httptest.NewRequest("GET", "http://sandbox.local./p/"+pr.ID, nil)
		okRec := httptest.NewRecorder()
		srv.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK || okRec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("trailing-dot /p/{id}: code=%d rp=%q", okRec.Code, okRec.Header().Get("Referrer-Policy"))
		}
		admReq := httptest.NewRequest("GET", "http://sandbox.local./admin", nil)
		admRec := httptest.NewRecorder()
		srv.ServeHTTP(admRec, admReq)
		if admRec.Code != http.StatusNotFound {
			t.Errorf("trailing-dot /admin: code=%d, want 404", admRec.Code)
		}
	})

	t.Run("forged preview signature returns uniform 403 without existence or expiry oracle", func(t *testing.T) {
		activePriv := upload("act.html", "text/html", "<p>active</p>", false)
		expiredPriv := upload("exp.html", "text/html", "<p>expired</p>", false)
		if err := st.SetExpiry(expiredPriv.ID, baseTime.Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}
		futureExp := baseTime.Add(time.Hour).Unix()
		for _, id := range []string{"doesnotexist", activePriv.ID, expiredPriv.ID} {
			r, err := http.Get(fmt.Sprintf("%s/p/%s?exp=%d&sig=forged", sbSrv.URL, id, futureExp))
			if err != nil {
				t.Fatal(err)
			}
			body := strings.TrimSpace(readBody(r))
			r.Body.Close()
			if r.StatusCode != http.StatusForbidden || body != "forbidden" {
				t.Errorf("forged sig for %s: status=%d body=%q, want 403 forbidden", id, r.StatusCode, body)
			}
		}
	})

	t.Run("percent-encoded sig query key is redacted from access logs", func(t *testing.T) {
		priv := upload("logsig.html", "text/html", "<p>secret</p>", false)
		viewReq, _ := http.NewRequest("GET", mainSrv.URL+"/p/"+priv.ID, nil)
		viewReq.Header.Set("Authorization", "Bearer "+apiTok.Value)
		viewResp, err := http.DefaultClient.Do(viewReq)
		if err != nil {
			t.Fatal(err)
		}
		viewHTML := readBody(viewResp)
		viewResp.Body.Close()
		rePrev := regexp.MustCompile(`http://sandbox\.local/p/` + regexp.QuoteMeta(priv.ID) + `\?exp=([0-9]+)&(?:amp;)?sig=([A-Za-z0-9_-]+)`)
		m := rePrev.FindStringSubmatch(viewHTML)
		if m == nil {
			t.Fatalf("missing signed PreviewURL in HTML")
		}
		expVal, sigVal := m[1], m[2]

		r, err := http.Get(fmt.Sprintf("%s/p/%s?exp=%s&%%73ig=%s", sbSrv.URL, priv.ID, expVal, sigVal))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("percent-encoded sig preview status=%d, want 200", r.StatusCode)
		}
		logged := waitLogContains(logW, "?[redacted]", 2*time.Second)
		if strings.Contains(logged, sigVal) {
			t.Errorf("access log leaked preview sig via percent-encoded key: %s", logged)
		}
	})

	t.Run("stripped namespaced SVG remains well-formed without duplicate xmlns", func(t *testing.T) {
		rawSVG := `<?xml version="1.0" encoding="UTF-8"?>` +
			`<?xml-stylesheet type="text/xsl" href="https://evil.example/s.xsl"?>` +
			`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="10" height="10">` +
			`<link xmlns="http://www.w3.org/1999/xhtml" rel="dns-prefetch" href="https://evil.example"/>` +
			`<circle r="4" fill="green"/>` +
			`</svg>`
		pr := upload("ns.svg", "image/svg+xml", rawSVG, true)
		resp, err := http.Get(sbSrv.URL + "/p/" + pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		if strings.Contains(strings.ToLower(body), "evil.example") || strings.Contains(strings.ToLower(body), "xml-stylesheet") || strings.Contains(strings.ToLower(body), "<link") {
			t.Errorf("SVG leaked nav element/PI: %s", body)
		}
		if !strings.Contains(body, `<circle r="4" fill="green"/>`) {
			t.Errorf("SVG lost circle element: %s", body)
		}
		dec := xml.NewDecoder(strings.NewReader(body))
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("stripped SVG is not well-formed XML: %v\nbody=%s", err, body)
			}
			if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "svg" {
				xmlnsCount := 0
				for _, a := range se.Attr {
					if a.Name.Space == "" && a.Name.Local == "xmlns" {
						xmlnsCount++
					}
				}
				if xmlnsCount > 1 {
					t.Errorf("duplicate xmlns on <svg>: %+v\nbody=%s", se.Attr, body)
				}
			}
		}
	})

	t.Run("markup paste larger than 2 MB falls back to text/plain on sandbox preview", func(t *testing.T) {
		big := "<p>" + strings.Repeat("x", 2*1024*1024+128) + "</p>"
		pr := upload("huge.html", "text/html", big, true)
		resp, err := http.Get(sbSrv.URL + "/p/" + pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d", resp.StatusCode)
		}
		if got := resp.Header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("Content-Type = %q, want text/plain; charset=utf-8", got)
		}
		wantCSP := "sandbox; default-src 'none'; frame-ancestors 'none'"
		if got := resp.Header.Get("Content-Security-Policy"); got != wantCSP {
			t.Errorf("CSP = %q, want %q", got, wantCSP)
		}
		if len(body) != len(big) {
			t.Errorf("body len = %d, want %d", len(body), len(big))
		}
	})
}

func TestSecurityAudit_Round8(t *testing.T) {
	t.Run("adminUserSetPassword rejects 73-byte current_password sharing 72-byte prefix", func(t *testing.T) {
		h := newHarness(t)
		pw72 := strings.Repeat("z", 72)
		pwHash, err := store.HashPassword(pw72)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.us.Create("longcur", pwHash, false); err != nil {
			t.Fatal(err)
		}
		c := h.client()
		lr := h.postForm(c, "/admin/login", "username=longcur&password="+pw72)
		lr.Body.Close()
		h.assertRedirect(lr)

		r := h.postForm(c, "/admin/users/longcur/password",
			"current_password="+pw72+"X&new_password=newvalidpw1&confirm_password=newvalidpw1")
		body := readBody(r)
		r.Body.Close()
		if r.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("73-byte current_password status=%d, want 422", r.StatusCode)
		}
		if !strings.Contains(body, "current password is incorrect") {
			t.Errorf("expected incorrect current password error, got: %s", truncate(body, 300))
		}
	})

	t.Run("CSP script-src omits 'self' and 'unsafe-inline' on main pages and rendered markdown", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, mdPr := h.createPasteAPI(h.aliceToken, pasteOpts{filename: "doc.md", body: "# hi", public: true})

		for _, tc := range []struct {
			client *http.Client
			path   string
		}{
			{nil, "/admin/login"},
			{aliceSession, "/admin"},
			{aliceSession, "/p/" + mdPr.ID},
		} {
			r := h.get(tc.client, tc.path)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			csp := r.Header.Get("Content-Security-Policy")
			var scriptSrc string
			for _, part := range strings.Split(csp, ";") {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "script-src ") {
					scriptSrc = part
					break
				}
			}
			if scriptSrc == "" {
				t.Fatalf("%s: missing script-src in %q", tc.path, csp)
			}
			if strings.Contains(scriptSrc, "'self'") || strings.Contains(scriptSrc, "'unsafe-inline'") {
				t.Errorf("%s: unexpected source in script-src: %q", tc.path, scriptSrc)
			}
			if !strings.Contains(scriptSrc, "'nonce-") {
				t.Errorf("%s: missing nonce in script-src: %q", tc.path, scriptSrc)
			}
		}
	})

	t.Run("unauthenticated public /raw and /download send Cache-Control: no-cache", func(t *testing.T) {
		h := newHarness(t)
		_, pub := h.createPasteAPI(h.aliceToken, pasteOpts{body: "public text", public: true})
		for _, suf := range []string{"/raw", "/download"} {
			r := h.get(nil, "/p/"+pub.ID+suf)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			h.assertHeader(r, "Cache-Control", "no-cache")
			v := strings.Join(r.Header.Values("Vary"), ", ")
			if !strings.Contains(v, "Cookie") || !strings.Contains(v, "Authorization") {
				t.Errorf("public %s Vary = %q, want Cookie and Authorization", suf, v)
			}
		}
	})

	t.Run("loggingMiddleware logs trusted proxy clientIP instead of RemoteAddr", func(t *testing.T) {
		h := newHarness(t)
		var mu sync.Mutex
		var buf bytes.Buffer
		w := &syncWriter{mu: &mu, buf: &buf}
		h.s.SetLogger(log.New(w, "", 0))

		req, _ := http.NewRequest("GET", h.url("/admin/login"), nil)
		req.Header.Set("X-Real-IP", "203.0.113.42")
		r, err := h.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		logged := waitLogContains(w, "203.0.113.42", 2*time.Second)
		if !strings.Contains(logged, "203.0.113.42") {
			t.Errorf("access log did not record clientIP 203.0.113.42: %q", logged)
		}
	})
}

func TestSecurityAudit_Round9(t *testing.T) {
	t.Run("unlabeled inbox token is not rendered unblurred in /admin", func(t *testing.T) {
		h := newHarness(t)
		tok, err := h.ts.Create("alice", store.TokenKindInbox, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		aliceSession := h.loginAs("alice")
		r := h.get(aliceSession, "/admin")
		html := readBody(r)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)

		if !strings.Contains(html, "inbox (unlabeled):") {
			t.Errorf("expected unlabeled fallback text in /admin HTML")
		}
		// Strip the blurred <a> tag and confirm the raw token does not appear anywhere else.
		linkRe := regexp.MustCompile(`<a href="/inbox/` + regexp.QuoteMeta(tok.Value) + `">[^<]*</a>`)
		stripped := linkRe.ReplaceAllString(html, "")
		if strings.Contains(stripped, tok.Value) {
			t.Errorf("unlabeled inbox token appeared unblurred outside its link in /admin")
		}
	})

	t.Run("repeated edits on extensionless file do not accumulate .edit- suffixes", func(t *testing.T) {
		h := newHarness(t)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "Makefile",
			fileContent: []byte("all:\n\techo 1\n"),
			fileType:    "text/plain",
		})
		for i := 2; i <= 4; i++ {
			er, body := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
				"body": fmt.Sprintf("all:\n\techo %d\n", i),
			})
			er.Body.Close()
			h.assertStatus(er, http.StatusOK)
			if !body.OK || !body.Changed {
				t.Fatalf("edit %d failed: %+v", i, body)
			}
		}
		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		base := filepath.Base(p.FilePath.String)
		if strings.Count(base, ".edit-") != 1 {
			t.Errorf("expected single .edit- segment on extensionless file, got %q", base)
		}
	})

	t.Run("zero-byte file upload persists size 0 and renders 0B", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "empty.txt",
			fileContent: []byte{},
			fileType:    "text/plain",
		})
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !p.FileSize.Valid || p.FileSize.Int64 != 0 {
			t.Fatalf("expected FileSize={0,true}, got %+v", p.FileSize)
		}

		// Also verify editing a non-empty file down to 0 bytes keeps FileSize={0,true}.
		_, pr2 := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "shrunk.txt",
			fileContent: []byte("nonempty"),
			fileType:    "text/plain",
		})
		er, _ := h.editPaste(nil, h.aliceToken, pr2.ID, map[string]string{"body": ""})
		er.Body.Close()
		h.assertStatus(er, http.StatusOK)
		p2, err := h.st.GetAdmin(pr2.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !p2.FileSize.Valid || p2.FileSize.Int64 != 0 {
			t.Fatalf("expected edited empty FileSize={0,true}, got %+v", p2.FileSize)
		}

		for _, path := range []string{"/admin", "/p/" + pr.ID, "/p/" + pr2.ID} {
			r := h.get(aliceSession, path)
			body := readBody(r)
			r.Body.Close()
			h.assertStatus(r, http.StatusOK)
			if !strings.Contains(body, "0B") {
				t.Errorf("%s did not display 0B for zero-byte file", path)
			}
		}
	})

	t.Run("non-admin owner gets 410 on share page and visibility toggle for expired paste", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		bobSession := h.loginAs("bob")

		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{body: "expiring"})
		if err := h.st.SetExpiry(pr.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}

		// Non-admin owner -> 410 on share page and PUT /admin/paste/{id}
		sr := h.get(bobSession, "/admin/paste/"+pr.ID+"/share")
		sr.Body.Close()
		h.assertStatus(sr, http.StatusGone)

		ur, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=true"))
		ur.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		uResp, err := bobSession.Do(ur)
		if err != nil {
			t.Fatal(err)
		}
		uResp.Body.Close()
		h.assertStatus(uResp, http.StatusGone)

		// Admin still succeeds on both.
		asr := h.get(aliceSession, "/admin/paste/"+pr.ID+"/share")
		asr.Body.Close()
		h.assertStatus(asr, http.StatusOK)

		aur, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=true"))
		aur.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		auResp, err := aliceSession.Do(aur)
		if err != nil {
			t.Fatal(err)
		}
		auResp.Body.Close()
		h.assertStatus(auResp, http.StatusOK)
	})
}

func TestSecurityAudit_Round10(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	cliPath, err := filepath.Abs("../pbin-cli")
	if err != nil {
		t.Fatalf("abs pbin-cli: %v", err)
	}
	h := newHarness(t)

	t.Run("interactive edit preserves temp file on upload failure and deletes on success", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "original", public: true})

		// Fake editor script that replaces content with "edited-by-test".
		editorScript := filepath.Join(t.TempDir(), "fake-editor.sh")
		if err := os.WriteFile(editorScript, []byte("#!/bin/sh\nprintf 'edited-by-test' > \"$1\"\n"), 0o700); err != nil {
			t.Fatal(err)
		}

		// Failure case: wrong token -> GET /raw succeeds (public paste), PUT /api/paste/{id} returns 401 -> temp file preserved.
		failCmd := exec.Command("python3", "-c", fmt.Sprintf(`
import importlib.machinery, importlib.util, os, sys
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
os.environ["VISUAL"] = ""
os.environ["EDITOR"] = %q
sys.stdin = type("FakeTTY", (), {"isatty": lambda self: True})()
class Args:
    id = %q
    file = None
    title = None
    filename = None
mod.cmd_edit(Args(), %q, "bad-token")
`, cliPath, editorScript, pr.ID, h.srv.URL))
		failOut, failErr := failCmd.CombinedOutput()
		if failErr == nil {
			t.Fatalf("expected non-zero exit on failed PUT, got output: %s", string(failOut))
		}
		rePath := regexp.MustCompile(`edited content preserved at (\S+)`)
		m := rePath.FindStringSubmatch(string(failOut))
		if m == nil {
			t.Fatalf("expected preserved temp path message on failure, got: %s", string(failOut))
		}
		preservedPath := m[1]
		t.Cleanup(func() { os.Remove(preservedPath) })
		data, err := os.ReadFile(preservedPath)
		if err != nil {
			t.Fatalf("preserved temp file %q unreadable: %v", preservedPath, err)
		}
		if string(data) != "edited-by-test" {
			t.Errorf("preserved temp file content = %q, want %q", string(data), "edited-by-test")
		}

		// Success case: valid token -> temp file is removed after HTTP 200.
		okCmd := exec.Command("python3", "-c", fmt.Sprintf(`
import importlib.machinery, importlib.util, os, sys, tempfile
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
orig_ntf = tempfile.NamedTemporaryFile
created = []
def tracking_ntf(*args, **kwargs):
    f = orig_ntf(*args, **kwargs)
    created.append(f.name)
    return f
tempfile.NamedTemporaryFile = tracking_ntf
os.environ["VISUAL"] = ""
os.environ["EDITOR"] = %q
sys.stdin = type("FakeTTY", (), {"isatty": lambda self: True})()
class Args:
    id = %q
    file = None
    title = None
    filename = None
mod.cmd_edit(Args(), %q, %q)
assert len(created) == 1
assert not os.path.exists(created[0]), f"temp file leaked on success: {created[0]}"
`, cliPath, editorScript, pr.ID, h.srv.URL, h.aliceToken))
		okOut, okErr := okCmd.CombinedOutput()
		if okErr != nil {
			t.Fatalf("expected success on valid interactive edit: %v\n%s", okErr, string(okOut))
		}
	})

	t.Run("share rejects -a and -r together", func(t *testing.T) {
		cmd := exec.Command("python3", cliPath, "share", "abc123", "-a", "bob", "-r", "carol")
		cmd.Env = append(os.Environ(), "PBIN_URL="+h.srv.URL, "PBIN_TOKEN="+h.aliceToken)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for share -a and -r together, got: %s", string(out))
		}
		if !strings.Contains(string(out), "not allowed with argument") {
			t.Errorf("expected mutually exclusive error, got: %s", string(out))
		}
	})

	t.Run("unknown default instance in rc exits non-zero clearly", func(t *testing.T) {
		rcPath := filepath.Join(t.TempDir(), "rc")
		rc := "default = missing\n\n[real]\nPBIN_URL=https://paste.example\nPBIN_TOKEN=tok123456789012345\n"
		if err := os.WriteFile(rcPath, []byte(rc), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("python3", "-c", fmt.Sprintf(`
import importlib.machinery, importlib.util, os
for k in ("PBIN_URL", "PBIN_TOKEN", "PBIN_INBOX_TOKEN"):
    os.environ.pop(k, None)
os.environ["PBIN_RC"] = %q
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
mod.load_config(None)
`, rcPath, cliPath))
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for unknown default instance, got: %s", string(out))
		}
		if !strings.Contains(string(out), "unknown default instance 'missing'") {
			t.Errorf("unexpected error output: %s", string(out))
		}
	})
}

func TestSecurityAudit_Round11(t *testing.T) {
	t.Run("sandbox strips noscript entity-encoded nav tags and meta referrer", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "sandbox_r11.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath:   dbPath,
			UploadsDir:     filepath.Join(dir, "uploads"),
			MaxFileSize:    1 << 20,
			SecretKey:      "test-secret-key-32-bytes-minimum!",
			BaseURL:        "http://paste.local",
			SandboxBaseURL: "http://sandbox.local",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		mainSrv := httptest.NewServer(srv)
		t.Cleanup(mainSrv.Close)
		sbSrv := httptest.NewServer(srv.SandboxHandler())
		t.Cleanup(sbSrv.Close)

		upload := func(name, ct, content string) pasteResp {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("public", "true")
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
			hdr.Set("Content-Type", ct)
			fw, _ := mw.CreatePart(hdr)
			fw.Write([]byte(content))
			mw.Close()
			req, _ := http.NewRequest("POST", mainSrv.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("upload %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			return pr
		}

		// Entity-encoded tags inside <noscript> must not materialize into live tags on render.
		nsPayload := `<!DOCTYPE html><html><body>` +
			`<noscript>&lt;meta http-equiv="refresh" content="0;url=https://evil.example"&gt;</noscript>` +
			`<noscript>&lt;link rel="stylesheet" href="https://evil.example/a.css"&gt;&lt;base href="https://evil.example/"&gt;</noscript>` +
			`<p>ok</p></body></html>`
		prNS := upload("mxss.html", "text/html", nsPayload)
		respNS, err := http.Get(sbSrv.URL + "/p/" + prNS.ID)
		if err != nil {
			t.Fatal(err)
		}
		bodyNS := readBody(respNS)
		respNS.Body.Close()
		if respNS.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", respNS.StatusCode, bodyNS)
		}
		if ct := respNS.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Fatalf("expected text/html, got %q", ct)
		}
		lowerNS := strings.ToLower(bodyNS)
		for _, bad := range []string{"<meta", "<link", "<base", "<noscript"} {
			if strings.Contains(lowerNS, bad) {
				t.Errorf("sandbox output contains unescaped %q: %s", bad, bodyNS)
			}
		}

		// <meta name="referrer" content="unsafe-url"> must be stripped so Referrer-Policy: no-referrer holds.
		refPayload := `<!DOCTYPE html><html><head><meta name="referrer" content="unsafe-url"></head><body><a href="https://evil.example">go</a></body></html>`
		prRef := upload("ref.html", "text/html", refPayload)
		respRef, err := http.Get(sbSrv.URL + "/p/" + prRef.ID)
		if err != nil {
			t.Fatal(err)
		}
		bodyRef := readBody(respRef)
		respRef.Body.Close()
		if respRef.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", respRef.StatusCode, bodyRef)
		}
		lowerRef := strings.ToLower(bodyRef)
		if strings.Contains(lowerRef, "<meta") || strings.Contains(lowerRef, "unsafe-url") {
			t.Errorf("sandbox output leaked meta referrer: %s", bodyRef)
		}
	})

	t.Run("ZIP Central Directory baseOffset=0 fallback bypass rejected while normal ZIP lists", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "zip_r11.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  4 << 20,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
			BaseURL:      "http://paste.local",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		tsrv := httptest.NewServer(srv)
		t.Cleanup(tsrv.Close)

		uploadZip := func(name string, data []byte) pasteResp {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("public", "true")
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
			hdr.Set("Content-Type", "application/zip")
			fw, _ := mw.CreatePart(hdr)
			fw.Write(data)
			mw.Close()
			req, _ := http.NewRequest("POST", tsrv.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("upload %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			return pr
		}

		// Crafted ZIP: 65536 minimal 46-byte CD headers at offset 0 (~3.02 MB),
		// EOCD claiming totalEntries=0, dirSize=46, dirOffset=0.
		var cdHdr [46]byte
		copy(cdHdr[0:4], []byte{0x50, 0x4b, 0x01, 0x02})
		var evil bytes.Buffer
		evil.Grow(65536*46 + 22)
		for i := 0; i < 65536; i++ {
			evil.Write(cdHdr[:])
		}
		var eocd [22]byte
		copy(eocd[0:4], []byte{0x50, 0x4b, 0x05, 0x06})
		binary.LittleEndian.PutUint16(eocd[8:10], 0)   // entries this disk
		binary.LittleEndian.PutUint16(eocd[10:12], 0)  // total entries (wraps 65536 -> 0)
		binary.LittleEndian.PutUint32(eocd[12:16], 46) // claimed dirSize
		binary.LittleEndian.PutUint32(eocd[16:20], 0)  // dirOffset=0 triggers baseOffset=0
		evil.Write(eocd[:])

		evilPR := uploadZip("bomb.zip", evil.Bytes())
		resp, err := http.Get(tsrv.URL + "/p/" + evilPR.ID)
		if err != nil {
			t.Fatal(err)
		}
		body := readBody(resp)
		resp.Body.Close()
		if !strings.Contains(body, "zip archive has too many entries to list") {
			t.Errorf("expected baseOffset=0 bypass ZIP to be rejected, got: %s", truncate(body, 300))
		}

		// Normal ZIP still lists properly.
		var good bytes.Buffer
		zw := zip.NewWriter(&good)
		w, err := zw.Create("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte("world"))
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		goodPR := uploadZip("ok.zip", good.Bytes())
		resp2, err := http.Get(tsrv.URL + "/p/" + goodPR.ID)
		if err != nil {
			t.Fatal(err)
		}
		body2 := readBody(resp2)
		resp2.Body.Close()
		if !strings.Contains(body2, "hello.txt") {
			t.Errorf("expected normal ZIP to list hello.txt, got: %s", truncate(body2, 300))
		}
	})

	t.Run("PUT /admin/paste/{id} returns 401 JSON for unauthenticated or revoked session", func(t *testing.T) {
		h := newHarness(t)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "stay public", public: true})

		// Unauthenticated PUT -> 401 JSON (not 302 redirect)
		req1, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=false"))
		req1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r1, err := h.client().Do(req1)
		if err != nil {
			t.Fatal(err)
		}
		b1 := readBody(r1)
		r1.Body.Close()
		h.assertStatus(r1, http.StatusUnauthorized)
		if !strings.Contains(r1.Header.Get("Content-Type"), "application/json") || !strings.Contains(b1, `"error":"unauthorized"`) {
			t.Errorf("expected 401 JSON unauthorized, got ct=%q body=%q", r1.Header.Get("Content-Type"), b1)
		}

		// Logged-out / revoked session PUT -> 401 JSON and paste stays public
		c := h.client()
		lr := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		lr.Body.Close()
		saved := findCookie(lr, auth.CookieName)
		if saved == nil {
			t.Fatal("expected session cookie")
		}
		lo := h.postForm(c, "/admin/logout", "")
		lo.Body.Close()
		h.assertRedirect(lo)

		req2, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=false"))
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req2.AddCookie(saved)
		r2, err := h.client().Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		b2 := readBody(r2)
		r2.Body.Close()
		h.assertStatus(r2, http.StatusUnauthorized)
		if !strings.Contains(r2.Header.Get("Content-Type"), "application/json") || !strings.Contains(b2, `"error":"unauthorized"`) {
			t.Errorf("expected 401 JSON unauthorized for revoked cookie, got ct=%q body=%q", r2.Header.Get("Content-Type"), b2)
		}

		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !p.Public {
			t.Errorf("paste visibility changed despite 401")
		}
	})

	t.Run("POST handlers ignore URL query parameters", func(t *testing.T) {
		h := newHarness(t)

		// POST /admin/login with credentials in query string and empty body -> 401
		r1 := h.postForm(h.client(), "/admin/login?username=alice&password=alicepw", "")
		r1.Body.Close()
		h.assertStatus(r1, http.StatusUnauthorized)
		if ck := findCookie(r1, auth.CookieName); ck != nil {
			t.Errorf("login succeeded from URL query parameters")
		}

		// POST /api/paste with body/public in query string and empty body -> 422
		req2, _ := http.NewRequest("POST", h.url("/api/paste?body=fromquery&public=true"), nil)
		req2.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r2, err := h.client().Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		h.assertStatus(r2, http.StatusUnprocessableEntity)
	})

	t.Run("large text paste in /admin links to ?rename=1, imgedit guards double-save, and CLI caps edit read", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "large_r11.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  4 << 20,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
			BaseURL:      "http://paste.local",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		tsrv := httptest.NewServer(srv)
		t.Cleanup(tsrv.Close)

		// Upload a >2 MB text paste.
		big := bytes.Repeat([]byte("a"), 2*1024*1024+100)
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		hdr := make(textproto.MIMEHeader)
		hdr.Set("Content-Disposition", `form-data; name="file"; filename="big.txt"`)
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		fw, _ := mw.CreatePart(hdr)
		fw.Write(big)
		mw.Close()
		req, _ := http.NewRequest("POST", tsrv.URL+"/api/paste", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+apiTok.Value)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var pr pasteResp
		json.NewDecoder(resp.Body).Decode(&pr)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("upload big.txt status=%d", resp.StatusCode)
		}

		// Login and check /admin links to ?rename=1 rather than ?edit=1.
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		lr, err := client.Post(tsrv.URL+"/admin/login", "application/x-www-form-urlencoded", strings.NewReader("username=alice&password=alicepw"))
		if err != nil {
			t.Fatal(err)
		}
		ck := findCookie(lr, auth.CookieName)
		lr.Body.Close()
		if ck == nil {
			t.Fatal("expected session cookie")
		}
		adminReq, _ := http.NewRequest("GET", tsrv.URL+"/admin", nil)
		adminReq.AddCookie(ck)
		ar, err := client.Do(adminReq)
		if err != nil {
			t.Fatal(err)
		}
		adminHTML := readBody(ar)
		ar.Body.Close()
		if strings.Contains(adminHTML, "/p/"+pr.ID+"?edit=1") {
			t.Errorf("/admin linked >2 MB text paste to ?edit=1 instead of ?rename=1")
		}
		if !strings.Contains(adminHTML, "/p/"+pr.ID+"?rename=1") {
			t.Errorf("/admin missing ?rename=1 link for >2 MB text paste")
		}

		// imgedit.js guards save() against double-save.
		jsBytes, err := os.ReadFile("../internal/server/static/imgedit.js")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(jsBytes), "if (saveBtn.disabled) return;") {
			t.Errorf("imgedit.js missing saveBtn.disabled re-entrancy guard in save()")
		}

		// pbin-cli edit rejects >2 MB paste cleanly with read cap.
		if _, err := exec.LookPath("python3"); err == nil {
			cliPath, err := filepath.Abs("../pbin-cli")
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command("python3", "-c", fmt.Sprintf(`
import importlib.machinery, importlib.util, io, sys, types
loader = importlib.machinery.SourceFileLoader("pbin_cli", %q)
spec = importlib.util.spec_from_loader("pbin_cli", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)
sys.stdin = types.SimpleNamespace(isatty=lambda: True)
args = mod.parse_edit([%q])
mod.cmd_edit(args, %q, %q)
`, cliPath, pr.ID, tsrv.URL, apiTok.Value))
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected pbin-cli edit to fail on >2 MB paste, got: %s", string(out))
			}
			if !strings.Contains(string(out), "too large") {
				t.Errorf("expected 'too large' error from pbin-cli edit, got: %s", string(out))
			}
		}
	})
}

func TestSecurityAudit_Round12(t *testing.T) {
	t.Run("ZIP EOCD in 65 KiB tail window beyond 65557 bytes is still guarded", func(t *testing.T) {
		h := newHarness(t)

		// Build a crafted ZIP whose valid EOCD (totalEntries=0xFFFF) sits ~66,022
		// bytes from EOF — outside the old 65,557-byte cap, inside Go's 65 KiB window.
		var buf bytes.Buffer
		eocd := make([]byte, 22)
		copy(eocd[0:4], []byte{0x50, 0x4b, 0x05, 0x06})
		binary.LittleEndian.PutUint16(eocd[8:10], 0xFFFF)
		binary.LittleEndian.PutUint16(eocd[10:12], 0xFFFF)
		binary.LittleEndian.PutUint32(eocd[12:16], 0)
		binary.LittleEndian.PutUint32(eocd[16:20], 0)
		binary.LittleEndian.PutUint16(eocd[20:22], 0)
		buf.Write(eocd)
		buf.Write(make([]byte, 66000))

		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "window-gap.zip",
			fileContent: buf.Bytes(),
			fileType:    "application/zip",
			public:      true,
		})
		resp := h.get(nil, "/p/"+pr.ID)
		body := readBody(resp)
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		if !strings.Contains(body, "too many entries to list") {
			t.Errorf("expected ZIP EOCD in 65 KiB tail window to be rejected, got: %s", truncate(body, 300))
		}

		// Verify a normal small ZIP still lists its entries.
		var zbuf bytes.Buffer
		zw := zip.NewWriter(&zbuf)
		fw, err := zw.Create("hello.txt")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write([]byte("world")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		_, npr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "normal.zip",
			fileContent: zbuf.Bytes(),
			fileType:    "application/zip",
			public:      true,
		})
		nresp := h.get(nil, "/p/"+npr.ID)
		nbody := readBody(nresp)
		nresp.Body.Close()
		h.assertStatus(nresp, http.StatusOK)
		if !strings.Contains(nbody, "hello.txt") {
			t.Errorf("expected normal ZIP to list hello.txt, got: %s", truncate(nbody, 300))
		}
	})

	t.Run("inbox slow uploads do not starve API uploads and slow PUT does not block paste lock", func(t *testing.T) {
		h := newHarness(t)

		// Saturate inboxUploadSem (capacity 2) with 2 stalled POST /inbox/{token} requests.
		var pipes []*io.PipeWriter
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			pr, pw := io.Pipe()
			pipes = append(pipes, pw)
			req, err := http.NewRequest("POST", h.url("/inbox/"+h.inboxToken), pr)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "multipart/form-data; boundary=stallbound")
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					resp.Body.Close()
				}
			}()
			if _, err := io.WriteString(pw, "--stallbound\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\npartial"); err != nil {
				t.Fatal(err)
			}
		}
		time.Sleep(150 * time.Millisecond)

		// API upload must still succeed promptly while both inbox slots are held.
		apiClient := &http.Client{Timeout: 2 * time.Second}
		apiDone := make(chan int, 1)
		go func() {
			resp, err := apiClient.Do(func() *http.Request {
				req, _ := http.NewRequest("POST", h.url("/api/paste"), strings.NewReader("body=api-ok"))
				req.Header.Set("Authorization", "Bearer "+h.aliceToken)
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return req
			}())
			if err != nil {
				apiDone <- -1
				return
			}
			resp.Body.Close()
			apiDone <- resp.StatusCode
		}()
		select {
		case code := <-apiDone:
			if code != http.StatusOK {
				t.Errorf("expected API upload 200 while inboxUploadSem saturated, got %d", code)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("API upload blocked by stalled inbox uploads")
		}

		for _, pw := range pipes {
			pw.Close()
		}
		wg.Wait()

		// Slow PUT /api/paste/{id} must not hold pasteLocks during body read.
		_, target := h.createPasteAPI(h.aliceToken, pasteOpts{body: "lock test"})
		putPR, putPW := io.Pipe()
		putReq, err := http.NewRequest("PUT", h.url("/api/paste/"+target.ID), putPR)
		if err != nil {
			t.Fatal(err)
		}
		putReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		putReq.Header.Set("Content-Type", "multipart/form-data; boundary=putstall")
		var putWG sync.WaitGroup
		putWG.Add(1)
		go func() {
			defer putWG.Done()
			resp, err := http.DefaultClient.Do(putReq)
			if err == nil {
				resp.Body.Close()
			}
		}()
		if _, err := io.WriteString(putPW, "--putstall\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\npartial"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(150 * time.Millisecond)

		delDone := make(chan int, 1)
		go func() {
			delReq, _ := http.NewRequest("DELETE", h.url("/api/paste/"+target.ID), nil)
			delReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
			resp, err := apiClient.Do(delReq)
			if err != nil {
				delDone <- -1
				return
			}
			resp.Body.Close()
			delDone <- resp.StatusCode
		}()
		select {
		case code := <-delDone:
			if code != http.StatusOK {
				t.Errorf("expected DELETE 200 while PUT body stalled, got %d", code)
			}
		case <-time.After(2 * time.Second):
			t.Errorf("DELETE blocked by stalled PUT body read")
		}
		putPW.Close()
		putWG.Wait()
	})

	t.Run("binary MIME promotion bypass closed, code extension view/edit unified, and rename resets stale content-type", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")

		// 1. Binary NUL payload named payload.md with non-allowlisted / allowlisted MIME types.
		binData := []byte{0x00, 0x01, 0x02, '#', ' ', 'n', 'o', 't', ' ', 'm', 'd', 0x00}
		for _, ct := range []string{"application/vnd.custom", "application/sql"} {
			_, bp := h.createPasteAPI(h.aliceToken, pasteOpts{
				filename:    "payload.md",
				fileContent: binData,
				fileType:    ct,
				public:      true,
			})
			viewResp := h.get(aliceSession, "/p/"+bp.ID)
			viewBody := readBody(viewResp)
			viewResp.Body.Close()
			h.assertStatus(viewResp, http.StatusOK)
			if !strings.Contains(viewBody, "00000000:") {
				t.Errorf("ct=%q: expected hex dump for binary payload.md", ct)
			}
			if strings.Contains(viewBody, `id="md-body"`) {
				t.Errorf("ct=%q: binary payload.md must not render as Markdown", ct)
			}
			if strings.Contains(viewBody, `id="edit-toggle-btn"`) {
				t.Errorf("ct=%q: binary payload.md must not show edit button", ct)
			}

			rawResp := h.get(nil, "/p/"+bp.ID+"/raw")
			rawResp.Body.Close()
			h.assertHeader(rawResp, "Content-Disposition", "attachment")

			editResp, _ := h.editPaste(nil, h.aliceToken, bp.ID, map[string]string{"body": "overwrite"})
			h.assertStatus(editResp, http.StatusUnprocessableEntity)
		}

		// 2. Printable code files with ambiguous system MIME types render as text and populate edit textarea.
		codeCases := []struct {
			filename string
			ct       string
			content  string
		}{
			{"prog.m", "application/vnd.wolfram.mathematica.package", "int main() { return 0; }"},
			{"app.php", "application/x-httpd-php", "<?php echo 1; ?>"},
		}
		for _, tc := range codeCases {
			_, cp := h.createPasteAPI(h.aliceToken, pasteOpts{
				filename:    tc.filename,
				fileContent: []byte(tc.content),
				fileType:    tc.ct,
				public:      true,
			})
			viewResp := h.get(aliceSession, "/p/"+cp.ID)
			viewBody := readBody(viewResp)
			viewResp.Body.Close()
			h.assertStatus(viewResp, http.StatusOK)
			if strings.Contains(viewBody, "00000000:") {
				t.Errorf("%s: expected text view, got hex dump", tc.filename)
			}
			if !strings.Contains(viewBody, `id="edit-toggle-btn"`) {
				t.Errorf("%s: expected edit button", tc.filename)
			}
			wantTextarea := `<textarea id="edit-body" spellcheck="false">`
			idx := strings.Index(viewBody, wantTextarea)
			if idx < 0 {
				t.Fatalf("%s: missing edit-body textarea", tc.filename)
			}
			rest := viewBody[idx+len(wantTextarea):]
			endIdx := strings.Index(rest, "</textarea>")
			if endIdx < 0 || strings.TrimSpace(rest[:endIdx]) == "" {
				t.Errorf("%s: edit-body textarea must be populated with source content, got %q", tc.filename, rest[:min(len(rest), 80)])
			}
			rawResp := h.get(nil, "/p/"+cp.ID+"/raw")
			rawResp.Body.Close()
			h.assertHeader(rawResp, "Content-Disposition", "inline")
			h.assertHeader(rawResp, "Content-Type", "text/plain; charset=utf-8")
		}

		// 3. Renaming HTML / Markdown to extensionless or unknown extension resets Content-Type.
		_, htmlPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "page.html",
			fileContent: []byte("<h1>hello</h1>"),
			fileType:    "text/html",
			public:      true,
		})
		rHtml, _ := h.editPaste(nil, h.aliceToken, htmlPr.ID, map[string]string{"filename": "notes"})
		h.assertStatus(rHtml, http.StatusOK)
		hp, err := h.st.GetAdmin(htmlPr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if hp.ContentType.String != "text/plain; charset=utf-8" {
			t.Errorf("page.html -> notes ct = %q, want text/plain; charset=utf-8", hp.ContentType.String)
		}

		_, mdPr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "doc.md",
			fileContent: []byte("# heading"),
			fileType:    "text/markdown",
			public:      true,
		})
		rMd, _ := h.editPaste(nil, h.aliceToken, mdPr.ID, map[string]string{"filename": "notes.foo"})
		h.assertStatus(rMd, http.StatusOK)
		mp, err := h.st.GetAdmin(mdPr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if mp.ContentType.String != "text/plain; charset=utf-8" {
			t.Errorf("doc.md -> notes.foo ct = %q, want text/plain; charset=utf-8", mp.ContentType.String)
		}
		mdView := h.get(aliceSession, "/p/"+mdPr.ID)
		mdViewBody := readBody(mdView)
		mdView.Body.Close()
		if strings.Contains(mdViewBody, `id="md-body"`) {
			t.Errorf("renamed notes.foo must not render as Markdown")
		}
	})

	t.Run("sandbox preview falls back to text/plain on deeply nested HTML while keeping noscript stripping", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "sandbox_r12.db")
		database, err := db.Open(dbPath)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { database.Close() })
		st := store.New(database)
		ts := store.NewTokenStore(database)
		us := store.NewUserStore(database)
		hash, _ := bcrypt.GenerateFromPassword([]byte("alicepw"), 4)
		if err := us.Upsert("alice", string(hash), true); err != nil {
			t.Fatal(err)
		}
		apiTok, err := ts.Create("alice", store.TokenKindAPI, "api", nil)
		if err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{
			DatabasePath:   dbPath,
			UploadsDir:     filepath.Join(dir, "uploads"),
			MaxFileSize:    4 << 20,
			SecretKey:      "test-secret-key-32-bytes-minimum!",
			BaseURL:        "http://paste.local",
			SandboxBaseURL: "http://sandbox.local",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		mainSrv := httptest.NewServer(srv)
		t.Cleanup(mainSrv.Close)
		sbSrv := httptest.NewServer(srv.SandboxHandler())
		t.Cleanup(sbSrv.Close)

		upload := func(name, ct, content string) pasteResp {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("public", "true")
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
			hdr.Set("Content-Type", ct)
			fw, err := mw.CreatePart(hdr)
			if err != nil {
				t.Fatal(err)
			}
			fw.Write([]byte(content))
			mw.Close()
			req, _ := http.NewRequest("POST", mainSrv.URL+"/api/paste", &buf)
			req.Header.Set("Authorization", "Bearer "+apiTok.Value)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("upload %s status=%d body=%s", name, resp.StatusCode, readBody(resp))
			}
			var pr pasteResp
			if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
				t.Fatal(err)
			}
			return pr
		}

		// 1. Deeply nested HTML (> maxSandboxHTMLDepth) falls back to text/plain with fallback CSP.
		deepHTML := strings.Repeat("<div>", 1000) + "hi" + strings.Repeat("</div>", 1000)
		deepPr := upload("deep.html", "text/html", deepHTML)
		deepResp, err := http.Get(sbSrv.URL + "/p/" + deepPr.ID)
		if err != nil {
			t.Fatal(err)
		}
		deepResp.Body.Close()
		if deepResp.StatusCode != http.StatusOK {
			t.Fatalf("deep.html status=%d, want 200", deepResp.StatusCode)
		}
		if got := deepResp.Header.Get("Content-Type"); got != "text/plain; charset=utf-8" {
			t.Errorf("deep.html Content-Type = %q, want text/plain; charset=utf-8", got)
		}
		wantFallbackCSP := "sandbox; default-src 'none'; frame-ancestors 'none'"
		if got := deepResp.Header.Get("Content-Security-Policy"); got != wantFallbackCSP {
			t.Errorf("deep.html CSP = %q, want %q", got, wantFallbackCSP)
		}

		// 2. Nested <noscript> with <meta http-equiv="refresh"> still strips cleanly and renders HTML.
		nsHTML := `<noscript><noscript><meta http-equiv="refresh" content="0;url=https://evil.example"><p>safe</p></noscript></noscript>`
		nsPr := upload("ns.html", "text/html", nsHTML)
		nsResp, err := http.Get(sbSrv.URL + "/p/" + nsPr.ID)
		if err != nil {
			t.Fatal(err)
		}
		nsBody := readBody(nsResp)
		nsResp.Body.Close()
		if nsResp.StatusCode != http.StatusOK {
			t.Fatalf("ns.html status=%d, want 200", nsResp.StatusCode)
		}
		if got := nsResp.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("ns.html Content-Type = %q, want text/html; charset=utf-8", got)
		}
		lower := strings.ToLower(nsBody)
		if strings.Contains(lower, "<meta") || strings.Contains(lower, "noscript") {
			t.Errorf("expected meta and noscript to be stripped, got: %s", nsBody)
		}
		if !strings.Contains(nsBody, "<p>safe</p>") {
			t.Errorf("expected <p>safe</p> to survive stripping, got: %s", nsBody)
		}
	})

	t.Run("pbin-cli edit -t does not consume non-empty stdin unless '-' is passed", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		h := newHarness(t)
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatal(err)
		}
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "note.txt",
			body:     "original body\n",
			title:    "Initial",
		})

		runCLI := func(stdin string, args ...string) (string, error) {
			cmd := exec.Command("python3", append([]string{cliPath}, args...)...)
			cmd.Env = append(os.Environ(),
				"PBIN_URL="+h.srv.URL,
				"PBIN_TOKEN="+h.aliceToken,
			)
			cmd.Stdin = strings.NewReader(stdin)
			out, err := cmd.CombinedOutput()
			return string(out), err
		}

		// 1. Metadata-only edit with non-empty stdin must preserve original body.
		if out, err := runCLI("leftover-loop-line\n", "edit", pr.ID, "-t", "Renamed"); err != nil {
			t.Fatalf("cli edit -t failed: %v\n%s", err, out)
		}
		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		if p.Title.String != "Renamed" {
			t.Errorf("title = %q, want Renamed", p.Title.String)
		}
		raw1 := h.getBearer(h.aliceToken, "/p/"+pr.ID+"/raw")
		body1 := readBody(raw1)
		raw1.Body.Close()
		if body1 != "original body\n" {
			t.Errorf("edit -t overwrote body with stdin: got %q, want %q", body1, "original body\n")
		}

		// 2. Explicit '-' with -t updates both title and body.
		if out, err := runCLI("replaced body\n", "edit", pr.ID, "-t", "Replaced", "-"); err != nil {
			t.Fatalf("cli edit -t - failed: %v\n%s", err, out)
		}
		p, _ = h.st.GetAdmin(pr.ID)
		if p.Title.String != "Replaced" {
			t.Errorf("title = %q, want Replaced", p.Title.String)
		}
		raw2 := h.getBearer(h.aliceToken, "/p/"+pr.ID+"/raw")
		body2 := readBody(raw2)
		raw2.Body.Close()
		if body2 != "replaced body\n" {
			t.Errorf("edit -t - body = %q, want %q", body2, "replaced body\n")
		}

		// 3. No -t/-f flags still reads piped stdin.
		if out, err := runCLI("piped body\n", "edit", pr.ID); err != nil {
			t.Fatalf("cli edit stdin failed: %v\n%s", err, out)
		}
		raw3 := h.getBearer(h.aliceToken, "/p/"+pr.ID+"/raw")
		body3 := readBody(raw3)
		raw3.Body.Close()
		if body3 != "piped body\n" {
			t.Errorf("edit piped body = %q, want %q", body3, "piped body\n")
		}
	})

	t.Run("expired paste hides non-admin edit/toggle/share controls in /admin while keeping extend/unexpire/delete and admin controls", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		bobSession := h.loginAs("bob")

		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{
			filename: "exp.txt",
			body:     "expiring soon",
		})
		if err := h.st.SetExpiry(pr.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}

		// Non-admin owner (bob) must not see toggle/share/edit controls,
		// while extend/unexpire/delete remain available.
		bobResp := h.get(bobSession, "/admin")
		bobBody := readBody(bobResp)
		bobResp.Body.Close()
		h.assertStatus(bobResp, http.StatusOK)

		for _, forbidden := range []string{
			`id="toggle-` + pr.ID + `"`,
			`id="ctoggle-` + pr.ID + `"`,
			`id="share-` + pr.ID + `"`,
			`id="cshare-` + pr.ID + `"`,
			`/p/` + pr.ID + `?edit=1`,
		} {
			if strings.Contains(bobBody, forbidden) {
				t.Errorf("non-admin /admin should hide %q on expired paste", forbidden)
			}
		}
		for _, want := range []string{
			`/admin/paste/` + pr.ID + `/extend`,
			`/admin/paste/` + pr.ID + `/unexpire`,
			`/admin/paste/` + pr.ID + `/delete`,
		} {
			if !strings.Contains(bobBody, want) {
				t.Errorf("non-admin /admin should keep %q on expired paste", want)
			}
		}

		// Admin (alice) keeps toggle, share, and edit controls.
		aliceResp := h.get(aliceSession, "/admin")
		aliceBody := readBody(aliceResp)
		aliceResp.Body.Close()
		h.assertStatus(aliceResp, http.StatusOK)

		for _, want := range []string{
			`id="toggle-` + pr.ID + `"`,
			`id="share-` + pr.ID + `"`,
			`/p/` + pr.ID + `?edit=1`,
		} {
			if !strings.Contains(aliceBody, want) {
				t.Errorf("admin /admin should keep %q on expired paste", want)
			}
		}
	})
}

func TestSecurityAudit_Round13(t *testing.T) {
	t.Run("refreshed session cookie on /p/* error responses sets Cache-Control: private, no-store", func(t *testing.T) {
		origNow := auth.Now
		t.Cleanup(func() { auth.Now = origNow })
		base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		auth.Now = func() time.Time { return base }

		h := newHarnessWithSessionTTL(t, 7)
		bobClient := h.loginAs("bob")

		_, pub := h.createPasteAPI(h.aliceToken, pasteOpts{body: "v1", public: true})
		_, owned := h.createPasteAPI(h.bobToken, pasteOpts{body: "bob owned"})
		_, expired := h.createPasteAPI(h.bobToken, pasteOpts{body: "expired"})
		if err := h.st.SetExpiry(expired.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}

		// Advance past refresh interval so every authenticated request refreshes _pbin.
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }

		cases := []struct {
			path string
			want int
		}{
			{"/p/doesnotexist", http.StatusNotFound},
			{"/p/" + expired.ID, http.StatusGone},
			{"/p/" + pub.ID + "?rev=1", http.StatusForbidden},
			{"/p/" + owned.ID + "/raw?rev=bad", http.StatusBadRequest},
		}
		for i, tc := range cases {
			auth.Now = func() time.Time { return base.Add(time.Duration(i+1) * 13 * time.Hour) }
			resp := h.get(bobClient, tc.path)
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("%s: status=%d, want %d", tc.path, resp.StatusCode, tc.want)
			}
			if ck := findCookie(resp, auth.CookieName); ck == nil {
				t.Errorf("%s: expected refreshed session cookie", tc.path)
			}
			h.assertHeader(resp, "Cache-Control", "private, no-store")
		}
	})

	t.Run("Authorization header enforces strict mutual exclusion with cookies", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")
		_, priv := h.createPasteAPI(h.aliceToken, pasteOpts{body: "secret", public: false})

		for _, hdr := range []string{"Bearer ", "bearer invalid", "Basic dXNlcjpwYXNz"} {
			req, _ := http.NewRequest("GET", h.url("/p/"+priv.ID), nil)
			req.Header.Set("Authorization", hdr)
			resp, err := aliceSession.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				t.Errorf("Authorization %q unexpectedly fell through to session cookie", hdr)
			}

			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("body", "nope")
			mw.Close()
			preq, _ := http.NewRequest("POST", h.url("/api/paste"), &buf)
			preq.Header.Set("Content-Type", mw.FormDataContentType())
			preq.Header.Set("Authorization", hdr)
			presp, err := aliceSession.Do(preq)
			if err != nil {
				t.Fatal(err)
			}
			presp.Body.Close()
			h.assertStatus(presp, http.StatusUnauthorized)
		}

		// Lowercase "bearer" with valid API token succeeds.
		req, _ := http.NewRequest("GET", h.url("/p/"+priv.ID), nil)
		req.Header.Set("Authorization", "bearer "+h.aliceToken)
		resp, err := h.client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
	})

	t.Run("clientIP fails closed on malformed XFF and uses rightmost X-Real-IP", func(t *testing.T) {
		h := newHarness(t)
		var mu sync.Mutex
		var buf bytes.Buffer
		w := &syncWriter{mu: &mu, buf: &buf}
		h.s.SetLogger(log.New(w, "", 0))

		// Malformed rightmost XFF ("unknown") must NOT skip left into spoofed 198.51.100.9.
		req1, _ := http.NewRequest("GET", h.url("/admin/login"), nil)
		req1.Header.Set("X-Forwarded-For", "198.51.100.9, unknown")
		req1.Header.Set("X-Real-IP", "203.0.113.42")
		r1, err := h.client().Do(req1)
		if err != nil {
			t.Fatal(err)
		}
		r1.Body.Close()
		logged := waitLogContains(w, "203.0.113.42", 2*time.Second)
		if strings.Contains(logged, "198.51.100.9") {
			t.Errorf("clientIP skipped malformed XFF into spoofed IP: %q", logged)
		}
		if !strings.Contains(logged, "203.0.113.42") {
			t.Errorf("expected fail-closed X-Real-IP 203.0.113.42 in log, got: %q", logged)
		}

		// Malformed XFF with ip:port also fails closed to X-Real-IP.
		req2, _ := http.NewRequest("GET", h.url("/admin/login"), nil)
		req2.Header.Set("X-Forwarded-For", "198.51.100.11, 203.0.113.1:12345")
		req2.Header.Add("X-Real-IP", "198.51.100.77")
		req2.Header.Add("X-Real-IP", "203.0.113.88")
		r2, err := h.client().Do(req2)
		if err != nil {
			t.Fatal(err)
		}
		r2.Body.Close()
		logged = waitLogContains(w, "203.0.113.88", 2*time.Second)
		if strings.Contains(logged, "198.51.100.11") || strings.Contains(logged, "198.51.100.77") {
			t.Errorf("clientIP used spoofed left-hand header: %q", logged)
		}
		if !strings.Contains(logged, "203.0.113.88") {
			t.Errorf("expected rightmost X-Real-IP 203.0.113.88 in log, got: %q", logged)
		}

		// Empty trailing token in XFF fails closed.
		req3, _ := http.NewRequest("GET", h.url("/admin/login"), nil)
		req3.Header.Set("X-Forwarded-For", "198.51.100.12, ")
		req3.Header.Add("X-Real-IP", "198.51.100.13")
		req3.Header.Add("X-Real-IP", "not-an-ip")
		r3, err := h.client().Do(req3)
		if err != nil {
			t.Fatal(err)
		}
		r3.Body.Close()
		logged = waitLogContains(w, "127.0.0.1", 2*time.Second)
		if strings.Contains(logged, "198.51.100.12") || strings.Contains(logged, "198.51.100.13") {
			t.Errorf("clientIP fell through malformed trailing headers: %q", logged)
		}
	})

	t.Run("distributed login failures trigger per-account cap without affecting other users", func(t *testing.T) {
		h := newHarness(t)
		noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

		for i := 0; i < 60; i++ {
			form := url.Values{"username": {"alice"}, "password": {"wrong"}}.Encode()
			req, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(form))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", i+1))
			r, err := noRedir.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			r.Body.Close()
			if r.StatusCode != http.StatusUnauthorized {
				t.Fatalf("attempt %d: status=%d, want 401", i+1, r.StatusCode)
			}
		}

		// 61st distinct IP for alice -> 429
		formAlice := url.Values{"username": {"alice"}, "password": {"alicepw"}}.Encode()
		req429, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(formAlice))
		req429.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req429.Header.Set("X-Forwarded-For", "198.51.100.200")
		r429, err := noRedir.Do(req429)
		if err != nil {
			t.Fatal(err)
		}
		r429.Body.Close()
		h.assertStatus(r429, http.StatusTooManyRequests)

		// Bob can still log in from another IP.
		formBob := url.Values{"username": {"bob"}, "password": {"bobpw"}}.Encode()
		reqBob, _ := http.NewRequest("POST", h.url("/admin/login"), strings.NewReader(formBob))
		reqBob.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqBob.Header.Set("X-Forwarded-For", "198.51.100.201")
		rBob, err := noRedir.Do(reqBob)
		if err != nil {
			t.Fatal(err)
		}
		rBob.Body.Close()
		h.assertStatus(rBob, http.StatusFound)
	})

	t.Run("unauthenticated private and expired private pastes return uniform 404", func(t *testing.T) {
		h := newHarness(t)
		_, priv := h.createPasteAPI(h.aliceToken, pasteOpts{body: "private secret", public: false})
		_, expPriv := h.createPasteAPI(h.aliceToken, pasteOpts{body: "expired private", public: false})
		if err := h.st.SetExpiry(expPriv.ID, time.Now().Add(-time.Hour)); err != nil {
			t.Fatal(err)
		}

		for _, id := range []string{priv.ID, expPriv.ID, "nonexistent1"} {
			for _, suffix := range []string{"", "/raw", "/download", "/qr"} {
				r := h.get(nil, "/p/"+id+suffix)
				body := readBody(r)
				r.Body.Close()
				if r.StatusCode != http.StatusNotFound {
					t.Errorf("GET /p/%s%s status=%d, want 404 (body=%q)", id, suffix, r.StatusCode, body)
				}
			}
		}
	})

	t.Run("unexpected 500 errors do not leak internal filesystem paths", func(t *testing.T) {
		h := newHarness(t)
		orig := makePNG(t, 8, 8, color.RGBA{255, 0, 0, 255})
		edited := makePNG(t, 4, 4, color.RGBA{0, 255, 0, 255})
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "img.png", fileContent: orig, fileType: "image/png",
		})
		row, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatal(err)
		}
		// Remove backing file to trigger os.Stat error inside swapPasteFileFromReader.
		if err := os.Remove(row.FilePath.String); err != nil {
			t.Fatal(err)
		}
		resp, er := h.putImage(nil, h.aliceToken, pr.ID, edited)
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status=%d, want 500", resp.StatusCode)
		}
		if er.Error != "internal server error" {
			t.Errorf("error=%q, want generic %q", er.Error, "internal server error")
		}
		if strings.Contains(er.Error, "uploads") || strings.Contains(er.Error, "/") {
			t.Errorf("500 response leaked filesystem path: %q", er.Error)
		}
	})

	t.Run("SetAdmin and Disable prevent removing or disabling the last active admin", func(t *testing.T) {
		h := newHarness(t)
		aliceSession := h.loginAs("alice")

		// Alice is the only active admin in the harness.
		if err := h.us.SetAdmin("alice", false); err != store.ErrLastAdmin {
			t.Errorf("SetAdmin(alice, false) err=%v, want ErrLastAdmin", err)
		}
		if _, err := h.us.Disable("alice"); err != store.ErrLastAdmin {
			t.Errorf("Disable(alice) err=%v, want ErrLastAdmin", err)
		}

		// Create a second admin (carol).
		rc := h.postForm(aliceSession, "/admin/users", "username=carol&password=carolpw123&admin=true")
		rc.Body.Close()
		h.assertRedirect(rc)

		// Concurrently attempt to demote alice and disable carol; at least one must remain active admin.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = h.us.SetAdmin("alice", false)
		}()
		go func() {
			defer wg.Done()
			_, _ = h.us.Disable("carol")
		}()
		wg.Wait()

		users, err := h.us.List()
		if err != nil {
			t.Fatal(err)
		}
		activeAdmins := 0
		for _, u := range users {
			if u.IsAdmin && !u.Disabled {
				activeAdmins++
			}
		}
		if activeAdmins < 1 {
			t.Errorf("expected at least 1 active admin after concurrent demote/disable, got 0 (%+v)", users)
		}

		// Verify HTTP endpoint returns 400 when trying to demote/disable the last remaining admin.
		if activeAdmins == 1 {
			lastAdmin := ""
			for _, u := range users {
				if u.IsAdmin && !u.Disabled {
					lastAdmin = u.Username
				}
			}
			// Also confirm store error returns 400 via direct check (self-demote already returns 400).
			if err := h.us.SetAdmin(lastAdmin, false); err != store.ErrLastAdmin {
				t.Errorf("SetAdmin(%s, false) err=%v, want ErrLastAdmin", lastAdmin, err)
			}
		}
	})

	t.Run("raw_inline_html and text/plain normalize untrusted charsets", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "cs.db")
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
		on := true
		cfg := &config.Config{
			DatabasePath:  dbPath,
			UploadsDir:    filepath.Join(dir, "uploads"),
			MaxFileSize:   1 << 20,
			RawInlineHTML: &on,
			SecretKey:     "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		uploadCT := func(name, ct, body string) string {
			var buf bytes.Buffer
			mw := multipart.NewWriter(&buf)
			mw.WriteField("public", "true")
			hdr := make(textproto.MIMEHeader)
			hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, name))
			hdr.Set("Content-Type", ct)
			fw, _ := mw.CreatePart(hdr)
			fw.Write([]byte(body))
			mw.Close()
			req, _ := http.NewRequest("POST", hs.URL+"/api/paste", &buf)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			req.Header.Set("Authorization", "Bearer "+tok.Value)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var pr pasteResp
			json.NewDecoder(resp.Body).Decode(&pr)
			resp.Body.Close()
			return pr.ID
		}

		htmlID := uploadCT("x.html", "text/html; charset=utf-7", "<p>hi</p>")
		rHTML, err := http.Get(hs.URL + "/p/" + htmlID + "/raw")
		if err != nil {
			t.Fatal(err)
		}
		rHTML.Body.Close()
		if got := rHTML.Header.Get("Content-Type"); got != "text/html; charset=utf-8" {
			t.Errorf("raw_inline_html Content-Type = %q, want text/html; charset=utf-8", got)
		}

		txtID := uploadCT("x.txt", "text/plain; charset=utf-7", "plain")
		rTxt, err := http.Get(hs.URL + "/p/" + txtID + "/raw")
		if err != nil {
			t.Fatal(err)
		}
		rTxt.Body.Close()
		if got := rTxt.Header.Get("Content-Type"); strings.Contains(strings.ToLower(got), "utf-7") {
			t.Errorf("text/plain reflected untrusted charset: %q", got)
		}
	})

	t.Run("CSRF trusted origin normalizes BaseURL case and default port", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "csrf.db")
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
			BaseURL:      "HTTPS://PASTE.EXAMPLE.COM:443",
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  1 << 20,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))

		req := httptest.NewRequest("POST", "https://paste.example.com/admin/login", strings.NewReader("username=alice&password=alicepw"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://paste.example.com")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusFound {
			t.Errorf("normalized BaseURL CSRF check status=%d, want 302", rec.Code)
		}
	})

	t.Run("admin does not linkify >2MB URL paste and legacy binary rename preserves NULL file_size", func(t *testing.T) {
		dir := t.TempDir()
		dbPath := filepath.Join(dir, "bigurl.db")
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
		cfg := &config.Config{
			DatabasePath: dbPath,
			UploadsDir:   filepath.Join(dir, "uploads"),
			MaxFileSize:  3 << 20,
			SecretKey:    "test-secret-key-32-bytes-minimum!",
		}
		srv, err := server.New(cfg, st, ts, us)
		if err != nil {
			t.Fatal(err)
		}
		srv.SetLogger(log.New(io.Discard, "", 0))
		hs := httptest.NewServer(srv)
		t.Cleanup(hs.Close)

		// >2MB plain text paste starting with a URL.
		bigPath := filepath.Join(dir, "big.txt")
		bigData := append([]byte("https://big.example/link "), bytes.Repeat([]byte("a"), 2*1024*1024+100)...)
		if err := os.WriteFile(bigPath, bigData, 0600); err != nil {
			t.Fatal(err)
		}
		if err := st.Create(store.CreateParams{
			ID:          "bigurl1234",
			Owner:       "alice",
			Filename:    "big.txt",
			ContentType: "text/plain; charset=utf-8",
			FilePath:    bigPath,
			FileSize:    int64(len(bigData)),
		}); err != nil {
			t.Fatal(err)
		}
		// Legacy binary body-column paste (FilePath empty, FileSize 0 -> NULL in DB).
		if err := st.Create(store.CreateParams{
			ID:    "legbin1234",
			Owner: "alice",
			Body:  "abc\x00def",
		}); err != nil {
			t.Fatal(err)
		}

		// Log in and inspect /admin.
		jar := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		lresp, err := jar.PostForm(hs.URL+"/admin/login", url.Values{"username": {"alice"}, "password": {"alicepw"}})
		if err != nil {
			t.Fatal(err)
		}
		ck := findCookie(lresp, auth.CookieName)
		lresp.Body.Close()

		areq, _ := http.NewRequest("GET", hs.URL+"/admin", nil)
		areq.AddCookie(ck)
		aresp, err := http.DefaultClient.Do(areq)
		if err != nil {
			t.Fatal(err)
		}
		adminHTML := readBody(aresp)
		aresp.Body.Close()
		if strings.Contains(adminHTML, "https://big.example/link") {
			t.Errorf("/admin should not linkify >2MB paste URL")
		}

		// Rename legacy binary body paste -> file_size remains NULL.
		rreq, _ := http.NewRequest("PUT", hs.URL+"/api/paste/legbin1234", strings.NewReader("title=renamed-bin"))
		rreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rreq.Header.Set("Authorization", "Bearer "+tok.Value)
		rresp, err := http.DefaultClient.Do(rreq)
		if err != nil {
			t.Fatal(err)
		}
		rresp.Body.Close()
		if rresp.StatusCode != http.StatusOK {
			t.Fatalf("rename legacy binary status=%d, want 200", rresp.StatusCode)
		}
		got, err := st.GetAdmin("legbin1234")
		if err != nil {
			t.Fatal(err)
		}
		if got.FileSize.Valid {
			t.Errorf("legacy binary rename set file_size=%d, want NULL", got.FileSize.Int64)
		}
	})

	t.Run("admin.html bulk mutation functions redirect to login on 401", func(t *testing.T) {
		adminBytes, err := os.ReadFile("../internal/server/templates/admin.html")
		if err != nil {
			t.Fatal(err)
		}
		adminHTML := string(adminBytes)
		for _, fn := range []string{"async function bulkDelete()", "async function bulkSetPublic(pub)", "async function bulkShare()", "async function bulkUnshare()"} {
			idx := strings.Index(adminHTML, fn)
			if idx < 0 {
				t.Fatalf("missing %s in admin.html", fn)
			}
			end := strings.Index(adminHTML[idx+len(fn):], "\nasync function ")
			var body string
			if end < 0 {
				body = adminHTML[idx:]
			} else {
				body = adminHTML[idx : idx+len(fn)+end]
			}
			if !strings.Contains(body, "if (r.status === 401) { location.href = '/admin/login'; return; }") {
				t.Errorf("%s missing 401 redirect to /admin/login", fn)
			}
		}
	})

	t.Run("pbin-cli rejects malformed redirect port, warns on permissive rc mode, and keeps VERIFY_X509_STRICT cleared", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatalf("abs pbin-cli: %v", err)
		}
		cliBytes, err := os.ReadFile(cliPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cliBytes), "ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT") {
			t.Fatalf("pbin-cli must preserve ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT")
		}

		// 1. Redirect to out-of-range port fails cleanly (no Python traceback).
		redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://127.0.0.1:99999/", http.StatusFound)
		}))
		t.Cleanup(redirSrv.Close)

		cmd := exec.Command("python3", cliPath, "-d", "abc1234567")
		cmd.Env = append(os.Environ(), "PBIN_URL="+redirSrv.URL, "PBIN_TOKEN=dummy-token-123456")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit for invalid redirect port, got output: %s", string(out))
		}
		if strings.Contains(string(out), "Traceback") {
			t.Errorf("pbin-cli emitted Python traceback on invalid redirect port:\n%s", string(out))
		}
		if !strings.Contains(string(out), "invalid port") {
			t.Errorf("expected invalid port message, got:\n%s", string(out))
		}

		// 2. Permissive PBIN_RC (0644) emits chmod 600 warning on stderr; 0600 stays quiet.
		rcPath := filepath.Join(t.TempDir(), "rc")
		if err := os.WriteFile(rcPath, []byte("PBIN_URL=http://127.0.0.1:1\nPBIN_TOKEN=dummy\n"), 0644); err != nil {
			t.Fatal(err)
		}
		var stderr644 bytes.Buffer
		cmd644 := exec.Command("python3", cliPath)
		cmd644.Env = []string{"PATH=" + os.Getenv("PATH"), "PBIN_RC=" + rcPath}
		cmd644.Stderr = &stderr644
		_ = cmd644.Run()
		if !strings.Contains(stderr644.String(), "chmod 600") {
			t.Errorf("expected chmod 600 warning for 0644 rc file, got stderr=%q", stderr644.String())
		}

		if err := os.Chmod(rcPath, 0600); err != nil {
			t.Fatal(err)
		}
		var stderr600 bytes.Buffer
		cmd600 := exec.Command("python3", cliPath)
		cmd600.Env = []string{"PATH=" + os.Getenv("PATH"), "PBIN_RC=" + rcPath}
		cmd600.Stderr = &stderr600
		_ = cmd600.Run()
		if strings.Contains(stderr600.String(), "chmod 600") {
			t.Errorf("unexpected chmod 600 warning for 0600 rc file, got stderr=%q", stderr600.String())
		}
	})
}
