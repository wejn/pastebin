package tests

import (
	"bytes"
	"fmt"
	"image/color"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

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
		if !strings.Contains(adminHTML, `.replace(/[\/\\]/g, '_')`) {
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

		// Verify _SafeRedirectHandler strips Authorization cross-origin and VERIFY_X509_STRICT stays cleared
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
