package tests

import (
	"bytes"
	"fmt"
	"image/color"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/yourname/pbin/internal/auth"
	"github.com/yourname/pbin/internal/store"
)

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
		var buf bytes.Buffer
		h.s.SetLogger(log.New(&buf, "", 0))
		r := h.get(nil, "/inbox/"+h.inboxToken)
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)
		logged := buf.String()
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
