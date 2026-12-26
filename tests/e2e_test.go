package tests

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/wejn/pastebin/internal/store"
)

// ----------------------------------------------------------------------------
// Auth
// ----------------------------------------------------------------------------

func TestAuth_Login(t *testing.T) {
	h := newHarness(t)

	t.Run("valid credentials redirect to admin", func(t *testing.T) {
		c := h.client()
		resp := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		defer resp.Body.Close()
		h.assertRedirect(resp)
		loc := resp.Header.Get("Location")
		if !strings.Contains(loc, "/admin") {
			t.Errorf("redirect to %q, want /admin", loc)
		}
	})

	t.Run("wrong password returns 401", func(t *testing.T) {
		c := h.client()
		resp := h.postForm(c, "/admin/login", "username=alice&password=wrong")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusUnauthorized)
	})

	t.Run("unknown user returns 401", func(t *testing.T) {
		c := h.client()
		resp := h.postForm(c, "/admin/login", "username=nobody&password=x")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusUnauthorized)
	})

	t.Run("protected endpoint without session redirects to login", func(t *testing.T) {
		c := h.client()
		resp := h.get(c, "/admin")
		defer resp.Body.Close()
		h.assertRedirect(resp)
	})

	t.Run("logout clears session", func(t *testing.T) {
		c := h.loginAs("alice")
		resp := h.postForm(c, "/admin/logout", "")
		resp.Body.Close()
		// Subsequent request should redirect
		resp2 := h.get(c, "/admin")
		defer resp2.Body.Close()
		h.assertRedirect(resp2)
	})
}

// ----------------------------------------------------------------------------
// Paste creation — API
// ----------------------------------------------------------------------------

func TestPasteCreate_API(t *testing.T) {
	h := newHarness(t)

	t.Run("text body returns id and url", func(t *testing.T) {
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "hello world"})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		if pr.ID == "" {
			t.Error("expected non-empty id")
		}
		if !strings.Contains(pr.URL, "/p/") {
			t.Errorf("url %q doesn't look right", pr.URL)
		}
	})

	t.Run("file upload stores filename and content-type", func(t *testing.T) {
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "hello.txt",
			fileContent: []byte("hello from file"),
			fileType:    "text/plain",
		})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		if !paste.Filename.Valid || paste.Filename.String != "hello.txt" {
			t.Errorf("filename = %v, want hello.txt", paste.Filename)
		}
	})

	t.Run("public=true makes paste publicly accessible", func(t *testing.T) {
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "public content", public: true})
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		// Fetch without auth
		resp2 := h.get(nil, "/p/"+pr.ID)
		defer resp2.Body.Close()
		h.assertStatus(resp2, http.StatusOK)
	})

	t.Run("ttl_days sets expiry", func(t *testing.T) {
		resp, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "expires soon", ttlDays: 7})
		resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		if !paste.ExpiresAt.Valid {
			t.Error("expected ExpiresAt to be set")
		}
	})

	t.Run("no token returns 401", func(t *testing.T) {
		resp, _ := h.createPasteAPI("", pasteOpts{body: "no auth"})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusUnauthorized)
	})

	t.Run("expired token returns 401", func(t *testing.T) {
		expired := h.seedExpiredToken("alice", store.TokenKindAPI)
		resp, _ := h.createPasteAPI(expired, pasteOpts{body: "expired token"})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusUnauthorized)
	})

	t.Run("file exceeding max_file_size returns 413", func(t *testing.T) {
		big := make([]byte, 2*1024*1024) // 2 MB, limit is 1 MB
		resp, _ := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "big.bin",
			fileContent: big,
		})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusRequestEntityTooLarge)
	})
}

// ----------------------------------------------------------------------------
// Paste retrieval — access control
// ----------------------------------------------------------------------------

func TestPasteGet_AccessControl(t *testing.T) {
	h := newHarness(t)

	// Create a private paste owned by alice
	_, alicePriv := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice private"})
	// Create a public paste owned by alice
	_, alicePub := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice public", public: true})
	// Create a paste shared with bob
	_, aliceShared := h.createPasteAPI(h.aliceToken, pasteOpts{body: "shared with bob"})
	// Share aliceShared with bob via API
	shareReq, _ := http.NewRequest("POST", h.url("/api/paste/"+aliceShared.ID+"/share"), strings.NewReader("username=bob"))
	shareReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
	shareReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	shareResp, _ := http.DefaultClient.Do(shareReq)
	shareResp.Body.Close()

	bobSession := h.loginAs("bob")
	aliceSession := h.loginAs("alice")

	t.Run("owner can view own private paste (session)", func(t *testing.T) {
		resp := h.get(aliceSession, "/p/"+alicePriv.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
	})

	t.Run("public paste accessible without auth", func(t *testing.T) {
		resp := h.get(nil, "/p/"+alicePub.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
	})

	t.Run("private paste denied without auth", func(t *testing.T) {
		resp := h.get(nil, "/p/"+alicePriv.ID)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("expected non-200 for private paste without auth")
		}
	})

	t.Run("private paste denied to other user", func(t *testing.T) {
		resp := h.get(bobSession, "/p/"+alicePriv.ID)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("bob should not be able to view alice's private paste")
		}
	})

	t.Run("shared paste accessible to grantee", func(t *testing.T) {
		resp := h.get(bobSession, "/p/"+aliceShared.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
	})

	t.Run("nonexistent paste returns 404", func(t *testing.T) {
		resp := h.get(aliceSession, "/p/doesnotexist")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusNotFound)
	})

	t.Run("expired paste returns 404", func(t *testing.T) {
		exp := time.Now().Add(-1 * time.Hour)
		err := h.st.Create(store.CreateParams{
			ID:        "expiredpaste",
			Owner:     "alice",
			Body:      "gone",
			Public:    true,
			ExpiresAt: exp,
		})
		if err != nil {
			t.Fatalf("create expired paste: %v", err)
		}
		// Use no auth — it's public but expired, so should 410.
		// (Admin bypasses expiry check intentionally, so don't test with alice.)
		resp := h.get(nil, "/p/expiredpaste")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusGone)
	})
}

// ----------------------------------------------------------------------------
// Raw endpoint — content-type normalisation and security headers
// ----------------------------------------------------------------------------

func TestPasteRaw(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	securityHeaders := func(t *testing.T, resp *http.Response) {
		t.Helper()
		h.assertHeader(resp, "Content-Security-Policy", "sandbox")
		h.assertHeader(resp, "X-Content-Type-Options", "nosniff")
	}

	t.Run("text paste served inline with CSP sandbox", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "hello.txt", fileContent: []byte("hello"), fileType: "text/plain",
		})
		resp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		securityHeaders(t, resp)
		h.assertHeader(resp, "Content-Disposition", "inline")
	})

	t.Run("binary paste served as attachment", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "data.bin",
			fileContent: []byte{0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE},
			fileType:    "application/octet-stream",
		})
		resp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		securityHeaders(t, resp)
		h.assertHeader(resp, "Content-Disposition", "attachment")
	})

	t.Run("application/x-ruby normalised to text/plain for raw", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "script.rb",
			fileContent: []byte(`puts "hello"`),
			fileType:    "application/x-ruby",
		})
		resp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		h.assertHeader(resp, "Content-Type", "text/plain")
		h.assertHeader(resp, "Content-Disposition", "inline")
	})

	t.Run("image/svg+xml served as text/plain inline by default", func(t *testing.T) {
		svgContent := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>`)
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "icon.svg",
			fileContent: svgContent,
			fileType:    "image/svg+xml",
		})
		resp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		h.assertHeader(resp, "Content-Type", "text/plain; charset=utf-8")
		h.assertHeader(resp, "Content-Disposition", "inline")
		securityHeaders(t, resp)
	})

	t.Run("private paste raw denied without auth", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "secret"})
		resp := h.get(nil, "/p/"+pr.ID+"/raw")
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("expected non-200 for private raw without auth")
		}
	})
}

// ----------------------------------------------------------------------------
// Download endpoint
// ----------------------------------------------------------------------------

func TestPasteDownload(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("download always returns attachment disposition", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "hello.txt", fileContent: []byte("hello"), fileType: "text/plain",
		})
		resp := h.get(aliceSession, "/p/"+pr.ID+"/download")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		h.assertHeader(resp, "Content-Disposition", "attachment")
	})

	t.Run("private paste download denied without auth", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "secret"})
		resp := h.get(nil, "/p/"+pr.ID+"/download")
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("expected non-200 for private download without auth")
		}
	})
}

// ----------------------------------------------------------------------------
// QR endpoint
// ----------------------------------------------------------------------------

func TestPasteQR(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "qr test"})

	for _, target := range []string{"view", "raw", "download"} {
		t.Run("qr?for="+target+" returns valid PNG", func(t *testing.T) {
			resp := h.get(aliceSession, fmt.Sprintf("/p/%s/qr?for=%s", pr.ID, target))
			defer resp.Body.Close()
			h.assertStatus(resp, http.StatusOK)
			h.assertHeader(resp, "Content-Type", "image/png")
			body, _ := io.ReadAll(resp.Body)
			if !isPNG(body) {
				t.Error("response is not a valid PNG")
			}
		})
	}

	t.Run("private paste QR denied without auth", func(t *testing.T) {
		resp := h.get(nil, "/p/"+pr.ID+"/qr")
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("expected non-200 for private QR without auth")
		}
	})

	t.Run("public paste QR accessible without auth", func(t *testing.T) {
		_, pubPR := h.createPasteAPI(h.aliceToken, pasteOpts{body: "public qr", public: true})
		resp := h.get(nil, "/p/"+pubPR.ID+"/qr")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
	})
}

// ----------------------------------------------------------------------------
// Inbox
// ----------------------------------------------------------------------------

func TestInbox(t *testing.T) {
	h := newHarness(t)

	t.Run("inbox token creates paste owned by token owner", func(t *testing.T) {
		resp, pr := h.createPasteInbox(h.inboxToken, pasteOpts{body: "inbox content"})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		if paste.Owner != "alice" {
			t.Errorf("owner = %q, want alice", paste.Owner)
		}
	})

	t.Run("inbox paste is always private even if public=true requested", func(t *testing.T) {
		resp, pr := h.createPasteInbox(h.inboxToken, pasteOpts{body: "should be private", public: true})
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		if paste.Public {
			t.Error("inbox paste should always be private")
		}
	})

	t.Run("api token rejected at inbox endpoint", func(t *testing.T) {
		// Inbox URL takes token in path; using a wrong token value should 404 or 401
		resp, _ := h.createPasteInbox(h.aliceToken, pasteOpts{body: "wrong token kind"})
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("api token should not be accepted at inbox endpoint")
		}
	})

	t.Run("expired inbox token rejected", func(t *testing.T) {
		expiredInbox := h.seedExpiredToken("alice", store.TokenKindInbox)
		resp, _ := h.createPasteInbox(expiredInbox, pasteOpts{body: "expired"})
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("expired inbox token should be rejected")
		}
	})
}

// ----------------------------------------------------------------------------
// Sharing API
// ----------------------------------------------------------------------------

func TestSharing(t *testing.T) {
	h := newHarness(t)
	bobSession := h.loginAs("bob")

	t.Run("share grants grantee read access", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "share me"})

		// Verify bob can't access it yet
		resp := h.get(bobSession, "/p/"+pr.ID)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("bob should not have access before share grant")
		}

		// Grant access
		req, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=bob"))
		req.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		shareResp, _ := http.DefaultClient.Do(req)
		shareResp.Body.Close()
		h.assertStatus(shareResp, http.StatusOK)

		// Now bob can access
		resp2 := h.get(bobSession, "/p/"+pr.ID)
		defer resp2.Body.Close()
		h.assertStatus(resp2, http.StatusOK)
	})

	t.Run("revoke removes grantee access", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "revoke me"})

		// Grant
		req, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=bob"))
		req.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		grantResp, _ := http.DefaultClient.Do(req)
		grantResp.Body.Close()

		// Revoke
		revokeResp := h.deleteBearer(h.aliceToken, "/api/paste/"+pr.ID+"/share/bob")
		defer revokeResp.Body.Close()
		h.assertStatus(revokeResp, http.StatusOK)

		// Bob no longer has access
		resp := h.get(bobSession, "/p/"+pr.ID)
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("bob should not have access after revoke")
		}
	})

	t.Run("non-owner cannot share another user's paste", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice's paste"})
		req, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=alice"))
		req.Header.Set("Authorization", "Bearer "+h.bobToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("bob should not be able to share alice's paste")
		}
	})
}

// ----------------------------------------------------------------------------
// Delete
// ----------------------------------------------------------------------------

func TestDelete(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("owner can delete paste and file is removed", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "todelete.txt",
			fileContent: []byte("delete me"),
		})

		// Find the file path
		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		filePath := ""
		if paste.FilePath.Valid {
			filePath = paste.FilePath.String
		}

		resp := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/delete", "")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		// Paste gone from DB
		_, err = h.st.Get(pr.ID, "alice")
		if err == nil {
			t.Error("paste should be gone from DB after delete")
		}

		// File gone from disk
		if filePath != "" {
			h.assertFileGone(filePath)
		}
	})

	t.Run("non-owner cannot delete", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice's"})
		bobSession := h.loginAs("bob")
		resp := h.postForm(bobSession, "/admin/paste/"+pr.ID+"/delete", "")
		defer resp.Body.Close()
		// Should not succeed — paste still exists
		_, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Error("alice's paste should still exist after bob tried to delete it")
		}
	})

	t.Run("admin can delete any paste", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{body: "bob's paste"})
		resp := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/delete", "")
		defer resp.Body.Close()
		_, err := h.st.Get(pr.ID, "bob")
		if err == nil {
			t.Error("admin should be able to delete bob's paste")
		}
	})
}

// ----------------------------------------------------------------------------
// Token management
// ----------------------------------------------------------------------------

func TestTokens(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("create and revoke api token", func(t *testing.T) {
		// Create via admin UI
		resp := h.postForm(aliceSession, "/admin/tokens", "kind=api&label=mytoken&owner=alice")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		// Fetch /admin/tokens once to get the show-once API token from the flash banner
		tokPage := h.get(aliceSession, "/admin/tokens")
		tokHTML := readBody(tokPage)
		tokPage.Body.Close()
		h.assertStatus(tokPage, http.StatusOK)
		const marker = `id="new-token-val"`
		idx := strings.Index(tokHTML, marker)
		if idx < 0 {
			t.Fatalf("expected show-once API token banner on /admin/tokens")
		}
		rest := tokHTML[idx:]
		gt := strings.IndexByte(rest, '>')
		lt := strings.Index(rest[gt+1:], "</span>")
		if gt < 0 || lt < 0 {
			t.Fatalf("could not parse new-token-val span")
		}
		rawToken := rest[gt+1 : gt+1+lt]

		// Second load must NOT contain the plaintext API token
		tokPage2 := h.get(aliceSession, "/admin/tokens")
		tokHTML2 := readBody(tokPage2)
		tokPage2.Body.Close()
		if strings.Contains(tokHTML2, rawToken) {
			t.Errorf("second GET /admin/tokens leaked plaintext API token")
		}

		// List tokens and find the new one's ID
		toks, err := h.ts.ListByOwner("alice")
		if err != nil {
			t.Fatalf("list tokens: %v", err)
		}
		var newTok *store.Token
		for i := range toks {
			if toks[i].Label.Valid && toks[i].Label.String == "mytoken" {
				newTok = &toks[i]
			}
		}
		if newTok == nil {
			t.Fatal("newly created token not found")
		}
		if newTok.Value != "" {
			t.Errorf("ListByOwner must not return plaintext API token value, got %q", newTok.Value)
		}

		// Token works for API
		r, _ := h.createPasteAPI(rawToken, pasteOpts{body: "via new token"})
		r.Body.Close()
		h.assertStatus(r, http.StatusOK)

		// Revoke
		revokeResp := h.postForm(aliceSession, fmt.Sprintf("/admin/tokens/%d/revoke", newTok.ID), "")
		defer revokeResp.Body.Close()
		h.assertRedirect(revokeResp)

		// Token no longer works
		r2, _ := h.createPasteAPI(rawToken, pasteOpts{body: "should fail"})
		r2.Body.Close()
		h.assertStatus(r2, http.StatusUnauthorized)
	})

	t.Run("inbox token is not accepted for API endpoint", func(t *testing.T) {
		r, _ := h.createPasteAPI(h.inboxToken, pasteOpts{body: "wrong kind"})
		defer r.Body.Close()
		h.assertStatus(r, http.StatusUnauthorized)
	})

	t.Run("create token with expiry", func(t *testing.T) {
		expired := h.seedExpiredToken("alice", store.TokenKindAPI)
		r, _ := h.createPasteAPI(expired, pasteOpts{body: "expired"})
		defer r.Body.Close()
		h.assertStatus(r, http.StatusUnauthorized)
	})
}

// ----------------------------------------------------------------------------
// User management (admin only)
// ----------------------------------------------------------------------------

func TestUserManagement(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")

	t.Run("admin can create new user", func(t *testing.T) {
		resp := h.postForm(aliceSession, "/admin/users", "username=charlie&password=charliepassword")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		// charlie can now log in
		c := h.client()
		loginResp := h.postForm(c, "/admin/login", "username=charlie&password=charliepassword")
		defer loginResp.Body.Close()
		h.assertRedirect(loginResp)
	})

	t.Run("non-admin cannot access users page", func(t *testing.T) {
		resp := h.get(bobSession, "/admin/users")
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("non-admin should not access /admin/users")
		}
	})

	t.Run("admin can change another user's password", func(t *testing.T) {
		resp := h.postForm(aliceSession, "/admin/users/bob/password",
			"new_password=newbobpw99&confirm_password=newbobpw99")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		// Bob can now log in with new password
		c := h.client()
		loginResp := h.postForm(c, "/admin/login", "username=bob&password=newbobpw99")
		defer loginResp.Body.Close()
		h.assertRedirect(loginResp)
	})

	t.Run("non-admin cannot change other user's password", func(t *testing.T) {
		// bob tries to change alice's password
		resp := h.postForm(bobSession, "/admin/users/alice/password",
			"new_password=hacked&confirm_password=hacked")
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Error("non-admin should not change another user's password")
		}
	})

	t.Run("admin can toggle admin status", func(t *testing.T) {
		// Make bob admin
		resp := h.postForm(aliceSession, "/admin/users/bob/toggle-admin", "admin=true")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		user, err := h.us.Get("bob")
		if err != nil {
			t.Fatalf("get bob: %v", err)
		}
		if !user.IsAdmin {
			t.Error("bob should now be admin")
		}

		// Revoke admin
		resp2 := h.postForm(aliceSession, "/admin/users/bob/toggle-admin", "admin=false")
		defer resp2.Body.Close()
		h.assertRedirect(resp2)

		user2, _ := h.us.Get("bob")
		if user2.IsAdmin {
			t.Error("bob should no longer be admin")
		}
	})
}

// ----------------------------------------------------------------------------
// Admin index — visibility and pagination
// ----------------------------------------------------------------------------

func TestAdminIndex(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")

	// Create pastes for both users, capture IDs
	var aliceIDs []string
	for i := 0; i < 3; i++ {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: fmt.Sprintf("alice paste %d", i)})
		aliceIDs = append(aliceIDs, pr.ID)
	}
	_, bobPR := h.createPasteAPI(h.bobToken, pasteOpts{body: "bob paste"})

	t.Run("non-admin sees only own pastes", func(t *testing.T) {
		resp := h.get(bobSession, "/admin")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)
		if strings.Contains(body, aliceIDs[0]) {
			t.Error("bob should not see alice's paste IDs")
		}
		if !strings.Contains(body, bobPR.ID) {
			t.Error("bob should see his own paste ID")
		}
	})

	t.Run("admin sees all pastes", func(t *testing.T) {
		resp := h.get(aliceSession, "/admin")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)
		if !strings.Contains(body, bobPR.ID) {
			t.Error("admin should see bob's paste ID")
		}
	})

	t.Run("all=1 mode returns AllMode banner", func(t *testing.T) {
		resp := h.get(aliceSession, "/admin?all=1")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)
		if !strings.Contains(body, "all pastes loaded") && !strings.Contains(body, "showing first") {
			t.Error("all=1 should show all-mode banner")
		}
	})
}

// ----------------------------------------------------------------------------
// Expiry management
// ----------------------------------------------------------------------------

func TestExpiry(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("extend adds days to expiry", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "extend me", ttlDays: 1})
		paste, _ := h.st.Get(pr.ID, "alice")
		before := paste.ExpiresAt.String

		resp := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/extend", "days=7")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		paste2, _ := h.st.Get(pr.ID, "alice")
		if paste2.ExpiresAt.String == before {
			t.Error("expiry should have changed after extend")
		}
	})

	t.Run("unexpire clears expiry", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "unexpire me", ttlDays: 1})

		resp := h.postForm(aliceSession, "/admin/paste/"+pr.ID+"/unexpire", "")
		defer resp.Body.Close()
		h.assertRedirect(resp)

		paste, _ := h.st.Get(pr.ID, "alice")
		if paste.ExpiresAt.Valid {
			t.Error("ExpiresAt should be cleared after unexpire")
		}
	})
}

// ----------------------------------------------------------------------------
// Reaper
// ----------------------------------------------------------------------------

func TestReaper(t *testing.T) {
	h := newHarness(t)

	t.Run("PurgeExpired removes paste and file from disk", func(t *testing.T) {
		// Create paste with content
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "reaped.txt",
			fileContent: []byte("to be reaped"),
		})

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		filePath := ""
		if paste.FilePath.Valid {
			filePath = paste.FilePath.String
		}

		// Manually expire it in the DB
		h.st.SetExpiry(pr.ID, time.Now().Add(-1*time.Hour))

		// Run purge
		purged, err := h.st.PurgeExpired()
		if err != nil {
			t.Fatalf("PurgeExpired: %v", err)
		}
		if purged == 0 {
			t.Error("expected at least 1 paste to be purged")
		}

		// Paste gone from DB
		_, err = h.st.Get(pr.ID, "alice")
		if err == nil {
			t.Error("paste should be gone after purge")
		}

		// File gone from disk
		if filePath != "" {
			h.assertFileGone(filePath)
		}
	})
}

// ----------------------------------------------------------------------------
// Content-type detection
// ----------------------------------------------------------------------------

func TestContentTypeDetection(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	cases := []struct {
		name            string
		filename        string
		content         []byte
		uploadType      string
		wantStoredType  string // substring
		wantRawType     string // substring
		wantDisposition string // "inline" or "attachment"
	}{
		{
			name: "ruby file stored as x-ruby, raw as text/plain",
			filename: "app.rb", content: []byte(`puts "hello"`),
			uploadType: "application/x-ruby",
			wantStoredType: "application/x-ruby", wantRawType: "text/plain", wantDisposition: "inline",
		},
		{
			name: "svg stored as image/svg+xml and served inline as text/plain by default",
			filename: "icon.svg", content: []byte(`<svg xmlns="http://www.w3.org/2000/svg"/>`),
			uploadType: "image/svg+xml",
			wantStoredType: "image/svg+xml", wantRawType: "text/plain; charset=utf-8", wantDisposition: "inline",
		},
		{
			name: "text file with octet-stream upload type gets sniffed as text/plain",
			filename: "notes.txt", content: []byte("plain text content here"),
			uploadType: "application/octet-stream",
			wantStoredType: "text/plain", wantRawType: "text/plain", wantDisposition: "inline",
		},
		{
			name: "binary data with octet-stream stays binary",
			filename: "data.bin", content: []byte{0x00, 0x01, 0x02, 0xFF, 0xFE, 0xFD, 0x00, 0x00},
			uploadType: "application/octet-stream",
			wantStoredType: "application/octet-stream", wantRawType: "application/octet-stream", wantDisposition: "attachment",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
				filename:    tc.filename,
				fileContent: tc.content,
				fileType:    tc.uploadType,
			})

			paste, err := h.st.Get(pr.ID, "alice")
			if err != nil {
				t.Fatalf("get paste: %v", err)
			}
			if tc.wantStoredType != "" && paste.ContentType.Valid {
				if !strings.Contains(paste.ContentType.String, tc.wantStoredType) {
					t.Errorf("stored content-type %q, want to contain %q",
						paste.ContentType.String, tc.wantStoredType)
				}
			}

			resp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
			defer resp.Body.Close()
			h.assertHeader(resp, "Content-Type", tc.wantRawType)
			h.assertHeader(resp, "Content-Disposition", tc.wantDisposition)
		})
	}
}

// ----------------------------------------------------------------------------
// Security invariants across endpoints
// ----------------------------------------------------------------------------

func TestSecurityInvariants(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
		filename: "test.txt", fileContent: []byte("test"), fileType: "text/plain",
	})

	rawEndpoints := []string{
		"/p/" + pr.ID + "/raw",
	}

	for _, path := range rawEndpoints {
		t.Run("CSP sandbox on "+path, func(t *testing.T) {
			resp := h.get(aliceSession, path)
			defer resp.Body.Close()
			h.assertHeader(resp, "Content-Security-Policy", "sandbox")
		})
		t.Run("nosniff on "+path, func(t *testing.T) {
			resp := h.get(aliceSession, path)
			defer resp.Body.Close()
			h.assertHeader(resp, "X-Content-Type-Options", "nosniff")
		})
	}

	t.Run("login cookie is HttpOnly", func(t *testing.T) {
		c := h.client()
		resp := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		defer resp.Body.Close()
		setCookie := resp.Header.Get("Set-Cookie")
		if !strings.Contains(strings.ToLower(setCookie), "httponly") {
			t.Errorf("Set-Cookie missing HttpOnly: %q", setCookie)
		}
	})

	t.Run("login cookie is SameSite=Lax", func(t *testing.T) {
		c := h.client()
		resp := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		defer resp.Body.Close()
		setCookie := resp.Header.Get("Set-Cookie")
		if !strings.Contains(strings.ToLower(setCookie), "samesite=lax") {
			t.Errorf("Set-Cookie missing SameSite=Lax: %q", setCookie)
		}
	})
}

// ----------------------------------------------------------------------------
// URL linkification on paste detail page
// ----------------------------------------------------------------------------

func TestPasteView_URLLinkification(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	viewBody := func(id string) string {
		resp := h.get(aliceSession, "/p/"+id)
		defer resp.Body.Close()
		return readBody(resp)
	}

	t.Run("bare https URL is linkified", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://example.com"})
		body := viewBody(pr.ID)
		if !strings.Contains(body, `href="https://example.com"`) {
			t.Errorf("expected linkified URL in body, got: %s", truncate(body, 500))
		}
	})

	t.Run("bare http URL is linkified", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "http://example.com/path?q=1"})
		body := viewBody(pr.ID)
		if !strings.Contains(body, `href="http://example.com/path?q=1"`) {
			t.Errorf("expected linkified URL in body, got: %s", truncate(body, 500))
		}
	})

	t.Run("URL with trailing newline linkifies just the URL", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://example.com\n"})
		body := viewBody(pr.ID)
		if !strings.Contains(body, `href="https://example.com"`) {
			t.Errorf("expected linkified URL in body, got: %s", truncate(body, 500))
		}
	})

	t.Run("URL followed by space and text linkifies only the URL", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://example.com see this site"})
		body := viewBody(pr.ID)
		if !strings.Contains(body, `href="https://example.com"`) {
			t.Errorf("expected linkified URL in body, got: %s", truncate(body, 500))
		}
		if !strings.Contains(body, ` see this site`) {
			t.Errorf("expected suffix text in body, got: %s", truncate(body, 500))
		}
	})

	t.Run("URL followed by newline and text linkifies only the URL", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://example.com\nsome description"})
		body := viewBody(pr.ID)
		if !strings.Contains(body, `href="https://example.com"`) {
			t.Errorf("expected linkified URL in body, got: %s", truncate(body, 500))
		}
		if !strings.Contains(body, "\nsome description") {
			t.Errorf("expected suffix text in body, got: %s", truncate(body, 500))
		}
	})

	t.Run("plain text is NOT linkified", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "just some text"})
		body := viewBody(pr.ID)
		if strings.Contains(body, "<a href=") {
			t.Errorf("expected no link for plain text paste, got: %s", truncate(body, 500))
		}
	})
}

// ----------------------------------------------------------------------------
// Direct URL links on admin index page
// ----------------------------------------------------------------------------

func TestAdminIndex_URLLinks(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")

	adminBody := func(c *http.Client, path string) string {
		resp := h.get(c, path)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		return readBody(resp)
	}

	sliceBetween := func(s, start, end string) string {
		i := strings.Index(s, start)
		if i == -1 {
			return ""
		}
		rest := s[i:]
		j := strings.Index(rest, end)
		if j == -1 {
			return rest
		}
		return rest[:j+len(end)]
	}

	sliceCard := func(s, id string) string {
		marker := `id="card-` + id + `"`
		i := strings.Index(s, marker)
		if i == -1 {
			return ""
		}
		rest := s[i:]
		tail := rest[len(marker):]
		cut := len(rest)
		for _, end := range []string{`class="card"`, `class="card card-expired"`, `class="pagination"`, `</main>`} {
			if j := strings.Index(tail, end); j != -1 && len(marker)+j < cut {
				cut = len(marker) + j
			}
		}
		return rest[:cut]
	}

	t.Run("URL paste shows direct url link in desktop row and mobile card", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://example.com/path?a=1&b=2\nextra note"})
		body := adminBody(aliceSession, "/admin")

		row := sliceBetween(body, `id="row-`+pr.ID+`"`, `</tr>`)
		if row == "" {
			t.Fatalf("missing desktop row for %s", pr.ID)
		}
		expectedDesktop := `<a class="share-link" href="https://example.com/path?a=1&amp;b=2" target="_blank" rel="noopener noreferrer" title="https://example.com/path?a=1&amp;b=2">url</a>`
		if !strings.Contains(row, expectedDesktop) {
			t.Errorf("expected direct url link in desktop row, got:\n%s", row)
		}
		if strings.Contains(row, `/p/`+pr.ID+`/raw`) {
			t.Errorf("did not expect /raw link in desktop row for URL paste, got:\n%s", row)
		}

		card := sliceCard(body, pr.ID)
		if card == "" {
			t.Fatalf("missing mobile card for %s", pr.ID)
		}
		expectedCard := `<a class="extend-btn" href="https://example.com/path?a=1&amp;b=2" target="_blank" rel="noopener noreferrer" title="https://example.com/path?a=1&amp;b=2">url</a>`
		if !strings.Contains(card, expectedCard) {
			t.Errorf("expected direct url link in mobile card, got:\n%s", card)
		}
		if strings.Contains(card, `/p/`+pr.ID+`/raw`) {
			t.Errorf("did not expect /raw link in mobile card for URL paste, got:\n%s", card)
		}

		// /p/{id}/raw itself must remain unchanged plain text with CSP sandbox
		rawResp := h.get(aliceSession, "/p/"+pr.ID+"/raw")
		defer rawResp.Body.Close()
		h.assertStatus(rawResp, http.StatusOK)
		h.assertHeader(rawResp, "Content-Type", "text/plain")
		h.assertHeader(rawResp, "Content-Security-Policy", "sandbox")
		if got := readBody(rawResp); got != "https://example.com/path?a=1&b=2\nextra note" {
			t.Errorf("unexpected /raw content: %q", got)
		}
	})

	t.Run("plain text, image, and syntax-highlighted files keep raw link", func(t *testing.T) {
		_, txtPR := h.createPasteAPI(h.aliceToken, pasteOpts{body: "not a url"})
		_, imgPR := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "pic.png", fileContent: []byte("\x89PNG\r\n\x1a\n"), fileType: "image/png",
		})
		_, mdPR := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "notes.md", fileContent: []byte("https://example.com/in-markdown\n"), fileType: "text/plain",
		})

		body := adminBody(aliceSession, "/admin")
		for _, id := range []string{txtPR.ID, imgPR.ID, mdPR.ID} {
			row := sliceBetween(body, `id="row-`+id+`"`, `</tr>`)
			if !strings.Contains(row, `<a class="share-link" href="/p/`+id+`/raw">raw</a>`) {
				t.Errorf("expected raw link for %s in desktop row, got:\n%s", id, row)
			}
			card := sliceCard(body, id)
			if !strings.Contains(card, `<a class="extend-btn" href="/p/`+id+`/raw">raw</a>`) {
				t.Errorf("expected raw link for %s in mobile card, got:\n%s", id, card)
			}
		}
	})

	t.Run("shared non-manageable URL paste shows url link on mobile card", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "http://shared.example.org/item"})
		req, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=bob"))
		req.Header.Set("Authorization", "Bearer "+h.aliceToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		shareResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("share request failed: %v", err)
		}
		shareResp.Body.Close()
		h.assertStatus(shareResp, http.StatusOK)

		body := adminBody(bobSession, "/admin")
		card := sliceCard(body, pr.ID)
		expected := `<a class="share-link" href="http://shared.example.org/item" target="_blank" rel="noopener noreferrer" title="http://shared.example.org/item">url</a>`
		if !strings.Contains(card, expected) {
			t.Errorf("expected direct url link in non-manageable mobile card, got:\n%s", truncate(card, 1200))
		}
	})

	t.Run("all=1 mode also renders direct url link", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "https://allmode.example.com"})
		body := adminBody(aliceSession, "/admin?all=1")
		row := sliceBetween(body, `id="row-`+pr.ID+`"`, `</tr>`)
		expected := `<a class="share-link" href="https://allmode.example.com" target="_blank" rel="noopener noreferrer" title="https://allmode.example.com">url</a>`
		if !strings.Contains(row, expected) {
			t.Errorf("expected direct url link in ?all=1 mode, got:\n%s", row)
		}
	})
}

func TestAdminIndex_Layout(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	_, txtPR := h.createPasteAPI(h.aliceToken, pasteOpts{body: "expiring text", ttlDays: 7})
	_, imgPR := h.createPasteAPI(h.aliceToken, pasteOpts{
		filename: "photo.png", fileContent: []byte("\x89PNG\r\n\x1a\n"), fileType: "image/png",
	})

	resp := h.get(aliceSession, "/admin")
	defer resp.Body.Close()
	h.assertStatus(resp, http.StatusOK)
	body := readBody(resp)

	// Desktop table merges visibility and sharing into access and gives width to title/file
	for _, want := range []string{`<th class="col-title">title/file</th>`, `<th>access</th>`, `class="access-cell"`} {
		if !strings.Contains(body, want) {
			t.Errorf("expected admin page to contain %q", want)
		}
	}
	for _, unwanted := range []string{`<th>visibility</th>`, `<th>sharing</th>`, `dot-menu`, `dot-btn`, `toggleDotMenu`} {
		if strings.Contains(body, unwanted) {
			t.Errorf("did not expect admin page to contain %q", unwanted)
		}
	}

	// Mobile card inlines all actions directly
	sliceCard := func(id string) string {
		marker := `id="card-` + id + `"`
		i := strings.Index(body, marker)
		if i == -1 {
			return ""
		}
		rest := body[i:]
		tail := rest[len(marker):]
		cut := len(rest)
		for _, end := range []string{`class="card"`, `class="card card-expired"`, `class="pagination"`, `</main>`} {
			if j := strings.Index(tail, end); j != -1 && len(marker)+j < cut {
				cut = len(marker) + j
			}
		}
		return rest[:cut]
	}

	txtCard := sliceCard(txtPR.ID)
	for _, want := range []string{
		`/p/` + txtPR.ID + `/raw`,
		`/p/` + txtPR.ID + `?edit=1`,
		`/admin/paste/` + txtPR.ID + `/share`,
		`id="cshare-` + txtPR.ID + `"`,
		`/admin/paste/` + txtPR.ID + `/extend`,
		`/admin/paste/` + txtPR.ID + `/unexpire`,
		`/admin/paste/` + txtPR.ID + `/delete`,
	} {
		if !strings.Contains(txtCard, want) {
			t.Errorf("text mobile card missing %q:\n%s", want, txtCard)
		}
	}

	imgCard := sliceCard(imgPR.ID)
	for _, want := range []string{
		`/p/` + imgPR.ID + `/raw`,
		`/p/` + imgPR.ID + `?rename=1`,
		`/admin/paste/` + imgPR.ID + `/share`,
		`/admin/paste/` + imgPR.ID + `/extend`,
		`/admin/paste/` + imgPR.ID + `/delete`,
	} {
		if !strings.Contains(imgCard, want) {
			t.Errorf("image mobile card missing %q:\n%s", want, imgCard)
		}
	}
	if strings.Contains(imgCard, `/unexpire`) {
		t.Errorf("non-expiring image card should not contain unexpire form")
	}
}

func TestAdminIndex_CheckboxResetOnReload(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "paste for selection test"})

	resp := h.get(aliceSession, "/admin")
	defer resp.Body.Close()
	h.assertStatus(resp, http.StatusOK)
	body := readBody(resp)

	// All bulk-selection checkboxes must set autocomplete="off" so browsers do
	// not restore positional checked state onto shifted rows after delete+reload.
	for _, want := range []string{
		`<input type="checkbox" id="select-all" autocomplete="off"`,
		`<input type="checkbox" class="row-cb" autocomplete="off"`,
		`<input type="checkbox" class="card-cb" autocomplete="off"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("expected admin page to contain %q", want)
		}
	}

	// Ensure the row for our paste exists and the page clears selection on
	// DOMContentLoaded and pageshow instead of adopting restored checked states.
	if !strings.Contains(body, `id="row-`+pr.ID+`"`) {
		t.Fatalf("missing row for paste %s", pr.ID)
	}
	if !strings.Contains(body, `document.addEventListener('DOMContentLoaded', clearSelection);`) {
		t.Error("expected DOMContentLoaded to call clearSelection")
	}
	if !strings.Contains(body, `window.addEventListener('pageshow', clearSelection);`) {
		t.Error("expected pageshow to call clearSelection")
	}
}
