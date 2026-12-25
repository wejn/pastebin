package tests

import (
	"net/http"
	"strings"
	"testing"

	"github.com/yourname/pbin/internal/auth"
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
