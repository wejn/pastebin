package tests

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/yourname/pbin/internal/auth"
)

func findCookie(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func countSetCookies(resp *http.Response, name string) int {
	n := 0
	for _, v := range resp.Header.Values("Set-Cookie") {
		if strings.HasPrefix(v, name+"=") {
			n++
		}
	}
	return n
}

func TestSessionSlidingRefresh(t *testing.T) {
	origNow := auth.Now
	t.Cleanup(func() { auth.Now = origNow })

	base := time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
	auth.Now = func() time.Time { return base }

	h := newHarness(t)
	_, alicePaste := h.createPasteAPI(h.aliceToken, pasteOpts{body: "private note"})

	t.Run("active session refreshes periodically and survives past original TTL", func(t *testing.T) {
		c := h.client()
		loginResp := h.postForm(c, "/admin/login", "username=alice&password=alicepw")
		loginResp.Body.Close()
		h.assertRedirect(loginResp)
		loginCookie := findCookie(loginResp, auth.CookieName)
		if loginCookie == nil || loginCookie.MaxAge != int(auth.DefaultSessionTTL.Seconds()) {
			t.Fatalf("unexpected login cookie: %+v", loginCookie)
		}

		// T0 + 1h: 200 OK, no Set-Cookie
		auth.Now = func() time.Time { return base.Add(time.Hour) }
		r1 := h.get(c, "/admin")
		r1.Body.Close()
		h.assertStatus(r1, http.StatusOK)
		if findCookie(r1, auth.CookieName) != nil {
			t.Errorf("did not expect refresh at T0+1h")
		}

		// T0 + 13h: 200 OK, refreshed Set-Cookie
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		r2 := h.get(c, "/admin")
		r2.Body.Close()
		h.assertStatus(r2, http.StatusOK)
		refreshed := findCookie(r2, auth.CookieName)
		if refreshed == nil || refreshed.Value == loginCookie.Value {
			t.Fatalf("expected refreshed session cookie at T0+13h, got %+v", refreshed)
		}

		// T0 + 14h: 200 OK, no Set-Cookie
		auth.Now = func() time.Time { return base.Add(14 * time.Hour) }
		r3 := h.get(c, "/admin")
		r3.Body.Close()
		h.assertStatus(r3, http.StatusOK)
		if findCookie(r3, auth.CookieName) != nil {
			t.Errorf("did not expect refresh at T0+14h")
		}

		// T0 + 7d + 6h (past original 7d expiry, within 7d of T0+13h refresh): still logged in & refreshes again
		auth.Now = func() time.Time { return base.Add(7*24*time.Hour + 6*time.Hour) }
		r4 := h.get(c, "/admin")
		r4.Body.Close()
		h.assertStatus(r4, http.StatusOK)
		if findCookie(r4, auth.CookieName) == nil {
			t.Errorf("expected refreshed cookie at T0+7d+6h")
		}
	})

	t.Run("refresh works on /p/{id} and /api/paste/{id}, not on bearer or static assets", func(t *testing.T) {
		auth.Now = func() time.Time { return base }
		c := h.loginAs("alice")

		// Static asset & favicon at T0 + 13h do NOT refresh
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		for _, path := range []string{"/static/imgedit.js", "/favicon.ico"} {
			r := h.get(c, path)
			r.Body.Close()
			if findCookie(r, auth.CookieName) != nil {
				t.Errorf("static path %s should not refresh session cookie", path)
			}
		}

		// Bearer request does NOT emit Set-Cookie
		rb := h.getBearer(h.aliceToken, "/p/"+alicePaste.ID)
		rb.Body.Close()
		if findCookie(rb, auth.CookieName) != nil {
			t.Errorf("bearer request should not emit session cookie")
		}

		// /p/{id} via session refreshes (and emits only 1 cookie despite calling resolveUser twice)
		rp := h.get(c, "/p/"+alicePaste.ID)
		rp.Body.Close()
		h.assertStatus(rp, http.StatusOK)
		if n := countSetCookies(rp, auth.CookieName); n != 1 {
			t.Errorf("expected 1 Set-Cookie on /p/{id}, got %d", n)
		}

		// /api/paste/{id} via session refreshes
		auth.Now = func() time.Time { return base.Add(26 * time.Hour) }
		ra, _ := h.editPaste(c, "", alicePaste.ID, map[string]string{"title": "Refreshed"})
		h.assertStatus(ra, http.StatusOK)
		if n := countSetCookies(ra, auth.CookieName); n != 1 {
			t.Errorf("expected 1 Set-Cookie on PUT /api/paste/{id}, got %d", n)
		}
	})

	t.Run("inactive session expires after full TTL", func(t *testing.T) {
		auth.Now = func() time.Time { return base }
		c := h.loginAs("alice")

		auth.Now = func() time.Time { return base.Add(7*24*time.Hour + time.Minute) }
		r := h.get(c, "/admin")
		r.Body.Close()
		h.assertRedirect(r)
		if findCookie(r, auth.CookieName) != nil {
			t.Errorf("expired session should not refresh")
		}
	})

	t.Run("logout, password change, and disabled user clear session instead of refreshing", func(t *testing.T) {
		// Logout at T0 + 13h
		auth.Now = func() time.Time { return base }
		c1 := h.loginAs("bob")
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		lo := h.postForm(c1, "/admin/logout", "")
		lo.Body.Close()
		h.assertRedirect(lo)
		if n := countSetCookies(lo, auth.CookieName); n != 1 {
			t.Fatalf("expected 1 cookie on logout, got %d", n)
		}
		if ck := findCookie(lo, auth.CookieName); ck == nil || ck.MaxAge >= 0 {
			t.Errorf("expected cleared cookie on logout, got %+v", ck)
		}

		// Self password change at T0 + 13h clears instead of keeping refreshed cookie
		auth.Now = func() time.Time { return base }
		c2 := h.loginAs("bob")
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		pw := h.postForm(c2, "/admin/users/bob/password", "current_password=bobpw&new_password=newbobpw1&confirm_password=newbobpw1")
		pw.Body.Close()
		h.assertRedirect(pw)
		if n := countSetCookies(pw, auth.CookieName); n != 1 {
			t.Fatalf("expected 1 cookie on self password change, got %d (%v)", n, pw.Header.Values("Set-Cookie"))
		}
		if ck := findCookie(pw, auth.CookieName); ck == nil || ck.MaxAge >= 0 {
			t.Errorf("expected cleared cookie on password change, got %+v", ck)
		}

		// Disabled user at T0 + 13h is cleared and redirected (re-login with newbobpw1)
		auth.Now = func() time.Time { return base }
		c3 := h.client()
		lr := h.postForm(c3, "/admin/login", "username=bob&password=newbobpw1")
		lr.Body.Close()
		if _, err := h.us.Disable("bob"); err != nil {
			t.Fatalf("disable bob: %v", err)
		}
		auth.Now = func() time.Time { return base.Add(13 * time.Hour) }
		dr := h.get(c3, "/admin")
		dr.Body.Close()
		h.assertRedirect(dr)
		if n := countSetCookies(dr, auth.CookieName); n != 1 {
			t.Fatalf("expected 1 cookie for disabled user, got %d", n)
		}
		if ck := findCookie(dr, auth.CookieName); ck == nil || ck.MaxAge >= 0 {
			t.Errorf("expected cleared cookie for disabled user, got %+v", ck)
		}
	})

	t.Run("custom SessionTTLDays sets cookie MaxAge and refresh interval", func(t *testing.T) {
		auth.Now = func() time.Time { return base }
		h2 := newHarnessWithSessionTTL(t, 1) // 1 day -> 6h refresh interval
		c := h2.client()
		lr := h2.postForm(c, "/admin/login", "username=alice&password=alicepw")
		lr.Body.Close()
		ck := findCookie(lr, auth.CookieName)
		if ck == nil || ck.MaxAge != 86400 {
			t.Fatalf("expected MaxAge=86400 for 1-day TTL, got %+v", ck)
		}

		// At T0 + 5h: no refresh
		auth.Now = func() time.Time { return base.Add(5 * time.Hour) }
		r1 := h2.get(c, "/admin")
		r1.Body.Close()
		h2.assertStatus(r1, http.StatusOK)
		if findCookie(r1, auth.CookieName) != nil {
			t.Errorf("did not expect refresh at 5h for 1-day TTL")
		}

		// At T0 + 6h: refreshes
		auth.Now = func() time.Time { return base.Add(6 * time.Hour) }
		r2 := h2.get(c, "/admin")
		r2.Body.Close()
		h2.assertStatus(r2, http.StatusOK)
		if rck := findCookie(r2, auth.CookieName); rck == nil || rck.MaxAge != 86400 {
			t.Errorf("expected refresh with MaxAge=86400 at 6h for 1-day TTL, got %+v", rck)
		}
	})
}
