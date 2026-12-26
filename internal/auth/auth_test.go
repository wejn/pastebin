package auth

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/wejn/pastebin/internal/config"
)

func TestSessionRefreshAndDedup(t *testing.T) {
	origNow := Now
	t.Cleanup(func() { Now = origNow })

	const secret = "test-secret-key-for-auth-unit-tests"
	user := &config.User{Username: "alice", PasswordHash: "$2a$10$hashone"}
	base := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	Now = func() time.Time { return base }

	t.Run("SetSession and GetSession respect custom TTL, Secure, and expiry", func(t *testing.T) {
		ttl := 2 * 24 * time.Hour
		rec := httptest.NewRecorder()
		SetSession(rec, user, secret, ttl, true)

		cookies := rec.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Name != CookieName {
			t.Fatalf("expected 1 %s cookie, got %+v", CookieName, cookies)
		}
		if cookies[0].MaxAge != int(ttl.Seconds()) {
			t.Errorf("MaxAge = %d, want %d", cookies[0].MaxAge, int(ttl.Seconds()))
		}
		if !cookies[0].Secure {
			t.Errorf("expected Secure cookie when secure=true")
		}
		if !cookies[0].HttpOnly {
			t.Errorf("expected HttpOnly cookie")
		}

		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(cookies[0])
		sess := GetSession(req, secret)
		if sess == nil || sess.Username != "alice" {
			t.Fatalf("expected valid session for alice, got %+v", sess)
		}
		if sess.Exp != base.Add(ttl).Unix() {
			t.Errorf("Exp = %d, want %d", sess.Exp, base.Add(ttl).Unix())
		}
		if !VerifyUser(sess, user, secret) {
			t.Errorf("expected VerifyUser true for matching password hash")
		}

		// Changing password hash invalidates the session
		rotated := &config.User{Username: "alice", PasswordHash: "$2a$10$hashtwo"}
		if VerifyUser(sess, rotated, secret) {
			t.Errorf("expected VerifyUser false after password hash change")
		}
		disabled := &config.User{Username: "alice", PasswordHash: ""}
		if VerifyUser(sess, disabled, secret) {
			t.Errorf("expected VerifyUser false for disabled user")
		}
		wrongUser := &config.User{Username: "bob", PasswordHash: user.PasswordHash}
		if VerifyUser(sess, wrongUser, secret) {
			t.Errorf("expected VerifyUser false for wrong user")
		}

		// Right at expiry is still valid (Now().Unix() > s.Exp)
		Now = func() time.Time { return base.Add(ttl) }
		if GetSession(req, secret) == nil {
			t.Errorf("expected session valid at exact expiry second")
		}
		// 1 second past expiry is invalid
		Now = func() time.Time { return base.Add(ttl + time.Second) }
		if GetSession(req, secret) != nil {
			t.Errorf("expected expired session after TTL")
		}
		Now = func() time.Time { return base }
	})

	t.Run("RefreshInterval caps at MaxRefreshInterval", func(t *testing.T) {
		cases := []struct {
			ttl  time.Duration
			want time.Duration
		}{
			{0, MaxRefreshInterval}, // DefaultSessionTTL = 7d, 7d/4 = 42h -> capped at 12h
			{7 * 24 * time.Hour, MaxRefreshInterval},
			{2 * 24 * time.Hour, 12 * time.Hour},
			{24 * time.Hour, 6 * time.Hour},
			{4 * time.Hour, 1 * time.Hour},
		}
		for _, tc := range cases {
			if got := RefreshInterval(tc.ttl); got != tc.want {
				t.Errorf("RefreshInterval(%v) = %v, want %v", tc.ttl, got, tc.want)
			}
		}
	})

	t.Run("ShouldRefresh boundary conditions", func(t *testing.T) {
		if ShouldRefresh(nil, DefaultSessionTTL) {
			t.Errorf("nil session should not refresh")
		}

		ttl := 7 * 24 * time.Hour
		s := &Session{Username: "alice", Exp: base.Add(ttl).Unix()}

		// Just issued
		Now = func() time.Time { return base }
		if ShouldRefresh(s, ttl) {
			t.Errorf("freshly issued session should not refresh")
		}
		// 1s before interval
		Now = func() time.Time { return base.Add(MaxRefreshInterval - time.Second) }
		if ShouldRefresh(s, ttl) {
			t.Errorf("session before refresh interval should not refresh")
		}
		// Exactly at interval
		Now = func() time.Time { return base.Add(MaxRefreshInterval) }
		if !ShouldRefresh(s, ttl) {
			t.Errorf("session at refresh interval should refresh")
		}
		// Near expiry
		Now = func() time.Time { return base.Add(ttl - time.Second) }
		if !ShouldRefresh(s, ttl) {
			t.Errorf("session near expiry should refresh")
		}
		// Expired
		Now = func() time.Time { return base.Add(ttl) }
		if ShouldRefresh(s, ttl) {
			t.Errorf("expired session should not refresh")
		}

		// Short custom TTL (1 day -> 6h interval)
		shortTTL := 24 * time.Hour
		shortSess := &Session{Username: "alice", Exp: base.Add(shortTTL).Unix()}
		Now = func() time.Time { return base.Add(6*time.Hour - time.Second) }
		if ShouldRefresh(shortSess, shortTTL) {
			t.Errorf("short TTL session before 6h should not refresh")
		}
		Now = func() time.Time { return base.Add(6 * time.Hour) }
		if !ShouldRefresh(shortSess, shortTTL) {
			t.Errorf("short TTL session at 6h should refresh")
		}
		Now = func() time.Time { return base }
	})

	t.Run("RefreshSession and replaceSessionCookie deduplicate _pbin cookie", func(t *testing.T) {
		ttl := 7 * 24 * time.Hour
		rec := httptest.NewRecorder()
		SetSession(rec, user, secret, ttl, false)
		origCookie := rec.Result().Cookies()[0]

		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(origCookie)

		// Before refresh interval: no Set-Cookie emitted
		Now = func() time.Time { return base.Add(time.Hour) }
		sess := GetSession(req, secret)
		rec2 := httptest.NewRecorder()
		RefreshSession(rec2, user, sess, secret, ttl, false)
		if len(rec2.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("expected no Set-Cookie before interval, got %v", rec2.Header().Values("Set-Cookie"))
		}

		// After refresh interval: Set-Cookie emitted, preserving unrelated cookies
		Now = func() time.Time { return base.Add(13 * time.Hour) }
		sess = GetSession(req, secret)
		rec3 := httptest.NewRecorder()
		http.SetCookie(rec3, &http.Cookie{Name: "pbin_theme", Value: "light", Path: "/"})
		RefreshSession(rec3, user, sess, secret, ttl, false)
		RefreshSession(rec3, user, sess, secret, ttl, false)
		pbinCount := 0
		themeCount := 0
		for _, v := range rec3.Header().Values("Set-Cookie") {
			if strings.HasPrefix(v, CookieName+"=") {
				pbinCount++
			}
			if strings.HasPrefix(v, "pbin_theme=") {
				themeCount++
			}
		}
		if pbinCount != 1 || themeCount != 1 {
			t.Errorf("expected 1 %s and 1 pbin_theme cookie, got %v", CookieName, rec3.Header().Values("Set-Cookie"))
		}

		// ClearSession after RefreshSession removes the refreshed _pbin cookie
		ClearSession(rec3, false)
		pbinCookies := 0
		for _, c := range rec3.Result().Cookies() {
			if c.Name == CookieName {
				pbinCookies++
				if c.MaxAge >= 0 || c.Value != "" {
					t.Errorf("expected cleared cookie, got %+v", c)
				}
			}
		}
		if pbinCookies != 1 {
			t.Errorf("expected exactly 1 cleared %s cookie, got %d (%v)", CookieName, pbinCookies, rec3.Header().Values("Set-Cookie"))
		}
		Now = func() time.Time { return base }
	})

	t.Run("VerifyUser rejects Disabled user", func(t *testing.T) {
		rec := httptest.NewRecorder()
		SetSession(rec, user, secret, DefaultSessionTTL, false)
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(rec.Result().Cookies()[0])
		sess := GetSession(req, secret)
		disabled := &config.User{Username: "alice", PasswordHash: user.PasswordHash, Disabled: true}
		if VerifyUser(sess, disabled, secret) {
			t.Errorf("expected VerifyUser false for disabled user even with PasswordHash set")
		}
	})

	t.Run("RefreshSessionWithMaxAge preserves Iat/Jti and enforces absolute cap", func(t *testing.T) {
		ttl := 24 * time.Hour
		maxAge := 36 * time.Hour
		Now = func() time.Time { return base }
		rec := httptest.NewRecorder()
		SetSession(rec, user, secret, ttl, false)
		origCookie := rec.Result().Cookies()[0]
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(origCookie)
		origSess := GetSession(req, secret)
		if origSess.Iat != base.Unix() || origSess.Jti == "" {
			t.Fatalf("expected Iat and Jti set on new session, got %+v", origSess)
		}

		// At T0+18h: refreshes, clamps Exp to T0+36h, preserves Iat and Jti
		Now = func() time.Time { return base.Add(18 * time.Hour) }
		rec2 := httptest.NewRecorder()
		RefreshSessionWithMaxAge(rec2, user, origSess, secret, ttl, maxAge, false)
		refreshedCookies := rec2.Result().Cookies()
		if len(refreshedCookies) != 1 {
			t.Fatalf("expected refreshed cookie, got %+v", refreshedCookies)
		}
		req2 := httptest.NewRequest("GET", "/", nil)
		req2.AddCookie(refreshedCookies[0])
		refSess := GetSession(req2, secret)
		if refSess == nil {
			t.Fatalf("expected valid refreshed session")
		}
		if refSess.Iat != origSess.Iat || refSess.Jti != origSess.Jti {
			t.Errorf("refresh must preserve Iat/Jti: orig=%+v ref=%+v", origSess, refSess)
		}
		if refSess.Exp != base.Add(maxAge).Unix() {
			t.Errorf("Exp = %d, want clamped %d", refSess.Exp, base.Add(maxAge).Unix())
		}
		if !IsWithinMaxAge(refSess, maxAge) {
			t.Errorf("expected IsWithinMaxAge true before maxAge")
		}

		// Past maxAge: IsWithinMaxAge returns false
		Now = func() time.Time { return base.Add(maxAge + time.Second) }
		if IsWithinMaxAge(refSess, maxAge) {
			t.Errorf("expected IsWithinMaxAge false after maxAge")
		}
		Now = func() time.Time { return base }
	})

	t.Run("SetFlashCookie and PopFlashCookie are one-time, user-bound, and encrypted", func(t *testing.T) {
		Now = func() time.Time { return base }
		rec := httptest.NewRecorder()
		SetFlashCookie(rec, "_pbin_newtok", "/admin/tokens", "alice", "secret-api-tok", secret, false)
		ck := rec.Result().Cookies()[0]
		if strings.Contains(ck.Value, "secret-api-tok") {
			t.Errorf("flash cookie leaked plaintext secret: %q", ck.Value)
		}
		if strings.Contains(ck.Value, base64.RawURLEncoding.EncodeToString([]byte("secret-api-tok"))) {
			t.Errorf("flash cookie leaked base64 secret: %q", ck.Value)
		}

		// Wrong user rejected
		reqWrong := httptest.NewRequest("GET", "/admin/tokens", nil)
		reqWrong.AddCookie(ck)
		if v := PopFlashCookie(httptest.NewRecorder(), reqWrong, "_pbin_newtok", "/admin/tokens", "bob", secret, false); v != "" {
			t.Errorf("expected empty string for wrong user, got %q", v)
		}

		req := httptest.NewRequest("GET", "/admin/tokens", nil)
		req.AddCookie(ck)
		recPop := httptest.NewRecorder()
		got := PopFlashCookie(recPop, req, "_pbin_newtok", "/admin/tokens", "alice", secret, false)
		if got != "secret-api-tok" {
			t.Errorf("PopFlashCookie = %q, want secret-api-tok", got)
		}
		if cleared := recPop.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge >= 0 {
			t.Errorf("expected flash cookie cleared after pop, got %+v", cleared)
		}

		// Tampered value rejected
		tampered := *ck
		tampered.Value = ck.Value + "x"
		reqBad := httptest.NewRequest("GET", "/admin/tokens", nil)
		reqBad.AddCookie(&tampered)
		if v := PopFlashCookie(httptest.NewRecorder(), reqBad, "_pbin_newtok", "/admin/tokens", "alice", secret, false); v != "" {
			t.Errorf("expected empty string for tampered flash cookie, got %q", v)
		}

		// Expired flash rejected
		Now = func() time.Time { return base.Add(61 * time.Second) }
		reqExp := httptest.NewRequest("GET", "/admin/tokens", nil)
		reqExp.AddCookie(ck)
		if v := PopFlashCookie(httptest.NewRecorder(), reqExp, "_pbin_newtok", "/admin/tokens", "alice", secret, false); v != "" {
			t.Errorf("expected empty string for expired flash cookie, got %q", v)
		}
		Now = func() time.Time { return base }
	})
}

func TestExtractBearer(t *testing.T) {
	cases := []struct {
		header string
		want   string
	}{
		{"", ""},
		{"Bearer tok123", "tok123"},
		{"bearer tok123", "tok123"},
		{"BEARER tok123", "tok123"},
		{"Bearer   tok123  ", "tok123"},
		{"Bearer ", ""},
		{"Bearer", ""},
		{"Basic dXNlcjpwYXNz", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		if got := ExtractBearer(req); got != tc.want {
			t.Errorf("ExtractBearer(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}
