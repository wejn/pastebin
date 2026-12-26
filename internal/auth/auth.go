package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/wejn/pastebin/internal/config"
)

const (
	CookieName           = "_pbin"
	DefaultSessionTTL    = 7 * 24 * time.Hour
	DefaultSessionMaxAge = 30 * 24 * time.Hour
	MaxRefreshInterval   = 12 * time.Hour
)

// Now returns the current time. Overridable in tests.
var Now = time.Now

type Session struct {
	Username string `json:"u"`
	Exp      int64  `json:"e"`
	Iat      int64  `json:"i,omitempty"`
	Jti      string `json:"j,omitempty"`
	Version  string `json:"v,omitempty"`
}

func newJTI() string {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func passwordVersion(passwordHash, secretKey string) string {
	mac := hmac.New(sha256.New, []byte(secretKey))
	mac.Write([]byte("pwv:" + passwordHash))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:9])
}

func replaceCookie(w http.ResponseWriter, c *http.Cookie) {
	prefix := c.Name + "="
	existing := w.Header().Values("Set-Cookie")
	if len(existing) > 0 {
		filtered := make([]string, 0, len(existing))
		for _, v := range existing {
			if !strings.HasPrefix(v, prefix) {
				filtered = append(filtered, v)
			}
		}
		if len(filtered) == 0 {
			w.Header().Del("Set-Cookie")
		} else {
			w.Header()["Set-Cookie"] = filtered
		}
	}
	http.SetCookie(w, c)
}

func writeSessionCookie(w http.ResponseWriter, s Session, secretKey string, maxAgeSeconds int, secure bool) {
	val := sign(s, secretKey)
	replaceCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAgeSeconds,
	})
}

func SetSession(w http.ResponseWriter, user *config.User, secretKey string, ttl time.Duration, secure bool) {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	now := Now()
	s := Session{
		Username: user.Username,
		Exp:      now.Add(ttl).Unix(),
		Iat:      now.Unix(),
		Jti:      newJTI(),
		Version:  passwordVersion(user.PasswordHash, secretKey),
	}
	writeSessionCookie(w, s, secretKey, int(ttl.Seconds()), secure)
}

func ClearSession(w http.ResponseWriter, secure bool) {
	replaceCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// VerifyUser checks that the session matches an active user whose password has not changed.
func VerifyUser(s *Session, user *config.User, secretKey string) bool {
	if s == nil || user == nil || user.Disabled || user.PasswordHash == "" || s.Username != user.Username {
		return false
	}
	return hmac.Equal([]byte(s.Version), []byte(passwordVersion(user.PasswordHash, secretKey)))
}

// IsWithinMaxAge reports whether s has not exceeded its absolute maximum lifetime.
func IsWithinMaxAge(s *Session, maxAge time.Duration) bool {
	if s == nil {
		return false
	}
	if maxAge <= 0 {
		maxAge = DefaultSessionMaxAge
	}
	if s.Iat == 0 {
		return true
	}
	return Now().Unix() <= s.Iat+int64(maxAge.Seconds())
}

func GetSession(r *http.Request, secretKey string) *Session {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	s, ok := verify(c.Value, secretKey)
	if !ok {
		return nil
	}
	if Now().Unix() > s.Exp {
		return nil
	}
	return s
}

func RefreshInterval(ttl time.Duration) time.Duration {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	d := ttl / 4
	if d > MaxRefreshInterval {
		return MaxRefreshInterval
	}
	return d
}

func ShouldRefresh(s *Session, ttl time.Duration) bool {
	if s == nil {
		return false
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	remaining := time.Unix(s.Exp, 0).Sub(Now())
	return remaining > 0 && remaining <= ttl-RefreshInterval(ttl)
}

func RefreshSession(w http.ResponseWriter, user *config.User, sess *Session, secretKey string, ttl time.Duration, secure bool) {
	RefreshSessionWithMaxAge(w, user, sess, secretKey, ttl, DefaultSessionMaxAge, secure)
}

// RefreshSessionWithMaxAge extends a session's expiry while preserving its Iat and Jti,
// clamped to Iat + maxAge so sessions cannot live indefinitely.
func RefreshSessionWithMaxAge(w http.ResponseWriter, user *config.User, sess *Session, secretKey string, ttl, maxAge time.Duration, secure bool) {
	if w == nil || user == nil || !ShouldRefresh(sess, ttl) {
		return
	}
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	if maxAge <= 0 {
		maxAge = DefaultSessionMaxAge
	}
	now := Now()
	nowUnix := now.Unix()
	newExp := now.Add(ttl).Unix()
	if sess.Iat > 0 {
		absExp := sess.Iat + int64(maxAge.Seconds())
		if newExp > absExp {
			newExp = absExp
		}
	}
	if newExp <= sess.Exp {
		return
	}
	maxAgeSec := int(newExp - nowUnix)
	if maxAgeSec <= 0 {
		return
	}
	updated := Session{
		Username: user.Username,
		Exp:      newExp,
		Iat:      sess.Iat,
		Jti:      sess.Jti,
		Version:  passwordVersion(user.PasswordHash, secretKey),
	}
	if updated.Iat == 0 {
		updated.Iat = nowUnix
	}
	if updated.Jti == "" {
		updated.Jti = newJTI()
	}
	writeSessionCookie(w, updated, secretKey, maxAgeSec, secure)
}

type flashPayload struct {
	Name string `json:"n"`
	User string `json:"u,omitempty"`
	Val  string `json:"v"`
	Exp  int64  `json:"e"`
}

func flashAEAD(secretKey string) cipher.AEAD {
	key := sha256.Sum256([]byte("flash-enc:" + secretKey))
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		panic("aes.NewCipher failed: " + err.Error())
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		panic("cipher.NewGCM failed: " + err.Error())
	}
	return aead
}

// SetFlashCookie sets a short-lived AES-256-GCM encrypted HttpOnly cookie bound
// to username for one-time secret display.
func SetFlashCookie(w http.ResponseWriter, name, path, username, val, secretKey string, secure bool) {
	p := flashPayload{
		Name: name,
		User: username,
		Val:  val,
		Exp:  Now().Add(60 * time.Second).Unix(),
	}
	raw, _ := json.Marshal(p)
	aead := flashAEAD(secretKey)
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	sealed := aead.Seal(nonce, nonce, raw, []byte(name))
	replaceCookie(w, &http.Cookie{
		Name:     name,
		Value:    base64.RawURLEncoding.EncodeToString(sealed),
		Path:     path,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   60,
	})
}

// ClearFlashCookie expires a flash cookie immediately.
func ClearFlashCookie(w http.ResponseWriter, name, path string, secure bool) {
	replaceCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// PopFlashCookie decrypts, verifies, and returns a flash cookie's value for username,
// clearing the cookie immediately.
func PopFlashCookie(w http.ResponseWriter, r *http.Request, name, path, username, secretKey string, secure bool) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	ClearFlashCookie(w, name, path, secure)
	sealed, err := base64.RawURLEncoding.DecodeString(c.Value)
	if err != nil {
		return ""
	}
	aead := flashAEAD(secretKey)
	ns := aead.NonceSize()
	if len(sealed) < ns {
		return ""
	}
	raw, err := aead.Open(nil, sealed[:ns], sealed[ns:], []byte(name))
	if err != nil {
		return ""
	}
	var p flashPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return ""
	}
	if p.Name != name || p.User != username || Now().Unix() > p.Exp {
		return ""
	}
	return p.Val
}

// ExtractBearer returns the raw Bearer token from the request, or "".
// The scheme is matched case-insensitively per RFC 9110 / RFC 6750.
func ExtractBearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if h == "" {
		return ""
	}
	scheme, rest, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(rest)
}

func sign(s Session, key string) string {
	payload, _ := json.Marshal(s)
	b64 := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(b64))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return b64 + "." + sig
}

func verify(val, key string) (*Session, bool) {
	parts := strings.SplitN(val, ".", 2)
	if len(parts) != 2 {
		return nil, false
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(parts[0]))
	expected := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var s Session
	if err := json.Unmarshal(payload, &s); err != nil {
		return nil, false
	}
	return &s, true
}
