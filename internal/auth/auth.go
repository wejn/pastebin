package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/yourname/pbin/internal/config"
)

const (
	CookieName         = "_pbin"
	DefaultSessionTTL  = 7 * 24 * time.Hour
	MaxRefreshInterval = 12 * time.Hour
)

// Now returns the current time. Overridable in tests.
var Now = time.Now

type Session struct {
	Username string `json:"u"`
	Exp      int64  `json:"e"`
}

func replaceSessionCookie(w http.ResponseWriter, c *http.Cookie) {
	prefix := CookieName + "="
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

func SetSession(w http.ResponseWriter, user *config.User, secretKey string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = DefaultSessionTTL
	}
	s := Session{Username: user.Username, Exp: Now().Add(ttl).Unix()}
	val := sign(s, secretKey)
	replaceSessionCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(ttl.Seconds()),
	})
}

func ClearSession(w http.ResponseWriter) {
	replaceSessionCookie(w, &http.Cookie{
		Name:   CookieName,
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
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

func RefreshSession(w http.ResponseWriter, user *config.User, sess *Session, secretKey string, ttl time.Duration) {
	if w == nil || user == nil || !ShouldRefresh(sess, ttl) {
		return
	}
	SetSession(w, user, secretKey, ttl)
}

// ExtractBearer returns the raw Bearer token from the request, or "".
func ExtractBearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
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
