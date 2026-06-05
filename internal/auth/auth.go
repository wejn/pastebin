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

const cookieName = "_pbin"
const cookieTTL = 7 * 24 * time.Hour

type Session struct {
	Username string `json:"u"`
	Exp      int64  `json:"e"`
}

func SetSession(w http.ResponseWriter, user *config.User, secretKey string) {
	s := Session{Username: user.Username, Exp: time.Now().Add(cookieTTL).Unix()}
	val := sign(s, secretKey)
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(cookieTTL.Seconds()),
	})
}

func ClearSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:   cookieName,
		Value:  "",
		Path:   "/",
		MaxAge: -1,
	})
}

func GetSession(r *http.Request, secretKey string) *Session {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	s, ok := verify(c.Value, secretKey)
	if !ok {
		return nil
	}
	if time.Now().Unix() > s.Exp {
		return nil
	}
	return s
}

// BearerUser extracts a user from Authorization: Bearer <token> header.
func BearerUser(r *http.Request, cfg *config.Config) *config.User {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return nil
	}
	token := strings.TrimPrefix(h, "Bearer ")
	u, ok := cfg.UsersByToken[token]
	if !ok {
		return nil
	}
	return u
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
