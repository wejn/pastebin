package server

import (
	"archive/zip"
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/fnv"
	"html/template"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"log"
	"math"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/skip2/go-qrcode"
	"github.com/wejn/pastebin/internal/auth"
	"github.com/wejn/pastebin/internal/config"
	"github.com/wejn/pastebin/internal/store"
	"golang.org/x/crypto/bcrypt"
	_ "golang.org/x/image/bmp"
	_ "golang.org/x/image/tiff"
	_ "golang.org/x/image/webp"
)

const (
	multipartMemLimit = 4 << 20
	maxTTLDays        = 3650
	newTokenFlashName = "_pbin_newtok"
	maxTitleRunes        = 256
	maxLabelRunes        = 128
	maxLinkifyURLLen     = 2048
	maxInlineRenderBytes = 2 * 1024 * 1024
)

type ctxKey int

const cspNonceKey ctxKey = iota

type Server struct {
	cfg               *config.Config
	store             *store.Store
	tokens            *store.TokenStore
	users             *store.UserStore
	mux               *http.ServeMux
	sandboxBaseURL    string
	sandboxHost       string
	sandboxMux        *http.ServeMux
	csrf              *http.CrossOriginProtection
	trustedProxies    []netip.Prefix
	loginLimiter          *rateLimiter
	loginUserLimiter      *rateLimiter
	loginAccountLimiter   *rateLimiter
	passwordChangeLimiter *rateLimiter
	inboxLimiter          *rateLimiter
	inboxTokenLimiter     *rateLimiter
	inboxFailLimiter      *rateLimiter
	bearerFailLimiter     *rateLimiter
	bcryptSem             chan struct{}
	uploadSem             chan struct{}
	inboxUploadSem        chan struct{}
	sandboxSem            chan struct{}
	renderSem             chan struct{}
	diffSem               chan struct{}
	pasteLocks            [64]sync.Mutex
	tmpls                 *template.Template
	logger                *log.Logger
}

func New(cfg *config.Config, st *store.Store, ts *store.TokenStore, us *store.UserStore) (*Server, error) {
	trusted, err := config.ParseTrustedProxies(cfg.TrustedProxies)
	if err != nil {
		return nil, err
	}
	csrf := http.NewCrossOriginProtection()
	if cfg.BaseURL != "" {
		if u, err := url.Parse(cfg.BaseURL); err == nil && u.Scheme != "" && u.Host != "" {
			_ = csrf.AddTrustedOrigin(strings.ToLower(u.Scheme) + "://" + canonicalOriginHost(u.Scheme, u.Host))
		}
	}
	bcryptSlots := runtime.NumCPU()
	if bcryptSlots < 2 {
		bcryptSlots = 2
	}
	if bcryptSlots > 8 {
		bcryptSlots = 8
	}
	s := &Server{
		cfg:                   cfg,
		store:                 st,
		tokens:                ts,
		users:                 us,
		mux:                   http.NewServeMux(),
		csrf:                  csrf,
		trustedProxies:        trusted,
		loginLimiter:          newRateLimiter(20, time.Minute, 4096),
		loginUserLimiter:      newRateLimiter(10, time.Minute, 4096),
		loginAccountLimiter:   newRateLimiter(60, time.Minute, 4096),
		passwordChangeLimiter: newRateLimiter(10, time.Minute, 4096),
		inboxLimiter:          newRateLimiter(cfg.InboxRateLimit(), time.Minute, 4096),
		inboxTokenLimiter:     newRateLimiter(cfg.InboxTokenDailyLimit(), 24*time.Hour, 4096),
		inboxFailLimiter:      newRateLimiter(30, time.Minute, 4096),
		bearerFailLimiter:     newRateLimiter(30, time.Minute, 4096),
		bcryptSem:             make(chan struct{}, bcryptSlots),
		uploadSem:             make(chan struct{}, 4),
		inboxUploadSem:        make(chan struct{}, 2),
		sandboxSem:            make(chan struct{}, 8),
		renderSem:             make(chan struct{}, 8),
		diffSem:               make(chan struct{}, 4),
		logger:                log.Default(),
	}
	if cfg.SandboxBaseURL != "" {
		su, err := url.Parse(cfg.SandboxBaseURL)
		if err != nil || (su.Scheme != "http" && su.Scheme != "https") || su.Host == "" || (su.Path != "" && su.Path != "/") || su.RawQuery != "" || su.Fragment != "" {
			return nil, fmt.Errorf("invalid sandbox_base_url %q", cfg.SandboxBaseURL)
		}
		s.sandboxBaseURL = strings.TrimRight(cfg.SandboxBaseURL, "/")
		s.sandboxHost = canonicalOriginHost(su.Scheme, su.Host)
		s.initSandboxMux()
	}

	tmpls, err := template.New("").Funcs(template.FuncMap{
		"fmtTime": func(s string) string {
			if len(s) < 16 {
				return s
			}
			return strings.Replace(s[:16], "T", " ", 1)
		},
		"fmtSize": func(n int64) string {
			switch {
			case n < 1024:
				return fmt.Sprintf("%dB", n)
			case n < 1_048_576:
				return fmt.Sprintf("%.1fK", float64(n)/1024)
			default:
				return fmt.Sprintf("%.1fM", float64(n)/1_048_576)
			}
		},
		"fileIcon": func(ct string) string {
			switch {
			case strings.HasPrefix(ct, "image/"):
				return "🖼"
			case strings.HasPrefix(ct, "video/"):
				return "🎬"
			case strings.HasPrefix(ct, "audio/"):
				return "🎵"
			case strings.Contains(ct, "pdf"):
				return "📄"
			case strings.Contains(ct, "zip"), strings.Contains(ct, "archive"):
				return "📦"
			default:
				return "📎"
			}
		},
		"add1":    func(n int) int { return n + 1 },
		"staticV": staticVersion,
		"sub1": func(n int) int { return n - 1 },
		"pageRange": func(cur, total int) []int {
			if total <= 0 {
				return nil
			}
			if total <= 100 {
				pages := make([]int, total)
				for i := range pages {
					pages[i] = i + 1
				}
				return pages
			}
			pages := make([]int, 0, 53)
			pages = append(pages, 1)
			start := cur - 25
			if start < 2 {
				start = 2
			}
			end := cur + 25
			if end > total-1 {
				end = total - 1
			}
			for i := start; i <= end; i++ {
				pages = append(pages, i)
			}
			pages = append(pages, total)
			return pages
		},
		"not":       func(b bool) bool { return !b },
		"or":        func(a, b bool) bool { return a || b },
		"isExpired": func(t store.Token) bool { return t.IsExpired() },
		"isPastExpiry": func(s sql.NullString) bool {
			if !s.Valid || s.String == "" {
				return false
			}
			exp, err := time.Parse(time.RFC3339, s.String)
			if err != nil {
				return false
			}
			return time.Now().After(exp)
		},
	}).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	s.tmpls = tmpls

	s.mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin", http.StatusFound)
	})
	s.mux.HandleFunc("GET /inbox/{token}", s.inboxPage)
	s.mux.HandleFunc("POST /inbox/{token}", s.inboxCreate)
	s.mux.HandleFunc("POST /api/paste", s.apiCreate)
	s.mux.HandleFunc("PUT /api/paste/{id}", s.apiUpdate)
	s.mux.HandleFunc("PUT /api/paste/{id}/image", s.apiImageUpdate)
	s.mux.HandleFunc("DELETE /api/paste/{id}", s.apiDelete)
	s.mux.HandleFunc("GET /api/paste/{id}/revisions", s.apiRevisionList)
	s.mux.HandleFunc("DELETE /api/paste/{id}/revisions", s.apiRevisionsPurge)
	s.mux.HandleFunc("GET /api/paste/{id}/revisions/{rev}", s.apiRevisionGet)
	s.mux.HandleFunc("POST /api/paste/{id}/restore/{rev}", s.apiRevisionRestore)
	s.mux.HandleFunc("POST /api/paste/{id}/share", s.apiShareAdd)
	s.mux.HandleFunc("DELETE /api/paste/{id}/share/{username}", s.apiShareRemove)
	s.mux.HandleFunc("GET /api/paste/{id}/share", s.apiShareList)
	s.mux.HandleFunc("GET /p/{id}", s.pasteShow)
	s.mux.HandleFunc("GET /p/{id}/raw", s.pasteRaw)
	s.mux.HandleFunc("GET /p/{id}/download", s.pasteDownload)
	s.mux.HandleFunc("GET /p/{id}/qr", s.pasteQR)
	s.mux.HandleFunc("GET /admin/login", s.adminLoginPage)
	s.mux.HandleFunc("POST /admin/login", s.adminDoLogin)
	s.mux.HandleFunc("POST /admin/logout", s.adminLogout)
	s.mux.HandleFunc("GET /admin", s.adminIndex)
	s.mux.HandleFunc("PUT /admin/paste/{id}", s.adminUpdate)
	s.mux.HandleFunc("DELETE /admin/paste/{id}", s.adminDelete)
	s.mux.HandleFunc("POST /admin/paste/{id}/delete", s.adminDelete)
	s.mux.HandleFunc("POST /admin/paste/{id}/extend", s.adminExtend)
	s.mux.HandleFunc("POST /admin/paste/{id}/unexpire", s.adminUnexpire)
	s.mux.HandleFunc("GET /admin/paste/{id}/share", s.adminSharePage)
	s.mux.HandleFunc("POST /admin/paste/{id}/share", s.adminShareAdd)
	s.mux.HandleFunc("DELETE /admin/paste/{id}/share/{username}", s.adminShareRemove)
	s.mux.HandleFunc("POST /admin/paste/{id}/share/{username}/revoke", s.adminShareRemove)
	s.mux.HandleFunc("GET /admin/tokens", s.adminTokensPage)
	s.mux.HandleFunc("POST /admin/tokens", s.adminTokenCreate)
	s.mux.HandleFunc("POST /admin/tokens/{id}/revoke", s.adminTokenRevoke)
	s.mux.HandleFunc("GET /admin/users", s.adminUsersPage)
	s.mux.HandleFunc("POST /admin/users", s.adminUserCreate)
	s.mux.HandleFunc("POST /admin/users/{username}/password", s.adminUserSetPassword)
	s.mux.HandleFunc("POST /admin/users/{username}/toggle-admin", s.adminUserToggleAdmin)
	s.mux.HandleFunc("POST /admin/users/{username}/disable", s.adminUserDisable)
	s.mux.HandleFunc("GET /static/{file}", s.serveStatic)
	s.mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		data, _ := staticFS.ReadFile("static/favicon.svg")
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data)
	})
	s.mux.HandleFunc("GET /apple-touch-icon.png", func(w http.ResponseWriter, r *http.Request) {
		data, _ := staticFS.ReadFile("static/apple-touch-icon.png")
		w.Header().Set("Content-Type", "image/png")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(data)
	})

	return s, nil
}

// SetLogger replaces the server's logger. Pass a logger writing to io.Discard
// to suppress all access/error output (useful in tests).
func (s *Server) SetLogger(l *log.Logger) { s.logger = l }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.isSandboxHost(r) {
		s.SandboxHandler().ServeHTTP(w, r)
		return
	}
	s.loggingMiddleware(s.securityHeadersMiddleware(s.csrf.Handler(s.mux))).ServeHTTP(w, r)
}

func newCSPNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func cspNonce(r *http.Request) string {
	if r == nil {
		return ""
	}
	if v, ok := r.Context().Value(cspNonceKey).(string); ok {
		return v
	}
	return ""
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nonce := newCSPNonce()
		r = r.WithContext(context.WithValue(r.Context(), cspNonceKey, nonce))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		// same-origin still strips Referer on cross-origin requests while preserving
		// the Origin header on same-origin form POSTs (no-referrer causes browsers
		// to send Origin: null, breaking CrossOriginProtection on plain-HTTP hosts).
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'nonce-"+nonce+"'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

func isInboxPath(p string) bool {
	cleaned := strings.ToLower(path.Clean("/" + p))
	return cleaned == "/inbox" || strings.HasPrefix(cleaned, "/inbox/") || strings.Contains(cleaned, "/inbox/")
}

func hasSigQueryParam(query string) bool {
	lower := strings.ToLower(query)
	if strings.HasPrefix(lower, "sig=") || strings.Contains(lower, "&sig=") || strings.Contains(lower, ";sig=") {
		return true
	}
	for _, part := range strings.FieldsFunc(query, func(r rune) bool { return r == '&' || r == ';' }) {
		key := part
		if eq := strings.IndexByte(part, '='); eq >= 0 {
			key = part[:eq]
		}
		if key == "" {
			continue
		}
		unesc, err := url.QueryUnescape(key)
		if err != nil {
			return true
		}
		if strings.EqualFold(unesc, "sig") {
			return true
		}
	}
	return false
}

func redactRequestURI(decodedPath, rawURI string) string {
	if isInboxPath(decodedPath) {
		return "/inbox/[redacted]"
	}
	rawPath := rawURI
	rawQuery := ""
	if q := strings.IndexByte(rawURI, '?'); q >= 0 {
		rawPath = rawURI[:q]
		rawQuery = rawURI[q+1:]
	}
	if isInboxPath(rawPath) || strings.Contains(strings.ToLower(rawURI), "/inbox/") {
		return "/inbox/[redacted]"
	}
	if unesc, err := url.PathUnescape(rawPath); err == nil && isInboxPath(unesc) {
		return "/inbox/[redacted]"
	}
	if rawQuery != "" && hasSigQueryParam(rawQuery) {
		return rawPath + "?[redacted]"
	}
	return rawURI
}

func formatContentDisposition(dispType, name string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		return r
	}, name)

	var ascii strings.Builder
	nonASCII := false
	for i := 0; i < len(clean); i++ {
		b := clean[i]
		if b >= 0x80 {
			nonASCII = true
			ascii.WriteByte('_')
		} else if b == '\\' || b == '"' {
			ascii.WriteByte('\\')
			ascii.WriteByte(b)
		} else {
			ascii.WriteByte(b)
		}
	}

	out := dispType + `; filename="` + ascii.String() + `"`
	if nonASCII {
		encoded := strings.ReplaceAll(url.QueryEscape(clean), "+", "%20")
		out += "; filename*=UTF-8''" + encoded
	}
	return out
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	if err := s.tmpls.ExecuteTemplate(w, name, data); err != nil {
		s.logger.Printf("template %s error: %v", name, err)
	}
}

// responseWriter wraps http.ResponseWriter to capture the status code written
// by the handler. WriteHeader must be called explicitly; if the handler writes
// body bytes without calling WriteHeader first, Go's net/http calls it
// implicitly with 200 — we mirror that behaviour.
type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	if rw.status == 0 {
		rw.status = http.StatusOK
	}
	return rw.ResponseWriter.Write(b)
}

// loggingMiddleware logs each request in the format:
//
//	2006/01/02 15:04:05 METHOD /path status duration remote_ip
func (s *Server) loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w}
		next.ServeHTTP(rw, r)
		status := rw.status
		if status == 0 {
			status = http.StatusOK
		}
		s.logger.Printf("%s %s %d %s %s",
			r.Method,
			redactRequestURI(r.URL.Path, r.URL.RequestURI()),
			status,
			time.Since(start).Round(time.Millisecond),
			s.clientIP(r),
		)
	})
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	file := r.PathValue("file")
	data, err := staticFS.ReadFile("static/" + file)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasSuffix(file, ".js"):
		w.Header().Set("Content-Type", "application/javascript")
	case strings.HasSuffix(file, ".css"):
		w.Header().Set("Content-Type", "text/css")
	default:
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Write(data)
}

// isTrustedProxy reports whether remoteAddr is loopback or matches cfg.TrustedProxies.
func (s *Server) isTrustedProxy(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, p := range s.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// lastForwardedProto returns the rightmost non-empty comma-delimited token
// from all X-Forwarded-Proto header lines.
func lastForwardedProto(r *http.Request) string {
	vals := r.Header.Values("X-Forwarded-Proto")
	for i := len(vals) - 1; i >= 0; i-- {
		parts := strings.Split(vals[i], ",")
		for j := len(parts) - 1; j >= 0; j-- {
			if p := strings.TrimSpace(parts[j]); p != "" {
				return p
			}
		}
	}
	return ""
}

// isSecureRequest reports whether the request arrived over HTTPS (directly, via config,
// or via X-Forwarded-Proto from a trusted proxy).
func (s *Server) isSecureRequest(r *http.Request) bool {
	if strings.HasPrefix(strings.ToLower(s.cfg.BaseURL), "https://") || r.TLS != nil {
		return true
	}
	return s.isTrustedProxy(r.RemoteAddr) && strings.EqualFold(lastForwardedProto(r), "https")
}

// resolveUser returns the authenticated user from a Bearer token or session cookie.
// Always reads from DB so password/admin/disable changes take effect immediately.
// When authenticated via session cookie, refreshes the cookie if due.
func (s *Server) resolveUser(w http.ResponseWriter, r *http.Request) *config.User {
	u, _, _ := s.resolveAuth(w, r)
	return u
}

// resolveAuth returns (user, apiTokenID, bearerThrottled).
// Authorization header auth and session cookie auth are mutually exclusive: if
// any non-empty Authorization header is present and does not validate as an API
// Bearer token, this returns (nil, nil, ...) immediately without falling through
// to cookies.
func (s *Server) resolveAuth(w http.ResponseWriter, r *http.Request) (*config.User, *int64, bool) {
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" {
		ipKey := rateLimitKey(s.clientIP(r))
		if !s.bearerFailLimiter.check(ipKey) {
			return nil, nil, true
		}
		if raw := auth.ExtractBearer(r); raw != "" {
			if tok, err := s.tokens.Lookup(raw); err == nil && tok.Kind == store.TokenKindAPI {
				if u, err := s.users.Get(tok.Owner); err == nil && !u.Disabled {
					id := tok.ID
					return u, &id, false
				}
			}
		}
		s.bearerFailLimiter.record(ipKey)
		return nil, nil, false
	}
	sess := auth.GetSession(r, s.cfg.SecretKey)
	if sess == nil {
		return nil, nil, false
	}
	if !auth.IsWithinMaxAge(sess, s.cfg.SessionMaxAge()) {
		return nil, nil, false
	}
	if revoked, err := s.users.IsSessionRevoked(sess.Jti); err != nil || revoked {
		return nil, nil, false
	}
	u, err := s.users.Get(sess.Username)
	if err != nil || !auth.VerifyUser(sess, u, s.cfg.SecretKey) {
		return nil, nil, false
	}
	if w != nil {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	auth.RefreshSessionWithMaxAge(w, u, sess, s.cfg.SecretKey, s.cfg.SessionTTL(), s.cfg.SessionMaxAge(), s.isSecureRequest(r))
	return u, nil, false
}

// getPasteWithUser fetches a paste and returns the resolved user (may be nil).
func (s *Server) getPasteWithUser(id string, w http.ResponseWriter, r *http.Request) (*store.Paste, *config.User, error) {
	user := s.resolveUser(w, r)
	if user != nil {
		if user.IsAdmin {
			p, err := s.store.GetAdmin(id)
			return p, user, err
		}
		p, err := s.store.Get(id, user.Username)
		return p, user, err
	}
	p, err := s.store.GetPublic(id)
	return p, nil, err
}

// getPaste fetches a paste, respecting the requesting user's access level.
func (s *Server) getPaste(id string, w http.ResponseWriter, r *http.Request) (*store.Paste, error) {
	p, _, err := s.getPasteWithUser(id, w, r)
	return p, err
}

// getOwnedPaste fetches a paste owned by user (or any paste for admin).
// For non-admins, expired pastes return store.ErrExpired.
func (s *Server) getOwnedPaste(id string, user *config.User) (*store.Paste, error) {
	if user.IsAdmin {
		return s.store.GetAdmin(id)
	}
	_, err := s.store.GetOwned(id, user.Username)
	if err != nil {
		return nil, err
	}
	return s.store.Get(id, user.Username)
}

// inboxPage renders a public upload form for a given inbox token.
func (s *Server) inboxPage(w http.ResponseWriter, r *http.Request) {
	ipKey := rateLimitKey(s.clientIP(r))
	if !s.inboxFailLimiter.check(ipKey) {
		http.Error(w, "too many attempts, try again later", http.StatusTooManyRequests)
		return
	}
	raw := r.PathValue("token")
	tok, err := s.tokens.Lookup(raw)
	if err != nil || tok.Kind != store.TokenKindInbox {
		s.inboxFailLimiter.record(ipKey)
		http.Error(w, "invalid inbox token", http.StatusNotFound)
		return
	}
	if u, err := s.users.Get(tok.Owner); err != nil || u.Disabled {
		s.inboxFailLimiter.record(ipKey)
		http.Error(w, "invalid inbox token", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "inbox.html", map[string]interface{}{
		"Token":    raw,
		"Username": tok.Owner,
		"Nonce":    cspNonce(r),
	})
}

func (s *Server) lockPaste(id string) func() {
	h := fnv.New32a()
	h.Write([]byte(id))
	mu := &s.pasteLocks[h.Sum32()%uint32(len(s.pasteLocks))]
	mu.Lock()
	return mu.Unlock
}

func (s *Server) limitBody(w http.ResponseWriter, r *http.Request, maxBytes int64) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
}

func (s *Server) multipartMaxMemory() int64 {
	const goNonFileOverhead = 10 << 20
	need := s.cfg.MaxFileSize - goNonFileOverhead + 64*1024
	if need > multipartMemLimit {
		return need
	}
	return min(s.cfg.MaxFileSize+1024, multipartMemLimit)
}

func isMaxBytesError(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe) || errors.Is(err, multipart.ErrMessageTooLarge)
}

func safeExt(filename string) string {
	ext := filepath.Ext(filename)
	if len(ext) < 2 || len(ext) > 16 || ext[0] != '.' || strings.Contains(ext, "..") {
		return ""
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return ""
		}
	}
	return ext
}

func parseTTLDays(raw string) (int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, true
	}
	days, err := strconv.Atoi(s)
	if err != nil || days < 0 || days > maxTTLDays {
		return 0, false
	}
	return days, true
}

// inboxCreate handles unauthenticated uploads via a per-user inbox token.
// POST /inbox/{token}
// Accepts same fields as /api/paste except public (always private).
func parseFormOrMultipart(r *http.Request, maxMem int64) error {
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "multipart/") {
		return r.ParseMultipartForm(maxMem)
	}
	return r.ParseForm()
}

func (s *Server) hasFreeDisk(incomingBytes int64) bool {
	minFree := s.cfg.MinFreeDiskBytes()
	if minFree == 0 {
		return true
	}
	avail, err := freeDiskBytes(s.cfg.UploadsDir)
	if err != nil {
		s.logger.Printf("statfs %s: %v", s.cfg.UploadsDir, err)
		return true
	}
	need := minFree
	if incomingBytes > 0 {
		inc := uint64(incomingBytes)
		if inc > math.MaxUint64-need {
			return false
		}
		need += inc
	}
	return avail >= need
}

func (s *Server) inboxCreate(w http.ResponseWriter, r *http.Request) {
	ipKey := rateLimitKey(s.clientIP(r))
	if !s.inboxFailLimiter.check(ipKey) {
		jsonErr(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	if !s.inboxLimiter.allow(ipKey) {
		jsonErr(w, http.StatusTooManyRequests, "too many inbox uploads, try again later")
		return
	}
	raw := r.PathValue("token")
	tok, err := s.tokens.Lookup(raw)
	if err != nil || tok.Kind != store.TokenKindInbox {
		s.inboxFailLimiter.record(ipKey)
		jsonErr(w, http.StatusUnauthorized, "invalid inbox token")
		return
	}
	owner := tok.Owner
	if u, err := s.users.Get(owner); err != nil || u.Disabled {
		s.inboxFailLimiter.record(ipKey)
		jsonErr(w, http.StatusUnauthorized, "invalid inbox token")
		return
	}
	if !s.inboxTokenLimiter.allow(strconv.FormatInt(tok.ID, 10)) {
		jsonErr(w, http.StatusTooManyRequests, "too many uploads for this inbox token, try again later")
		return
	}
	if !s.hasFreeDisk(0) {
		jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
		return
	}
	relUpload, ok := s.acquireInboxUpload(r.Context())
	if !ok {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
		return
	}
	defer relUpload()

	s.limitBody(w, r, s.cfg.MaxFileSize+64*1024)
	if err := parseFormOrMultipart(r, s.multipartMaxMemory()); err != nil {
		if isMaxBytesError(err) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		jsonErr(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			r.MultipartForm.RemoveAll()
		}
	}()

	title := sanitizeTextMeta(postFormValue(r, "title"))
	if utf8.RuneCountInString(title) > maxTitleRunes {
		jsonErr(w, http.StatusBadRequest, fmt.Sprintf("title too long (max %d characters)", maxTitleRunes))
		return
	}

	ttlDays, ok := parseTTLDays(postFormValue(r, "ttl_days"))
	if !ok {
		jsonErr(w, http.StatusBadRequest, fmt.Sprintf("ttl_days must be between 0 and %d", maxTTLDays))
		return
	}

	pasteID := newID()
	bucket := filepath.Join(s.cfg.UploadsDir, owner, pasteID[:2])
	if err := os.MkdirAll(bucket, 0700); err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot create upload dir")
		return
	}

	var filePath, filename, contentType string
	var fileSize int64
	stored := false
	defer func() {
		if !stored && filePath != "" {
			os.Remove(filePath)
		}
	}()

	mf, mh, merr := r.FormFile("file")
	bodyText := postFormValue(r, "body")

	switch {
	case merr == nil:
		defer mf.Close()
		if mh.Size > s.cfg.MaxFileSize {
			jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		if !s.hasFreeDisk(mh.Size) {
			jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
			return
		}
		cleanName := sanitizeFilename(mh.Filename)
		if cleanName == "" {
			cleanName = pasteID
		}
		ext := safeExt(cleanName)
		dest := filepath.Join(bucket, pasteID+ext)
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		filePath = dest
		written, err := io.Copy(f, io.LimitReader(mf, s.cfg.MaxFileSize+1))
		if err != nil {
			f.Close()
			if isMaxBytesError(err) {
				jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
				return
			}
			jsonErr(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		if written > s.cfg.MaxFileSize {
			f.Close()
			jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		if err := f.Close(); err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		filename = cleanName
		contentType = resolveContentType(mh.Header.Get("Content-Type"), cleanName, dest)
		fileSize = written

	case bodyText != "":
		bodyLen := int64(len(bodyText))
		if bodyLen > s.cfg.MaxFileSize {
			jsonErr(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		if !s.hasFreeDisk(bodyLen) {
			jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
			return
		}
		customName := sanitizeFilename(postFormValue(r, "filename"))
		ext := ".txt"
		printable := isPrintableText(bodyText)
		if !printable {
			ext = ".bin"
			contentType = "application/octet-stream"
		} else if customName != "" {
			if !isAllowedTextEditFilename(customName) {
				jsonErr(w, http.StatusUnprocessableEntity, "filename extension is not text-based")
				return
			}
			if e := safeExt(customName); e != "" {
				ext = e
			}
			contentType = resolveEditedContentType(customName, "text/plain; charset=utf-8")
		} else {
			contentType = "text/plain; charset=utf-8"
		}
		dest := filepath.Join(bucket, pasteID+ext)
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		filePath = dest
		if _, err := io.WriteString(f, bodyText); err != nil {
			f.Close()
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		if err := f.Close(); err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		if customName != "" && printable {
			filename = customName
		} else {
			filename = pasteID + ext
		}
		fileSize = bodyLen

	default:
		jsonErr(w, http.StatusUnprocessableEntity, "provide body or file")
		return
	}

	p := store.CreateParams{
		ID:            pasteID,
		Owner:         owner,
		Title:         title,
		Filename:      filename,
		ContentType:   contentType,
		FilePath:      filePath,
		FileSize:      fileSize,
		Public:        false, // inbox pastes are always private
		SourceTokenID: &tok.ID,
	}
	if ttlDays > 0 {
		p.ExpiresAt = time.Now().Add(time.Duration(ttlDays) * 24 * time.Hour)
	}
	if err := s.store.Create(p); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	stored = true
	base := s.baseURL(r)
	jsonOK(w, map[string]string{"id": p.ID, "url": base + "/p/" + p.ID})
}

// ---- API -------------------------------------------------------------------

func (s *Server) apiCreate(w http.ResponseWriter, r *http.Request) {
	user, tokenID := s.requireBearerWithToken(w, r)
	if user == nil {
		return
	}
	if !s.hasFreeDisk(0) {
		jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
		return
	}
	relUpload, ok := s.acquireUpload(r.Context())
	if !ok {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
		return
	}
	defer relUpload()
	s.limitBody(w, r, s.cfg.MaxFileSize+64*1024)
	if err := parseFormOrMultipart(r, s.multipartMaxMemory()); err != nil {
		if isMaxBytesError(err) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		jsonErr(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			r.MultipartForm.RemoveAll()
		}
	}()

	title := sanitizeTextMeta(postFormValue(r, "title"))
	if utf8.RuneCountInString(title) > maxTitleRunes {
		jsonErr(w, http.StatusBadRequest, fmt.Sprintf("title too long (max %d characters)", maxTitleRunes))
		return
	}

	ttlDays, ok := parseTTLDays(postFormValue(r, "ttl_days"))
	if !ok {
		jsonErr(w, http.StatusBadRequest, fmt.Sprintf("ttl_days must be between 0 and %d", maxTTLDays))
		return
	}

	pasteID := newID()
	bucket := filepath.Join(s.cfg.UploadsDir, user.Username, pasteID[:2])
	if err := os.MkdirAll(bucket, 0700); err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot create upload dir")
		return
	}

	var filePath, filename, contentType string
	var fileSize int64
	stored := false
	defer func() {
		if !stored && filePath != "" {
			os.Remove(filePath)
		}
	}()

	mf, mh, merr := r.FormFile("file")
	bodyText := postFormValue(r, "body")

	switch {
	case merr == nil:
		// File upload
		defer mf.Close()
		if mh.Size > s.cfg.MaxFileSize {
			jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		if !s.hasFreeDisk(mh.Size) {
			jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
			return
		}
		cleanName := sanitizeFilename(mh.Filename)
		if cleanName == "" {
			cleanName = pasteID
		}
		ext := safeExt(cleanName)
		dest := filepath.Join(bucket, pasteID+ext)
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		filePath = dest
		written, err := io.Copy(f, io.LimitReader(mf, s.cfg.MaxFileSize+1))
		if err != nil {
			f.Close()
			if isMaxBytesError(err) {
				jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
				return
			}
			jsonErr(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		if written > s.cfg.MaxFileSize {
			f.Close()
			jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
			return
		}
		if err := f.Close(); err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot write file")
			return
		}
		filename = cleanName
		contentType = resolveContentType(mh.Header.Get("Content-Type"), cleanName, dest)
		fileSize = written

	case bodyText != "":
		// Text/body upload — write to disk, detect content type from bytes/filename
		bodyLen := int64(len(bodyText))
		if bodyLen > s.cfg.MaxFileSize {
			jsonErr(w, http.StatusRequestEntityTooLarge, "body too large")
			return
		}
		if !s.hasFreeDisk(bodyLen) {
			jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
			return
		}
		customName := sanitizeFilename(postFormValue(r, "filename"))
		ext := ".txt"
		printable := isPrintableText(bodyText)
		if !printable {
			ext = ".bin"
			contentType = "application/octet-stream"
		} else if customName != "" {
			if !isAllowedTextEditFilename(customName) {
				jsonErr(w, http.StatusUnprocessableEntity, "filename extension is not text-based")
				return
			}
			if e := safeExt(customName); e != "" {
				ext = e
			}
			contentType = resolveEditedContentType(customName, "text/plain; charset=utf-8")
		} else {
			contentType = "text/plain; charset=utf-8"
		}
		dest := filepath.Join(bucket, pasteID+ext)
		f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		filePath = dest
		if _, err := io.WriteString(f, bodyText); err != nil {
			f.Close()
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		if err := f.Close(); err != nil {
			jsonErr(w, http.StatusInternalServerError, "cannot store file")
			return
		}
		if customName != "" && printable {
			filename = customName
		} else {
			filename = pasteID + ext
		}
		fileSize = bodyLen

	default:
		jsonErr(w, http.StatusUnprocessableEntity, "provide body or file")
		return
	}

	p := store.CreateParams{
		ID:            pasteID,
		Owner:         user.Username,
		Title:         title,
		Filename:      filename,
		ContentType:   contentType,
		FilePath:      filePath,
		FileSize:      fileSize,
		Public:        truthy(postFormValue(r, "public")),
		SourceTokenID: tokenID,
	}
	if ttlDays > 0 {
		p.ExpiresAt = time.Now().Add(time.Duration(ttlDays) * 24 * time.Hour)
	}
	if err := s.store.Create(p); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	stored = true
	base := s.baseURL(r)
	jsonOK(w, map[string]string{"id": p.ID, "url": base + "/p/" + p.ID})
}

func (s *Server) apiUpdate(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	paste, err := s.getOwnedPaste(id, user)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	relUpload, ok := s.acquireUpload(r.Context())
	if !ok {
		jsonErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
		return
	}
	defer relUpload()
	maxEditBytes := min(s.cfg.MaxFileSize, int64(maxInlineRenderBytes))
	s.limitBody(w, r, maxEditBytes+64*1024)
	if err := parseFormOrMultipart(r, min(maxEditBytes+1024, multipartMemLimit)); err != nil {
		if isMaxBytesError(err) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		jsonErr(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			r.MultipartForm.RemoveAll()
		}
	}()

	unlock := s.lockPaste(id)
	defer unlock()
	paste, err = s.getOwnedPaste(id, user)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}

	if !isEditableText(paste) {
		if postFormHas(r, "body") {
			jsonErr(w, http.StatusUnprocessableEntity, "paste is not editable text")
			return
		}
		titleVal, hasTitle := postFormField(r, "title")
		fnVal, hasFilename := postFormField(r, "filename")
		if !hasTitle && !hasFilename {
			jsonErr(w, http.StatusBadRequest, "provide title or filename")
			return
		}

		newTitle := paste.Title.String
		if hasTitle {
			newTitle = sanitizeTextMeta(titleVal)
			if utf8.RuneCountInString(newTitle) > maxTitleRunes {
				jsonErr(w, http.StatusBadRequest, fmt.Sprintf("title too long (max %d characters)", maxTitleRunes))
				return
			}
		}

		newFilename := paste.Filename.String
		if hasFilename {
			trimmed := strings.TrimSpace(fnVal)
			if trimmed != "" {
				clean := sanitizeFilename(trimmed)
				if clean == "" {
					jsonErr(w, http.StatusBadRequest, "invalid filename")
					return
				}
				// Guard against turning a binary or image paste into a falsely-detected text/markdown/zip paste.
				if clean != paste.Filename.String {
					if isTextExtension(clean) || isMarkdownPaste(clean, "") || detectHlLang(clean, "") != "" {
						jsonErr(w, http.StatusUnprocessableEntity, "cannot rename non-text paste to a text filename")
						return
					}
					if !isZipFile(paste.ContentType, paste.Filename) && isZipFile(sql.NullString{}, sql.NullString{String: clean, Valid: true}) {
						jsonErr(w, http.StatusUnprocessableEntity, "cannot rename non-zip paste to a zip filename")
						return
					}
				}
				newFilename = clean
			}
		}

		changed := newTitle != paste.Title.String || newFilename != paste.Filename.String
		if !changed {
			maxRev, _ := s.store.MaxRevision(id)
			jsonOK(w, map[string]interface{}{
				"ok":      true,
				"id":      paste.ID,
				"changed": false,
				"rev":     maxRev + 1,
				"url":     s.baseURL(r) + "/p/" + paste.ID,
			})
			return
		}

		newRev, err := s.store.Update(id, user.Username, user.IsAdmin, store.UpdateParams{
			Title:            newTitle,
			Filename:         newFilename,
			ContentType:      paste.ContentType.String,
			FileSize:         paste.FileSize.Int64,
			Body:             nil,
			EditedBy:         user.Username,
			SaveRevision:     false,
			PreserveFileSize: !paste.FilePath.Valid && !paste.FileSize.Valid,
		})
		if err != nil {
			s.writeStoreErrJSON(w, err)
			return
		}

		jsonOK(w, map[string]interface{}{
			"ok":      true,
			"id":      paste.ID,
			"changed": true,
			"rev":     newRev,
			"url":     s.baseURL(r) + "/p/" + paste.ID,
		})
		return
	}

	bodyVal, hasBody := postFormField(r, "body")
	if hasBody {
		if int64(len(bodyVal)) > maxEditBytes {
			jsonErr(w, http.StatusRequestEntityTooLarge, "body too large (max 2 MB for text edits)")
			return
		}
		if !isPrintableText(bodyVal) {
			jsonErr(w, http.StatusUnprocessableEntity, "binary content not allowed in text edit")
			return
		}
		existingTooLarge := false
		if paste.FilePath.Valid {
			if paste.FileSize.Valid && paste.FileSize.Int64 > maxInlineRenderBytes {
				existingTooLarge = true
			} else if st, err := os.Stat(paste.FilePath.String); err == nil && st.Size() > maxInlineRenderBytes {
				existingTooLarge = true
			}
		} else if int64(len(paste.Body.String)) > maxInlineRenderBytes {
			existingTooLarge = true
		}
		if existingTooLarge {
			jsonErr(w, http.StatusRequestEntityTooLarge, "paste too large for text edit (max 2 MB; rename only or upload a new paste)")
			return
		}
	}

	newTitle := paste.Title.String
	if titleVal, ok := postFormField(r, "title"); ok {
		newTitle = sanitizeTextMeta(titleVal)
		if utf8.RuneCountInString(newTitle) > maxTitleRunes {
			jsonErr(w, http.StatusBadRequest, fmt.Sprintf("title too long (max %d characters)", maxTitleRunes))
			return
		}
	}

	newFilename := paste.Filename.String
	newCT := paste.ContentType.String
	if fnVal, ok := postFormField(r, "filename"); ok {
		trimmed := strings.TrimSpace(fnVal)
		if trimmed != "" {
			clean := sanitizeFilename(trimmed)
			if clean == "" {
				jsonErr(w, http.StatusBadRequest, "invalid filename")
				return
			}
			if !isAllowedTextEditFilename(clean) {
				jsonErr(w, http.StatusUnprocessableEntity, "filename extension is not text-based")
				return
			}
			fallbackCT := newCT
			if strings.ToLower(filepath.Ext(clean)) != strings.ToLower(filepath.Ext(paste.Filename.String)) {
				fallbackCT = "text/plain; charset=utf-8"
			}
			newFilename = clean
			newCT = resolveEditedContentType(newFilename, fallbackCT)
		}
	}
	if !hasBody && !postFormHas(r, "title") && !postFormHas(r, "filename") {
		jsonErr(w, http.StatusBadRequest, "provide body, title, or filename")
		return
	}

	// Metadata-only rename of large text pastes (> maxInlineRenderBytes) avoids
	// reading the whole file into memory or archiving multi-MB bodies into SQLite.
	isLargeText := (paste.FilePath.Valid && paste.FileSize.Valid && paste.FileSize.Int64 > maxInlineRenderBytes) ||
		(!paste.FilePath.Valid && len(paste.Body.String) > maxInlineRenderBytes)
	if !hasBody && isLargeText {
		changed := newTitle != paste.Title.String || newFilename != paste.Filename.String
		if !changed {
			maxRev, _ := s.store.MaxRevision(id)
			jsonOK(w, map[string]interface{}{
				"ok":      true,
				"id":      paste.ID,
				"changed": false,
				"rev":     maxRev + 1,
				"url":     s.baseURL(r) + "/p/" + paste.ID,
			})
			return
		}
		fileSize := paste.FileSize.Int64
		if !paste.FilePath.Valid {
			fileSize = int64(len(paste.Body.String))
		}
		newRev, err := s.store.Update(id, user.Username, user.IsAdmin, store.UpdateParams{
			Title:        newTitle,
			Filename:     newFilename,
			ContentType:  newCT,
			FileSize:     fileSize,
			Body:         nil,
			EditedBy:     user.Username,
			SaveRevision: false,
		})
		if err != nil {
			s.writeStoreErrJSON(w, err)
			return
		}
		jsonOK(w, map[string]interface{}{
			"ok":      true,
			"id":      paste.ID,
			"changed": true,
			"rev":     newRev,
			"url":     s.baseURL(r) + "/p/" + paste.ID,
		})
		return
	}

	curBody, err := readPasteText(paste)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot read paste content")
		return
	}

	newBody := curBody
	if hasBody {
		newBody = bodyVal
	}

	changed := newBody != curBody || newTitle != paste.Title.String || newFilename != paste.Filename.String
	if !changed {
		maxRev, _ := s.store.MaxRevision(id)
		jsonOK(w, map[string]interface{}{
			"ok":      true,
			"id":      paste.ID,
			"changed": false,
			"rev":     maxRev + 1,
			"url":     s.baseURL(r) + "/p/" + paste.ID,
		})
		return
	}

	var legacyBody *string
	var newFilePath *string
	var oldFilePath string
	if paste.FilePath.Valid {
		if newBody != curBody {
			if !s.hasFreeDisk(int64(len(newBody))) {
				jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
				return
			}
			oldFilePath = paste.FilePath.String
			newPath := filepath.Join(filepath.Dir(oldFilePath), paste.ID+".edit-"+newID()+safeExt(newFilename))
			if err := writeFileAtomic(newPath, []byte(newBody)); err != nil {
				jsonErr(w, http.StatusInternalServerError, "cannot write file")
				return
			}
			newFilePath = &newPath
		}
	} else {
		b := newBody
		legacyBody = &b
	}

	var pruned []string
	newRev, err := s.store.Update(id, user.Username, user.IsAdmin, store.UpdateParams{
		Title:        newTitle,
		Filename:     newFilename,
		ContentType:  newCT,
		FileSize:     int64(len(newBody)),
		Body:         legacyBody,
		FilePath:     newFilePath,
		PrevBody:     curBody,
		EditedBy:     user.Username,
		SaveRevision: true,
		MaxRevisions: s.cfg.MaxRevisionsLimit(),
		PrunedFiles:  &pruned,
	})
	if err != nil {
		if newFilePath != nil {
			os.Remove(*newFilePath)
		}
		s.writeStoreErrJSON(w, err)
		return
	}
	if oldFilePath != "" {
		os.Remove(oldFilePath)
	}
	for _, rf := range pruned {
		os.Remove(rf)
	}

	jsonOK(w, map[string]interface{}{
		"ok":      true,
		"id":      paste.ID,
		"changed": true,
		"rev":     newRev,
		"url":     s.baseURL(r) + "/p/" + paste.ID,
	})
}

func (s *Server) apiDelete(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	unlock := s.lockPaste(id)
	defer unlock()
	paste, err := s.store.Delete(id, user.Username, user.IsAdmin)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	if fi := paste.FileInfo(); fi != nil {
		os.Remove(fi.Path)
	}
	for _, rf := range paste.RevisionFiles {
		os.Remove(rf)
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (s *Server) apiRevisionList(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	if _, err := s.getOwnedPaste(id, user); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	revs, err := s.store.ListRevisions(id)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "db error")
		return
	}
	if revs == nil {
		revs = []store.RevisionMeta{}
	}
	currentRev := 1
	if len(revs) > 0 {
		currentRev = revs[0].Rev + 1
	}
	jsonOK(w, map[string]interface{}{
		"paste_id":    id,
		"current_rev": currentRev,
		"revisions":   revs,
	})
}

func (s *Server) apiRevisionsPurge(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	unlock := s.lockPaste(id)
	defer unlock()
	if _, err := s.getOwnedPaste(id, user); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	files, err := s.store.DeleteRevisions(id, user.Username, user.IsAdmin)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	for _, f := range files {
		os.Remove(f)
	}
	jsonOK(w, map[string]interface{}{"ok": true, "purged_files": len(files)})
}

func (s *Server) apiRevisionGet(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	if _, err := s.getOwnedPaste(id, user); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	revNum, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil || revNum <= 0 {
		jsonErr(w, http.StatusBadRequest, "invalid revision")
		return
	}
	rev, err := s.store.GetRevision(id, revNum)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	jsonOK(w, map[string]interface{}{
		"paste_id":     rev.PasteID,
		"rev":          rev.Rev,
		"title":        rev.Title.String,
		"filename":     rev.Filename.String,
		"content_type": rev.ContentType.String,
		"body":         rev.Body,
		"edited_by":    rev.EditedBy,
		"created_at":   rev.CreatedAt,
	})
}

func (s *Server) apiRevisionRestore(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	revNum, err := strconv.Atoi(r.PathValue("rev"))
	if err != nil || revNum <= 0 {
		jsonErr(w, http.StatusBadRequest, "invalid revision")
		return
	}
	if _, err := s.getOwnedPaste(id, user); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	preRev, err := s.store.GetRevision(id, revNum)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	// Acquire uploadSem before lockPaste to match apiImageUpdate lock ordering.
	if preRev.FilePath.Valid {
		relUpload, ok := s.acquireUpload(r.Context())
		if !ok {
			jsonErr(w, http.StatusServiceUnavailable, "server busy, try again shortly")
			return
		}
		defer relUpload()
	}
	unlock := s.lockPaste(id)
	defer unlock()
	paste, err := s.getOwnedPaste(id, user)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	rev, err := s.store.GetRevision(id, revNum)
	if err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	if rev.FilePath.Valid {
		if !preRev.FilePath.Valid {
			jsonErr(w, http.StatusConflict, "revision changed, retry")
			return
		}
		if !isEditableImage(paste) {
			jsonErr(w, http.StatusUnprocessableEntity, "paste is not an editable image")
			return
		}
		s.restoreImageRevision(w, r, user, paste, rev)
		return
	}
	if !isEditableText(paste) {
		jsonErr(w, http.StatusUnprocessableEntity, "paste is not editable text")
		return
	}
	curBody, err := readPasteText(paste)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot read paste content")
		return
	}

	var legacyBody *string
	var newFilePath *string
	var oldFilePath string
	if paste.FilePath.Valid {
		if rev.Body != curBody {
			if !s.hasFreeDisk(int64(len(rev.Body))) {
				jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
				return
			}
			oldFilePath = paste.FilePath.String
			newPath := filepath.Join(filepath.Dir(oldFilePath), paste.ID+".edit-"+newID()+safeExt(rev.Filename.String))
			if err := writeFileAtomic(newPath, []byte(rev.Body)); err != nil {
				jsonErr(w, http.StatusInternalServerError, "cannot write file")
				return
			}
			newFilePath = &newPath
		}
	} else {
		b := rev.Body
		legacyBody = &b
	}

	var pruned []string
	newRev, err := s.store.Update(id, user.Username, user.IsAdmin, store.UpdateParams{
		Title:        rev.Title.String,
		Filename:     rev.Filename.String,
		ContentType:  rev.ContentType.String,
		FileSize:     int64(len(rev.Body)),
		Body:         legacyBody,
		FilePath:     newFilePath,
		PrevBody:     curBody,
		EditedBy:     user.Username,
		SaveRevision: true,
		MaxRevisions: s.cfg.MaxRevisionsLimit(),
		PrunedFiles:  &pruned,
	})
	if err != nil {
		if newFilePath != nil {
			os.Remove(*newFilePath)
		}
		s.writeStoreErrJSON(w, err)
		return
	}
	if oldFilePath != "" {
		os.Remove(oldFilePath)
	}
	for _, rf := range pruned {
		os.Remove(rf)
	}

	jsonOK(w, map[string]interface{}{
		"ok":            true,
		"id":            id,
		"restored_from": revNum,
		"rev":           newRev,
		"url":           s.baseURL(r) + "/p/" + id,
	})
}

// ---- API share endpoints ---------------------------------------------------

func (s *Server) apiShareAdd(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		jsonErr(w, http.StatusBadRequest, "cannot parse form")
		return
	}
	grantee := strings.TrimSpace(r.PostFormValue("username"))
	if grantee == "" {
		jsonErr(w, http.StatusBadRequest, "username required")
		return
	}
	if u, err := s.users.Get(grantee); err != nil || u.Disabled {
		jsonErr(w, http.StatusBadRequest, "unknown user")
		return
	}
	pasteID := r.PathValue("id")
	if err := s.store.AddShare(pasteID, user.Username, grantee, user.IsAdmin); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	cnt, _ := s.store.CountShares(pasteID)
	jsonOK(w, map[string]interface{}{"ok": true, "share_count": cnt})
}

func (s *Server) apiShareRemove(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	pasteID := r.PathValue("id")
	if err := s.store.RemoveShare(pasteID, user.Username, r.PathValue("username"), user.IsAdmin); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	cnt, _ := s.store.CountShares(pasteID)
	jsonOK(w, map[string]interface{}{"ok": true, "share_count": cnt})
}

func (s *Server) apiShareList(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	if _, err := s.getOwnedPaste(id, user); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	users, err := s.store.ListShares(id)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "db error")
		return
	}
	if users == nil {
		users = []string{}
	}
	jsonOK(w, map[string]interface{}{"paste_id": id, "shared_with": users})
}

// ---- Public views ----------------------------------------------------------

func (s *Server) pasteShow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	paste, user, err := s.getPasteWithUser(id, w, r)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	type pasteView struct {
		*store.Paste
		IsOwner        bool
		IsEditable     bool
		IsMarkdown     bool
		ViewMode       string // "rendered" | "source" | "diff" | ""
		MarkdownHTML   template.HTML
		RawEditText    string
		EditOnLoad     bool
		RenameOnLoad   bool
		SharedWith     []string
		ImageMeta      *imageMetadata
		HlLang         string
		IsURL          bool
		URLContent     string
		URLSuffix      string
		RevisionCount  int
		CurrentRev     int
		ViewingRev     int // 0 = latest
		PrevRev        int // highest retained revision < ViewingRev, 0 if none
		ViewingRevMeta *store.Revision
		Revisions      []store.RevisionMeta
		DiffText       string
		DiffFromLabel  string
		DiffToLabel    string
		DiffTooLarge   bool
		Nonce          string
		// Image preview / annotation
		IsImage         bool   // raster image paste: no text diffs, show preview
		IsEditableImage bool   // annotator can open it (owner/admin, latest only)
		ImageSrc        string // URL for <img> preview (raw or ?rev=N)
		PreviewURL      string // isolated sandbox origin preview URL (markup pastes only)
	}
	view := pasteView{Paste: paste, Nonce: cspNonce(r)}

	if user != nil && (user.Username == paste.Owner || user.IsAdmin) {
		view.IsOwner = true
		view.SharedWith, _ = s.store.ListShares(id)
		view.Revisions, _ = s.store.ListRevisions(id)
		view.RevisionCount = len(view.Revisions)
		if view.RevisionCount > 0 {
			view.CurrentRev = view.Revisions[0].Rev + 1
		} else {
			view.CurrentRev = 1
		}
	}

	q := r.URL.Query()
	// Revision history and diffs are strictly owner/admin only.
	if q.Has("rev") || q.Has("diff") {
		if !view.IsOwner {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
	}

	w.Header().Set("Cache-Control", "private, no-store")

	inlineTooLarge := false
	latestTooLarge := false

	if paste.FilePath.Valid {
		ct := ""
		if paste.ContentType.Valid {
			ct = paste.ContentType.String
		}
		if isImageContent(ct) {
			if meta, err := probeImage(paste.FilePath.String); err == nil {
				view.ImageMeta = meta
			}
			view.IsImage = true
			view.ImageSrc = "/p/" + paste.ID + "/raw"
			if paste.UpdatedAt.Valid {
				// Cache-bust after edits (raw responses carry no validators).
				view.ImageSrc += "?v=" + strings.NewReplacer(":", "", "-", "").Replace(paste.UpdatedAt.String)
			}
			view.IsEditableImage = isEditableImage(paste)
			paste.FileContent = sql.NullString{String: hexDump(paste.FilePath.String), Valid: true}
			paste.IsHexDump = true
		} else if isZipFile(paste.ContentType, paste.Filename) {
			relRender, ok := s.acquireRender(r.Context())
			if !ok {
				http.Error(w, "server busy, try again shortly", http.StatusServiceUnavailable)
				return
			}
			listing := zipListing(paste.FilePath.String)
			relRender()
			paste.FileContent = sql.NullString{String: listing, Valid: true}
			paste.IsZipListing = true
		} else {
			looksLikeText := isTextPaste(paste.ContentType, paste.Filename)
			if looksLikeText {
				if paste.FileSize.Valid && paste.FileSize.Int64 > maxInlineRenderBytes {
					inlineTooLarge = true
					latestTooLarge = true
					paste.FileContent = sql.NullString{
						String: fmt.Sprintf("(file is %s — too large for inline rendering; use view raw or download)", paste.FormattedSize()),
						Valid:  true,
					}
				} else if data, err := os.ReadFile(paste.FilePath.String); err == nil {
					paste.FileContent = sql.NullString{String: string(data), Valid: true}
					fn := ""
					if paste.Filename.Valid {
						fn = paste.Filename.String
					}
					view.HlLang = detectHlLang(fn, ct)
				}
			} else {
				paste.FileContent = sql.NullString{String: hexDump(paste.FilePath.String), Valid: true}
				paste.IsHexDump = true
			}
		}
	} else if paste.Body.Valid && paste.Body.String != "" {
		// Legacy: old paste stored in body column rather than on disk.
		if isPrintableText(paste.Body.String) {
			if len(paste.Body.String) > maxInlineRenderBytes {
				inlineTooLarge = true
				latestTooLarge = true
				paste.FileContent = sql.NullString{
					String: fmt.Sprintf("(paste is %d bytes — too large for inline rendering; use view raw or download)", len(paste.Body.String)),
					Valid:  true,
				}
			} else {
				paste.FileContent = sql.NullString{String: paste.Body.String, Valid: true}
				view.HlLang = detectHlLang(paste.Filename.String, paste.ContentType.String)
			}
		} else {
			paste.FileContent = sql.NullString{String: hexDumpBytes([]byte(paste.Body.String)), Valid: true}
			paste.IsHexDump = true
			paste.IsBinaryBody = true
		}
	}

	view.IsEditable = isEditableText(paste) && !inlineTooLarge
	latestBody := ""
	if paste.FileContent.Valid && !paste.IsHexDump && !paste.IsZipListing && !latestTooLarge {
		latestBody = paste.FileContent.String
		if view.IsOwner && view.IsEditable {
			view.RawEditText = latestBody
		}
	}

	// Historical revision view (?rev=N)
	revTooLarge := false
	if revStr := q.Get("rev"); revStr != "" {
		revNum, err := strconv.Atoi(revStr)
		if err != nil || revNum <= 0 {
			http.Error(w, "invalid revision", http.StatusBadRequest)
			return
		}
		if revNum > view.CurrentRev {
			http.Error(w, "revision not found", http.StatusNotFound)
			return
		}
		if revNum < view.CurrentRev {
			rev, err := s.store.GetRevision(id, revNum)
			if err != nil {
				s.writeStoreErrHTTP(w, err)
				return
			}
			view.ViewingRev = revNum
			view.ViewingRevMeta = rev
			for _, rm := range view.Revisions {
				if rm.Rev < revNum {
					view.PrevRev = rm.Rev
					break
				}
			}
			paste.Title = rev.Title
			paste.Filename = rev.Filename
			paste.ContentType = rev.ContentType
			if rev.FilePath.Valid {
				// File-backed (image) revision: preview the archived file.
				paste.FileSize = rev.FileSize
				paste.FileContent = sql.NullString{String: hexDump(rev.FilePath.String), Valid: true}
				paste.IsHexDump = true
				view.HlLang = ""
				view.ImageMeta = nil
				if meta, err := probeImage(rev.FilePath.String); err == nil {
					view.ImageMeta = meta
				}
				view.ImageSrc = fmt.Sprintf("/p/%s/raw?rev=%d", paste.ID, revNum)
			} else {
				paste.FileSize = sql.NullInt64{Int64: int64(len(rev.Body)), Valid: true}
				if len(rev.Body) > maxInlineRenderBytes {
					revTooLarge = true
					paste.FileContent = sql.NullString{
						String: fmt.Sprintf("(revision is %d bytes — too large for inline rendering; use view raw)", len(rev.Body)),
						Valid:  true,
					}
					view.HlLang = ""
				} else {
					paste.FileContent = sql.NullString{String: rev.Body, Valid: true}
					view.HlLang = detectHlLang(rev.Filename.String, rev.ContentType.String)
				}
			}
		}
	}

	// Unified diff view (?diff=1|prev|latest)
	if diffMode := q.Get("diff"); diffMode != "" && view.RevisionCount > 0 && !view.IsImage {
		var fromLabel, toLabel, fromText, toText string
		tooLarge := false
		if view.ViewingRev > 0 {
			if diffMode == "latest" || view.PrevRev == 0 {
				fromLabel = fmt.Sprintf("rev %d", view.ViewingRev)
				toLabel = fmt.Sprintf("rev %d (latest)", view.CurrentRev)
				fromText = view.ViewingRevMeta.Body
				toText = latestBody
				tooLarge = revTooLarge || latestTooLarge
			} else {
				prevRev, err := s.store.GetRevision(id, view.PrevRev)
				if err != nil {
					s.writeStoreErrHTTP(w, err)
					return
				}
				fromLabel = fmt.Sprintf("rev %d", prevRev.Rev)
				toLabel = fmt.Sprintf("rev %d", view.ViewingRev)
				fromText = prevRev.Body
				toText = view.ViewingRevMeta.Body
				tooLarge = revTooLarge || len(prevRev.Body) > maxInlineRenderBytes
			}
		} else {
			prevRev, err := s.store.GetRevision(id, view.Revisions[0].Rev)
			if err != nil {
				s.writeStoreErrHTTP(w, err)
				return
			}
			fromLabel = fmt.Sprintf("rev %d", prevRev.Rev)
			toLabel = fmt.Sprintf("rev %d (latest)", view.CurrentRev)
			fromText = prevRev.Body
			toText = latestBody
			tooLarge = latestTooLarge || len(prevRev.Body) > maxInlineRenderBytes
		}
		view.ViewMode = "diff"
		view.DiffFromLabel = fromLabel
		view.DiffToLabel = toLabel
		if tooLarge {
			view.DiffTooLarge = true
		} else {
			relRender, ok := s.acquireDiff(r.Context())
			if !ok {
				http.Error(w, "server busy, try again shortly", http.StatusServiceUnavailable)
				return
			}
			view.DiffText = unifiedDiff(fromLabel, toLabel, fromText, toText)
			relRender()
			view.HlLang = "diff"
		}
	} else if paste.FileContent.Valid && !paste.IsHexDump && !paste.IsZipListing && ((view.ViewingRev == 0 && !inlineTooLarge) || (view.ViewingRev > 0 && !revTooLarge)) {
		fn := paste.Filename.String
		ct := paste.ContentType.String
		if isMarkdownPaste(fn, ct) {
			view.IsMarkdown = true
			view.HlLang = "markdown"
			if q.Get("view") == "source" {
				view.ViewMode = "source"
			} else {
				view.ViewMode = "rendered"
				relRender, ok := s.acquireRender(r.Context())
				if !ok {
					http.Error(w, "server busy, try again shortly", http.StatusServiceUnavailable)
					return
				}
				view.MarkdownHTML = renderMarkdown(paste.FileContent.String)
				relRender()
				// Defense-in-depth alongside bluemonday stripping: block any remote image loads.
				w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'nonce-"+view.Nonce+"'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
			}
		} else if u, suffix, ok := extractLeadingURL(paste.FileContent.String); ok {
			view.IsURL = true
			view.URLContent = u
			view.URLSuffix = suffix
		}
	}

	view.EditOnLoad = view.IsOwner && view.IsEditable && view.ViewingRev == 0 && truthy(q.Get("edit"))
	view.RenameOnLoad = view.IsOwner && !view.IsEditable && view.ViewingRev == 0 && truthy(q.Get("rename"))
	if view.ViewingRev == 0 {
		view.PreviewURL = s.previewURL(paste)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "paste.html", view)
}

// pasteRaw serves the text body as text/plain, or for file-only pastes
// streams the file inline (browser decides whether to display or download).
func (s *Server) pasteRaw(w http.ResponseWriter, r *http.Request) {
	paste, user, err := s.getPasteWithUser(r.PathValue("id"), w, r)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	if r.URL.Query().Has("rev") {
		s.serveRevisionRaw(w, r, user, paste, "inline")
		return
	}
	if !paste.Public || user != nil || len(w.Header().Values("Set-Cookie")) > 0 {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Authorization")
	}

	// Text body takes priority (legacy body-column pastes)
	if !paste.FilePath.Valid && paste.Body.Valid {
		data := []byte(paste.Body.String)
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		safeTitle := sanitizeFilename(paste.Title.String)
		if isPrintableText(paste.Body.String) {
			name := paste.ID + ".txt"
			if safeTitle != "" {
				name = safeTitle + ".txt"
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
		} else {
			name := paste.ID + ".bin"
			if safeTitle != "" {
				name = safeTitle + ".bin"
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", formatContentDisposition("attachment", name))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
		return
	}

	// File — sandbox everything, disposition based on whether it renders inline
	if paste.FilePath.Valid {
		ct := "application/octet-stream"
		if paste.ContentType.Valid && paste.ContentType.String != "" {
			ct = paste.ContentType.String
		}
		name := filepath.Base(paste.FilePath.String)
		if paste.Filename.Valid && paste.Filename.String != "" {
			name = paste.Filename.String
		}
		f, err := os.Open(paste.FilePath.String)
		if err != nil {
			http.Error(w, "file not found", http.StatusNotFound)
			return
		}
		defer f.Close()

		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")

		looksLikeBinary := isBinaryType(ct)
		// A text extension (e.g. .rb, .go) can promote an otherwise-unknown type
		// (but never application/octet-stream or known binary types) to inline.
		extensionOverride := false
		if looksLikeBinary && paste.Filename.Valid && canPromoteTextExtension(paste.ContentType) && isTextExtension(paste.Filename.String) {
			looksLikeBinary = false
			extensionOverride = true
		}

		// Known browser-renderable types keep their real content-type (PDF, JSON,
		// audio/*, video/*, image/svg+xml, …). When raw_inline_html is enabled
		// (default false), HTML/XHTML/XML/SVG are served inline under a script-less CSP
		// sandbox (opaque origin, inline styles & data: images/fonts allowed, no
		// scripts/forms/plugins/external requests). When disabled, they are
		// normalized to text/plain; charset=utf-8. Unknown text-like types promoted
		// by extension always normalize to text/plain.
		serveCT := ct
		base := baseCT(ct)
		if extensionOverride {
			serveCT = "text/plain; charset=utf-8"
		} else if isInlineMarkupType(base) {
			if s.cfg.AllowRawInlineHTML() {
				serveCT = base + "; charset=utf-8"
				w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'")
			} else {
				serveCT = "text/plain; charset=utf-8"
			}
		}
		w.Header().Set("Content-Type", serveCT)
		if looksLikeBinary {
			w.Header().Set("Content-Disposition", formatContentDisposition("attachment", name))
		} else {
			w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
		}

		if fi, err := f.Stat(); err == nil {
			w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		}
		io.Copy(w, f)
		return
	}

	http.Error(w, "no content", http.StatusNotFound)
}

// pasteDownload forces a file download with Content-Disposition: attachment.
func (s *Server) pasteDownload(w http.ResponseWriter, r *http.Request) {
	paste, user, err := s.getPasteWithUser(r.PathValue("id"), w, r)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	if r.URL.Query().Has("rev") {
		s.serveRevisionRaw(w, r, user, paste, "attachment")
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !paste.Public || user != nil || len(w.Header().Values("Set-Cookie")) > 0 {
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Authorization")
	}

	if !paste.FilePath.Valid {
		// Legacy: body-column paste
		if paste.Body.Valid {
			data := []byte(paste.Body.String)
			safeTitle := sanitizeFilename(paste.Title.String)
			if isPrintableText(paste.Body.String) {
				name := paste.ID + ".txt"
				if safeTitle != "" {
					name = safeTitle + ".txt"
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.Header().Set("Content-Disposition", formatContentDisposition("attachment", name))
			} else {
				name := paste.ID + ".bin"
				if safeTitle != "" {
					name = safeTitle + ".bin"
				}
				w.Header().Set("Content-Type", "application/octet-stream")
				w.Header().Set("Content-Disposition", formatContentDisposition("attachment", name))
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Write(data)
			return
		}
		http.Error(w, "no file", http.StatusNotFound)
		return
	}

	ct := "application/octet-stream"
	if paste.ContentType.Valid && paste.ContentType.String != "" {
		ct = paste.ContentType.String
	}
	name := filepath.Base(paste.FilePath.String)
	if paste.Filename.Valid && paste.Filename.String != "" {
		name = paste.Filename.String
	}

	f, err := os.Open(paste.FilePath.String)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	defer f.Close()

	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", formatContentDisposition("attachment", name))
	if fi, err := f.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	io.Copy(w, f)
}

func (s *Server) pasteQR(w http.ResponseWriter, r *http.Request) {
	paste, user, err := s.getPasteWithUser(r.PathValue("id"), w, r)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}

	base := s.baseURL(r)
	target := r.URL.Query().Get("for") // view | raw | download
	var targetURL string
	switch target {
	case "raw":
		targetURL = base + "/p/" + paste.ID + "/raw"
	case "download":
		targetURL = base + "/p/" + paste.ID + "/download"
	default:
		target = "view"
		targetURL = base + "/p/" + paste.ID
	}

	relRender, ok := s.acquireRender(r.Context())
	if !ok {
		http.Error(w, "server busy, try again shortly", http.StatusServiceUnavailable)
		return
	}
	png, err := qrcode.Encode(targetURL, qrcode.Medium, 256)
	relRender()
	if err != nil {
		s.logger.Printf("pasteQR encode error: %v", err)
		http.Error(w, "qr error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename="qr-%s-%s.png"`, paste.ID, target))
	if !paste.Public || user != nil || len(w.Header().Values("Set-Cookie")) > 0 {
		w.Header().Set("Cache-Control", "private, no-store")
	} else if s.cfg.BaseURL != "" {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Authorization")
	} else {
		w.Header().Set("Cache-Control", "private, max-age=300")
		w.Header().Add("Vary", "Host")
		w.Header().Add("Vary", "X-Forwarded-Proto")
		w.Header().Add("Vary", "Cookie")
		w.Header().Add("Vary", "Authorization")
	}
	w.Write(png)
}

// ---- Admin -----------------------------------------------------------------

func (s *Server) adminLoginPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "login.html", map[string]interface{}{"Error": "", "Nonce": cspNonce(r)})
}

var (
	dummyHashOnce sync.Once
	dummyHash     []byte
)

func getDummyPasswordHash() []byte {
	dummyHashOnce.Do(func() {
		dummyHash, _ = bcrypt.GenerateFromPassword([]byte("pbin-dummy-password"), bcrypt.DefaultCost)
	})
	return dummyHash
}

type rateLimiter struct {
	mu        sync.Mutex
	attempts  map[string][]time.Time
	limit     int
	window    time.Duration
	maxKeys   int
	lastSweep time.Time
}

func newRateLimiter(limit int, window time.Duration, maxKeys int) *rateLimiter {
	if maxKeys <= 0 {
		maxKeys = 4096
	}
	return &rateLimiter{
		attempts:  make(map[string][]time.Time),
		limit:     limit,
		window:    window,
		maxKeys:   maxKeys,
		lastSweep: time.Now(),
	}
}

func (l *rateLimiter) pruneLocked(now, cutoff time.Time) {
	if now.Sub(l.lastSweep) < l.window && len(l.attempts) < l.maxKeys {
		return
	}
	l.lastSweep = now
	for k, ts := range l.attempts {
		kept := ts[:0]
		for _, t := range ts {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(l.attempts, k)
		} else {
			l.attempts[k] = kept
		}
	}
	if len(l.attempts) < l.maxKeys {
		return
	}
	// Evict a batch of the lowest-count (tie-break: oldest last-attempt) entries
	// so key flooding cannot flush high-count offenders or pin the map at maxKeys.
	evict := l.maxKeys / 8
	if evict < 1 {
		evict = 1
	}
	type entry struct {
		key   string
		count int
		last  time.Time
	}
	entries := make([]entry, 0, len(l.attempts))
	for k, ts := range l.attempts {
		entries = append(entries, entry{key: k, count: len(ts), last: ts[len(ts)-1]})
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if c := cmp.Compare(a.count, b.count); c != 0 {
			return c
		}
		return a.last.Compare(b.last)
	})
	for i := 0; i < evict && i < len(entries); i++ {
		delete(l.attempts, entries[i].key)
	}
}

func (l *rateLimiter) check(key string) bool {
	now := time.Now()
	cutoff := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	ts := l.attempts[key]
	if len(ts) == 0 {
		return true
	}
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.attempts, key)
		return true
	}
	l.attempts[key] = kept
	return len(kept) < l.limit
}

func (l *rateLimiter) record(key string) {
	now := time.Now()
	cutoff := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now, cutoff)
	ts := l.attempts[key]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	l.attempts[key] = append(kept, now)
}

func (l *rateLimiter) allow(key string) bool {
	now := time.Now()
	cutoff := now.Add(-l.window)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(now, cutoff)
	ts := l.attempts[key]
	kept := ts[:0]
	for _, t := range ts {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.limit {
		l.attempts[key] = kept
		return false
	}
	l.attempts[key] = append(kept, now)
	return true
}

func rateLimitKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		return netip.PrefixFrom(addr, 64).Masked().String()
	}
	return addr.String()
}

func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if s.isTrustedProxy(r.RemoteAddr) {
		if xffVals := r.Header.Values("X-Forwarded-For"); len(xffVals) > 0 {
		xffLoop:
			for h := len(xffVals) - 1; h >= 0; h-- {
				parts := strings.Split(xffVals[h], ",")
				for i := len(parts) - 1; i >= 0; i-- {
					cand := strings.TrimSpace(parts[i])
					if cand == "" {
						break xffLoop
					}
					addr, err := netip.ParseAddr(cand)
					if err != nil {
						break xffLoop
					}
					addr = addr.Unmap()
					if !s.isTrustedProxy(addr.String()) {
						return addr.String()
					}
				}
			}
		}
		if xrVals := r.Header.Values("X-Real-IP"); len(xrVals) > 0 {
			for i := len(xrVals) - 1; i >= 0; i-- {
				xr := strings.TrimSpace(xrVals[i])
				if xr == "" {
					continue
				}
				if addr, err := netip.ParseAddr(xr); err == nil {
					return addr.Unmap().String()
				}
				break
			}
		}
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return host
}

func (s *Server) acquireBcrypt(ctx context.Context) (func(), bool) {
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case s.bcryptSem <- struct{}{}:
		return func() { <-s.bcryptSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) acquireUpload(ctx context.Context) (func(), bool) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.uploadSem <- struct{}{}:
		return func() { <-s.uploadSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) acquireInboxUpload(ctx context.Context) (func(), bool) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.inboxUploadSem <- struct{}{}:
		return func() { <-s.inboxUploadSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) acquireRender(ctx context.Context) (func(), bool) {
	if s.renderSem == nil {
		return func() {}, true
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.renderSem <- struct{}{}:
		return func() { <-s.renderSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) acquireDiff(ctx context.Context) (func(), bool) {
	if s.diffSem == nil {
		return func() {}, true
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.diffSem <- struct{}{}:
		return func() { <-s.diffSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

func (s *Server) adminDoLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	ipKey := rateLimitKey(s.clientIP(r))
	if !s.loginLimiter.allow(ipKey) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login.html", map[string]interface{}{"Error": "too many login attempts, try again later", "Nonce": cspNonce(r)})
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		s.render(w, "login.html", map[string]interface{}{"Error": "invalid request", "Nonce": cspNonce(r)})
		return
	}
	username := r.PostFormValue("username")
	password := r.PostFormValue("password")

	rateUser := strings.ToLower(username)
	if !config.ValidUsername(username) {
		rateUser = "<invalid>"
	}
	userIPKey := rateUser + "|" + ipKey
	if username != "" && (!s.loginUserLimiter.check(userIPKey) || !s.loginAccountLimiter.check(rateUser)) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login.html", map[string]interface{}{"Error": "too many login attempts, try again later", "Nonce": cspNonce(r)})
		return
	}

	release, ok := s.acquireBcrypt(r.Context())
	if !ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login.html", map[string]interface{}{"Error": "server busy, try again shortly", "Nonce": cspNonce(r)})
		return
	}
	defer release()

	if len(password) > 72 {
		if username != "" {
			s.loginUserLimiter.record(userIPKey)
			s.loginAccountLimiter.record(rateUser)
		}
		_ = bcrypt.CompareHashAndPassword(getDummyPasswordHash(), []byte("pbin-overlong-password"))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login.html", map[string]interface{}{"Error": "invalid credentials", "Nonce": cspNonce(r)})
		return
	}

	u, err := s.users.Get(username)
	if err != nil || u.Disabled || u.PasswordHash == "" {
		if username != "" {
			s.loginUserLimiter.record(userIPKey)
			s.loginAccountLimiter.record(rateUser)
		}
		_ = bcrypt.CompareHashAndPassword(getDummyPasswordHash(), []byte(password))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login.html", map[string]interface{}{"Error": "invalid credentials", "Nonce": cspNonce(r)})
		return
	}
	if !u.CheckPassword(password) {
		s.loginUserLimiter.record(userIPKey)
		s.loginAccountLimiter.record(rateUser)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login.html", map[string]interface{}{"Error": "invalid credentials", "Nonce": cspNonce(r)})
		return
	}
	auth.SetSession(w, u, s.cfg.SecretKey, s.cfg.SessionTTL(), s.isSecureRequest(r))
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (s *Server) adminLogout(w http.ResponseWriter, r *http.Request) {
	if sess := auth.GetSession(r, s.cfg.SecretKey); sess != nil && sess.Jti != "" {
		revokeUntil := sess.Exp
		if sess.Iat > 0 {
			if absExp := sess.Iat + int64(s.cfg.SessionMaxAge().Seconds()); absExp > revokeUntil {
				revokeUntil = absExp
			}
		}
		_ = s.users.RevokeSession(sess.Jti, revokeUntil)
	}
	auth.ClearSession(w, s.isSecureRequest(r))
	auth.ClearFlashCookie(w, newTokenFlashName, "/admin/tokens", s.isSecureRequest(r))
	http.Redirect(w, r, "/admin/login", http.StatusFound)
}

const (
	loadAllLimit = 500
	urlProbeMax  = maxLinkifyURLLen + 1
)

// extractLeadingURL returns the leading whitespace-delimited http:// or https://
// URL token and any remaining suffix from s (up to maxLinkifyURLLen bytes).
func extractLeadingURL(s string) (foundURL, suffix string, ok bool) {
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return "", "", false
	}
	var u, rest string
	if i := strings.IndexAny(s, " \t\n\r"); i == -1 {
		u = s
	} else {
		u, rest = s[:i], s[i:]
	}
	if len(u) > maxLinkifyURLLen {
		return "", "", false
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Hostname() == "" {
		return "", "", false
	}
	return u, rest, true
}

type adminPasteRow struct {
	store.PasteRow
	DetectedURL string
	IsEditable  bool
}

func enrichAdminRows(pastes []store.PasteRow) []adminPasteRow {
	now := time.Now()
	rows := make([]adminPasteRow, len(pastes))
	for i, p := range pastes {
		detected := ""
		expired := false
		if p.ExpiresAt.Valid && p.ExpiresAt.String != "" {
			if exp, err := time.Parse(time.RFC3339, p.ExpiresAt.String); err != nil || now.After(exp) {
				expired = true
			}
		}
		if !expired {
			detected = detectPasteRowURL(p)
		}
		rows[i] = adminPasteRow{
			PasteRow:    p,
			DetectedURL: detected,
			IsEditable:  isPasteRowEditable(p),
		}
	}
	return rows
}

// detectPasteRowURL returns the leading URL for a paste row if pasteShow would
// linkify it as a URL (plain text, not image/zip/binary/syntax-highlighted code).
func detectPasteRowURL(p store.PasteRow) string {
	if p.FilePath.Valid {
		if p.FileSize.Valid && p.FileSize.Int64 > maxInlineRenderBytes {
			return ""
		}
		ct := ""
		if p.ContentType.Valid {
			ct = p.ContentType.String
		}
		if isImageContent(ct) || isZipFile(p.ContentType, p.Filename) {
			return ""
		}
		if !isTextPaste(p.ContentType, p.Filename) {
			return ""
		}
		fn := ""
		if p.Filename.Valid {
			fn = p.Filename.String
		}
		if detectHlLang(fn, ct) != "" {
			return ""
		}
		f, err := os.Open(p.FilePath.String)
		if err != nil {
			return ""
		}
		defer f.Close()

		buf := make([]byte, urlProbeMax)
		n, err := io.ReadFull(f, buf)
		if n == 0 {
			return ""
		}
		u, _, ok := extractLeadingURL(string(buf[:n]))
		if !ok {
			return ""
		}
		if len(u) == n && err == nil {
			return ""
		}
		return u
	}
	if p.Body.Valid && p.Body.String != "" {
		if !isPrintableText(p.Body.String) {
			return ""
		}
		if u, _, ok := extractLeadingURL(p.Body.String); ok {
			return u
		}
	}
	return ""
}

func (s *Server) adminIndex(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	owner := ""
	sharedWith := ""
	if !user.IsAdmin {
		sharedWith = user.Username
	}

	userTokens, _ := s.tokens.ListByOwner(user.Username)
	allUsers, _ := s.users.List()

	// ?all=1 loads up to loadAllLimit pastes for bulk ops (desktop only)
	if r.URL.Query().Get("all") == "1" {
		pastes, err := s.store.List(store.ListParams{Owner: owner, SharedWith: sharedWith, Limit: loadAllLimit + 1})
		if err != nil {
			s.logger.Printf("adminIndex List(all) error: %v", err)
			http.Error(w, "db error", http.StatusInternalServerError)
			return
		}
		capped := len(pastes) > loadAllLimit
		if capped {
			pastes = pastes[:loadAllLimit]
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		s.render(w, "admin.html", map[string]interface{}{
			"User":       user,
			"Pastes":     enrichAdminRows(pastes),
			"Page":       1,
			"HasMore":    false,
			"TotalPages": 1,
			"AllMode":    true,
			"Capped":     capped,
			"Tokens":     userTokens,
			"BaseURL":    s.baseURL(r),
			"Users":      allUsers,
			"Nonce":      cspNonce(r),
		})
		return
	}

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	limit := 50
	total, _ := s.store.Count(owner, sharedWith)
	totalPages := (total + limit - 1) / limit
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	offset := (page - 1) * limit
	pastes, err := s.store.List(store.ListParams{Owner: owner, SharedWith: sharedWith, Limit: limit + 1, Offset: offset})
	if err != nil {
		s.logger.Printf("adminIndex List error: %v", err)
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	hasMore := len(pastes) > limit
	if hasMore {
		pastes = pastes[:limit]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "admin.html", map[string]interface{}{
		"User":       user,
		"Pastes":     enrichAdminRows(pastes),
		"Page":       page,
		"HasMore":    hasMore,
		"TotalPages": totalPages,
		"AllMode":    false,
		"Capped":     false,
		"Tokens":     userTokens,
		"BaseURL":    s.baseURL(r),
		"Users":      allUsers,
		"Nonce":      cspNonce(r),
	})
}

func (s *Server) adminUpdate(w http.ResponseWriter, r *http.Request) {
	user := s.requireSessionJSON(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	s.limitBody(w, r, 64*1024)
	if err := parseFormOrMultipart(r, 1024); err != nil {
		if isMaxBytesError(err) {
			jsonErr(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		jsonErr(w, http.StatusBadRequest, "cannot parse request")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			r.MultipartForm.RemoveAll()
		}
	}()
	pubVal, ok := postFormField(r, "public")
	if !ok {
		jsonErr(w, http.StatusBadRequest, "public field required")
		return
	}
	if err := s.store.SetPublic(id, user.Username, truthy(pubVal), user.IsAdmin); err != nil {
		s.writeStoreErrJSON(w, err)
		return
	}
	jsonOK(w, map[string]bool{"ok": true})
}

func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	unlock := s.lockPaste(id)
	defer unlock()
	paste, err := s.store.Delete(id, user.Username, user.IsAdmin)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	if fi := paste.FileInfo(); fi != nil {
		os.Remove(fi.Path)
	}
	for _, rf := range paste.RevisionFiles {
		os.Remove(rf)
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (s *Server) adminExtend(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil || days <= 0 || days > maxTTLDays {
		http.Error(w, "invalid days", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	if err := s.store.ExtendExpiry(id, user.Username, days, user.IsAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func (s *Server) adminUnexpire(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	if err := s.store.ClearExpiry(id, user.Username, user.IsAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

// ---- Admin share UI --------------------------------------------------------

func (s *Server) adminSharePage(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	p, err := s.getOwnedPaste(id, user)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	shares, err := s.store.ListShares(id)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	var candidates []string
	if allUsers, err := s.users.List(); err == nil {
		for _, u := range allUsers {
			if u.Username != p.Owner && !u.Disabled {
				candidates = append(candidates, u.Username)
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "share.html", map[string]interface{}{
		"User":       user,
		"Paste":      p,
		"Shares":     shares,
		"Candidates": candidates,
		"Nonce":      cspNonce(r),
	})
}

func (s *Server) adminShareAdd(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	grantee := strings.TrimSpace(r.PostFormValue("username"))
	if grantee == "" {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}
	if u, err := s.users.Get(grantee); err != nil || u.Disabled {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	id := r.PathValue("id")
	if err := s.store.AddShare(id, user.Username, grantee, user.IsAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin/paste/"+id+"/share", http.StatusFound)
}

func (s *Server) adminShareRemove(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	grantee := r.PathValue("username")
	if err := s.store.RemoveShare(id, user.Username, grantee, user.IsAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin/paste/"+id+"/share", http.StatusFound)
}

// ---- Token management ------------------------------------------------------

func (s *Server) adminTokensPage(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	var tokens []store.Token
	var err error
	if user.IsAdmin {
		tokens, err = s.tokens.ListAll()
	} else {
		tokens, err = s.tokens.ListByOwner(user.Username)
	}
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	newToken := auth.PopFlashCookie(w, r, newTokenFlashName, "/admin/tokens", user.Username, s.cfg.SecretKey, s.isSecureRequest(r))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	dbUsers, _ := s.users.List()
	s.render(w, "tokens.html", map[string]interface{}{
		"User":     user,
		"Tokens":   tokens,
		"Users":    dbUsers,
		"NewToken": newToken,
		"BaseURL":  s.baseURL(r),
		"Nonce":    cspNonce(r),
	})
}

func (s *Server) adminTokenCreate(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	owner := r.PostFormValue("owner")
	if owner == "" {
		owner = user.Username
	}
	// Non-admins can only create tokens for themselves
	if !user.IsAdmin && owner != user.Username {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if u, err := s.users.Get(owner); err != nil || u.Disabled {
		http.Error(w, "unknown user", http.StatusBadRequest)
		return
	}
	kind := store.TokenKind(r.PostFormValue("kind"))
	if kind != store.TokenKindAPI && kind != store.TokenKindInbox {
		http.Error(w, "invalid kind", http.StatusBadRequest)
		return
	}
	label := sanitizeTextMeta(r.PostFormValue("label"))
	if utf8.RuneCountInString(label) > maxLabelRunes {
		http.Error(w, fmt.Sprintf("label too long (max %d characters)", maxLabelRunes), http.StatusBadRequest)
		return
	}
	var expiresAt *time.Time
	if exp := strings.TrimSpace(r.PostFormValue("expires_at")); exp != "" {
		t, err := time.Parse("2006-01-02", exp)
		if err != nil {
			http.Error(w, "invalid expires_at (use YYYY-MM-DD)", http.StatusBadRequest)
			return
		}
		t = t.UTC().Add(24*time.Hour - time.Second) // end of day
		if !t.After(time.Now().UTC()) {
			http.Error(w, "expires_at must be in the future", http.StatusBadRequest)
			return
		}
		expiresAt = &t
	}
	tok, err := s.tokens.Create(owner, kind, label, expiresAt)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if kind == store.TokenKindAPI {
		auth.SetFlashCookie(w, newTokenFlashName, "/admin/tokens", user.Username, tok.Value, s.cfg.SecretKey, s.isSecureRequest(r))
	}
	http.Redirect(w, r, "/admin/tokens", http.StatusFound)
}

func (s *Server) adminTokenRevoke(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	if err := s.tokens.Revoke(id, user.Username, user.IsAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin/tokens", http.StatusFound)
}

// ---- User management -------------------------------------------------------

func (s *Server) adminUserCreate(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	if !user.IsAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	isAdmin := truthy(r.PostFormValue("admin"))

	renderErr := func(msg string) {
		users, _ := s.users.List()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.render(w, "users.html", map[string]interface{}{
			"User":        user,
			"Users":       users,
			"CreateError": msg,
			"Nonce":       cspNonce(r),
		})
	}

	if username == "" {
		renderErr("username is required")
		return
	}
	if !config.ValidUsername(username) {
		renderErr("invalid username (use 1-32 letters, digits, '.', '_', or '-')")
		return
	}
	if len(password) < 8 {
		renderErr("password must be at least 8 characters")
		return
	}
	if len(password) > 72 {
		renderErr("password must be at most 72 bytes")
		return
	}
	release, ok := s.acquireBcrypt(r.Context())
	if !ok {
		http.Error(w, "server busy, try again shortly", http.StatusTooManyRequests)
		return
	}
	hash, err := store.HashPassword(password)
	release()
	if err != nil {
		renderErr("hash error")
		return
	}
	if err := s.users.Create(username, hash, isAdmin); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			renderErr("username already exists")
		} else {
			s.logger.Printf("adminUserCreate error: %v", err)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			users, _ := s.users.List()
			s.render(w, "users.html", map[string]interface{}{
				"User":        user,
				"Users":       users,
				"CreateError": "db error",
				"Nonce":       cspNonce(r),
			})
		}
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) adminUsersPage(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	if !user.IsAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	users, err := s.users.List()
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.render(w, "users.html", map[string]interface{}{
		"User":  user,
		"Users": users,
		"Nonce": cspNonce(r),
	})
}

func (s *Server) adminUserSetPassword(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	target := r.PathValue("username")

	// Non-admins can only change their own password
	if !user.IsAdmin && target != user.Username {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	// Anyone changing their own password (including admins) must verify current_password.
	if target == user.Username {
		pwKey := strings.ToLower(user.Username) + "|" + rateLimitKey(s.clientIP(r))
		if !s.passwordChangeLimiter.check(pwKey) {
			http.Error(w, "too many password change attempts, try again later", http.StatusTooManyRequests)
			return
		}
		current := r.PostFormValue("current_password")
		relCur, ok := s.acquireBcrypt(r.Context())
		if !ok {
			http.Error(w, "server busy, try again shortly", http.StatusTooManyRequests)
			return
		}
		matched := user.CheckPassword(current)
		relCur()
		if !matched {
			s.passwordChangeLimiter.record(pwKey)
			s.renderUsersOrProfile(w, r, user, target, "current password is incorrect")
			return
		}
	}

	newPw := r.PostFormValue("new_password")
	if len(newPw) < 8 {
		s.renderUsersOrProfile(w, r, user, target, "password must be at least 8 characters")
		return
	}
	if len(newPw) > 72 {
		s.renderUsersOrProfile(w, r, user, target, "password must be at most 72 bytes")
		return
	}
	if newPw != r.PostFormValue("confirm_password") {
		s.renderUsersOrProfile(w, r, user, target, "passwords do not match")
		return
	}

	relHash, ok := s.acquireBcrypt(r.Context())
	if !ok {
		http.Error(w, "server busy, try again shortly", http.StatusTooManyRequests)
		return
	}
	hash, err := store.HashPassword(newPw)
	relHash()
	if err != nil {
		http.Error(w, "hash error", http.StatusInternalServerError)
		return
	}
	if err := s.users.SetPassword(target, hash); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}

	// If user changed their own password, redirect to login to re-authenticate
	if target == user.Username {
		auth.ClearSession(w, s.isSecureRequest(r))
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) adminUserToggleAdmin(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	if !user.IsAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	target := r.PathValue("username")
	if target == user.Username {
		http.Error(w, "cannot change your own admin flag", http.StatusBadRequest)
		return
	}
	s.limitBody(w, r, 64*1024)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	isAdmin := truthy(r.PostFormValue("admin"))
	if err := s.users.SetAdmin(target, isAdmin); err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

func (s *Server) adminUserDisable(w http.ResponseWriter, r *http.Request) {
	user := s.requireSession(w, r)
	if user == nil {
		return
	}
	if !user.IsAdmin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	target := r.PathValue("username")
	if target == user.Username {
		http.Error(w, "cannot disable yourself", http.StatusBadRequest)
		return
	}
	paths, err := s.users.Disable(target)
	if err != nil {
		s.writeStoreErrHTTP(w, err)
		return
	}
	for _, p := range paths {
		os.Remove(p)
	}
	http.Redirect(w, r, "/admin/users", http.StatusFound)
}

// renderUsersOrProfile re-renders the appropriate page with an error message.
func (s *Server) renderUsersOrProfile(w http.ResponseWriter, r *http.Request, user *config.User, target, errMsg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusUnprocessableEntity)
	if user.IsAdmin && !strings.Contains(r.Referer(), "/admin/tokens") {
		users, _ := s.users.List()
		s.render(w, "users.html", map[string]interface{}{
			"User":        user,
			"Users":       users,
			"Error":       errMsg,
			"ErrorTarget": target,
			"Nonce":       cspNonce(r),
		})
	} else {
		var userTokens []store.Token
		if user.IsAdmin {
			userTokens, _ = s.tokens.ListAll()
		} else {
			userTokens, _ = s.tokens.ListByOwner(user.Username)
		}
		dbUsers, _ := s.users.List()
		s.render(w, "tokens.html", map[string]interface{}{
			"User":    user,
			"Tokens":  userTokens,
			"Users":   dbUsers,
			"BaseURL": s.baseURL(r),
			"Error":   errMsg,
			"Nonce":   cspNonce(r),
		})
	}
}

// ---- Auth helpers ----------------------------------------------------------

func (s *Server) authenticateSession(w http.ResponseWriter, r *http.Request) *config.User {
	w.Header().Set("Cache-Control", "private, no-store")
	sess := auth.GetSession(r, s.cfg.SecretKey)
	if sess == nil || !auth.IsWithinMaxAge(sess, s.cfg.SessionMaxAge()) {
		if sess != nil {
			auth.ClearSession(w, s.isSecureRequest(r))
		}
		return nil
	}
	if revoked, err := s.users.IsSessionRevoked(sess.Jti); err != nil || revoked {
		auth.ClearSession(w, s.isSecureRequest(r))
		return nil
	}
	u, err := s.users.Get(sess.Username)
	if err != nil || !auth.VerifyUser(sess, u, s.cfg.SecretKey) {
		// User not found, disabled, or password changed
		auth.ClearSession(w, s.isSecureRequest(r))
		return nil
	}
	auth.RefreshSessionWithMaxAge(w, u, sess, s.cfg.SecretKey, s.cfg.SessionTTL(), s.cfg.SessionMaxAge(), s.isSecureRequest(r))
	return u
}

func (s *Server) requireSession(w http.ResponseWriter, r *http.Request) *config.User {
	u := s.authenticateSession(w, r)
	if u == nil {
		http.Redirect(w, r, "/admin/login", http.StatusFound)
		return nil
	}
	return u
}

func (s *Server) requireSessionJSON(w http.ResponseWriter, r *http.Request) *config.User {
	u := s.authenticateSession(w, r)
	if u == nil {
		jsonErr(w, http.StatusUnauthorized, "unauthorized")
		return nil
	}
	return u
}

func (s *Server) requireBearer(w http.ResponseWriter, r *http.Request) *config.User {
	u, _ := s.requireBearerWithToken(w, r)
	return u
}

func (s *Server) requireBearerWithToken(w http.ResponseWriter, r *http.Request) (*config.User, *int64) {
	w.Header().Set("Cache-Control", "private, no-store")
	u, tokenID, throttled := s.resolveAuth(w, r)
	if u != nil {
		return u, tokenID
	}
	if throttled {
		jsonErr(w, http.StatusTooManyRequests, "too many failed auth attempts, try again later")
		return nil, nil
	}
	jsonErr(w, http.StatusUnauthorized, "unauthorized")
	return nil, nil
}

// ---- Misc helpers ----------------------------------------------------------

func (s *Server) baseURL(r *http.Request) string {
	if s.cfg.BaseURL != "" {
		return strings.TrimRight(s.cfg.BaseURL, "/")
	}
	scheme := "http"
	if r.TLS != nil || (s.isTrustedProxy(r.RemoteAddr) && strings.EqualFold(lastForwardedProto(r), "https")) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

const hexDumpLimit = 64 * 1024 // 64 KB

// isPrintableText returns true if the string looks like human-readable text.
// Rejects NUL bytes immediately; allows tab, newline, CR, and printable ASCII/UTF-8;
// rejects if >5% are non-printable.
func isPrintableText(s string) bool {
	if len(s) == 0 {
		return true
	}
	nonPrintable := 0
	for _, b := range []byte(s) {
		if b == 0x00 {
			return false
		}
		if b < 0x08 || (b >= 0x0e && b < 0x20 && b != 0x1b) {
			// Control chars excluding tab(09), LF(0a), CR(0d), ESC(1b)
			nonPrintable++
		}
	}
	return float64(nonPrintable)/float64(len(s)) < 0.05
}

// isFilePrintableText streams the entire file in 32 KB chunks, captures up to
// the first 512 bytes for MIME sniffing, and reports whether the whole file
// looks like printable text (no NUL bytes, <5% non-printable control bytes).
func isFilePrintableText(filePath string) (total int64, head []byte, printable bool) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, nil, true
	}
	defer f.Close()

	var chunk [32 * 1024]byte
	var nonPrintable int64
	hasNUL := false
	for {
		nr, rerr := f.Read(chunk[:])
		if nr > 0 {
			if len(head) < 512 {
				need := 512 - len(head)
				if need > nr {
					need = nr
				}
				head = append(head, chunk[:need]...)
			}
			total += int64(nr)
			if !hasNUL {
				for _, b := range chunk[:nr] {
					if b == 0x00 {
						hasNUL = true
						break
					}
					if b < 0x08 || (b >= 0x0e && b < 0x20 && b != 0x1b) {
						nonPrintable++
					}
				}
			}
		}
		if hasNUL || rerr != nil {
			break
		}
	}
	if hasNUL {
		return total, head, false
	}
	if total == 0 {
		return 0, head, true
	}
	return total, head, float64(nonPrintable)/float64(total) < 0.05
}

// resolveContentType determines a safe, validated content-type for an uploaded file.
// Client-supplied headers are parsed with mime.ParseMediaType and checked against
// the actual bytes so binary payloads cannot spoof text/* and non-images cannot spoof image/*.
func resolveContentType(ct, filename, filePath string) string {
	mediaType := ""
	charset := ""
	if ct != "" {
		if mt, params, err := mime.ParseMediaType(ct); err == nil && mt != "" {
			mediaType = strings.ToLower(strings.TrimSpace(mt))
			if cs := strings.ToLower(strings.TrimSpace(params["charset"])); cs != "" {
				switch cs {
				case "utf-8", "us-ascii", "iso-8859-1", "windows-1252":
					charset = cs
				}
			}
		}
	}

	n, head, printable := isFilePrintableText(filePath)
	sniffed := baseCT(http.DetectContentType(head))

	formatWithCharset := func(mt string) string {
		if charset != "" && strings.HasPrefix(mt, "text/") {
			return mt + "; charset=" + charset
		}
		return mt
	}

	if mediaType == "" || mediaType == "application/octet-stream" {
		if !printable {
			if ext := strings.ToLower(filepath.Ext(filename)); ext != "" {
				if guessed := mime.TypeByExtension(ext); guessed != "" {
					gmt := baseCT(guessed)
					if gmt != "" && gmt != "application/octet-stream" &&
						!isTextContent(sql.NullString{String: gmt, Valid: true}) &&
						!isInlineMarkupType(gmt) &&
						(!isImageContent(gmt) || func() bool { _, err := probeImage(filePath); return err == nil }()) {
						return gmt
					}
				}
			}
			if sniffed != "" && !strings.HasPrefix(sniffed, "text/") && sniffed != "application/octet-stream" {
				if !isImageContent(sniffed) {
					return sniffed
				}
				if _, err := probeImage(filePath); err == nil {
					return sniffed
				}
			}
			return "application/octet-stream"
		}
		if ext := strings.ToLower(filepath.Ext(filename)); ext != "" {
			if ext == ".md" || ext == ".markdown" {
				return "text/markdown; charset=utf-8"
			}
			if guessed := mime.TypeByExtension(ext); guessed != "" {
				gmt := baseCT(guessed)
				if gmt != "" && gmt != "application/octet-stream" &&
					(isTextContent(sql.NullString{String: gmt, Valid: true}) ||
						isInlineMarkupType(gmt) ||
						(isImageContent(gmt) && func() bool { _, err := probeImage(filePath); return err == nil }())) {
					return guessed
				}
			}
		}
		return "text/plain; charset=utf-8"
	}

	// Verify claimed text/script/SVG/XHTML/XML and promotable types are actually printable text.
	if n > 0 && !printable && (isTextContent(sql.NullString{String: mediaType, Valid: true}) ||
		isInlineMarkupType(mediaType) ||
		strings.HasPrefix(mediaType, "application/x-") ||
		canPromoteTextExtension(sql.NullString{String: mediaType, Valid: true})) {
		if sniffed != "" && !strings.HasPrefix(sniffed, "text/") && sniffed != "application/octet-stream" {
			if !isImageContent(sniffed) {
				return sniffed
			}
			if _, err := probeImage(filePath); err == nil {
				return sniffed
			}
		}
		return "application/octet-stream"
	}

	// Verify claimed raster image types are actually decodable images.
	if isImageContent(mediaType) {
		if _, err := probeImage(filePath); err != nil {
			if n > 0 && !printable {
				if sniffed != "" && !strings.HasPrefix(sniffed, "text/") && !isImageContent(sniffed) {
					return sniffed
				}
				return "application/octet-stream"
			}
			return "text/plain; charset=utf-8"
		}
	}

	return formatWithCharset(mediaType)
}

// hexDump reads up to hexDumpLimit bytes from a file and returns xxd-style output.
func hexDump(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "(could not read file)"
	}
	defer f.Close()
	buf := make([]byte, hexDumpLimit)
	n, _ := io.ReadFull(f, buf)
	truncated := false
	if extra := make([]byte, 1); func() int { nr, _ := f.Read(extra); return nr }() > 0 {
		truncated = true
	}
	return hexDumpBytes(buf[:n]) + func() string {
		if truncated {
			return fmt.Sprintf("\n... truncated at %d bytes (full file available via download)", hexDumpLimit)
		}
		return ""
	}()
}

// hexDumpBytes produces xxd-style output for a byte slice.
func hexDumpBytes(data []byte) string {
	var sb strings.Builder
	for i := 0; i < len(data); i += 16 {
		end := i + 16
		if end > len(data) {
			end = len(data)
		}
		row := data[i:end]
		fmt.Fprintf(&sb, "%08x:  ", i)
		for j := 0; j < 16; j++ {
			if j == 8 {
				sb.WriteString(" ")
			}
			if j < len(row) {
				fmt.Fprintf(&sb, "%02x ", row[j])
			} else {
				sb.WriteString("   ")
			}
		}
		sb.WriteString(" |")
		for _, b := range row {
			if b >= 0x20 && b < 0x7f {
				sb.WriteByte(b)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteString("|\n")
	}
	return sb.String()
}

// isZipFile returns true when the paste's content-type or filename indicates a ZIP archive.
func isZipFile(ct sql.NullString, filename sql.NullString) bool {
	if ct.Valid {
		t := strings.ToLower(ct.String)
		if i := strings.Index(t, ";"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if t == "application/zip" || t == "application/x-zip-compressed" ||
			t == "application/x-zip" || t == "multipart/x-zip" {
			return true
		}
	}
	if filename.Valid {
		return strings.ToLower(filepath.Ext(filename.String)) == ".zip"
	}
	return false
}

const (
	maxZipListingEntries = 500
	maxTotalZipEntries   = 20000
	maxZipCDBytes        = 2 * 1024 * 1024 // 2 MB cap prevents 16-bit entry-count wrap-around DoS
)

// zipExceedsEntryLimit checks the ZIP End of Central Directory (EOCD) record
// without parsing all entries into memory. Validates comment length so trailing
// spoofed signatures inside ZIP comments are skipped, and rejects ZIP64 markers
// or oversized Central Directories (which also defeats 16-bit entry wrap-around).
func eocdExceeds(f *os.File, fileSize, eocdOffset int64, buf []byte, idx, limit int) bool {
	totalEntries := binary.LittleEndian.Uint16(buf[idx+10 : idx+12])
	dirSize := binary.LittleEndian.Uint32(buf[idx+12 : idx+16])
	dirOffset := binary.LittleEndian.Uint32(buf[idx+16 : idx+20])
	hasZIP64Loc := false
	if idx >= 20 {
		hasZIP64Loc = buf[idx-20] == 0x50 && buf[idx-19] == 0x4b &&
			buf[idx-18] == 0x06 && buf[idx-17] == 0x07
	} else if eocdOffset >= 20 {
		var loc [4]byte
		if _, err := f.ReadAt(loc[:], eocdOffset-20); err == nil {
			hasZIP64Loc = loc == [4]byte{0x50, 0x4b, 0x06, 0x07}
		}
	}
	if totalEntries == 0xFFFF ||
		int(totalEntries) > limit ||
		dirSize == 0xFFFF ||
		dirSize == 0xFFFFFFFF ||
		dirOffset == 0xFFFFFFFF ||
		dirSize > maxZipCDBytes ||
		hasZIP64Loc {
		return true
	}
	if eocdOffset-int64(dirSize) < 0 || fileSize-(eocdOffset-int64(dirSize)) > maxZipCDBytes+65*1024 {
		return true
	}
	// Go's archive/zip.readDirectoryEnd resets baseOffset to 0 if a valid CD
	// header exists at dirOffset, and then reads headers unboundedly without
	// respecting dirSize (defeating the 16-bit entry-count check via wrap-around).
	baseOffset := eocdOffset - int64(dirSize) - int64(dirOffset)
	if baseOffset > 0 && fileSize-int64(dirOffset) > maxZipCDBytes {
		var sig [4]byte
		if _, err := f.ReadAt(sig[:], int64(dirOffset)); err != nil || sig == [4]byte{0x50, 0x4b, 0x01, 0x02} {
			return true
		}
	}
	return false
}

func zipExceedsEntryLimit(path string, limit int) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 22 {
		return false
	}
	const maxEOCDSearch = 65 * 1024 // matches archive/zip.readDirectoryEnd 65 KiB window
	searchLen := st.Size()
	if searchLen > maxEOCDSearch {
		searchLen = maxEOCDSearch
	}
	buf := make([]byte, searchLen)
	if _, err := f.ReadAt(buf, st.Size()-searchLen); err != nil {
		return false
	}

	// 1. Exact comment-length match across the whole EOCD search tail
	// (defends against trailing spoofed EOCD signatures inside comments).
	for i := len(buf) - 22; i >= 0; i-- {
		if buf[i] == 0x50 && buf[i+1] == 0x4b && buf[i+2] == 0x05 && buf[i+3] == 0x06 {
			commentLen := int(binary.LittleEndian.Uint16(buf[i+20 : i+22]))
			if commentLen == len(buf)-(i+22) {
				eocdOff := st.Size() - int64(len(buf)) + int64(i)
				if eocdExceeds(f, st.Size(), eocdOff, buf, i, limit) {
					return true
				}
				break
			}
		}
	}

	// 2. Mirror archive/zip.readDirectoryEnd windows (1KB then 65KB),
	// accepting commentLen <= remaining bytes in the window.
	for _, wCap := range []int{1024, 65 * 1024} {
		wLen := len(buf)
		if wLen > wCap {
			wLen = wCap
		}
		win := buf[len(buf)-wLen:]
		for i := len(win) - 22; i >= 0; i-- {
			if win[i] == 0x50 && win[i+1] == 0x4b && win[i+2] == 0x05 && win[i+3] == 0x06 {
				commentLen := int(binary.LittleEndian.Uint16(win[i+20 : i+22]))
				if commentLen > len(win)-(i+22) {
					// Matches archive/zip.findSignatureInBlock returning -1.
					break
				}
				off := len(buf) - wLen + i
				eocdOff := st.Size() - int64(len(buf)) + int64(off)
				return eocdExceeds(f, st.Size(), eocdOff, buf, off, limit)
			}
		}
		if wLen == len(buf) {
			break
		}
	}

	return false
}

// zipListing returns an "unzip -l"-style directory listing for the ZIP file at path.
func zipListing(path string) string {
	if zipExceedsEntryLimit(path, maxTotalZipEntries) {
		return "(zip archive has too many entries to list; use download)"
	}
	r, err := zip.OpenReader(path)
	if err != nil {
		return "(could not read zip: " + err.Error() + ")"
	}
	defer r.Close()
	if len(r.File) > maxTotalZipEntries {
		return "(zip archive has too many entries to list; use download)"
	}

	var sb strings.Builder
	sb.WriteString("  Length      Date    Time    Name\n")
	sb.WriteString("---------  ---------- -----   ----\n")
	var totalSize uint64
	sizeOverflow := false
	shown := 0
	for i, f := range r.File {
		if f.UncompressedSize64 > math.MaxUint64-totalSize {
			sizeOverflow = true
		} else {
			totalSize += f.UncompressedSize64
		}
		if i < maxZipListingEntries {
			t := f.Modified
			fmt.Fprintf(&sb, "%9d  %04d-%02d-%02d %02d:%02d   %s\n",
				f.UncompressedSize64,
				t.Year(), t.Month(), t.Day(),
				t.Hour(), t.Minute(),
				f.Name)
			shown++
		}
	}
	if len(r.File) > maxZipListingEntries {
		fmt.Fprintf(&sb, "... (%d more entries omitted)\n", len(r.File)-shown)
	}
	sb.WriteString("---------                     -------\n")
	count := len(r.File)
	noun := "files"
	if count == 1 {
		noun = "file"
	}
	if sizeOverflow {
		fmt.Fprintf(&sb, " overflow                     %d %s\n", count, noun)
	} else {
		fmt.Fprintf(&sb, "%9d                     %d %s\n", totalSize, count, noun)
	}
	return sb.String()
}

// promotableTextMIMETypes are ambiguous non-text/* media types commonly emitted
// by browsers, system mailcap, or CLI tools for plain-text source files.
var promotableTextMIMETypes = map[string]bool{
	"application/x-ruby":                       true,
	"application/x-perl":                       true,
	"application/x-python":                     true,
	"application/x-python-code":                true,
	"application/x-httpd-php":                  true,
	"application/x-php":                        true,
	"application/x-sh":                         true,
	"application/x-shellscript":                true,
	"application/x-csh":                        true,
	"application/x-tcl":                        true,
	"application/x-awk":                        true,
	"application/x-tex":                        true,
	"application/x-latex":                      true,
	"application/sql":                          true,
	"application/ecmascript":                   true,
	"application/x-javascript":                 true,
	"application/vnd.wolfram.mathematica.package": true,
}

// canPromoteTextExtension reports whether a paste's content type permits
// falling back to filename-extension text heuristics. Stored binary types
// (including downgraded application/octet-stream and unknown MIME types)
// must never be promoted back to text solely because of a filename like payload.md.
func canPromoteTextExtension(ct sql.NullString) bool {
	if !ct.Valid || strings.TrimSpace(ct.String) == "" {
		return true
	}
	return promotableTextMIMETypes[baseCT(ct.String)]
}

// isTextPaste reports whether a file-backed paste should be rendered and edited
// as text. Shared by pasteShow, pasteRaw heuristics, detectPasteRowURL,
// isEditableText, and isPasteRowEditable so display and editing stay in lockstep.
func isTextPaste(ct, filename sql.NullString) bool {
	if ct.Valid && isImageContent(ct.String) {
		return false
	}
	if isZipFile(ct, filename) {
		return false
	}
	if isTextContent(ct) {
		return true
	}
	return filename.Valid && canPromoteTextExtension(ct) && isTextExtension(filename.String)
}

func isInlineMarkupType(base string) bool {
	return base == "text/html" ||
		base == "application/xhtml+xml" ||
		base == "text/xml" ||
		base == "application/xml" ||
		base == "image/svg+xml" ||
		base == "text/xsl" ||
		strings.HasSuffix(base, "+xml")
}

// isBinaryType returns true for content types that should force a download
// rather than inline display on /raw. Anything a browser can render natively
// under a CSP sandbox gets inline disposition with its real content-type.
func isBinaryType(ct string) bool {
	t := strings.ToLower(ct)
	if i := strings.Index(t, ";"); i >= 0 {
		t = strings.TrimSpace(t[:i])
	}
	if strings.HasPrefix(t, "text/") ||
		strings.HasPrefix(t, "image/") ||
		strings.HasPrefix(t, "audio/") ||
		strings.HasPrefix(t, "video/") ||
		t == "application/pdf" ||
		t == "application/json" ||
		t == "application/xml" ||
		t == "application/xhtml+xml" ||
		t == "application/javascript" {
		return false
	}
	return true
}

// isTextContent returns true for content types / filenames that should be rendered inline as text.
func isTextContent(ct sql.NullString) bool {
	if ct.Valid && ct.String != "" {
		t := strings.ToLower(ct.String)
		if i := strings.Index(t, ";"); i >= 0 {
			t = strings.TrimSpace(t[:i])
		}
		if strings.HasPrefix(t, "text/") {
			return true
		}
		textTypes := map[string]bool{
			"application/json":          true,
			"application/xml":           true,
			"application/xhtml+xml":     true,
			"application/javascript":    true,
			"application/x-sh":          true,
			"application/x-shellscript": true,
			"application/toml":          true,
			"application/x-yaml":        true,
			"application/yaml":          true,
			"image/svg+xml":             true,
		}
		if textTypes[t] {
			return true
		}
		// Definitely not text
		if strings.HasPrefix(t, "image/") || strings.HasPrefix(t, "video/") ||
			strings.HasPrefix(t, "audio/") || t == "application/pdf" ||
			t == "application/zip" || t == "application/octet-stream" {
			return false
		}
	}
	return false
}

// isTextExtension returns true for file extensions that are always plain text
// regardless of what the content-type header says.
func isTextExtension(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	textExts := map[string]bool{
		".txt": true, ".md": true, ".markdown": true,
		".go": true, ".py": true, ".rb": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
		".rs": true, ".c": true, ".cpp": true, ".cc": true, ".cxx": true, ".h": true, ".hpp": true, ".cs": true,
		".java": true, ".kt": true, ".swift": true, ".scala": true,
		".lua": true, ".pl": true, ".pm": true, ".r": true, ".m": true, ".php": true, ".vb": true,
		".sh": true, ".bash": true, ".zsh": true, ".fish": true,
		".yaml": true, ".yml": true, ".toml": true, ".json": true,
		".xml": true, ".xhtml": true, ".html": true, ".htm": true, ".svg": true,
		".css": true, ".scss": true, ".less": true, ".sql": true,
		".ex": true, ".exs": true, ".erl": true, ".hrl": true, ".zig": true, ".graphql": true,
		".mod": true, ".sum": true, ".lock": true, ".env": true,
		".conf": true, ".cfg": true, ".ini": true, ".diff": true,
		".patch": true, ".log": true, ".csv": true, ".tf": true,
		".dockerfile": true, ".makefile": true,
	}
	if textExts[ext] {
		return true
	}
	// No extension or bare filenames like "Makefile", "Dockerfile"
	base := strings.ToLower(filepath.Base(filename))
	noExtText := map[string]bool{
		"makefile": true, "gnumakefile": true, "dockerfile": true, "readme": true,
		"license": true, "changelog": true, "gemfile": true,
		"procfile": true,
	}
	return noExtText[base]
}

// imageMetadata holds decoded header information for bitmap images.
type imageMetadata struct {
	Width  int
	Height int
	Format string
	Color  string
}

// probeImage reads just enough of a file to populate image metadata.
func probeImage(path string) (*imageMetadata, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cfg, format, err := image.DecodeConfig(f)
	if err != nil {
		return nil, err
	}
	return &imageMetadata{
		Width:  cfg.Width,
		Height: cfg.Height,
		Format: strings.ToUpper(format),
		Color:  colorModelName(cfg.ColorModel),
	}, nil
}

func colorModelName(m color.Model) string {
	if m == nil {
		return "Unknown"
	}
	if pal, ok := m.(color.Palette); ok && len(pal) == 0 {
		return "Indexed"
	}
	pix := m.Convert(color.RGBA{R: 255, G: 255, B: 255, A: 255})
	if pix == nil {
		return "Unknown"
	}
	switch pix.(type) {
	case color.RGBA, color.NRGBA, color.RGBA64, color.NRGBA64:
		return "RGBA"
	case color.Gray, color.Gray16:
		return "Grayscale"
	case color.YCbCr:
		return "YCbCr"
	case color.CMYK:
		return "CMYK"
	case color.Alpha, color.Alpha16:
		return "Alpha"
	}
	// Paletted or unknown — probe channels of the converted pixel
	r, g, b, a := pix.RGBA()
	if a < 0xffff {
		return "RGBA"
	}
	if r == g && g == b {
		_ = b
		return "Grayscale"
	}
	return "RGB"
}

// detectHlLang returns a highlight.js language ID for a given filename and
// content-type, or "" when no syntax highlighting should be applied.
func detectHlLang(filename, contentType string) string {
	// Content-type based detection first
	ct := strings.ToLower(strings.SplitN(contentType, ";", 2)[0])
	switch ct {
	case "application/json":
		return "json"
	case "application/javascript", "text/javascript":
		return "javascript"
	case "application/xml", "application/xhtml+xml", "text/xml", "text/html", "image/svg+xml":
		return "xml"
	case "text/css":
		return "css"
	case "text/x-sh", "application/x-sh", "application/x-shellscript":
		return "bash"
	case "application/x-yaml", "application/yaml", "text/yaml", "text/x-yaml":
		return "yaml"
	case "application/toml":
		return "ini"
	case "text/x-diff":
		return "diff"
	case "text/markdown":
		return "markdown"
	}
	if strings.HasPrefix(ct, "text/x-") {
		sub := strings.TrimPrefix(ct, "text/x-")
		switch sub {
		case "python", "python3":
			return "python"
		case "go":
			return "go"
		case "rust":
			return "rust"
		case "java":
			return "java"
		case "c":
			return "c"
		case "c++", "cpp":
			return "cpp"
		case "ruby":
			return "ruby"
		case "perl":
			return "perl"
		case "lua":
			return "lua"
		case "sql":
			return "sql"
		case "markdown":
			return "markdown"
		}
	}

	// Extension-based fallback
	ext := strings.ToLower(filepath.Ext(filename))
	base := strings.ToLower(filepath.Base(filename))
	extMap := map[string]string{
		".go":       "go",
		".py":       "python",
		".rb":       "ruby",
		".js":       "javascript",
		".mjs":      "javascript",
		".cjs":      "javascript",
		".ts":       "typescript",
		".tsx":      "typescript",
		".jsx":      "javascript",
		".rs":       "rust",
		".c":        "c",
		".h":        "c",
		".cpp":      "cpp",
		".cc":       "cpp",
		".cxx":      "cpp",
		".hpp":      "cpp",
		".cs":       "csharp",
		".java":     "java",
		".kt":       "kotlin",
		".swift":    "swift",
		".scala":    "scala",
		".lua":      "lua",
		".pl":       "perl",
		".pm":       "perl",
		".r":        "r",
		".m":        "objectivec",
		".php":      "php",
		".vb":       "vbnet",
		".json":     "json",
		".yaml":     "yaml",
		".yml":      "yaml",
		".toml":     "ini",
		".ini":      "ini",
		".cfg":      "ini",
		".conf":     "ini",
		".xml":      "xml",
		".xhtml":    "xml",
		".html":     "xml",
		".htm":      "xml",
		".svg":      "xml",
		".css":      "css",
		".scss":     "scss",
		".less":     "less",
		".sh":       "bash",
		".bash":     "bash",
		".zsh":      "bash",
		".fish":     "shell",
		".env":      "bash",
		".sql":      "sql",
		".md":       "markdown",
		".markdown": "markdown",
		".diff":     "diff",
		".patch":    "diff",
		".ex":       "elixir",
		".exs":      "elixir",
		".erl":      "erlang",
		".hrl":      "erlang",
		".zig":      "zig",
		".graphql":  "graphql",
		".mod":      "go",
	}
	if lang, ok := extMap[ext]; ok {
		return lang
	}
	switch base {
	case "makefile", "gnumakefile":
		return "makefile"
	case "dockerfile":
		return "bash" // no dockerfile in hljs common build
	}
	return ""
}

// isImageContent returns true for image/* content types that have metadata
// worth displaying (bitmaps — not svg which is text).
func isImageContent(contentType string) bool {
	ct := strings.ToLower(strings.SplitN(contentType, ";", 2)[0])
	if !strings.HasPrefix(ct, "image/") {
		return false
	}
	return ct != "image/svg+xml"
}

func (s *Server) storeErrResponse(err error) (int, string) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, store.ErrNotFound.Error()
	case errors.Is(err, store.ErrForbidden):
		return http.StatusForbidden, store.ErrForbidden.Error()
	case errors.Is(err, store.ErrExpired):
		return http.StatusGone, store.ErrExpired.Error()
	case errors.Is(err, store.ErrInvalid):
		return http.StatusBadRequest, store.ErrInvalid.Error()
	case errors.Is(err, store.ErrLastAdmin):
		return http.StatusBadRequest, store.ErrLastAdmin.Error()
	default:
		s.logger.Printf("internal error: %v", err)
		return http.StatusInternalServerError, "internal server error"
	}
}

func (s *Server) writeStoreErrJSON(w http.ResponseWriter, err error) {
	code, msg := s.storeErrResponse(err)
	jsonErr(w, code, msg)
}

func (s *Server) writeStoreErrHTTP(w http.ResponseWriter, err error) {
	code, msg := s.storeErrResponse(err)
	http.Error(w, msg, code)
}

func truthy(s string) bool {
	s = strings.ToLower(s)
	return s == "true" || s == "1" || s == "yes"
}

const idAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func newID() string {
	const idLen = 10
	const maxByte = 256 - (256 % len(idAlphabet)) // 248 for uniform sampling
	out := make([]byte, 0, idLen)
	buf := make([]byte, idLen*2)
	for len(out) < idLen {
		if _, err := rand.Read(buf); err != nil {
			panic("crypto/rand failed: " + err.Error())
		}
		for _, b := range buf {
			if int(b) < maxByte {
				out = append(out, idAlphabet[int(b)%len(idAlphabet)])
				if len(out) == idLen {
					break
				}
			}
		}
	}
	return string(out)
}

// ---- Edit & text paste helpers ---------------------------------------------

func postFormField(r *http.Request, key string) (string, bool) {
	if r.MultipartForm != nil {
		if vals, ok := r.MultipartForm.Value[key]; ok {
			if len(vals) > 0 {
				return vals[0], true
			}
			return "", true
		}
	}
	if r.PostForm != nil {
		if vals, ok := r.PostForm[key]; ok {
			if len(vals) > 0 {
				return vals[0], true
			}
			return "", true
		}
	}
	return "", false
}

func postFormHas(r *http.Request, key string) bool {
	_, ok := postFormField(r, key)
	return ok
}

func postFormValue(r *http.Request, key string) string {
	v, _ := postFormField(r, key)
	return v
}

func sanitizeTextMeta(raw string) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f {
			return -1
		}
		return r
	}, raw)
	return strings.TrimSpace(s)
}

func sanitizeFilename(raw string) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		// Strip Unicode BiDi override/isolate marks to prevent extension spoofing.
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f {
			return -1
		}
		return r
	}, raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\\", "/")
	s = filepath.Base(s)
	if s == "" || s == "." || s == ".." || s == "/" {
		return ""
	}
	if len(s) > 255 {
		ext := safeExt(s)
		keep := 255 - len(ext)
		if keep < 1 {
			s = s[:255]
			for len(s) > 0 && !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		} else {
			base := strings.TrimSuffix(s, ext)
			for len(base) > keep {
				_, sz := utf8.DecodeLastRuneInString(base)
				base = base[:len(base)-sz]
			}
			s = base + ext
		}
	}
	return s
}

func isEditableText(p *store.Paste) bool {
	if p.FilePath.Valid {
		return isTextPaste(p.ContentType, p.Filename)
	}
	if p.Body.Valid {
		return isPrintableText(p.Body.String)
	}
	return false
}

func isPasteRowEditable(p store.PasteRow) bool {
	if p.FilePath.Valid {
		if p.FileSize.Valid && p.FileSize.Int64 > maxInlineRenderBytes {
			return false
		}
		return isTextPaste(p.ContentType, p.Filename)
	}
	if p.Body.Valid {
		if len(p.Body.String) > maxInlineRenderBytes {
			return false
		}
		return isPrintableText(p.Body.String)
	}
	return false
}

func isAllowedTextEditFilename(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == "" {
		return true
	}
	if ext == ".md" || ext == ".markdown" || isTextExtension(filename) || detectHlLang(filename, "") != "" {
		return true
	}
	if guessed := mime.TypeByExtension(ext); guessed != "" {
		if isImageContent(guessed) || isZipFile(sql.NullString{String: guessed, Valid: true}, sql.NullString{String: filename, Valid: true}) {
			return false
		}
		return isTextContent(sql.NullString{String: guessed, Valid: true})
	}
	// Reject clearly binary extensions not in system mime database.
	binaryExts := map[string]bool{
		".bin": true, ".exe": true, ".dll": true, ".so": true, ".dylib": true,
		".pdf": true, ".zip": true, ".tar": true, ".gz": true, ".tgz": true,
		".bz2": true, ".xz": true, ".7z": true, ".rar": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true,
		".bmp": true, ".ico": true, ".tif": true, ".tiff": true, ".avif": true,
		".mp3": true, ".mp4": true, ".mov": true, ".avi": true, ".mkv": true,
		".wav": true, ".flac": true, ".ogg": true, ".webm": true,
		".wasm": true, ".class": true, ".jar": true, ".o": true, ".a": true,
		".db": true, ".sqlite": true, ".sqlite3": true,
	}
	return !binaryExts[ext]
}

func resolveEditedContentType(filename, fallbackCT string) string {
	ext := strings.ToLower(filepath.Ext(filename))
	if ext == ".md" || ext == ".markdown" {
		return "text/markdown; charset=utf-8"
	}
	if ext == ".txt" {
		return "text/plain; charset=utf-8"
	}
	if ext != "" {
		if guessed := mime.TypeByExtension(ext); guessed != "" && guessed != "application/octet-stream" {
			if isTextContent(sql.NullString{String: guessed, Valid: true}) {
				if strings.HasPrefix(strings.ToLower(guessed), "text/") && !strings.Contains(guessed, "charset=") {
					return guessed + "; charset=utf-8"
				}
				return guessed
			}
		}
	}
	if isTextExtension(filename) || detectHlLang(filename, "") != "" {
		return "text/plain; charset=utf-8"
	}
	if fallbackCT != "" && isTextContent(sql.NullString{String: fallbackCT, Valid: true}) {
		return fallbackCT
	}
	return "text/plain; charset=utf-8"
}

func readPasteText(p *store.Paste) (string, error) {
	if p.FilePath.Valid {
		data, err := os.ReadFile(p.FilePath.String)
		if err != nil {
			return "", err
		}
		return string(data), nil
	}
	return p.Body.String, nil
}

func writeFileAtomic(dest string, data []byte) error {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".pbin-edit-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpPath)
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return nil
}
