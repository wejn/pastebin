package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wejn/pastebin/internal/auth"
	"github.com/wejn/pastebin/internal/store"
	"golang.org/x/net/html"
)

const (
	previewTokenTTL    = 60 * time.Second
	sandboxPreviewCSP  = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	sandboxFallbackCSP = "sandbox; default-src 'none'; frame-ancestors 'none'"
)

func canonicalOriginHost(scheme, host string) string {
	s := strings.ToLower(scheme)
	h := strings.ToLower(strings.TrimSpace(host))
	if name, port, err := net.SplitHostPort(h); err == nil {
		if (s == "http" && port == "80") || (s == "https" && port == "443") {
			if strings.Contains(name, ":") {
				return "[" + name + "]"
			}
			return name
		}
		return net.JoinHostPort(name, port)
	}
	return h
}

func (s *Server) isSandboxHost(r *http.Request) bool {
	if s.sandboxHost == "" {
		return false
	}
	scheme := "http"
	if s.isSecureRequest(r) {
		scheme = "https"
	}
	reqHost := canonicalOriginHost(scheme, r.Host)
	if reqHost == s.sandboxHost {
		return true
	}
	// Also compare with opposite scheme stripped port in case a proxy terminates TLS
	// without forwarding X-Forwarded-Proto.
	alt := "https"
	if scheme == "https" {
		alt = "http"
	}
	return canonicalOriginHost(alt, r.Host) == s.sandboxHost
}

func (s *Server) initSandboxMux() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /p/{id}", s.sandboxPreview)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		setSandboxBaseHeaders(w)
		http.NotFound(w, r)
	})
	s.sandboxMux = mux
}

// SandboxHandler returns the isolated HTTP handler for the sandbox preview origin.
// It exposes only GET /p/{id} and intentionally bypasses the main mux and CSRF middleware.
func (s *Server) SandboxHandler() http.Handler {
	if s.sandboxMux == nil {
		s.initSandboxMux()
	}
	return s.loggingMiddleware(s.sandboxMux)
}

func setSandboxBaseHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", sandboxPreviewCSP)
}

func (s *Server) signPreviewToken(pasteID, version string, exp int64) string {
	mac := hmac.New(sha256.New, []byte("preview:"+s.cfg.SecretKey))
	mac.Write([]byte(pasteID))
	mac.Write([]byte{0})
	mac.Write([]byte(version))
	mac.Write([]byte{0})
	mac.Write([]byte(strconv.FormatInt(exp, 10)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (s *Server) previewURL(p *store.Paste) string {
	if s.sandboxBaseURL == "" || !p.FilePath.Valid {
		return ""
	}
	if !isInlineMarkupType(baseCT(p.ContentType.String)) {
		return ""
	}
	if p.ExpiresAt.Valid && p.ExpiresAt.String != "" {
		if exp, err := time.Parse(time.RFC3339, p.ExpiresAt.String); err != nil || time.Now().After(exp) {
			return ""
		}
	}
	if p.Public {
		return s.sandboxBaseURL + "/p/" + p.ID
	}
	exp := auth.Now().Add(previewTokenTTL).Unix()
	sig := s.signPreviewToken(p.ID, p.UpdatedAt.String, exp)
	return fmt.Sprintf("%s/p/%s?exp=%d&sig=%s", s.sandboxBaseURL, p.ID, exp, sig)
}

func (s *Server) sandboxPreview(w http.ResponseWriter, r *http.Request) {
	setSandboxBaseHeaders(w)
	id := r.PathValue("id")
	q := r.URL.Query()
	sig := q.Get("sig")

	var paste *store.Paste
	var err error
	if sig != "" {
		exp, parseErr := strconv.ParseInt(q.Get("exp"), 10, 64)
		if parseErr != nil || auth.Now().Unix() > exp {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		paste, err = s.store.GetAdmin(id)
		if err != nil {
			http.Error(w, err.Error(), storeStatus(err))
			return
		}
		if paste.ExpiresAt.Valid {
			expTime, err := time.Parse(time.RFC3339, paste.ExpiresAt.String)
			if err != nil || time.Now().After(expTime) {
				http.Error(w, store.ErrExpired.Error(), http.StatusGone)
				return
			}
		}
		expected := s.signPreviewToken(paste.ID, paste.UpdatedAt.String, exp)
		if !hmac.Equal([]byte(sig), []byte(expected)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "private, no-store")
	} else {
		paste, err = s.store.GetPublic(id)
		if err != nil {
			http.Error(w, err.Error(), storeStatus(err))
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
	}

	ct := baseCT(paste.ContentType.String)
	if !paste.FilePath.Valid || !isInlineMarkupType(ct) {
		http.NotFound(w, r)
		return
	}
	data, err := os.ReadFile(paste.FilePath.String)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}

	name := filepath.Base(paste.FilePath.String)
	if paste.Filename.Valid && paste.Filename.String != "" {
		name = paste.Filename.String
	}

	clean, ok := stripPreviewNavigation(data, ct)
	if !ok {
		w.Header().Set("Content-Security-Policy", sandboxFallbackCSP)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Write(data)
		return
	}

	serveCT := paste.ContentType.String
	if serveCT == "" {
		serveCT = ct
	}
	w.Header().Set("Content-Type", serveCT)
	w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
	w.Header().Set("Content-Length", strconv.Itoa(len(clean)))
	w.Write(clean)
}

func isDroppedNavElement(local string) bool {
	switch strings.ToLower(local) {
	case "meta", "link", "base":
		return true
	default:
		return false
	}
}

func stripPreviewNavigation(data []byte, mediaType string) ([]byte, bool) {
	if mediaType == "text/html" {
		return stripHTMLNavigation(data), true
	}
	return stripXMLNavigation(data)
}

func stripHTMLNavigation(data []byte) []byte {
	z := html.NewTokenizer(bytes.NewReader(data))
	var out bytes.Buffer
	out.Grow(len(data))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		raw := z.Raw()
		if tt == html.StartTagToken || tt == html.SelfClosingTagToken || tt == html.EndTagToken {
			rawCopy := make([]byte, len(raw))
			copy(rawCopy, raw)
			tok := z.Token()
			name := strings.ToLower(tok.Data)
			if name == "link" || name == "base" {
				continue
			}
			if name == "meta" && (tt == html.StartTagToken || tt == html.SelfClosingTagToken) {
				isRefresh := false
				for _, attr := range tok.Attr {
					if strings.EqualFold(attr.Key, "http-equiv") && strings.EqualFold(strings.TrimSpace(attr.Val), "refresh") {
						isRefresh = true
						break
					}
				}
				if isRefresh {
					continue
				}
			}
			out.Write(rawCopy)
			continue
		}
		out.Write(raw)
	}
	return out.Bytes()
}

func stripXMLNavigation(data []byte) ([]byte, bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	needsStrip := false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if isDroppedNavElement(t.Name.Local) {
				needsStrip = true
			}
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml-stylesheet") {
				needsStrip = true
			}
		}
	}
	if !needsStrip {
		return data, true
	}

	var out bytes.Buffer
	dec2 := xml.NewDecoder(bytes.NewReader(data))
	enc := xml.NewEncoder(&out)
	for {
		tok, err := dec2.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if isDroppedNavElement(t.Name.Local) {
				if err := dec2.Skip(); err != nil {
					return nil, false
				}
				continue
			}
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml-stylesheet") {
				continue
			}
		}
		if err := enc.EncodeToken(tok); err != nil {
			return nil, false
		}
	}
	if err := enc.Flush(); err != nil {
		return nil, false
	}
	return out.Bytes(), true
}
