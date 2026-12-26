package server

import (
	"bytes"
	"context"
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
	previewTokenTTL     = 60 * time.Second
	maxSandboxHTMLDepth = 512
	sandboxPreviewCSP   = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; object-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
	sandboxFallbackCSP  = "sandbox; default-src 'none'; frame-ancestors 'none'"
)

func canonicalOriginHost(scheme, host string) string {
	s := strings.ToLower(scheme)
	h := strings.ToLower(strings.TrimSpace(host))
	if name, port, err := net.SplitHostPort(h); err == nil {
		name = strings.TrimRight(name, ".")
		if (s == "http" && port == "80") || (s == "https" && port == "443") {
			if strings.Contains(name, ":") {
				return "[" + name + "]"
			}
			return name
		}
		return net.JoinHostPort(name, port)
	}
	return strings.TrimRight(h, ".")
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

func (s *Server) acquireSandbox(ctx context.Context) (func(), bool) {
	if s.sandboxSem == nil {
		return func() {}, true
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.sandboxSem <- struct{}{}:
		return func() { <-s.sandboxSem }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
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
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		expected := s.signPreviewToken(paste.ID, paste.UpdatedAt.String, exp)
		if !hmac.Equal([]byte(sig), []byte(expected)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if paste.ExpiresAt.Valid {
			expTime, err := time.Parse(time.RFC3339, paste.ExpiresAt.String)
			if err != nil || time.Now().After(expTime) {
				http.Error(w, store.ErrExpired.Error(), http.StatusGone)
				return
			}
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

	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	if fi.Size() > maxInlineRenderBytes {
		w.Header().Set("Content-Security-Policy", sandboxFallbackCSP)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		io.Copy(w, f)
		return
	}

	relSandbox, ok := s.acquireSandbox(r.Context())
	if !ok {
		http.Error(w, "server busy, try again shortly", http.StatusServiceUnavailable)
		return
	}
	defer relSandbox()

	data, err := io.ReadAll(io.LimitReader(f, maxInlineRenderBytes+1))
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	if len(data) > maxInlineRenderBytes {
		w.Header().Set("Content-Security-Policy", sandboxFallbackCSP)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", formatContentDisposition("inline", name))
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
		w.Write(data)
		io.Copy(w, f)
		return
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

	w.Header().Set("Content-Type", ct+"; charset=utf-8")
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
		return stripHTMLNavigation(data)
	}
	return stripXMLNavigation(data)
}

func shouldDropHTMLNode(n *html.Node) bool {
	if n.Type != html.ElementNode {
		return false
	}
	switch strings.ToLower(n.Data) {
	case "link", "base", "meta":
		return true
	}
	return false
}

func pruneHTMLNavNodes(root *html.Node) bool {
	type frame struct {
		node  *html.Node
		depth int
	}
	stack := []frame{{node: root, depth: 0}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.depth > maxSandboxHTMLDepth {
			return false
		}
		for c := cur.node.FirstChild; c != nil; {
			next := c.NextSibling
			if shouldDropHTMLNode(c) {
				cur.node.RemoveChild(c)
			} else if c.Type == html.ElementNode && strings.EqualFold(c.Data, "noscript") {
				// html.Render unconditionally writes <noscript> child text nodes
				// unescaped, which can materialize entity-encoded tags back into
				// live elements under script-disabled sandbox CSP.
				firstMoved := c.FirstChild
				for child := c.FirstChild; child != nil; {
					childNext := child.NextSibling
					c.RemoveChild(child)
					cur.node.InsertBefore(child, c)
					child = childNext
				}
				cur.node.RemoveChild(c)
				if firstMoved != nil {
					// Re-examine moved children at cur.depth so nested <noscript>
					// and dropped nav elements inside them are processed in place.
					next = firstMoved
				}
			} else {
				stack = append(stack, frame{node: c, depth: cur.depth + 1})
			}
			c = next
		}
	}
	return true
}

func hasForbiddenHTMLNode(root *html.Node) bool {
	type frame struct {
		node  *html.Node
		depth int
	}
	stack := []frame{{node: root, depth: 0}}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if cur.depth > maxSandboxHTMLDepth {
			return true
		}
		for c := cur.node.FirstChild; c != nil; c = c.NextSibling {
			if shouldDropHTMLNode(c) || (c.Type == html.ElementNode && strings.EqualFold(c.Data, "noscript")) {
				return true
			}
			stack = append(stack, frame{node: c, depth: cur.depth + 1})
		}
	}
	return false
}

func stripHTMLNavigation(data []byte) ([]byte, bool) {
	doc, err := html.ParseWithOptions(bytes.NewReader(data), html.ParseOptionEnableScripting(false))
	if err != nil {
		return nil, false
	}
	if !pruneHTMLNavNodes(doc) {
		return nil, false
	}
	var out bytes.Buffer
	out.Grow(len(data))
	if err := html.Render(&out, doc); err != nil {
		return nil, false
	}
	check, err := html.ParseWithOptions(bytes.NewReader(out.Bytes()), html.ParseOptionEnableScripting(false))
	if err != nil || hasForbiddenHTMLNode(check) {
		return nil, false
	}
	return out.Bytes(), true
}

func stripXMLNavigation(data []byte) ([]byte, bool) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out bytes.Buffer
	var prev int64
	stripped := false

	dropRange := func(start, end int64) {
		if !stripped {
			out.Grow(len(data))
			out.Write(data[:start])
			stripped = true
		}
		if lt := bytes.IndexByte(data[start:end], '<'); lt > 0 {
			out.Write(data[start : start+int64(lt)])
		}
		prev = end
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			if stripped {
				out.Write(data[prev:])
			}
			break
		}
		if err != nil {
			return nil, false
		}
		start := prev
		end := dec.InputOffset()
		switch t := tok.(type) {
		case xml.StartElement:
			if isDroppedNavElement(t.Name.Local) {
				if err := dec.Skip(); err != nil {
					return nil, false
				}
				dropRange(start, dec.InputOffset())
				continue
			}
		case xml.ProcInst:
			if strings.EqualFold(t.Target, "xml-stylesheet") {
				dropRange(start, end)
				continue
			}
		}
		if stripped {
			out.Write(data[start:end])
		}
		prev = end
	}
	if !stripped {
		return data, true
	}
	return out.Bytes(), true
}
