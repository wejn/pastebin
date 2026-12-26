package tests

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wejn/pastebin/internal/store"
)

type editResp struct {
	OK           bool   `json:"ok"`
	ID           string `json:"id"`
	Changed      bool   `json:"changed"`
	Rev          int    `json:"rev"`
	RestoredFrom int    `json:"restored_from"`
	URL          string `json:"url"`
	Error        string `json:"error"`
}

func (h *harness) editPaste(client *http.Client, bearerToken, id string, fields map[string]string) (*http.Response, editResp) {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	mw.Close()

	req, _ := http.NewRequest("PUT", h.url("/api/paste/"+id), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("PUT /api/paste/%s: %v", id, err)
	}
	defer resp.Body.Close()
	var er editResp
	json.NewDecoder(resp.Body).Decode(&er)
	return resp, er
}

func (h *harness) postBearer(token, path string) (*http.Response, editResp) {
	h.t.Helper()
	req, _ := http.NewRequest("POST", h.url(path), nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	var er editResp
	json.NewDecoder(resp.Body).Decode(&er)
	return resp, er
}

// ----------------------------------------------------------------------------
// Markdown rendering & sanitization
// ----------------------------------------------------------------------------

func TestMarkdownRendering(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")

	t.Run("markdown file renders GFM HTML with CSP img-src restriction and source toggle", func(t *testing.T) {
		md := strings.Join([]string{
			"# Hello World",
			"",
			"Some **bold** text and [a link](https://example.com).",
			"",
			"- [x] done",
			"- [ ] todo",
			"",
			"| Col A | Col B |",
			"|-------|-------|",
			"| 1     | 2     |",
			"",
			"```go",
			"fmt.Println(\"hi\")",
			"```",
		}, "\n")

		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "readme.md",
			fileContent: []byte(md),
			fileType:    "text/markdown",
			public:      true,
		})

		resp := h.get(nil, "/p/"+pr.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		h.assertHeader(resp, "Content-Security-Policy", "img-src 'self' data:")

		body := readBody(resp)
		for _, want := range []string{
			`<article class="md-body" id="md-body">`,
			`<h1 id="md-hello-world">Hello World</h1>`,
			`<strong>bold</strong>`,
			`href="https://example.com"`,
			`rel="nofollow`,
			`target="_blank"`,
			`<table>`,
			`type="checkbox"`,
			`<code class="language-go">`,
			`?view=source`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("rendered markdown missing %q\ngot: %s", want, truncate(body, 800))
			}
		}

		// Source view toggle
		srcResp := h.get(nil, "/p/"+pr.ID+"?view=source")
		defer srcResp.Body.Close()
		h.assertStatus(srcResp, http.StatusOK)
		srcBody := readBody(srcResp)
		if strings.Contains(srcBody, `<article class="md-body"`) {
			t.Errorf("source view should not render md-body article")
		}
		if !strings.Contains(srcBody, `<code id="hl-code"># Hello World`) {
			t.Errorf("source view missing raw markdown code block")
		}

		// /raw stays raw markdown with sandbox CSP
		rawResp := h.get(nil, "/p/"+pr.ID+"/raw")
		defer rawResp.Body.Close()
		h.assertStatus(rawResp, http.StatusOK)
		h.assertHeader(rawResp, "Content-Security-Policy", "sandbox")
		if got := readBody(rawResp); got != md {
			t.Errorf("/raw mismatch: got %q", got)
		}
	})

	t.Run("body paste with filename=notes.md renders as markdown", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			body:     "## From Body\n\n*italic*",
			filename: "notes.md",
		})

		paste, err := h.st.Get(pr.ID, "alice")
		if err != nil {
			t.Fatalf("get paste: %v", err)
		}
		if paste.Filename.String != "notes.md" {
			t.Errorf("filename = %q, want notes.md", paste.Filename.String)
		}
		if !strings.HasPrefix(paste.ContentType.String, "text/markdown") {
			t.Errorf("content_type = %q, want text/markdown*", paste.ContentType.String)
		}

		resp := h.get(aliceSession, "/p/"+pr.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)
		if !strings.Contains(body, `<h2 id="md-from-body">From Body</h2>`) || !strings.Contains(body, `<em>italic</em>`) {
			t.Errorf("expected rendered markdown from body+filename, got: %s", truncate(body, 600))
		}
	})

	t.Run("XSS payloads and external images are stripped", func(t *testing.T) {
		evil := strings.Join([]string{
			"# Safe Heading",
			"",
			"![tracker](https://evil.example/pixel.png)",
			`<img src="https://evil.example/raw.png" onerror="alert(1)">`,
			`<script>alert("xss")</script>`,
			`<iframe src="https://evil.example/frame"></iframe>`,
			`[click me](javascript:alert(1))`,
			`[data link](data:text/html,<script>alert(1)</script>)`,
			`<a href="https://good.example" onclick="alert(1)">ok</a>`,
		}, "\n")

		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			body:     evil,
			filename: "evil.md",
			public:   true,
		})

		resp := h.get(nil, "/p/"+pr.ID)
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		body := readBody(resp)

		// Extract just the rendered article so we don't match page's own <script> tags
		start := strings.Index(body, `<article class="md-body" id="md-body">`)
		end := strings.Index(body, `</article>`)
		if start == -1 || end == -1 || end <= start {
			t.Fatalf("missing md-body article in response")
		}
		article := body[start:end]

		for _, forbidden := range []string{
			"<img",
			"evil.example",
			"<script",
			"<iframe",
			"onerror",
			"onclick",
			"javascript:",
			"data:text/html",
		} {
			if strings.Contains(strings.ToLower(article), forbidden) {
				t.Errorf("sanitized markdown article should not contain %q\narticle: %s", forbidden, article)
			}
		}
		if !strings.Contains(article, `<h1 id="md-safe-heading">Safe Heading</h1>`) {
			t.Errorf("safe heading should still be rendered\narticle: %s", article)
		}
	})
}

// ----------------------------------------------------------------------------
// Editing text-based pastes
// ----------------------------------------------------------------------------

func TestPasteEdit(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")

	t.Run("owner edits body, title, and filename (.txt -> .md) via API", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{
			body:  "plain v1",
			title: "Initial",
		})

		resp, er := h.editPaste(nil, h.bobToken, pr.ID, map[string]string{
			"title":    "Updated Title",
			"filename": "guide.md",
			"body":     "# Updated Guide\n\nNew content.",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.OK || !er.Changed || er.Rev != 2 {
			t.Errorf("unexpected editResp: %+v", er)
		}

		// /p/{id} now renders as Markdown with updated title
		viewResp := h.get(bobSession, "/p/"+pr.ID)
		defer viewResp.Body.Close()
		h.assertStatus(viewResp, http.StatusOK)
		html := readBody(viewResp)
		if !strings.Contains(html, "<h1>Updated Title</h1>") {
			t.Errorf("expected updated title in view")
		}
		if !strings.Contains(html, `<h1 id="md-updated-guide">Updated Guide</h1>`) {
			t.Errorf("expected paste renamed to .md to render as markdown")
		}

		// /raw reflects updated bytes
		rawResp := h.get(bobSession, "/p/"+pr.ID+"/raw")
		defer rawResp.Body.Close()
		h.assertStatus(rawResp, http.StatusOK)
		if got := readBody(rawResp); got != "# Updated Guide\n\nNew content." {
			t.Errorf("/raw = %q", got)
		}

		// /download uses new filename
		dlResp := h.get(bobSession, "/p/"+pr.ID+"/download")
		defer dlResp.Body.Close()
		h.assertHeader(dlResp, "Content-Disposition", `filename="guide.md"`)
	})

	t.Run("browser session cookie can edit paste", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{body: "before session edit"})
		resp, er := h.editPaste(bobSession, "", pr.ID, map[string]string{
			"body": "after session edit",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.Changed || er.Rev != 2 {
			t.Errorf("unexpected resp: %+v", er)
		}
	})

	t.Run("admin can edit another user's paste", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{body: "bob original"})
		resp, er := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"body": "alice admin edit",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.Changed || er.Rev != 2 {
			t.Errorf("unexpected resp: %+v", er)
		}
	})

	t.Run("non-owner, shared grantee, unauth, and inbox token cannot edit", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice secret", public: true})
		// Share with bob
		shareReq, _ := http.NewRequest("POST", h.url("/api/paste/"+pr.ID+"/share"), strings.NewReader("username=bob"))
		shareReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		shareReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sResp, _ := http.DefaultClient.Do(shareReq)
		sResp.Body.Close()

		// Bob (shared read-only grantee) -> 403
		r1, _ := h.editPaste(nil, h.bobToken, pr.ID, map[string]string{"body": "hacked"})
		h.assertStatus(r1, http.StatusForbidden)

		// Unauthenticated -> 401
		r2, _ := h.editPaste(nil, "", pr.ID, map[string]string{"body": "hacked"})
		h.assertStatus(r2, http.StatusUnauthorized)

		// Inbox token -> 401
		r3, _ := h.editPaste(nil, h.inboxToken, pr.ID, map[string]string{"body": "hacked"})
		h.assertStatus(r3, http.StatusUnauthorized)
	})

	t.Run("non-text pastes cannot be edited", func(t *testing.T) {
		// PNG image
		_, imgPR := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "pic.png", fileContent: []byte("\x89PNG\r\n\x1a\n"), fileType: "image/png",
		})
		rImg, _ := h.editPaste(nil, h.aliceToken, imgPR.ID, map[string]string{"body": "nope"})
		h.assertStatus(rImg, http.StatusUnprocessableEntity)

		// Binary file
		_, binPR := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "blob.bin", fileContent: []byte{0x00, 0x01, 0x02, 0x03, 0xff}, fileType: "application/octet-stream",
		})
		rBin, _ := h.editPaste(nil, h.aliceToken, binPR.ID, map[string]string{"body": "nope"})
		h.assertStatus(rBin, http.StatusUnprocessableEntity)

		// Admin page shows edit button for text pastes, not images
		_, txtPR := h.createPasteAPI(h.aliceToken, pasteOpts{body: "editable"})
		adminResp := h.get(aliceSession, "/admin")
		defer adminResp.Body.Close()
		adminHTML := readBody(adminResp)
		if !strings.Contains(adminHTML, `/p/`+txtPR.ID+`?edit=1`) {
			t.Errorf("expected edit link for text paste in /admin")
		}
		if strings.Contains(adminHTML, `/p/`+imgPR.ID+`?edit=1`) {
			t.Errorf("did not expect edit link for image paste in /admin")
		}
	})

	t.Run("rejects binary body, binary filename extension, and oversized body", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "valid text"})

		// Binary body
		r1, _ := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"body": string([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05}),
		})
		h.assertStatus(r1, http.StatusUnprocessableEntity)

		// Binary filename extension
		r2, _ := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"filename": "sneaky.png",
		})
		h.assertStatus(r2, http.StatusUnprocessableEntity)

		// Oversized body (> 1 MB limit in test harness)
		big := strings.Repeat("a", 2*1024*1024)
		r3, _ := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"body": big,
		})
		h.assertStatus(r3, http.StatusRequestEntityTooLarge)
	})

	t.Run("no-op edit does not create a revision", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{body: "same text", title: "Same"})
		resp, er := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"body":  "same text",
			"title": "Same",
		})
		h.assertStatus(resp, http.StatusOK)
		if er.Changed || er.Rev != 1 {
			t.Errorf("expected changed=false, rev=1; got %+v", er)
		}
		cnt, _ := h.st.CountRevisions(pr.ID)
		if cnt != 0 {
			t.Errorf("expected 0 revisions for no-op edit, got %d", cnt)
		}
	})

	t.Run("legacy body-column paste can be edited", func(t *testing.T) {
		err := h.st.Create(store.CreateParams{
			ID:    "legacyed1",
			Owner: "alice",
			Title: "Legacy",
			Body:  "old legacy body",
		})
		if err != nil {
			t.Fatalf("seed legacy paste: %v", err)
		}
		resp, er := h.editPaste(nil, h.aliceToken, "legacyed1", map[string]string{
			"body":     "# New Legacy Markdown",
			"filename": "legacy.md",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.Changed || er.Rev != 2 {
			t.Errorf("unexpected resp: %+v", er)
		}

		rawResp := h.get(aliceSession, "/p/legacyed1/raw")
		defer rawResp.Body.Close()
		if got := readBody(rawResp); got != "# New Legacy Markdown" {
			t.Errorf("legacy /raw = %q", got)
		}
	})
}

// ----------------------------------------------------------------------------
// Revision history, diffs, privacy, restore, and cascade delete
// ----------------------------------------------------------------------------

func TestRevisionHistoryAndDiff(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")

	// Bob creates a public paste with a secret, then edits it out, then alice (admin) edits it again
	_, pr := h.createPasteAPI(h.bobToken, pasteOpts{
		body:   "line1\nTOP_SECRET_TOKEN\nline3\n",
		title:  "v1 title",
		public: true,
	})
	r1, er1 := h.editPaste(nil, h.bobToken, pr.ID, map[string]string{
		"body":  "line1\nREDACTED\nline3\n",
		"title": "v2 title",
	})
	h.assertStatus(r1, http.StatusOK)
	if er1.Rev != 2 {
		t.Fatalf("want rev 2, got %d", er1.Rev)
	}
	r2, er2 := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
		"body":  "line1\nREDACTED\nline3\nline4\n",
		"title": "v3 title",
	})
	h.assertStatus(r2, http.StatusOK)
	if er2.Rev != 3 {
		t.Fatalf("want rev 3, got %d", er2.Rev)
	}

	t.Run("revision API returns accurate list and attribution for owner and admin", func(t *testing.T) {
		resp := h.getBearer(h.bobToken, "/api/paste/"+pr.ID+"/revisions")
		defer resp.Body.Close()
		h.assertStatus(resp, http.StatusOK)
		var out struct {
			CurrentRev int                  `json:"current_rev"`
			Revisions  []store.RevisionMeta `json:"revisions"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if out.CurrentRev != 3 || len(out.Revisions) != 2 {
			t.Fatalf("got current_rev=%d len=%d, want 3 and 2", out.CurrentRev, len(out.Revisions))
		}
		// Newest archived first: rev 2 (authored by bob), rev 1 (authored by bob)
		if out.Revisions[0].Rev != 2 || out.Revisions[0].Title != "v2 title" || out.Revisions[0].EditedBy != "bob" {
			t.Errorf("unexpected rev 2 meta: %+v", out.Revisions[0])
		}
		if out.Revisions[1].Rev != 1 || out.Revisions[1].Title != "v1 title" || out.Revisions[1].EditedBy != "bob" {
			t.Errorf("unexpected rev 1 meta: %+v", out.Revisions[1])
		}

		// Fetch rev 1 full snapshot as admin
		revResp := h.getBearer(h.aliceToken, "/api/paste/"+pr.ID+"/revisions/1")
		defer revResp.Body.Close()
		h.assertStatus(revResp, http.StatusOK)
		revBody := readBody(revResp)
		if !strings.Contains(revBody, "TOP_SECRET_TOKEN") {
			t.Errorf("expected rev 1 body to contain original text, got: %s", revBody)
		}
	})

	t.Run("revision history and diffs are strictly owner/admin only", func(t *testing.T) {
		// Unauthenticated viewer on public paste sees latest, NO secret, NO history UI
		pubResp := h.get(nil, "/p/"+pr.ID)
		defer pubResp.Body.Close()
		h.assertStatus(pubResp, http.StatusOK)
		pubHTML := readBody(pubResp)
		if strings.Contains(pubHTML, "TOP_SECRET_TOKEN") {
			t.Errorf("public view leaked historical secret")
		}
		if strings.Contains(pubHTML, `<div class="history-panel`) {
			t.Errorf("public view should not render history panel")
		}

		// Unauthenticated ?rev=1 and ?diff=1 -> 403
		for _, path := range []string{"/p/" + pr.ID + "?rev=1", "/p/" + pr.ID + "?diff=1"} {
			resp := h.get(nil, path)
			resp.Body.Close()
			h.assertStatus(resp, http.StatusForbidden)
		}

		// Create a paste owned by alice, shared with bob -> bob cannot access history/diff/restore
		_, alicePR := h.createPasteAPI(h.aliceToken, pasteOpts{body: "alice v1"})
		h.editPaste(nil, h.aliceToken, alicePR.ID, map[string]string{"body": "alice v2"})
		shareReq, _ := http.NewRequest("POST", h.url("/api/paste/"+alicePR.ID+"/share"), strings.NewReader("username=bob"))
		shareReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		shareReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sr, _ := http.DefaultClient.Do(shareReq)
		sr.Body.Close()

		for _, path := range []string{"/p/" + alicePR.ID + "?rev=1", "/p/" + alicePR.ID + "?diff=1"} {
			resp := h.get(bobSession, path)
			resp.Body.Close()
			h.assertStatus(resp, http.StatusForbidden)
		}
		for _, path := range []string{"/api/paste/" + alicePR.ID + "/revisions", "/api/paste/" + alicePR.ID + "/revisions/1"} {
			resp := h.getBearer(h.bobToken, path)
			resp.Body.Close()
			h.assertStatus(resp, http.StatusForbidden)
		}
		restResp, _ := h.postBearer(h.bobToken, "/api/paste/"+alicePR.ID+"/restore/1")
		h.assertStatus(restResp, http.StatusForbidden)
	})

	t.Run("owner can view historical revision and unified diffs", func(t *testing.T) {
		revPage := h.get(bobSession, "/p/"+pr.ID+"?rev=1")
		defer revPage.Body.Close()
		h.assertStatus(revPage, http.StatusOK)
		htmlBody := readBody(revPage)
		if !strings.Contains(htmlBody, "TOP_SECRET_TOKEN") || !strings.Contains(htmlBody, "viewing revision") {
			t.Errorf("expected rev 1 content and banner, got: %s", truncate(htmlBody, 600))
		}

		// Latest diff (rev 2 -> rev 3)
		diffPage := h.get(bobSession, "/p/"+pr.ID+"?diff=1")
		defer diffPage.Body.Close()
		h.assertStatus(diffPage, http.StatusOK)
		diffHTML := html.UnescapeString(readBody(diffPage))
		for _, want := range []string{"--- rev 2", "+++ rev 3 (latest)", "+line4"} {
			if !strings.Contains(diffHTML, want) {
				t.Errorf("diff page missing %q\ngot: %s", want, truncate(diffHTML, 600))
			}
		}

		// Diff rev 1 vs latest
		diffOld := h.get(aliceSession, "/p/"+pr.ID+"?rev=1&diff=latest")
		defer diffOld.Body.Close()
		h.assertStatus(diffOld, http.StatusOK)
		diffOldHTML := html.UnescapeString(readBody(diffOld))
		for _, want := range []string{"-TOP_SECRET_TOKEN", "+REDACTED", "+line4"} {
			if !strings.Contains(diffOldHTML, want) {
				t.Errorf("rev 1 vs latest diff missing %q", want)
			}
		}
	})

	t.Run("restore is non-destructive and preserves pre-restore revision", func(t *testing.T) {
		restResp, er := h.postBearer(h.bobToken, "/api/paste/"+pr.ID+"/restore/1")
		h.assertStatus(restResp, http.StatusOK)
		if !er.OK || er.RestoredFrom != 1 || er.Rev != 4 {
			t.Fatalf("unexpected restore resp: %+v", er)
		}

		// Current raw content is back to rev 1
		rawResp := h.get(bobSession, "/p/"+pr.ID+"/raw")
		defer rawResp.Body.Close()
		if got := readBody(rawResp); got != "line1\nTOP_SECRET_TOKEN\nline3\n" {
			t.Errorf("restored /raw = %q", got)
		}

		// Previous latest (v3, edited by alice) was archived as rev 3!
		rev3, err := h.st.GetRevision(pr.ID, 3)
		if err != nil {
			t.Fatalf("expected rev 3 to be archived: %v", err)
		}
		if rev3.EditedBy != "alice" || !strings.Contains(rev3.Body, "line4") {
			t.Errorf("unexpected archived rev 3: %+v", rev3)
		}
	})

	t.Run("deleting paste cascades to paste_revisions", func(t *testing.T) {
		delResp := h.deleteBearer(h.bobToken, "/api/paste/"+pr.ID)
		delResp.Body.Close()
		h.assertStatus(delResp, http.StatusOK)

		cnt, err := h.st.CountRevisions(pr.ID)
		if err != nil {
			t.Fatalf("count revisions: %v", err)
		}
		if cnt != 0 {
			t.Errorf("expected 0 revisions after delete cascade, got %d", cnt)
		}
	})
}

// ----------------------------------------------------------------------------
// CLI smoke test for `pbin edit` and `-f`
// ----------------------------------------------------------------------------

func TestCLI_Edit(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	h := newHarness(t)
	cliPath, err := filepath.Abs("../pbin-cli")
	if err != nil {
		t.Fatalf("abs pbin-cli: %v", err)
	}

	runCLI := func(stdin string, extraEnv []string, args ...string) (string, error) {
		cmd := exec.Command("python3", append([]string{cliPath}, args...)...)
		cmd.Env = append(os.Environ(),
			"PBIN_URL="+h.srv.URL,
			"PBIN_TOKEN="+h.aliceToken,
		)
		cmd.Env = append(cmd.Env, extraEnv...)
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	// Create markdown paste from stdin with -f notes.md
	out, err := runCLI("# CLI Hello\n", nil, "--id-only", "-f", "notes.md", "-t", "CLI Doc")
	if err != nil {
		t.Fatalf("cli create failed: %v\n%s", err, out)
	}
	pasteID := strings.TrimSpace(out)
	if pasteID == "" {
		t.Fatalf("empty paste id from cli")
	}

	// Edit via stdin + update title and filename
	out, err = runCLI("# CLI Updated\n", nil, "edit", pasteID, "-t", "CLI Doc v2", "-f", "updated.md", "-")
	if err != nil {
		t.Fatalf("cli edit stdin failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "v2") {
		t.Errorf("expected v2 in cli edit output, got: %q", out)
	}

	// Verify updated content via /raw
	rawResp := h.getBearer(h.aliceToken, "/p/"+pasteID+"/raw")
	defer rawResp.Body.Close()
	if got := readBody(rawResp); got != "# CLI Updated\n" {
		t.Errorf("after cli edit, /raw = %q", got)
	}

	// Edit from file
	tmpFile := filepath.Join(t.TempDir(), "new.md")
	if err := os.WriteFile(tmpFile, []byte("# From File\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out, err = runCLI("", nil, "edit", pasteID, tmpFile)
	if err != nil {
		t.Fatalf("cli edit file failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "v3") {
		t.Errorf("expected v3 in cli edit output, got: %q", out)
	}

	rawResp2 := h.getBearer(h.aliceToken, "/p/"+pasteID+"/raw")
	defer rawResp2.Body.Close()
	b, _ := io.ReadAll(rawResp2.Body)
	if string(b) != "# From File\n" {
		t.Errorf("after file edit, /raw = %q", string(b))
	}
}
