package tests

import (
	"image/color"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenameNonTextPastes(t *testing.T) {
	h := newHarness(t)
	aliceSession := h.loginAs("alice")
	bobSession := h.loginAs("bob")
	imgData := makePNG(t, 24, 16, color.RGBA{10, 120, 220, 255})
	binData := []byte{0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x00, 0x04}

	t.Run("image paste rename via API and session cookie preserves metadata and creates no revision", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.bobToken, pasteOpts{
			filename:    "shot.png",
			title:       "Old Title",
			fileContent: imgData,
			fileType:    "image/png",
		})
		if pr.ID == "" {
			t.Fatalf("create failed: %+v", pr)
		}

		// Rename via Bearer API
		resp, er := h.editPaste(nil, h.bobToken, pr.ID, map[string]string{
			"title":    "Sunset Photo",
			"filename": "sunset.png",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.OK || !er.Changed || er.Rev != 1 {
			t.Fatalf("unexpected editResp: %+v", er)
		}

		p, err := h.st.GetAdmin(pr.ID)
		if err != nil {
			t.Fatalf("GetAdmin: %v", err)
		}
		if p.Title.String != "Sunset Photo" || p.Filename.String != "sunset.png" {
			t.Errorf("got title=%q filename=%q", p.Title.String, p.Filename.String)
		}
		if p.ContentType.String != "image/png" || p.FileSize.Int64 != int64(len(imgData)) {
			t.Errorf("metadata corrupted: ct=%q size=%d (want %d)", p.ContentType.String, p.FileSize.Int64, len(imgData))
		}
		if cnt, _ := h.st.CountRevisions(pr.ID); cnt != 0 {
			t.Errorf("expected 0 revisions after rename, got %d", cnt)
		}

		// /p/{id} renders updated title, filename, and image preview
		page := h.get(bobSession, "/p/"+pr.ID)
		defer page.Body.Close()
		h.assertStatus(page, http.StatusOK)
		html := readBody(page)
		for _, want := range []string{"<h1>Sunset Photo</h1>", "sunset.png", `class="img-preview"`} {
			if !strings.Contains(html, want) {
				t.Errorf("page missing %q", want)
			}
		}

		// /raw and /download use new filename in Content-Disposition
		raw := h.get(bobSession, "/p/"+pr.ID+"/raw")
		defer raw.Body.Close()
		h.assertStatus(raw, http.StatusOK)
		h.assertHeader(raw, "Content-Disposition", `filename="sunset.png"`)

		dl := h.get(bobSession, "/p/"+pr.ID+"/download")
		defer dl.Body.Close()
		h.assertStatus(dl, http.StatusOK)
		h.assertHeader(dl, "Content-Disposition", `filename="sunset.png"`)

		// Rename via session cookie and clear title to empty string
		r2, er2 := h.editPaste(bobSession, "", pr.ID, map[string]string{
			"title": "",
		})
		h.assertStatus(r2, http.StatusOK)
		if !er2.OK || !er2.Changed || er2.Rev != 1 {
			t.Fatalf("unexpected clear-title resp: %+v", er2)
		}
		p, _ = h.st.GetAdmin(pr.ID)
		if p.Title.Valid && p.Title.String != "" {
			t.Errorf("expected empty/null title, got %+v", p.Title)
		}

		// No-op rename returns changed: false
		r3, er3 := h.editPaste(nil, h.bobToken, pr.ID, map[string]string{
			"filename": "sunset.png",
		})
		h.assertStatus(r3, http.StatusOK)
		if !er3.OK || er3.Changed || er3.Rev != 1 {
			t.Errorf("expected changed=false, got %+v", er3)
		}

		// Image annotation still works after rename
		edited := makePNG(t, 12, 8, color.RGBA{0, 0, 0, 255})
		ir, ier := h.putImage(bobSession, "", pr.ID, edited)
		h.assertStatus(ir, http.StatusOK)
		if !ier.OK || ier.Rev != 2 {
			t.Errorf("annotate after rename failed: %+v", ier)
		}
		rev1, err := h.st.GetRevision(pr.ID, 1)
		if err != nil || !rev1.FilePath.Valid || rev1.Filename.String != "sunset.png" {
			t.Errorf("expected rev 1 archived with sunset.png, got %+v err=%v", rev1, err)
		}

		// Revision page (?rev=1) should not show rename button
		revPage := h.get(bobSession, "/p/"+pr.ID+"?rev=1")
		defer revPage.Body.Close()
		if strings.Contains(readBody(revPage), `id="rename-toggle-btn"`) {
			t.Errorf("historical revision page should not show rename button")
		}
	})

	t.Run("binary file rename preserves content-type, size, and hex dump", func(t *testing.T) {
		_, pr := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename:    "blob.bin",
			fileContent: binData,
			fileType:    "application/octet-stream",
		})

		resp, er := h.editPaste(nil, h.aliceToken, pr.ID, map[string]string{
			"title":    "Firmware Dump",
			"filename": "firmware.bin",
		})
		h.assertStatus(resp, http.StatusOK)
		if !er.OK || !er.Changed || er.Rev != 1 {
			t.Fatalf("unexpected editResp: %+v", er)
		}

		p, _ := h.st.GetAdmin(pr.ID)
		if p.Title.String != "Firmware Dump" || p.Filename.String != "firmware.bin" {
			t.Errorf("got title=%q filename=%q", p.Title.String, p.Filename.String)
		}
		if p.ContentType.String != "application/octet-stream" || p.FileSize.Int64 != int64(len(binData)) {
			t.Errorf("metadata corrupted: ct=%q size=%d", p.ContentType.String, p.FileSize.Int64)
		}
		if cnt, _ := h.st.CountRevisions(pr.ID); cnt != 0 {
			t.Errorf("expected 0 revisions, got %d", cnt)
		}

		page := h.get(aliceSession, "/p/"+pr.ID)
		defer page.Body.Close()
		html := readBody(page)
		for _, want := range []string{"<h1>Firmware Dump</h1>", "firmware.bin", "hex dump", `id="rename-toggle-btn"`, `id="rename-panel"`} {
			if !strings.Contains(html, want) {
				t.Errorf("binary page missing %q", want)
			}
		}

		dl := h.get(aliceSession, "/p/"+pr.ID+"/download")
		defer dl.Body.Close()
		h.assertHeader(dl, "Content-Disposition", `filename="firmware.bin"`)
	})

	t.Run("validation and permissions for non-text rename", func(t *testing.T) {
		_, img := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "pic.png", fileContent: imgData, fileType: "image/png", public: true,
		})
		// Share with bob (read-only)
		shareReq, _ := http.NewRequest("POST", h.url("/api/paste/"+img.ID+"/share"), strings.NewReader("username=bob"))
		shareReq.Header.Set("Authorization", "Bearer "+h.aliceToken)
		shareReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		sr, _ := http.DefaultClient.Do(shareReq)
		sr.Body.Close()

		// Non-owner / shared grantee -> 403
		r1, _ := h.editPaste(nil, h.bobToken, img.ID, map[string]string{"title": "Nope"})
		h.assertStatus(r1, http.StatusForbidden)
		// Unauthenticated -> 401
		r2, _ := h.editPaste(nil, "", img.ID, map[string]string{"title": "Nope"})
		h.assertStatus(r2, http.StatusUnauthorized)
		// Inbox token -> 401
		r3, _ := h.editPaste(nil, h.inboxToken, img.ID, map[string]string{"title": "Nope"})
		h.assertStatus(r3, http.StatusUnauthorized)
		// Sending body on image -> 422
		r4, _ := h.editPaste(nil, h.aliceToken, img.ID, map[string]string{"body": "nope"})
		h.assertStatus(r4, http.StatusUnprocessableEntity)
		// Missing both title and filename -> 400
		r5, _ := h.editPaste(nil, h.aliceToken, img.ID, map[string]string{})
		h.assertStatus(r5, http.StatusBadRequest)
		// Invalid filename ".." -> 400
		r6, _ := h.editPaste(nil, h.aliceToken, img.ID, map[string]string{"filename": ".."})
		h.assertStatus(r6, http.StatusBadRequest)
		// Path traversal sanitizes to basename
		r7, er7 := h.editPaste(nil, h.aliceToken, img.ID, map[string]string{"filename": "../../dir/pic2.png"})
		h.assertStatus(r7, http.StatusOK)
		if !er7.Changed {
			t.Errorf("expected changed=true for sanitized rename")
		}
		p, _ := h.st.GetAdmin(img.ID)
		if p.Filename.String != "pic2.png" {
			t.Errorf("expected sanitized filename pic2.png, got %q", p.Filename.String)
		}

		// Binary file cannot be renamed to a text extension
		_, bin := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "blob.bin", fileContent: binData, fileType: "application/octet-stream",
		})
		r8, _ := h.editPaste(nil, h.aliceToken, bin.ID, map[string]string{"filename": "oops.txt"})
		h.assertStatus(r8, http.StatusUnprocessableEntity)
	})

	t.Run("UI visibility for owner vs non-owner and ?rename=1 auto-open", func(t *testing.T) {
		_, img := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "ui.png", fileContent: imgData, fileType: "image/png", public: true,
		})
		_, txt := h.createPasteAPI(h.aliceToken, pasteOpts{body: "hello text"})

		// Owner sees rename UI and ?rename=1 calls openRename
		ownerPage := h.get(aliceSession, "/p/"+img.ID+"?rename=1")
		defer ownerPage.Body.Close()
		ownerHTML := readBody(ownerPage)
		for _, want := range []string{`id="rename-toggle-btn"`, `id="rename-panel"`, "document.addEventListener('DOMContentLoaded', openRename);"} {
			if !strings.Contains(ownerHTML, want) {
				t.Errorf("owner page missing %q", want)
			}
		}

		// Public viewer and shared non-owner do NOT see rename UI
		for _, c := range []*http.Client{nil, bobSession} {
			resp := h.get(c, "/p/"+img.ID)
			b := readBody(resp)
			resp.Body.Close()
			if strings.Contains(b, `id="rename-toggle-btn"`) || strings.Contains(b, `id="rename-panel"`) {
				t.Errorf("non-owner should not see rename UI")
			}
		}

		// /admin links image to ?rename=1 and text to ?edit=1
		adminResp := h.get(aliceSession, "/admin")
		defer adminResp.Body.Close()
		adminHTML := readBody(adminResp)
		if !strings.Contains(adminHTML, `/p/`+img.ID+`?rename=1`) {
			t.Errorf("expected ?rename=1 link for image in /admin")
		}
		if strings.Contains(adminHTML, `/p/`+img.ID+`?edit=1`) {
			t.Errorf("did not expect ?edit=1 link for image in /admin")
		}
		if !strings.Contains(adminHTML, `/p/`+txt.ID+`?edit=1`) {
			t.Errorf("expected ?edit=1 link for text paste in /admin")
		}
	})

	t.Run("CLI edit -t -f renames image with empty stdin", func(t *testing.T) {
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not installed")
		}
		cliPath, err := filepath.Abs("../pbin-cli")
		if err != nil {
			t.Fatalf("abs pbin-cli: %v", err)
		}
		_, img := h.createPasteAPI(h.aliceToken, pasteOpts{
			filename: "orig.png", fileContent: imgData, fileType: "image/png",
		})

		cmd := exec.Command("python3", cliPath, "edit", img.ID, "-t", "CLI Photo", "-f", "cli-photo.png")
		cmd.Env = append(os.Environ(), "PBIN_URL="+h.srv.URL, "PBIN_TOKEN="+h.aliceToken)
		cmd.Stdin = strings.NewReader("")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cli rename failed: %v\n%s", err, string(out))
		}

		p, _ := h.st.GetAdmin(img.ID)
		if p.Title.String != "CLI Photo" || p.Filename.String != "cli-photo.png" {
			t.Errorf("after CLI rename: title=%q filename=%q", p.Title.String, p.Filename.String)
		}
	})
}
