package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"testing"
)

func makePNG(t *testing.T, w, h int, c color.Color) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func (h *harness) putImage(client *http.Client, bearer, id string, data []byte) (*http.Response, editResp) {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", `form-data; name="file"; filename="edit.png"`)
	hdr.Set("Content-Type", "image/png")
	fw, _ := mw.CreatePart(hdr)
	fw.Write(data)
	mw.Close()
	req, _ := http.NewRequest("PUT", h.url("/api/paste/"+id+"/image"), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("PUT image: %v", err)
	}
	defer resp.Body.Close()
	var er editResp
	json.NewDecoder(resp.Body).Decode(&er)
	return resp, er
}

func TestImageAnnotation(t *testing.T) {
	h := newHarness(t)
	bobSession := h.loginAs("bob")
	orig := makePNG(t, 40, 30, color.RGBA{255, 0, 0, 255})
	edited := makePNG(t, 20, 10, color.RGBA{0, 0, 0, 255})

	_, pr := h.createPasteAPI(h.bobToken, pasteOpts{filename: "shot.png", fileContent: orig, fileType: "image/png"})
	if pr.ID == "" {
		t.Fatalf("create failed: %+v", pr)
	}

	t.Run("page shows preview and annotate button for owner only", func(t *testing.T) {
		resp := h.get(bobSession, "/p/"+pr.ID)
		body := readBody(resp)
		resp.Body.Close()
		for _, want := range []string{`class="img-preview"`, `id="annotate-toggle-btn"`, `id="ie-panel"`, `/static/imgedit.js?v=`} {
			if !strings.Contains(body, want) {
				t.Errorf("owner page missing %q", want)
			}
		}
		js := h.get(nil, "/static/imgedit.js")
		h.assertStatus(js, http.StatusOK)
		js.Body.Close()

		other := h.get(h.loginAs("alice"), "/p/"+pr.ID) // admin: allowed
		ob := readBody(other)
		other.Body.Close()
		if !strings.Contains(ob, `id="annotate-toggle-btn"`) {
			t.Errorf("admin should see annotate button")
		}
	})

	t.Run("non-owner and invalid uploads are rejected", func(t *testing.T) {
		// make public so a stranger could see it, still cannot edit
		r0, _ := h.putImage(nil, "", pr.ID, edited)
		h.assertStatus(r0, http.StatusUnauthorized)
		r1, _ := h.putImage(nil, h.inboxToken, pr.ID, edited)
		h.assertStatus(r1, http.StatusUnauthorized)
		r2, _ := h.putImage(nil, h.bobToken, pr.ID, []byte("not an image at all"))
		h.assertStatus(r2, http.StatusUnprocessableEntity)
		r3, _ := h.putImage(nil, h.bobToken, pr.ID, []byte("\x89PNG\r\n\x1a\ntruncated"))
		h.assertStatus(r3, http.StatusUnprocessableEntity)

		_, txt := h.createPasteAPI(h.bobToken, pasteOpts{body: "hello"})
		r4, _ := h.putImage(nil, h.bobToken, txt.ID, edited)
		h.assertStatus(r4, http.StatusUnprocessableEntity)
	})

	var archived string
	t.Run("save creates a new version with archived previous file", func(t *testing.T) {
		resp, er := h.putImage(bobSession, "", pr.ID, edited)
		h.assertStatus(resp, http.StatusOK)
		if !er.OK || er.Rev != 2 {
			t.Fatalf("unexpected resp %+v", er)
		}
		raw := h.get(bobSession, "/p/"+pr.ID+"/raw")
		if got := readBody(raw); got != string(edited) {
			t.Errorf("raw is not the edited image")
		}
		raw.Body.Close()
		p, _ := h.st.GetAdmin(pr.ID)
		if p.FileSize.Int64 != int64(len(edited)) || p.Filename.String != "shot.png" {
			t.Errorf("bad metadata: size=%d name=%q", p.FileSize.Int64, p.Filename.String)
		}
		rev, err := h.st.GetRevision(pr.ID, 1)
		if err != nil || !rev.FilePath.Valid {
			t.Fatalf("expected file-backed rev 1: %+v %v", rev, err)
		}
		archived = rev.FilePath.String
		if data, _ := os.ReadFile(archived); !bytes.Equal(data, orig) {
			t.Errorf("archived revision content mismatch")
		}

		// Owner can view old revision; public/anon cannot fetch it.
		rr := h.get(bobSession, "/p/"+pr.ID+"/raw?rev=1")
		if got := readBody(rr); got != string(orig) {
			t.Errorf("raw?rev=1 mismatch")
		}
		rr.Body.Close()
		page := h.get(bobSession, "/p/"+pr.ID+"?rev=1")
		pb := readBody(page)
		page.Body.Close()
		if !strings.Contains(pb, fmt.Sprintf(`/p/%s/raw?rev=1`, pr.ID)) || !strings.Contains(pb, "40 × 30") {
			t.Errorf("rev page should preview archived image")
		}
		if strings.Contains(pb, "diff=latest") {
			t.Errorf("image revisions should not offer text diffs")
		}
	})

	t.Run("revision raw is owner-only even when public", func(t *testing.T) {
		pub := h.client()
		req, _ := http.NewRequest("PUT", h.url("/admin/paste/"+pr.ID), strings.NewReader("public=true"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r, _ := bobSession.Do(req)
		r.Body.Close()
		latest := h.get(pub, "/p/"+pr.ID+"/raw")
		h.assertStatus(latest, http.StatusOK)
		latest.Body.Close()
		old := h.get(pub, "/p/"+pr.ID+"/raw?rev=1")
		h.assertStatus(old, http.StatusForbidden)
		old.Body.Close()
	})

	t.Run("restore image revision", func(t *testing.T) {
		resp, er := h.postBearer(h.bobToken, "/api/paste/"+pr.ID+"/restore/1")
		h.assertStatus(resp, http.StatusOK)
		if er.Rev != 3 {
			t.Fatalf("unexpected restore %+v", er)
		}
		raw := h.get(bobSession, "/p/"+pr.ID+"/raw")
		if got := readBody(raw); got != string(orig) {
			t.Errorf("restored content mismatch")
		}
		raw.Body.Close()
		if _, err := os.Stat(archived); err != nil {
			t.Errorf("rev 1 archive must survive restore: %v", err)
		}
	})

	t.Run("gif edits are saved as png with renamed file", func(t *testing.T) {
		var gbuf bytes.Buffer
		pal := image.NewPaletted(image.Rect(0, 0, 4, 4), []color.Color{color.White, color.Black})
		gif.Encode(&gbuf, pal, nil)
		_, g := h.createPasteAPI(h.bobToken, pasteOpts{filename: "anim.gif", fileContent: gbuf.Bytes(), fileType: "image/gif"})
		resp, _ := h.putImage(nil, h.bobToken, g.ID, edited)
		h.assertStatus(resp, http.StatusOK)
		p, _ := h.st.GetAdmin(g.ID)
		if p.Filename.String != "anim.png" || !strings.HasPrefix(p.ContentType.String, "image/png") || !strings.HasSuffix(p.FilePath.String, ".png") {
			t.Errorf("unexpected: %q %q %q", p.Filename.String, p.ContentType.String, p.FilePath.String)
		}
		// restore back to gif
		rr, _ := h.postBearer(h.bobToken, "/api/paste/"+g.ID+"/restore/1")
		h.assertStatus(rr, http.StatusOK)
		p, _ = h.st.GetAdmin(g.ID)
		if p.Filename.String != "anim.gif" || !strings.HasSuffix(p.FilePath.String, ".gif") {
			t.Errorf("restore to gif failed: %q %q", p.Filename.String, p.FilePath.String)
		}
	})

	t.Run("delete removes current and archived files", func(t *testing.T) {
		files, _ := h.st.RevisionFilePaths(pr.ID)
		p, _ := h.st.GetAdmin(pr.ID)
		if len(files) < 2 {
			t.Fatalf("expected archived files, got %v", files)
		}
		d := h.deleteBearer(h.bobToken, "/api/paste/"+pr.ID)
		h.assertStatus(d, http.StatusOK)
		d.Body.Close()
		h.assertFileGone(p.FilePath.String)
		for _, f := range files {
			h.assertFileGone(f)
		}
	})
}
