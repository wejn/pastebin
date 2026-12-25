package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"image"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/yourname/pbin/internal/config"
	"github.com/yourname/pbin/internal/store"
)

// In-browser image annotation support.
//
// The browser (static/imgedit.js) renders the annotated/cropped/redacted image
// to a canvas and uploads the flattened result. The server never trusts the
// upload beyond "it is a decodable PNG/JPEG/WebP": the previous file is moved
// to an archive path and recorded as a file-backed revision, the new file
// becomes the paste's current content.

// editableImageTypes are formats the browser can decode into a canvas.
var editableImageTypes = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/webp": true,
	"image/gif":  true,
	"image/bmp":  true,
}

// acceptedImageUploads are formats canvas.toBlob produces that we store.
var acceptedImageUploads = map[string]string{
	"image/png":  ".png",
	"image/jpeg": ".jpg",
	"image/webp": ".webp",
}

func baseCT(ct string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
}

// isEditableImage reports whether a paste is a file-backed raster image that
// the in-browser annotator can open.
func isEditableImage(p *store.Paste) bool {
	if !p.FilePath.Valid || !p.ContentType.Valid {
		return false
	}
	return editableImageTypes[baseCT(p.ContentType.String)]
}

// filenameForImageType keeps the user's filename if its extension already
// matches ct, otherwise swaps the extension (e.g. shot.gif -> shot.png).
func filenameForImageType(filename, id, ct string) string {
	ext := acceptedImageUploads[ct]
	if filename == "" {
		return id + ext
	}
	cur := filepath.Ext(filename)
	if cur != "" && baseCT(mime.TypeByExtension(strings.ToLower(cur))) == ct {
		return filename
	}
	return strings.TrimSuffix(filename, cur) + ext
}

// swapPasteFile replaces a file-backed paste's content with data, archiving
// the previous file as a new revision. On any failure the original file is
// put back in place.
func (s *Server) swapPasteFile(paste *store.Paste, user *config.User, data []byte, ct, ext, filename, title string) (int, error) {
	oldPath := paste.FilePath.String
	dir := filepath.Dir(oldPath)
	st, err := os.Stat(oldPath)
	if err != nil {
		return 0, fmt.Errorf("cannot read current file: %w", err)
	}
	newPath := filepath.Join(dir, paste.ID+ext)
	archive := filepath.Join(dir, paste.ID+".rev-"+newID()+filepath.Ext(oldPath))

	if err := os.Rename(oldPath, archive); err != nil {
		return 0, fmt.Errorf("cannot archive current file: %w", err)
	}
	if err := writeFileAtomic(newPath, data); err != nil {
		os.Rename(archive, oldPath)
		return 0, fmt.Errorf("cannot write file: %w", err)
	}
	newRev, err := s.store.Update(paste.ID, user.Username, user.IsAdmin, store.UpdateParams{
		Title:        title,
		Filename:     filename,
		ContentType:  ct,
		FileSize:     int64(len(data)),
		FilePath:     &newPath,
		PrevFilePath: archive,
		PrevFileSize: st.Size(),
		EditedBy:     user.Username,
		SaveRevision: true,
	})
	if err != nil {
		os.Remove(newPath)
		os.Rename(archive, oldPath)
		return 0, err
	}
	return newRev, nil
}

// validateImageUpload checks that data is a decodable image in a format we
// store, returning its normalised content type.
func validateImageUpload(data []byte) (string, error) {
	ct := baseCT(http.DetectContentType(data))
	if _, ok := acceptedImageUploads[ct]; !ok {
		return "", fmt.Errorf("unsupported image type %q (want png, jpeg or webp)", ct)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("invalid image: %v", err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > 20000 || cfg.Height > 20000 {
		return "", fmt.Errorf("unreasonable image dimensions %dx%d", cfg.Width, cfg.Height)
	}
	return ct, nil
}

// apiImageUpdate handles PUT /api/paste/{id}/image — saves an edited image
// (multipart field "file") as a new revision of the paste.
func (s *Server) apiImageUpdate(w http.ResponseWriter, r *http.Request) {
	user := s.requireBearer(w, r)
	if user == nil {
		return
	}
	id := r.PathValue("id")
	unlock := s.lockPaste(id)
	defer unlock()
	paste, err := s.store.GetAdmin(id)
	if err != nil {
		jsonErr(w, storeStatus(err), err.Error())
		return
	}
	if !user.IsAdmin && paste.Owner != user.Username {
		jsonErr(w, http.StatusForbidden, "forbidden")
		return
	}
	if !isEditableImage(paste) {
		jsonErr(w, http.StatusUnprocessableEntity, "paste is not an editable image")
		return
	}
	s.limitBody(w, r, s.cfg.MaxFileSize+64*1024)
	if err := r.ParseMultipartForm(min(s.cfg.MaxFileSize+1024, multipartMemLimit)); err != nil {
		jsonErr(w, http.StatusRequestEntityTooLarge, "cannot parse request (too large?)")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			r.MultipartForm.RemoveAll()
		}
	}()
	mf, mh, err := r.FormFile("file")
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "file required")
		return
	}
	defer mf.Close()
	if mh.Size > s.cfg.MaxFileSize {
		jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}
	data, err := io.ReadAll(io.LimitReader(mf, s.cfg.MaxFileSize+1))
	if err != nil {
		jsonErr(w, http.StatusBadRequest, "cannot read upload")
		return
	}
	if int64(len(data)) > s.cfg.MaxFileSize {
		jsonErr(w, http.StatusRequestEntityTooLarge, "file too large")
		return
	}
	ct, err := validateImageUpload(data)
	if err != nil {
		jsonErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}

	filename := filenameForImageType(paste.Filename.String, paste.ID, ct)
	newRev, err := s.swapPasteFile(paste, user, data, ct, acceptedImageUploads[ct], filename, paste.Title.String)
	if err != nil {
		jsonErr(w, storeStatus(err), err.Error())
		return
	}
	jsonOK(w, map[string]interface{}{
		"ok":      true,
		"id":      paste.ID,
		"changed": true,
		"rev":     newRev,
		"url":     s.baseURL(r) + "/p/" + paste.ID,
	})
}

// restoreImageRevision restores a file-backed revision by copying its archive
// into place (the archive itself stays, so history remains intact).
func (s *Server) restoreImageRevision(w http.ResponseWriter, r *http.Request, user *config.User, paste *store.Paste, rev *store.Revision) {
	data, err := os.ReadFile(rev.FilePath.String)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot read revision file")
		return
	}
	// Archive files keep the original extension (id.rev-xxxx.ext), so a
	// restored revision lands back under that extension and content type.
	ct := rev.ContentType.String
	ext := filepath.Ext(rev.FilePath.String)
	newRev, err := s.swapPasteFile(paste, user, data, ct, ext, rev.Filename.String, rev.Title.String)
	if err != nil {
		jsonErr(w, storeStatus(err), err.Error())
		return
	}
	jsonOK(w, map[string]interface{}{
		"ok":            true,
		"id":            paste.ID,
		"restored_from": rev.Rev,
		"rev":           newRev,
		"url":           s.baseURL(r) + "/p/" + paste.ID,
	})
}

// serveRevisionRaw handles GET /p/{id}/raw?rev=N for owners/admins: streams a
// historical revision (archived file or text body).
func (s *Server) serveRevisionRaw(w http.ResponseWriter, r *http.Request, paste *store.Paste) {
	user := s.resolveUser(w, r)
	if user == nil || (!user.IsAdmin && user.Username != paste.Owner) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	revNum, err := strconv.Atoi(r.URL.Query().Get("rev"))
	if err != nil || revNum <= 0 {
		http.Error(w, "invalid revision", http.StatusBadRequest)
		return
	}
	rev, err := s.store.GetRevision(paste.ID, revNum)
	if err != nil {
		http.Error(w, err.Error(), storeStatus(err))
		return
	}
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	if !rev.FilePath.Valid {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, rev.Body)
		return
	}
	ct := rev.ContentType.String
	if !isImageContent(ct) {
		ct = "application/octet-stream"
	}
	f, err := os.Open(rev.FilePath.String)
	if err != nil {
		http.Error(w, "file not found", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`inline; filename=%q`, rev.Filename.String))
	io.Copy(w, f)
}

var (
	staticVersionOnce sync.Once
	staticVersions    map[string]string
)

// staticVersion returns a short content hash for a static asset, used as a
// cache-busting query param (static files are served as immutable).
func staticVersion(file string) string {
	staticVersionOnce.Do(func() {
		staticVersions = map[string]string{}
		entries, _ := staticFS.ReadDir("static")
		for _, e := range entries {
			if data, err := staticFS.ReadFile("static/" + e.Name()); err == nil {
				sum := sha256.Sum256(data)
				staticVersions[e.Name()] = hex.EncodeToString(sum[:])[:10]
			}
		}
	})
	return staticVersions[file]
}
