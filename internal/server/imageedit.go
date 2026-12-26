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

	"github.com/wejn/pastebin/internal/config"
	"github.com/wejn/pastebin/internal/store"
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

func writeReaderAtomic(dest string, r io.Reader) (int64, error) {
	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, ".pbin-edit-*")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		tmp.Close()
		os.Remove(tmpPath)
	}
	n, err := io.Copy(tmp, r)
	if err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return 0, err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		os.Remove(tmpPath)
		return 0, err
	}
	return n, nil
}

// swapPasteFileFromReader replaces a file-backed paste's content by streaming r,
// keeping the previous file in place as the archived revision so concurrent readers
// never see a transient 404. On DB failure the newly written file is removed.
func (s *Server) swapPasteFileFromReader(paste *store.Paste, user *config.User, r io.Reader, ct, ext, filename, title string) (int, error) {
	oldPath := paste.FilePath.String
	dir := filepath.Dir(oldPath)
	st, err := os.Stat(oldPath)
	if err != nil {
		return 0, fmt.Errorf("cannot read current file: %w", err)
	}
	newPath := filepath.Join(dir, paste.ID+".rev-"+newID()+ext)
	written, err := writeReaderAtomic(newPath, r)
	if err != nil {
		return 0, fmt.Errorf("cannot write file: %w", err)
	}
	var pruned []string
	newRev, err := s.store.Update(paste.ID, user.Username, user.IsAdmin, store.UpdateParams{
		Title:        title,
		Filename:     filename,
		ContentType:  ct,
		FileSize:     written,
		FilePath:     &newPath,
		PrevFilePath: oldPath,
		PrevFileSize: st.Size(),
		EditedBy:     user.Username,
		SaveRevision: true,
		MaxRevisions: s.cfg.MaxRevisionsLimit(),
		PrunedFiles:  &pruned,
	})
	if err != nil {
		os.Remove(newPath)
		return 0, err
	}
	for _, rf := range pruned {
		os.Remove(rf)
	}
	return newRev, nil
}

// swapPasteFile replaces a file-backed paste's content with data, keeping the
// previous file in place as the archived revision so concurrent readers never
// see a transient 404. On DB failure the newly written file is removed.
func (s *Server) swapPasteFile(paste *store.Paste, user *config.User, data []byte, ct, ext, filename, title string) (int, error) {
	return s.swapPasteFileFromReader(paste, user, bytes.NewReader(data), ct, ext, filename, title)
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
	paste, err := s.getOwnedPaste(id, user)
	if err != nil {
		jsonErr(w, storeStatus(err), err.Error())
		return
	}
	if !isEditableImage(paste) {
		jsonErr(w, http.StatusUnprocessableEntity, "paste is not an editable image")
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
	if err := r.ParseMultipartForm(multipartMemLimit); err != nil {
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
	if !s.hasFreeDisk(int64(len(data))) {
		jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
		return
	}

	unlock := s.lockPaste(id)
	defer unlock()
	paste, err = s.getOwnedPaste(id, user)
	if err != nil {
		jsonErr(w, storeStatus(err), err.Error())
		return
	}
	if !isEditableImage(paste) {
		jsonErr(w, http.StatusUnprocessableEntity, "paste is not an editable image")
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
// Caller holds uploadSem (acquired before lockPaste to preserve lock ordering).
func (s *Server) restoreImageRevision(w http.ResponseWriter, r *http.Request, user *config.User, paste *store.Paste, rev *store.Revision) {
	f, err := os.Open(rev.FilePath.String)
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot read revision file")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		jsonErr(w, http.StatusInternalServerError, "cannot read revision file")
		return
	}
	if !s.hasFreeDisk(fi.Size()) {
		jsonErr(w, http.StatusInsufficientStorage, "insufficient storage space")
		return
	}
	// Archive files keep the original extension, so a restored revision lands
	// back under that extension and content type.
	ct := rev.ContentType.String
	ext := acceptedImageUploads[baseCT(ct)]
	if ext == "" {
		ext = safeExt(rev.Filename.String)
	}
	newRev, err := s.swapPasteFileFromReader(paste, user, f, ct, ext, rev.Filename.String, rev.Title.String)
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

// serveRevisionRaw handles GET /p/{id}/raw?rev=N and /p/{id}/download?rev=N for owners/admins:
// streams a historical revision (archived file or text body).
func (s *Server) serveRevisionRaw(w http.ResponseWriter, r *http.Request, user *config.User, paste *store.Paste, disposition string) {
	w.Header().Set("Cache-Control", "private, no-store")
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
	if disposition == "attachment" {
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	} else {
		disposition = "inline"
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src data:; frame-ancestors 'none'")
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !rev.FilePath.Valid {
		name := paste.ID + "-v" + strconv.Itoa(rev.Rev) + ".txt"
		if rev.Filename.Valid && rev.Filename.String != "" {
			name = rev.Filename.String
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", formatContentDisposition(disposition, name))
		w.Header().Set("Content-Length", strconv.Itoa(len(rev.Body)))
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
	name := filepath.Base(rev.FilePath.String)
	if rev.Filename.Valid && rev.Filename.String != "" {
		name = rev.Filename.String
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", formatContentDisposition(disposition, name))
	if fi, err := f.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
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
