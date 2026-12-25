package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"image/jpeg"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/enroll"
)

const (
	// maxUpload is the most that any upload may have, whatever the database says.
	maxUpload = 1 << 20
	// maxSide is how many pixels a picture may have in each direction.
	maxSide = 4096
	// maxUploads is how many there can be at a time. Each has all of its file in memory, and over a slow
	// line it takes more than a minute, which mustn't keep other workers out.
	maxUploads = 16
	// uploadTime is how long one may take, besides what the file needs to arrive.
	uploadTime = 15 * time.Second
)

// upload takes a file from a worker: the screenshot of a web page, as a JPEG. A job brings along a
// secret for each one that the worker may store. It's good for that one alone, until the file has
// been taken from the inbox, or the job can't be going on any more. Whoever doesn't have one gets
// nowhere near the disk.
func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, why string) { http.Error(w, why, code) }
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(secret) != enroll.UploadSecretLength {
		fail(http.StatusUnauthorized, "this takes the secret of an upload")
		return
	}
	select {
	case s.uploads <- struct{}{}:
		defer func() { <-s.uploads }()
	default:
		w.Header().Set("Retry-After", "2")
		fail(http.StatusServiceUnavailable, "there are too many uploads right now")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), uploadTime)
	defer cancel()
	hash := sha256.Sum256([]byte(secret))
	var k blob.Key
	var limit int64
	err := s.cfg.Pool.QueryRow(ctx, `SELECT org_id, upload_id, max_bytes FROM open_upload($1)`, hash[:]).Scan(&k.OrgID, &k.ID, &limit)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(http.StatusForbidden, "that secret isn't good for an upload, or not any more")
		return
	}
	broken := func(err error) {
		s.cfg.Log.ErrorContext(ctx, "an upload failed", "upload", k.ID, "error", err)
		fail(http.StatusInternalServerError, "something went wrong; the server's log says what")
	}
	if err != nil {
		broken(err)
		return
	}
	limit = min(limit, maxUpload)
	if kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || kind != "image/jpeg" {
		fail(http.StatusUnsupportedMediaType, "only a JPEG can be uploaded")
		return
	}
	if r.ContentLength > limit {
		fail(http.StatusRequestEntityTooLarge, "the file is too big")
		return
	}
	// By now it's clear that it's a worker. So it gets longer than anybody else.
	size := limit
	if r.ContentLength > 0 {
		size = r.ContentLength
	}
	until, conn := time.Now().Add(uploadTime+enroll.TimeFor(int(size))), http.NewResponseController(w)
	if err := errors.Join(conn.SetReadDeadline(until), conn.SetWriteDeadline(until.Add(uploadTime))); err != nil {
		broken(err)
		return
	}
	file, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	ctx, cancel = context.WithTimeout(r.Context(), uploadTime) // what's left doesn't depend on the line
	defer cancel()
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			fail(http.StatusRequestEntityTooLarge, "the file is too big")
		} else {
			fail(http.StatusBadRequest, "the file didn't arrive")
		}
		return
	}
	if c, err := jpeg.DecodeConfig(bytes.NewReader(file)); err != nil || c.Width < 1 || c.Height < 1 || c.Width > maxSide || c.Height > maxSide {
		fail(http.StatusUnsupportedMediaType, "that isn't a JPEG, or it has too many pixels")
		return
	}
	if _, err := s.cfg.Inbox.Put(ctx, k, bytes.NewReader(file), limit); err != nil {
		if errors.Is(err, blob.ErrFull) {
			s.cfg.Log.WarnContext(ctx, "no room for a screenshot", "error", err)
			fail(http.StatusInsufficientStorage, "the server has no room for more")
			return
		}
		broken(err)
		return
	}
	var noted bool
	if err := s.cfg.Pool.QueryRow(ctx, `SELECT note_upload($1)`, hash[:]).Scan(&noted); err != nil {
		broken(err)
		return
	}
	if !noted { // it ran out just now, or another file has been taken for it
		if err := s.cfg.Inbox.Delete(context.WithoutCancel(ctx), k); err != nil {
			s.cfg.Log.WarnContext(ctx, "couldn't remove a screenshot that came too late", "upload", k.ID, "error", err)
		}
		fail(http.StatusForbidden, "that secret isn't good any more")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
