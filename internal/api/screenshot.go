package api

import (
	"context"
	"errors"
	"net/http"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// screenshot serves the picture of a service. It's of a page that anybody on the network could have
// made, so the browser gets no chance to take it for anything but a picture, not even if somebody
// opens it by itself.
func (s *Server) screenshot(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), maxTime)
	defer cancel()
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; sandbox")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
	fail := func(err error) {
		s.answerProblem(ctx, w, "screenshot", "the screenshot can't be read", err)
	}
	who := caller(ctx)
	// Only pictures shown by a service or kept for its previous page.
	id := r.PathValue("id")
	if !natsauth.ValidID(id) {
		http.Error(w, "there's no such screenshot", http.StatusNotFound)
		return
	}
	var shown bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM active_services WHERE org_id = $1 AND screenshot_id = $2)
		OR EXISTS (SELECT FROM web_pages WHERE org_id=$1 AND before_shot_id=$2)`, who.orgID, id).Scan(&shown); err != nil {
		fail(err)
		return
	}
	if !shown || s.cfg.Blobs == nil {
		http.Error(w, "there's no such screenshot", http.StatusNotFound)
		return
	}
	f, err := s.cfg.Blobs.Open(ctx, blob.Key{OrgID: who.orgID, ID: id})
	if errors.Is(err, blob.ErrNotFound) {
		http.Error(w, "there's no such screenshot", http.StatusNotFound)
		return
	}
	if err != nil {
		fail(err)
		return
	}
	defer func() { _ = f.Close() }()
	h.Set("Content-Type", "image/jpeg")
	h.Set("Content-Disposition", `inline; filename="screenshot.jpg"`)
	// The browser may keep it, but has to ask each time whether whoever sits there may still see it.
	// What's behind an ID doesn't change, so it's never sent twice.
	h.Set("Cache-Control", "private, no-cache")
	h.Set("ETag", `"`+id+`"`)
	http.ServeContent(w, r, "", f.Stored(), f)
}
