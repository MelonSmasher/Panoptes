package api

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

// trialFile is how much of a file comes back from TryCall. A page only shows its beginning.
const trialFile = 64 << 10

// trial is an administrator who tries one of the calls for programs, on the page about them. They have no key, and none is made. What the
// call takes for a key has the rights that TryCall was asked for, which are none that a key couldn't have.
//
// It goes along in the context, under a type that only this package has. So there's nothing that a request could bring along to be taken for
// one, and the addresses themselves only ever take a key: a session is worth nothing there.
type trial struct {
	who                    user
	vulns, notes, services bool
	// refused is why there's no answer: they've been signed out meanwhile, or aren't an administrator any more.
	refused error
}

type trialKey struct{}

// trying is who tries a call, or nil if a program makes it.
func trying(ctx context.Context) *trial {
	t, _ := ctx.Value(trialKey{}).(*trial)
	return t
}

func (t *trial) isRefused() bool { return t != nil && t.refused != nil }

// id is what the logs have in place of a key's ID, and what the limits go by.
func (t *trial) id() string { return "user:" + t.who.id }

// mayTry is SQL that finds something as long as somebody may still try calls: organization, user, session, and the time.
const mayTry = `SELECT 1 FROM users u JOIN sessions s USING (org_id, user_id)
	WHERE u.org_id = %s AND u.user_id = %s AND u.role = '` + roleAdmin + `' AND u.disabled_at IS NULL AND s.session_id = %s AND s.expires_at > %s`

// endTrial says why somebody may not try calls any more. Nothing leaves then.
func (s *Server) endTrial(ctx context.Context, t *trial) error {
	t.refused = cmp.Or[error](s.stillMay(ctx, t.who), errSignedOut)
	return t.refused
}

// scriptKeyOf is the key that a request to search or export comes with, or what an administrator who tries it has in place of one.
func (s *Server) scriptKeyOf(ctx context.Context, r *http.Request) (scriptKey, error) {
	t := trying(ctx)
	if t == nil {
		return s.scriptKey(ctx, r.Header.Get("Authorization"), r.RemoteAddr)
	}
	if err := s.stillMay(ctx, t.who); err != nil {
		t.refused = err
		return scriptKey{}, err
	}
	return scriptKey{orgID: t.who.orgID, id: t.id(), vulns: t.vulns, notes: t.notes}, nil
}

// lookupKeyOf is the same for looking up addresses. Whoever tries it looks in every address space, by name.
func (s *Server) lookupKeyOf(ctx context.Context, r *http.Request) (lookupKey, error) {
	t := trying(ctx)
	if t == nil {
		return s.lookupKey(ctx, r.Header.Get("Authorization"))
	}
	k := lookupKey{orgID: t.who.orgID, id: t.id(), perMinute: defaultPerMinute, services: t.services, vulns: t.vulns}
	rows, _ := s.pool.Query(ctx, `SELECT address_space_id, name FROM address_spaces WHERE org_id = $1 ORDER BY lower(name), address_space_id`, k.orgID)
	var space indexer.Ref
	if _, err := pgx.ForEachRow(rows, []any{&space.ID, &space.Name}, func() error { k.spaces = append(k.spaces, space); return nil }); err != nil {
		return k, fmt.Errorf("listing the address spaces for a trial: %w", err)
	}
	if len(k.spaces) == 0 {
		return k, reject(http.StatusForbidden, "there's no address space yet, because there's no site")
	}
	return k, nil
}

type programService struct{ *Server }

// TryCall implements the service.
func (s programService) TryCall(ctx context.Context, req *connect.Request[apiv1.TryCallRequest]) (*connect.Response[apiv1.TryCallResponse], error) {
	m := req.Msg
	i := slices.IndexFunc(s.programs, func(c programCall) bool { return c.id == m.GetCall() })
	if i < 0 {
		return nil, refuse(connect.CodeNotFound, "there's no such call")
	}
	call, t := s.programs[i], &trial{who: caller(ctx), vulns: m.GetVulnerabilities(), notes: m.GetNotes(), services: m.GetServices()}
	ctx, stop := context.WithCancel(context.WithValue(ctx, trialKey{}, t))
	defer stop()
	r, err := call.request(ctx, m.GetParameters(), m.GetBody())
	if err != nil {
		return nil, err
	}
	r.RemoteAddr = req.Peer().Addr
	out, began := &trialAnswer{header: http.Header{}, stop: stop}, time.Now()
	if call.file != nil {
		out.room = trialFile
	}
	whole := out.of(func() { call.answer(s.Server, out, r) })
	took := time.Since(began)
	switch {
	case t.refused != nil:
		return nil, t.refused
	case !whole && !out.cut:
		return nil, refuse(connect.CodeUnavailable, "the answer broke off")
	case out.status == 0:
		return nil, cmp.Or(ctx.Err(), errInternal) // nobody waited for it
	}
	resp := &apiv1.TryCallResponse{
		Status: uint32(out.status), ContentType: out.header.Get("Content-Type"), Body: strings.ToValidUTF8(out.text(), "\uFFFD"), Cut: out.cut, //nolint:gosec // it's an HTTP status
		Headers: map[string]string{}, TookMs: uint32(min(took.Milliseconds(), int64(maxTime/time.Millisecond))), //nolint:gosec // it's short
	}
	for _, h := range append([]header{{name: "Retry-After"}}, call.headers...) {
		if v := out.header.Get(h.name); v != "" {
			resp.Headers[h.name] = v
		}
	}
	return connect.NewResponse(resp), nil
}

// request is what a program would send. It only has what the call takes.
func (c programCall) request(ctx context.Context, params map[string]string, body string) (*http.Request, error) {
	for _, name := range sortedKeys(params) {
		if !slices.ContainsFunc(c.params, func(p param) bool { return p.name == name && !p.inHeader }) {
			return nil, refuse(connect.CodeInvalidArgument, "this call doesn't take %q", brief(name))
		}
	}
	if body != "" && c.body == nil {
		return nil, refuse(connect.CodeInvalidArgument, "this call doesn't take a body")
	}
	method, path := c.address()
	form := url.Values{}
	for _, p := range c.params {
		v, ok := params[p.name]
		switch {
		case p.inPath && v == "":
			return nil, refuse(connect.CodeInvalidArgument, "this call takes something for %s", p.name)
		case p.inPath:
			path = strings.Replace(path, "{"+p.name+"}", url.PathEscape(v), 1)
		case ok:
			form.Set(p.name, v)
		}
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://panoptes"+path+"?"+form.Encode(), strings.NewReader(body))
	if err != nil {
		return nil, refuse(connect.CodeInvalidArgument, "that can't be a part of an address")
	}
	for _, p := range c.params {
		if p.inPath {
			r.SetPathValue(p.name, params[p.name])
		}
	}
	return r, nil
}

// trialAnswer keeps an answer, or the beginning of a long file.
type trialAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
	// room is how much it keeps. 0: all of it.
	room int
	cut  bool
	stop func()
}

var errCut = errors.New("that's enough of it")

// Header implements http.ResponseWriter.
func (a *trialAnswer) Header() http.Header { return a.header }

// WriteHeader implements http.ResponseWriter.
func (a *trialAnswer) WriteHeader(status int) { a.status = cmp.Or(a.status, status) }

// Write implements http.ResponseWriter.
func (a *trialAnswer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	if left := a.room - a.body.Len(); a.room > 0 && len(p) > left {
		a.body.Write(p[:left])
		a.cut = true
		a.stop() // whoever writes the rest needn't
		return left, errCut
	}
	return a.body.Write(p)
}

// of runs what writes the answer, and says whether it's finished. A file that can't be is broken off by a panic.
func (a *trialAnswer) of(write func()) (whole bool) {
	defer func() {
		if p := recover(); p != nil && p != http.ErrAbortHandler { //nolint:errorlint // that's what it's compared to everywhere
			panic(p)
		}
	}()
	write()
	return true
}

// text is what there is, up to the end of a line if it goes on.
func (a *trialAnswer) text() string {
	raw := a.body.Bytes()
	if a.cut {
		raw = raw[:bytes.LastIndexByte(raw, '\n')+1]
	}
	return string(raw)
}
