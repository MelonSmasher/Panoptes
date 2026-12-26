package api

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/notifier/autotags"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

// What scripts ask for, with a key: see ScriptKeyService. The answers have a form of their own, so the documents in the
// index can change without a script noticing. Only fields and columns are added, at the end. For anything else there's
// a v2.

const (
	scriptSchema = 1

	// scriptsPerMinute is how many requests a key can make in a minute.
	scriptsPerMinute = 60
	// scriptsSearching and scriptsExporting are how many of the searches and exports that can run at once are for
	// scripts, all keys together. The others are for people.
	scriptsSearching, scriptsExporting = 4, 1
	// scriptsReading is how many devices are read from the database at once for scripts. One can have a lot to say.
	scriptsReading = 2
	// scriptWait is how long a request waits for its turn.
	scriptWait = 5 * time.Second

	defaultScriptPage, maxScriptPage = 50, 100
	// maxScriptAnswer is about where a page ends early. A device can have thousands of services.
	maxScriptAnswer = 8 << 20
	// cursorLasts is how long somebody can go on to the next page. The ages in a query count back from the first one.
	cursorLasts = 24 * time.Hour

	keepScripts = 90 * 24 * time.Hour
)

// scriptError is a refusal that a program can tell from others by its code. Codes stay, and messages may change.
type scriptError struct {
	status int
	wait   time.Duration

	Code    string `json:"code" doc:"Tells it from the others. A code never changes"`
	Message string `json:"message" doc:"The same in words, which can change"`
	Hint    string `json:"hint,omitempty" doc:"What to write instead"`
	// At is where in the query it is: from this byte up to the other one.
	At *[2]int `json:"at,omitempty" doc:"Where in the query it is, from this byte up to the other one"`
}

func (e *scriptError) Error() string { return e.Message }

func deny(status int, code, format string, args ...any) error {
	return &scriptError{status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

// scriptIssue makes one of a mistake in a query, or of a warning about it.
func scriptIssue(status int, code string, i query.Issue) *scriptError {
	return &scriptError{status: status, Code: code, Message: i.Message, Hint: i.Hint, At: &[2]int{i.Span.Start, i.Span.End}}
}

// warned are the warnings about a query, by their own codes.
func warned(q *query.Query) (out []*scriptError) {
	for _, w := range q.Warnings {
		out = append(out, scriptIssue(0, string(w.Code), w))
	}
	return out
}

// scripted is a request of a script that may be made.
type scripted struct {
	key scriptKey
	r   *http.Request
}

// forScript does what all of these calls have in common: it finds the key, and says what went wrong. answer writes nothing
// if it returns an error.
func (s *Server) forScript(w http.ResponseWriter, r *http.Request, limit time.Duration, answer func(context.Context, scripted) error) {
	ctx, cancel := context.WithTimeout(r.Context(), limit)
	defer cancel()
	err := func() error {
		key, err := s.scriptKeyOf(ctx, r)
		if err != nil {
			return err
		}
		if wait, ok := s.scripts.take(key.orgID+" "+key.id, 1); !ok {
			return &scriptError{status: http.StatusTooManyRequests, wait: wait, Code: "too_many_requests", Message: fmt.Sprintf("a key can make %d requests in a minute", scriptsPerMinute)}
		}
		if err := s.usedNow(ctx, key, r.RemoteAddr); err != nil {
			return err
		}
		return answer(ctx, scripted{key, r})
	}()
	if err == nil || trying(ctx).isRefused() {
		return
	}
	known, refused := (*scriptError)(nil), (*connect.Error)(nil)
	switch {
	case errors.As(err, &known):
	case errors.As(err, &refused) && refused.Code() == connect.CodeUnavailable:
		known = &scriptError{status: http.StatusServiceUnavailable, wait: 30 * time.Second, Code: "search_unavailable", Message: refused.Message()}
	case errors.Is(err, context.Canceled):
		return // nobody is waiting any more
	case errors.Is(err, context.DeadlineExceeded):
		known = &scriptError{status: http.StatusServiceUnavailable, Code: "took_too_long", Message: "this took too long"}
	default:
		s.log.ErrorContext(ctx, "answering a script failed", "error", err)
		known = &scriptError{status: http.StatusInternalServerError, Code: "internal", Message: "something went wrong; the server's log says what"}
	}
	if known.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="panoptes scripts"`)
	}
	if known.wait > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(known.wait.Seconds()))))
	}
	writeScript(w, known.status, scriptRefusal{scriptSchema, *known})
}

// These are the answers, whose fields and words are also in /api/v1/openapi.json.

type scriptRefusal struct {
	Schema int         `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	Error  scriptError `json:"error" doc:"What went wrong"`
}

type searchAnswer struct {
	Schema   int                     `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	Query    string                  `json:"query" doc:"The query, written out in full"`
	Warnings []*scriptError          `json:"warnings,omitempty" doc:"What may not be meant like that in the query"`
	Found    uint64                  `json:"found" doc:"How many devices match in all"`
	More     bool                    `json:"more" doc:"There's another page"`
	Cursor   string                  `json:"cursor,omitempty" doc:"Asks for that page"`
	Devices  []encoded[scriptedHost] `json:"devices" doc:"The devices of this page"`
}

type countAnswer struct {
	Schema   int            `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	Query    string         `json:"query" doc:"The query, written out in full"`
	Warnings []*scriptError `json:"warnings,omitempty" doc:"What may not be meant like that in the query"`
	Found    uint64         `json:"found" doc:"How many devices match"`
}

type deviceAnswer struct {
	Schema int          `json:"schema_version" doc:"1, as long as nothing changes that a program would misread"`
	Device scriptedHost `json:"device" doc:"The device. If it's a part of another one by now, it's that one"`
}

// encoded is a T that's JSON already.
type encoded[T any] json.RawMessage

// MarshalJSON leaves it as it is.
func (e encoded[T]) MarshalJSON() ([]byte, error) { return json.RawMessage(e).MarshalJSON() }

func (encoded[T]) decoded() reflect.Type { return reflect.TypeFor[T]() }

func writeScript(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil { // a time with a five-digit year, for one
		status, raw = http.StatusInternalServerError, []byte(`{"schema_version":1,"error":{"code":"internal","message":"the answer can't be encoded"}}`)
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// scriptQuery is a query that a script has written.
type scriptQuery struct {
	query  *query.Query
	search *hostindex.Search
}

// registry has the filters that the key may use.
func (k scriptKey) registry() *query.Registry { return query.ForKey(k.vulns, k.notes) }

// parse reads a query with the filters that the key may use.
func (r scripted) parse(ctx context.Context, s *Server, now time.Time, every *query.Group) (scriptQuery, error) {
	q := query.Parse(r.r.URL.Query().Get("q"), query.Options{Registry: r.key.registry(), Phase: indexer.Phase, WindowDays: s.cfg.WindowDays})
	if len(q.Errors) > 0 {
		first := q.Errors[0]
		name := strings.ToLower(q.Text[first.Span.Start:first.Span.End])
		if f := query.Default().Lookup(name); first.Code == query.CodeUnknownFilter && f != nil {
			return scriptQuery{}, &scriptError{status: http.StatusForbidden, Code: "filter_not_allowed", Message: "this key can't use the filter " + f.Name + ":", At: &[2]int{first.Span.Start, first.Span.End}}
		}
		return scriptQuery{}, scriptIssue(http.StatusBadRequest, "bad_query", first)
	}
	if err := r.mayAskForTags(ctx, s, q); err != nil {
		return scriptQuery{}, err
	}
	search, err := hostindex.Compile(q, hostindex.Options{Now: now, Every: every, Silent: every == nil})
	if err != nil {
		return scriptQuery{}, fmt.Errorf("compiling a script's query: %w", err)
	}
	return scriptQuery{q, search}, nil
}

// mayAskForTags refuses to look for a tag that the key doesn't get to see on a device. The index has the tags of all rules in
// one place, so what's found would say who has it. A person can have given the same tag to others, and those can't be told
// from them there.
func (r scripted) mayAskForTags(ctx context.Context, s *Server, q *query.Query) error {
	var tags []query.Term
	for _, a := range q.Alternatives {
		for _, t := range a.Device {
			if t.Field.Name == "tag" {
				tags = append(tags, t)
			}
		}
	}
	if len(tags) == 0 {
		return nil
	}
	_, hidden, err := s.rulesForKey(ctx, r.key.orgID, r.key.registry())
	if err != nil {
		return err
	}
	for _, t := range tags {
		for _, v := range t.Values {
			if i := slices.IndexFunc(hidden, func(h hiddenTag) bool { return autotags.Same(h.tag, v.Str) }); i >= 0 {
				return &scriptError{status: http.StatusForbidden, Code: "filter_not_allowed", At: &[2]int{t.Span.Start, t.Span.End},
					Message: "this key can't search for the tag " + v.Str + ": " + hidden[i].why}
			}
		}
	}
	return nil
}

// within limits a search to the key's organization.
func (k scriptKey) within(q hostindex.Object) hostindex.Object {
	return hostindex.Object{"bool": hostindex.Object{"filter": []hostindex.Object{{"term": hostindex.Object{"org_id": k.orgID}}, q}}}
}

// hidden are the parts of a document that the index needn't send, because the answer hasn't got them.
func (k scriptKey) hidden() []string {
	out := []string{"services.http.html", "services.ssl.text", "services.screenshot"}
	if !k.vulns {
		out = append(out, "services.vulns", "vulns", "services.unchecked", "has_vuln", "worst_vuln")
	}
	if !k.notes {
		out = append(out, "note")
	}
	return append(out, indexer.People...)
}

// turn waits for a script's turn at something that only so many can do at once. Give it back right after that, and not when
// the answer is sent: whoever reads slowly mustn't keep the others waiting. patient is for what has begun already.
func turn(ctx context.Context, slots chan struct{}, patient bool) (done func(), err error) {
	limit := scriptWait
	if patient {
		limit = exportTime // ctx ends before that
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		return func() { <-slots }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, &scriptError{status: http.StatusTooManyRequests, wait: scriptWait, Code: "busy", Message: "other scripts are still searching; try again in a moment"}
	}
}

// logScript writes down what a script gets. Nothing leaves without that, or if the key doesn't work any more: it can have
// been revoked while the script was waiting.
func (s *Server) logScript(ctx context.Context, r scripted, call, text string, found uint64) error {
	may, none := `SELECT 1 FROM lookup_keys k WHERE k.org_id = $1 AND k.key_id = $2 AND `+worksAt, error(errNoScriptKey)
	args := []any{r.key.orgID, r.key.id, s.now(), db.NewID(), clientAddr(r.r.RemoteAddr), call, strings.ToValidUTF8(text, "?"), int64(found)} //nolint:gosec // no index has that many
	if t := trying(ctx); t != nil {
		may, args = fmt.Sprintf(mayTry, "$1", "$9", "$10", "$3"), append(args, t.who.id, t.who.sessionID)
	}
	done, err := s.pool.Exec(ctx, `INSERT INTO script_log (org_id, asked_id, key_id, asked_at, client, call, query, found)
		SELECT $1::text, $4::text, $2::text, $3::timestamptz, $5::text, $6::text, $7::text, $8::bigint WHERE EXISTS (`+may+`)`, args...)
	if err != nil {
		return fmt.Errorf("recording what a script asked: %w", err)
	}
	if done.RowsAffected() == 0 {
		if t := trying(ctx); t != nil {
			return s.endTrial(ctx, t)
		}
		return none
	}
	return nil
}

// askForScript is ask, once it's a script's turn.
func (s *Server) askForScript(ctx context.Context, body hostindex.Object) (*found, error) {
	done, err := turn(ctx, s.scriptSearches, false)
	if err != nil {
		return nil, err
	}
	defer done()
	return s.ask(ctx, body)
}

// ---------------------------------------------------------------- search and count

// cursor says where the next page begins. It's for the same query. Whoever changes one gets other pages of what they may
// see anyway.
type cursor struct {
	Now   int64  `json:"n"`
	After string `json:"a"`
	Query string `json:"q"`
}

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:8])
}

func (s *Server) readCursor(text, query string) (now time.Time, after string, err error) {
	if text == "" {
		return s.minute(), "", nil
	}
	bad := deny(http.StatusBadRequest, "bad_cursor", "the cursor isn't one from this query, or it's older than a day; begin again without it")
	raw, err := base64.RawURLEncoding.DecodeString(text)
	var c cursor
	if err != nil || json.Unmarshal(raw, &c) != nil || c.After == "" || c.Query != digestOf(query) {
		return now, "", bad
	}
	now = time.Unix(c.Now, 0).UTC()
	if age := s.now().Sub(now); age < -clocksApart || age > cursorLasts {
		return now, "", bad
	}
	return now, c.After, nil
}

// scriptSearch answers GET /api/v1/search: a page of devices, with everything that the key gets to see of them.
//
// They're in the order of their IDs, which means nothing and stays. So whoever goes through all pages gets every device
// that the query finds all the time exactly once, however often it's seen meanwhile. It isn't a picture of one moment,
// which an export is: a device that the query begins to find is there or not, one that it stops finding too, two that
// become one can both be there, and the number found can change from page to page.
func (s *Server) scriptSearch(w http.ResponseWriter, r *http.Request) {
	s.forScript(w, r, maxTime, func(ctx context.Context, r scripted) error {
		form := r.r.URL.Query()
		size := defaultScriptPage
		if text := form.Get("limit"); text != "" {
			n, err := strconv.Atoi(text)
			if err != nil || n < 1 || n > maxScriptPage {
				return deny(http.StatusBadRequest, "bad_limit", "limit is from 1 to %d devices", maxScriptPage)
			}
			size = n
		}
		now, after, err := s.readCursor(form.Get("cursor"), form.Get("q"))
		if err != nil {
			return err
		}
		q, err := r.parse(ctx, s, now, nil)
		if err != nil {
			return err
		}
		body := hostindex.Object{
			"query": r.key.within(q.search.Query), "size": size + 1, "track_total_hits": true, "timeout": searchTime,
			"_source": hostindex.Object{"excludes": r.key.hidden()}, "sort": []hostindex.Object{{"_id": hostindex.Object{"order": "asc"}}},
		}
		if after != "" {
			body["search_after"] = []string{after}
		}
		found, err := s.askForScript(ctx, body)
		if err != nil {
			return err
		}
		answer := searchAnswer{Schema: scriptSchema, Query: q.query.Normalized, Warnings: warned(q.query), Found: found.Hits.Total.Value, Devices: []encoded[scriptedHost]{}}
		docs, shown := make([]indexer.Document, len(found.Hits.Hits)), make([]*indexer.Document, len(found.Hits.Hits))
		for i := range found.Hits.Hits {
			docs[i], shown[i] = found.Hits.Hits[i].Source, &found.Hits.Hits[i].Source
		}
		if err := s.hideTags(ctx, r.key.orgID, r.key.registry(), shown...); err != nil {
			return err
		}
		names, err := calledAs(ctx, s.pool, r.key.orgID, docs)
		if err != nil {
			return err
		}
		total, last := 0, ""
		for i, h := range found.Hits.Hits {
			if i == size || total > maxScriptAnswer {
				answer.More = true
				break
			}
			raw, err := json.Marshal(r.key.describe(h.Source, names[h.Source.DeviceID]))
			if err != nil {
				return fmt.Errorf("describing a device to a script: %w", err)
			}
			answer.Devices = append(answer.Devices, raw)
			total += len(raw)
			last = indexer.DocumentID(indexer.Key{OrgID: h.Source.OrgID, DeviceID: h.Source.DeviceID})
		}
		if answer.More {
			raw, err := json.Marshal(cursor{now.Unix(), last, digestOf(form.Get("q"))})
			if err != nil {
				return err
			}
			answer.Cursor = base64.RawURLEncoding.EncodeToString(raw)
		}
		if err := s.logScript(ctx, r, "search", q.query.Normalized, answer.Found); err != nil {
			return err
		}
		writeScript(w, http.StatusOK, answer)
		return nil
	})
}

// scriptCount answers GET /api/v1/count.
func (s *Server) scriptCount(w http.ResponseWriter, r *http.Request) {
	s.forScript(w, r, maxTime, func(ctx context.Context, r scripted) error {
		q, err := r.parse(ctx, s, s.minute(), nil)
		if err != nil {
			return err
		}
		found, err := s.askForScript(ctx, hostindex.Object{"query": r.key.within(q.search.Query), "size": 0, "track_total_hits": true, "timeout": searchTime})
		if err != nil {
			return err
		}
		if err := s.logScript(ctx, r, "count", q.query.Normalized, found.Hits.Total.Value); err != nil {
			return err
		}
		writeScript(w, http.StatusOK, countAnswer{scriptSchema, q.query.Normalized, warned(q.query), found.Hits.Total.Value})
		return nil
	})
}

// scriptDevice answers GET /api/v1/devices/{id}. The device can have been merged into another one since the script got the
// ID. Then it's that one, whose own ID is in the answer.
func (s *Server) scriptDevice(w http.ResponseWriter, r *http.Request) {
	s.forScript(w, r, maxTime, func(ctx context.Context, r scripted) error {
		id := r.r.PathValue("id")
		none := deny(http.StatusNotFound, "no_device", "there's no such device, or not any more")
		if len(id) > 200 || strings.ContainsRune(id, 0) {
			return none
		}
		var now string
		err := s.pool.QueryRow(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1
			AND d.device_id = coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = $2), $2)`, r.key.orgID, strings.ToValidUTF8(id, "?")).Scan(&now)
		if errors.Is(err, pgx.ErrNoRows) {
			return none
		}
		if err != nil {
			return fmt.Errorf("looking for a script's device: %w", err)
		}
		done, err := turn(ctx, s.scriptReads, false)
		if err != nil {
			return err
		}
		inventory := indexer.NewPostgres(s.pool)
		read := inventory.DevicesWithoutVulns
		if r.key.vulns {
			read = inventory.Devices
		}
		devices, err := func() ([]indexer.Device, error) {
			defer done()
			return read(ctx, []indexer.Key{{OrgID: r.key.orgID, DeviceID: now}})
		}()
		if err != nil {
			return err
		}
		if len(devices) == 0 || devices[0].Gone {
			return none
		}
		doc := indexer.Project(devices[0])
		if err := s.hideTags(ctx, r.key.orgID, r.key.registry(), &doc); err != nil {
			return err
		}
		names, err := calledAs(ctx, s.pool, r.key.orgID, []indexer.Document{doc})
		if err != nil {
			return err
		}
		if err := s.logScript(ctx, r, "device", now, 1); err != nil {
			return err
		}
		writeScript(w, http.StatusOK, deviceAnswer{scriptSchema, r.key.describe(doc, names[doc.DeviceID])})
		return nil
	})
}

// ---------------------------------------------------------------- export

// scriptExport answers GET /api/v1/search/export: a CSV file with a line for each device or service, as in the export for
// people.
//
// If something fails, the connection breaks off, and a program that only looks at the rows wouldn't notice. So with end=1,
// the last row says "end", how many rows came before it without the header, and how many devices the query found, which are
// more than came if the file was cut. The other cells are empty. It's only there if everything came.
func (s *Server) scriptExport(w http.ResponseWriter, r *http.Request) {
	began := false
	s.forScript(w, r, exportTime, func(ctx context.Context, r scripted) error {
		fail := func(err error) error {
			if !began {
				return err
			}
			if ctx.Err() == nil {
				s.log.WarnContext(ctx, "a script's export broke off", "key", r.key.id, "error", err)
			}
			panic(http.ErrAbortHandler) // whoever has the start mustn't take it for all of it
		}
		form := r.r.URL.Query()
		e := &export{now: s.minute(), incomplete: r.key.incomplete}
		switch form.Get("per") {
		case "", "device":
		case "service":
			e.perService = true
		default:
			return deny(http.StatusBadRequest, "bad_per", "per is either device or service")
		}
		cut, err := onOrOff(form, "cut")
		if err != nil {
			return err
		}
		end, err := onOrOff(form, "end")
		if err != nil {
			return err
		}
		var every *query.Group
		if e.perService {
			every = query.Service
		}
		q, err := r.parse(ctx, s, e.now, every)
		if err != nil {
			return err
		}
		e.query, e.compiled = q.query, q.search
		e.aboutServices, e.words = about(e.query, query.Service), len(hostindex.Rank(e.query)) > 0

		busy := &scriptError{status: http.StatusTooManyRequests, wait: 30 * time.Second, Code: "busy", Message: "another export is still running; try again in a moment"}
		for _, slots := range []chan struct{}{s.scriptExports, s.exports} {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			default:
				return busy
			}
		}
		done, err := turn(ctx, s.scriptSearches, false)
		if err != nil {
			return err
		}
		pages, err := func() (*pages, error) {
			defer done()
			return s.openPages(ctx, r.key.within(q.search.Query), r.key.hidden())
		}()
		if err != nil {
			return err
		}
		defer pages.close(ctx)

		response, out := http.NewResponseController(w), bufio.NewWriterSize(w, 64<<10)
		size, devices := exportPage, 0
		if e.perService {
			size = servicePage
		}
		for {
			if err := response.SetWriteDeadline(time.Now().Add(exportStall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return fail(err)
			}
			// It can take minutes, and somebody may be shutting this key out: before it waits for the next page, and also while
			// it does. For the first page, logScript looks.
			stillWorks := func() error {
				if !began {
					return nil
				}
				_, err := s.scriptKeyOf(ctx, r.r)
				return err
			}
			if err := stillWorks(); err != nil {
				return fail(err)
			}
			done, err := turn(ctx, s.scriptSearches, began)
			if err != nil {
				return fail(err)
			}
			hits, err := func() ([]foundHit, error) {
				defer done()
				return pages.next(ctx, min(size, s.cfg.ExportLimit-devices))
			}()
			if err != nil {
				return fail(err)
			}
			if err := stillWorks(); err != nil {
				return fail(err)
			}
			// Waiting for a turn and for the index may have taken most of it.
			if err := response.SetWriteDeadline(time.Now().Add(exportStall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return fail(err)
			}
			if !began {
				limit := uint64(s.cfg.ExportLimit) //nolint:gosec // New has checked it
				// This also sees whether the key still works, so nothing is said before it: not even how many there are.
				if err := s.logScript(ctx, r, "export", q.query.Normalized, pages.total); err != nil {
					return err
				}
				if pages.total > limit && !cut {
					return deny(http.StatusBadRequest, "too_many", "%d devices match, and an export has %d at most; ask for fewer, use /api/v1/search, or add cut=1 for the first ones", pages.total, limit)
				}
				if t := trying(ctx); t != nil {
					// It's a file like one from the search page, so it counts and is logged like one. Nothing leaves without that.
					per := map[bool]string{false: "device", true: "service"}[e.perService]
					if t.refused = often(s.exportsMade, t.who, "exports"); t.refused == nil {
						t.refused = s.logExport(ctx, facts{"format": "csv", "per": per, "devices": strconv.FormatUint(min(pages.total, limit), 10)})
					}
					if t.refused != nil {
						return t.refused
					}
				}
				s.exportHeaders(w, "text/csv; charset=utf-8", "panoptes", "csv")
				w.Header().Set("Panoptes-Devices", strconv.FormatUint(min(pages.total, limit), 10))
				w.Header().Set("Panoptes-Found", strconv.FormatUint(pages.total, 10))
				began = true
				if err := beginCSV(out, e, false); err != nil {
					return fail(err)
				}
			}
			if err := s.callThem(ctx, r.key.orgID, hits); err != nil {
				return fail(err)
			}
			shown := make([]*indexer.Document, len(hits))
			for i := range hits {
				shown[i] = &hits[i].Source
			}
			if err := s.hideTags(ctx, r.key.orgID, r.key.registry(), shown...); err != nil {
				return fail(err)
			}
			for _, h := range hits {
				if err := e.write(h); err != nil {
					return fail(err)
				}
			}
			devices += len(hits)
			last := len(hits) < size || devices >= s.cfg.ExportLimit
			if want := min(pages.total, uint64(s.cfg.ExportLimit)); last && uint64(devices) != want { //nolint:gosec // both are positive
				return fail(fmt.Errorf("%d devices came, and it should be %d", devices, want))
			}
			if last && end {
				columns := len(deviceColumns)
				if e.perService {
					columns = len(serviceColumns)
				}
				row := append(make([]string, 0, columns), "end", strconv.Itoa(e.rows-1), strconv.FormatUint(pages.total, 10))
				if err := e.csv.Write(row[:columns]); err != nil {
					return fail(err)
				}
			}
			if e.csv.Flush(); e.csv.Error() != nil {
				return fail(e.csv.Error())
			}
			if err := out.Flush(); err != nil {
				return fail(err)
			}
			if last {
				return nil
			}
		}
	})
}

// onOrOff reads a setting that's 1 or 0. Anything else is a mistake that nobody would notice otherwise.
func onOrOff(form url.Values, name string) (bool, error) {
	switch form.Get(name) {
	case "", "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, deny(http.StatusBadRequest, "bad_"+name, "%s is either 1 or 0", name)
}

// ---------------------------------------------------------------- what a device looks like

// scriptedHost is a device as a script gets it. Lists are never null, and what nobody knows isn't there.
type scriptedHost struct {
	ID string `json:"id" doc:"Its ID, which stays the same"`
	// Name is what it's called in Panoptes. If others are called the same, it ends in the last digits of its MAC address. Hostname
	// is the same without that.
	Name     string `json:"name" doc:"What Panoptes calls it. If several are called the same, it ends with the end of the MAC address"`
	Hostname string `json:"hostname" doc:"The same without that end"`
	// Status is active, stale or provisional.
	Status string       `json:"status" doc:"active, stale or provisional"`
	Type   string       `json:"type,omitempty" doc:"What kind of device it is, such as printer"`
	Site   *scriptedRef `json:"site,omitempty" doc:"Where it is"`
	// Names has every name, and Addresses every address that it has, or the last one if it's gone.
	Names      []scriptedName    `json:"names" doc:"All of its names"`
	Addresses  []scriptedAddress `json:"addresses" doc:"All of its IP addresses, or the last one if it has none now"`
	MACs       []string          `json:"macs" doc:"Its MAC addresses"`
	Vendors    []string          `json:"vendors" doc:"Who made it, going by those"`
	Randomized bool              `json:"randomized" doc:"Its MAC address is made up, as phones do it"`
	Known      bool              `json:"known" doc:"Somebody has marked it as known"`
	Tags       []string          `json:"tags" doc:"The tags that people gave it"`
	// RuleTags are the ones that Panoptes gave it. If one is from a rule whose search the key couldn't run, it isn't here.
	RuleTags    []string          `json:"rule_tags" doc:"The tags that it has by itself"`
	FirstSeen   time.Time         `json:"first_seen,omitzero" doc:"When it was first seen, in UTC"`
	LastSeen    time.Time         `json:"last_seen,omitzero" doc:"When it was last seen, in UTC"`
	SwitchPorts []scriptedPort    `json:"switch_ports" doc:"The switch ports that it's on"`
	Services    []scriptedService `json:"services" doc:"What it offers on the network"`
	// Vulnerabilities is only there for a key that gets to see them, covering both live services and
	// device-level/last-known matches. Suppressed ones aren't in there.
	Vulnerabilities *[]scriptedVulnerability `json:"vulnerabilities,omitempty" doc:"Its known vulnerabilities, if the key sees them"`
	// Incomplete means that it has more than fits here, of whatever the key gets to see.
	Incomplete bool `json:"incomplete" doc:"There's more to it than fits here"`
	// Notes is only there for a key that gets to see them.
	Notes *string `json:"notes,omitempty" doc:"What people wrote about it, if the key sees notes"`
	// RunningSince is only there for a switch, a router or an access point that says so.
	RunningSince time.Time `json:"running_since,omitzero" doc:"When it last started, if it's a switch, router or access point that says so"`
}

// scriptedRef is something with a name of its own.
type scriptedRef struct {
	ID   string `json:"id" doc:"Its ID, if it has one"`
	Name string `json:"name" doc:"What it's called"`
}

type scriptedName struct {
	Name   string `json:"name" doc:"The name"`
	Source string `json:"source" doc:"Who says so, such as dhcp or dns"`
}

type scriptedAddress struct {
	IP    string      `json:"ip" doc:"The address"`
	Space scriptedRef `json:"address_space" doc:"The address space that it's in"`
	// Current is false for one that it only had last.
	Current   bool      `json:"current" doc:"It has it now. If not, it's the last one that it had"`
	Contested bool      `json:"contested" doc:"Another device uses the address too"`
	FirstSeen time.Time `json:"first_seen,omitzero" doc:"When it was first seen with it, in UTC"`
	LastSeen  time.Time `json:"last_seen,omitzero" doc:"When it was last seen with it, in UTC"`
}

type scriptedPort struct {
	Switch scriptedRef `json:"switch" doc:"The switch"`
	Port   string      `json:"port" doc:"The switch's own name for the port"`
	VLAN   *int        `json:"vlan,omitempty" doc:"The VLAN that it's in there"`
	// AccessPoint has no ID if it isn't polled.
	AccessPoint *scriptedRef `json:"access_point,omitempty" doc:"The access point that it's connected through"`
	// Speed is in Mbit/s, Duplex half or full, and Description what an administrator has written on the port.
	Speed       int64  `json:"speed,omitempty" doc:"How fast the port runs, in Mbit/s"`
	Duplex      string `json:"duplex,omitempty" doc:"half or full"`
	Description string `json:"description,omitempty" doc:"What an administrator wrote on the port"`
}

type scriptedService struct {
	Port      int    `json:"port" doc:"The port"`
	Transport string `json:"transport" doc:"tcp or udp"`
	Protocol  string `json:"protocol,omitempty" doc:"What it speaks, such as http"`
	// Source is active if Panoptes connected to it, and passive if the device only announced it.
	Source string `json:"source" doc:"active if Panoptes connected to it, passive if the device only announced it"`
	// IP and Space are where it was found, if Panoptes connected to it.
	IP       string       `json:"ip,omitempty" doc:"The address that it was found at"`
	Space    *scriptedRef `json:"address_space,omitempty" doc:"The address space of that address"`
	Product  string       `json:"product,omitempty" doc:"What software it is"`
	Version  string       `json:"version,omitempty" doc:"Which version of it"`
	PassedOn bool         `json:"passed_on,omitempty" doc:"A reverse proxy passed on the answer of another machine"`
	Banner   string       `json:"banner,omitempty" doc:"What it says when somebody connects"`
	// These are the same as in the CSV file.
	HTTPStatus uint32     `json:"http_status,omitempty" doc:"The status that its web page answers with"`
	HTTPTitle  string     `json:"http_title,omitempty" doc:"The title of its web page"`
	TLSNames   []string   `json:"tls_names,omitempty" doc:"The names in its certificate"`
	TLSExpires *time.Time `json:"tls_expires,omitempty" doc:"When its certificate ends, in UTC"`
	FirstSeen  time.Time  `json:"first_seen,omitzero" doc:"When it was first found, in UTC"`
	LastSeen   time.Time  `json:"last_seen,omitzero" doc:"When it was last found, in UTC"`
	// Vulnerabilities is only there for a key that gets to see them. They're those of its version, and nobody has tested
	// them. Suppressed ones aren't in there.
	Vulnerabilities *[]scriptedVulnerability `json:"vulnerabilities,omitempty" doc:"The known vulnerabilities of its version, if the key sees them"`
	// VulnerabilitiesChecked is false if nobody can tell, because it isn't known what software it is, or which version. An
	// empty list means nothing then.
	VulnerabilitiesChecked *bool `json:"vulnerabilities_checked,omitempty" doc:"If not, its version isn't known, and an empty list means nothing"`
}

type scriptedVulnerability struct {
	ID         string `json:"id" doc:"Its number, such as a CVE"`
	Severity   string `json:"severity" doc:"critical, high, medium or low"`
	Confidence string `json:"confidence" doc:"likely or possible"`
	// Exploited means that it's known to be, somewhere.
	Exploited bool `json:"exploited" doc:"It's known to be used somewhere"`
}

// incomplete says whether something is missing of a device. A key that doesn't get to see vulnerabilities isn't told that there
// are too many, and none is told that about text from pictures.
func (k scriptKey) incomplete(d indexer.Document) bool { return d.Incomplete || k.vulns && d.VulnsCut }

func (k scriptKey) describe(d indexer.Document, name string) scriptedHost {
	out := scriptedHost{
		ID: d.DeviceID, Name: name, Hostname: hostname(d), Status: d.Status, Names: []scriptedName{}, Addresses: []scriptedAddress{},
		MACs: append([]string{}, d.MACs...), Vendors: append([]string{}, d.Vendors...), Randomized: d.Randomized, Known: d.Known,
		Tags: append([]string{}, d.Tags...), RuleTags: append([]string{}, d.RuleTags...), FirstSeen: d.FirstSeen.UTC(), LastSeen: d.LastSeen.UTC(),
		SwitchPorts: []scriptedPort{}, Services: []scriptedService{}, Incomplete: k.incomplete(d),
	}
	if d.Site != nil {
		out.Site = &scriptedRef{d.Site.ID, d.Site.Name}
	}
	if d.Kind != nil {
		out.Type = d.Kind.Type
	}
	if d.SNMP != nil {
		out.RunningSince = d.SNMP.StartedAt.UTC()
	}
	for _, n := range d.Names {
		out.Names = append(out.Names, scriptedName{n.Name, n.Source})
	}
	spaces := map[string]string{}
	for _, b := range d.Bindings {
		spaces[b.Space.ID] = b.Space.Name
		out.Addresses = append(out.Addresses, scriptedAddress{b.IP, scriptedRef{b.Space.ID, b.Space.Name}, b.State == hostindex.StateOpen, b.Contested, b.FirstSeen.UTC(), b.LastSeen.UTC()})
	}
	for _, l := range d.Locations {
		p := scriptedPort{Switch: scriptedRef{l.Switch.ID, l.Switch.Name}, Port: l.Switch.Port, VLAN: l.VLAN}
		if l.AP != nil {
			p.AccessPoint = &scriptedRef{l.AP.ID, l.AP.Name}
		}
		if l.Port != nil {
			p.Speed, p.Duplex, p.Description = l.Port.Speed, l.Port.Duplex, l.Port.Description
		}
		out.SwitchPorts = append(out.SwitchPorts, p)
	}
	for _, sv := range d.Services {
		one := scriptedService{Port: sv.Port, Transport: sv.Transport, Protocol: sv.Protocol, Source: sv.Source, IP: sv.IP, Product: sv.Product, Version: sv.Version,
			Banner: sv.Data, PassedOn: sv.PassedOn, FirstSeen: sv.FirstSeen.UTC(), LastSeen: sv.LastSeen.UTC()}
		if sv.SpaceID != "" {
			one.Space = &scriptedRef{sv.SpaceID, spaces[sv.SpaceID]}
		}
		if h := sv.HTTP; h != nil {
			one.HTTPStatus, one.HTTPTitle = h.Status, h.Title
		}
		if sv.SSL != nil && sv.SSL.Cert != nil {
			one.TLSNames = sv.SSL.Cert.Subject.Names
			if at := sv.SSL.Cert.Expires.UTC(); !at.IsZero() {
				one.TLSExpires = &at
			}
		}
		if k.vulns {
			list := []scriptedVulnerability{}
			for _, v := range sv.Vulns {
				if !v.Suppressed {
					list = append(list, scriptedVulnerability{v.ID, v.Severity, v.Confidence, v.KEV})
				}
			}
			checked := sv.Unchecked != nil && !*sv.Unchecked
			one.Vulnerabilities, one.VulnerabilitiesChecked = &list, &checked
		}
		out.Services = append(out.Services, one)
	}
	if k.vulns {
		list := []scriptedVulnerability{}
		for _, v := range d.Vulns {
			if !v.Suppressed {
				list = append(list, scriptedVulnerability{v.ID, v.Severity, v.Confidence, v.KEV})
			}
		}
		out.Vulnerabilities = &list
	}
	if k.notes {
		out.Notes = &d.Note
	}
	return out
}
