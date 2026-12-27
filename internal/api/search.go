package api

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
)

const (
	defaultPageSize = 20
	maxPageSize     = 100
	// maxWindow is how far into its results OpenSearch goes. It's the index's default.
	maxWindow = 10000

	// How much of a device a search result shows.
	hitAddresses = 10
	hitServices  = 4
	hitLocations = 4
	hitPorts     = 64

	// searching is how many searches can run at the same time. The others wait.
	searching = 16
	// searchTime is how long OpenSearch may work on one. It's less than a call may take.
	searchTime = "20s"
)

type searchService struct{ *Server }

// parse reads a query the way every call here does.
func (s *Server) parse(text string) *query.Query {
	return query.Parse(text, query.Options{Phase: indexer.Phase, WindowDays: s.cfg.WindowDays})
}

// parseFor is parse for whoever makes a call. What only administrators get to see is no filter for others.
func (s *Server) parseFor(ctx context.Context, text string) *query.Query {
	reg := query.ForUser(caller(ctx).may(admins))
	q := query.Parse(text, query.Options{Registry: reg, Phase: indexer.Phase, WindowDays: s.cfg.WindowDays, Sites: true})
	for i, e := range q.Errors {
		if e.Code != query.CodeUnknownFilter {
			continue
		}
		if name := text[e.Span.Start:e.Span.End]; query.Default().Lookup(name) != nil {
			q.Errors[i].Message, q.Errors[i].Hint = "Only administrators can search for "+strings.ToLower(name)+":", ""
		}
	}
	return q
}

// forEverybody refuses a search that looks at what only administrators get to see, for something that others see the results of.
func forEverybody(q *query.Query, why string) error {
	if f := q.ForAdmins(); f != nil {
		return refuse(connect.CodeInvalidArgument, "%s, and only administrators may know what %s: finds", why, f.Name)
	}
	return nil
}

// besides adds what the caller doesn't get to see to the parts of documents that the index needn't send.
func besides(ctx context.Context, parts []string) []string {
	if caller(ctx).may(admins) {
		return parts
	}
	return slices.Concat(parts, indexer.People)
}

// ListFilters implements the service.
func (s searchService) ListFilters(ctx context.Context, _ *connect.Request[apiv1.ListFiltersRequest]) (*connect.Response[apiv1.ListFiltersResponse], error) {
	resp := &apiv1.ListFiltersResponse{}
	var readings bool
	if s.Server != nil && s.pool != nil {
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM single_values v JOIN single_approvals a USING(org_id,device_id)
 CROSS JOIN LATERAL jsonb_each(a.stamps) st WHERE a.org_id=$1 AND NOT (st.value->>'Failed')::boolean AND (st.value->>'At')::timestamptz>$2)`, caller(ctx).orgID, s.now().Add(-30*24*time.Hour)).Scan(&readings); err != nil {
			return nil, err
		}
	}
	for _, f := range query.ForUser(caller(ctx).may(admins)).Fields(indexer.Phase) {
		if f.Reading() && !readings {
			continue
		}
		resp.Filters = append(resp.Filters, &apiv1.Filter{
			Name: f.Name, Aliases: f.Aliases, Subject: subject(f.Group), Type: f.Type.String(), Doc: f.Doc, Example: f.Example,
			Values: f.Values, Comparable: f.Type.Comparable(), Facet: f.CanFacet(),
		})
	}
	return connect.NewResponse(resp), nil
}

func subject(g *query.Group) apiv1.Subject {
	switch g {
	case nil:
		return apiv1.Subject_SUBJECT_DEVICE
	case query.Binding:
		return apiv1.Subject_SUBJECT_BINDING
	case query.Service:
		return apiv1.Subject_SUBJECT_SERVICE
	case query.Location:
		return apiv1.Subject_SUBJECT_LOCATION
	case query.Vulnerability:
		return apiv1.Subject_SUBJECT_VULNERABILITY
	}
	return apiv1.Subject_SUBJECT_UNSPECIFIED
}

// Parse implements the service.
func (s searchService) Parse(ctx context.Context, req *connect.Request[apiv1.ParseRequest]) (*connect.Response[apiv1.ParseResponse], error) {
	return connect.NewResponse(&apiv1.ParseResponse{Query: parsed(s.parseFor(ctx, req.Msg.GetQuery()))}), nil
}

func parsed(q *query.Query) *apiv1.ParsedQuery {
	p := &apiv1.ParsedQuery{Normalized: q.Normalized, Errors: issues(q.Text, q.Errors), Warnings: issues(q.Text, q.Warnings)}
	if q.Err() == nil {
		p.ToNarrow = q.ToNarrow()
	}
	for _, a := range q.Alternatives {
		p.Alternatives = append(p.Alternatives, &apiv1.Alternative{
			Device: terms(q, a.Device), Present: objects(q, a.Present), Absent: objects(q, a.Absent),
		})
	}
	return p
}

func issues(text string, list []query.Issue) []*apiv1.Issue {
	var out []*apiv1.Issue
	for _, i := range list {
		span := i.Span.UTF16(text)
		out = append(out, &apiv1.Issue{
			Code: string(i.Code), Message: i.Message, Hint: i.Hint,
			Range: textRange(span.Start, span.End),
		})
	}
	return out
}

func textRange(start, end int) *apiv1.TextRange {
	return &apiv1.TextRange{Start: uint32(start), End: uint32(end)} //nolint:gosec // positions in text that fits in memory
}

func terms(q *query.Query, list []query.Term) []*apiv1.Term {
	var out []*apiv1.Term
	for _, t := range list {
		out = append(out, &apiv1.Term{Text: t.String(), Filter: t.Field.Name, Implied: t.Default, Called: q.Registry.IsCalled(t.Field)})
	}
	return out
}

func objects(q *query.Query, list []*query.Object) []*apiv1.QueryObject {
	var out []*apiv1.QueryObject
	for _, o := range list {
		out = append(out, &apiv1.QueryObject{Subject: subject(o.Group), Terms: terms(q, o.Terms), Present: objects(q, o.Present), Absent: objects(q, o.Absent)})
	}
	return out
}

// Count implements the service.
func (s searchService) Count(ctx context.Context, req *connect.Request[apiv1.CountRequest]) (*connect.Response[apiv1.CountResponse], error) {
	r, err := s.run(ctx, search{text: req.Msg.GetQuery(), facets: req.Msg.GetFacets()})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CountResponse{Query: parsed(r.query), Devices: r.devices, Facets: r.facets}), nil
}

// Search implements the service.
func (s searchService) Search(ctx context.Context, req *connect.Request[apiv1.SearchRequest]) (*connect.Response[apiv1.SearchResponse], error) {
	size, page := int(req.Msg.GetPageSize()), int(req.Msg.GetPage())
	if size == 0 {
		size = defaultPageSize
	}
	if size > maxPageSize {
		return nil, refuse(connect.CodeInvalidArgument, "a page has at most %d devices", maxPageSize)
	}
	page = max(page, 1)
	r, err := s.run(ctx, search{text: req.Msg.GetQuery(), facets: req.Msg.GetFacets(), size: size, from: (page - 1) * size})
	if err != nil {
		return nil, err
	}
	if err := s.placeHits(ctx, caller(ctx).orgID, r.hits); err != nil {
		return nil, err
	}
	if err := s.unwatchedHits(ctx, caller(ctx).orgID, r.hits); err != nil {
		return nil, err
	}
	if err := s.rememberedHits(ctx, caller(ctx).orgID, r.hits); err != nil {
		return nil, err
	}
	if err := s.askedHits(ctx, caller(ctx).orgID, r.query, r.hits); err != nil {
		return nil, err
	}
	resp := &apiv1.SearchResponse{
		Query: parsed(r.query), Devices: r.devices, Facets: r.facets, Hits: r.hits,
		LastPage: lastPage(r.devices, size), ExportLimit: uint32(s.cfg.ExportLimit), NamesFirst: r.namesFirst, //nolint:gosec // New has checked it
	}
	if r.query.Address.IsValid() && page == 1 {
		var now bool
		if resp.OnlyHolderDeviceId, now, err = s.onlyHolder(ctx, r.query.Address); err != nil {
			return nil, err
		}
		if !now {
			if resp.NamedByDeviceId, err = s.namedBy(ctx, r.query.Address); err != nil {
				return nil, err
			}
		}
	}
	return connect.NewResponse(resp), nil
}

func lastPage(devices uint64, size int) uint32 {
	reachable := min(devices, maxWindow/uint64(size)*uint64(size)) //nolint:gosec // size is positive
	return uint32(max(1, (reachable+uint64(size)-1)/uint64(size))) //nolint:gosec // at most maxWindow
}

// search is what to look for.
type search struct {
	text       string
	facets     []*apiv1.FacetRequest
	from, size int
}

// results is what was found.
type results struct {
	query   *query.Query
	devices uint64
	facets  []*apiv1.Facet
	hits    []*apiv1.Hit
	// namesFirst is whether whatever is called what somebody typed comes first.
	namesFirst bool
}

// minute is where ages such as "<7d" count back from, and what says whether a device is new. Everyone
// who looks at the next page, or at another part of the same page, within a minute has the same start.
func (s *Server) minute() time.Time { return s.now().UTC().Truncate(time.Minute) }

// run runs a search for the caller. If the query has mistakes, there's nothing but that in
// the results.
func (s *Server) run(ctx context.Context, what search) (results, error) {
	q := s.parseFor(ctx, what.text)
	r := results{query: q}
	facets, err := s.facets(ctx, what.facets)
	if err != nil || q.Err() != nil {
		return r, err
	}
	now := s.minute()
	// What matched is marked in text that anyone on the network could have written, so nobody
	// may know what the marks look like.
	marks := &hostindex.Highlight{Before: rand.Text(), After: rand.Text()}
	compiled, err := hostindex.Compile(q, hostindex.Options{Now: now, Highlight: marks, Places: what.size > 0})
	if err != nil {
		return r, fmt.Errorf("compiling a query: %w", err)
	}
	body := hostindex.Object{
		"query": mine(ctx, compiled.Query), "size": what.size, "from": min(what.from, maxWindow-what.size),
		"track_total_hits": true, "timeout": searchTime, "_source": hostindex.Object{"excludes": besides(ctx, notInHits)},
		// The ID settles the order of devices that were last seen at the same moment.
		"sort": []hostindex.Object{{"last_seen": hostindex.Object{"order": "desc"}}, {"_id": hostindex.Object{"order": "asc"}}},
	}
	if what.size > 0 {
		// The vulnerabilities themselves aren't in the answer: there can be thousands.
		found := mine(ctx, compiled.Query)
		rank := hostindex.Rank(q)
		found["bool"].(hostindex.Object)["should"] = append(rank, hostindex.Exploited(exploitedServices))
		body["query"] = found
		if r.namesFirst = len(rank) > 0; r.namesFirst {
			body["sort"] = append([]hostindex.Object{{"_score": hostindex.Object{"order": "desc"}}}, body["sort"].([]hostindex.Object)...)
			// A note is only there to say where a word is.
			body["_source"] = hostindex.Object{"excludes": besides(ctx, slices.DeleteFunc(slices.Clone(notInHits), func(s string) bool { return s == "note" }))}
		}
	}
	if len(facets) > 0 {
		if body["aggs"], err = hostindex.Facets(q, facets, hostindex.Options{Now: now}); err != nil {
			return r, fmt.Errorf("compiling facets: %w", err)
		}
	}
	found, err := s.ask(ctx, body)
	if err != nil {
		return r, err
	}
	r.devices = found.Hits.Total.Value
	if f := s.unknown(ctx, q.AllForAdmins()); f != nil {
		q.Warnings = append(q.Warnings, query.Issue{Code: query.CodeNotAvailable, Message: "The search index is being built anew, and until that's done it doesn't know who signs in on which device. So don't go by what " + f.Name + ": finds yet"})
	}
	for _, f := range facets {
		buckets, err := hostindex.Buckets(found.Aggregations[f.Field.Name])
		if err != nil {
			return r, err
		}
		facet := &apiv1.Facet{Filter: f.Field.Name}
		for _, b := range buckets {
			one := &apiv1.Facet_Bucket{Value: b.Value, Devices: uint64(max(b.Devices, 0))} //nolint:gosec // not negative
			if f.Field.Name == "product" || f.Field.Name == "http.component" {
				one.Logo = s.cfg.Logos.named(b.Value)
			}
			facet.Buckets = append(facet.Buckets, one)
		}
		r.facets = append(r.facets, facet)
	}
	if what.from+what.size > maxWindow {
		return r, nil // there's no such page
	}
	docs := make([]indexer.Document, len(found.Hits.Hits))
	for i, h := range found.Hits.Hits {
		docs[i] = h.Source
	}
	names, err := calledAs(ctx, s.pool, caller(ctx).orgID, docs)
	if err != nil {
		return r, err
	}
	for _, h := range found.Hits.Hits {
		words := foundWords(h.Source, compiled.FoundIn(h.Hit))
		matches := compiled.Matches(h.Hit)
		one := hit(h.Source, matches, marks, now)
		one.Name = names[h.Source.DeviceID]
		one.Logo = s.cfg.Logos.of(one.GetMaker(), one.GetModel(), one.GetSystem())
		for _, x := range one.GetServices() {
			for _, f := range x.GetService().GetFields() {
				if f.GetFilter() == "product" {
					x.Service.Logo = s.cfg.Logos.named(f.GetValue())
				}
			}
		}
		one.OpenPorts, one.MoreOpenPorts = hitOpenPorts(h.Source, matches, h.Offsets(exploitedServices), s.now())
		one.FoundWords = words
		r.hits = append(r.hits, one)
	}
	return r, nil
}

// facets checks which facets a request asks for.
func (s *Server) facets(ctx context.Context, list []*apiv1.FacetRequest) ([]query.Facet, error) {
	if len(list) > query.MaxFacets {
		return nil, refuse(connect.CodeInvalidArgument, "%d facets are too many; the most is %d", len(list), query.MaxFacets)
	}
	var out []query.Facet
	for _, r := range list {
		name, size := r.GetFilter(), r.GetSize()
		if size < 1 || size > query.MaxFacetSize {
			return nil, refuse(connect.CodeInvalidArgument, "a facet can list from 1 to %d values", query.MaxFacetSize)
		}
		if strings.ContainsAny(name, ":,") {
			return nil, refuse(connect.CodeInvalidArgument, "%q isn't the name of a filter", name)
		}
		facets, issues := query.ParseFacets(name, int(size), query.Options{Registry: query.ForUser(caller(ctx).may(admins)), Phase: indexer.Phase})
		if len(issues) > 0 {
			return nil, refuse(connect.CodeInvalidArgument, "%s", issues[0].Message)
		}
		if slices.ContainsFunc(out, func(f query.Facet) bool { return f.Field == facets[0].Field }) {
			return nil, refuse(connect.CodeInvalidArgument, "the facet %s is there twice", facets[0].Field.Name)
		}
		out = append(out, facets...)
	}
	return out, nil
}

// mine limits a query to the caller's organization. Every search goes through here.
func mine(ctx context.Context, q hostindex.Object) hostindex.Object {
	return hostindex.Object{"bool": hostindex.Object{"filter": []hostindex.Object{
		{"term": hostindex.Object{"org_id": caller(ctx).orgID}}, q,
	}}}
}

// found is an answer from the index.
type found struct {
	// Late means that the index ran out of time, and has only looked at some of the devices.
	Late bool `json:"timed_out"`
	Hits struct {
		Total struct {
			Value uint64 `json:"value"`
		} `json:"total"`
		Hits []struct {
			Source indexer.Document `json:"_source"`
			hostindex.Hit
		} `json:"hits"`
	} `json:"hits"`
	Aggregations map[string]json.RawMessage `json:"aggregations"`
}

// ask sends a search to the index.
func (s *Server) ask(ctx context.Context, body hostindex.Object) (*found, error) {
	var f found
	// Half an answer would look like a whole one.
	if err := s.askIndex(ctx, "/"+s.cfg.Index+"/_search?allow_partial_search_results=false", body, &f); err != nil {
		return nil, err
	}
	if f.Late {
		return nil, errLate
	}
	return &f, nil
}

// unknown returns the first of these fields that the index doesn't have, or nil. They're those that only administrators may use, such as whose the
// devices are. After an upgrade, the index from before answers until the new one is complete, and can know some of them and others not. If there's no
// telling, it knows them all.
func (s *Server) unknown(ctx context.Context, fields []*query.Field) *query.Field {
	if len(fields) == 0 {
		return nil
	}
	var paths []string
	for _, f := range fields {
		paths = append(paths, f.IndexPath())
	}
	var has struct {
		Fields map[string]json.RawMessage `json:"fields"`
	}
	if err := s.askIndex(ctx, "/"+s.cfg.Index+"/_field_caps?fields="+strings.Join(paths, ","), nil, &has); err != nil {
		s.log.WarnContext(ctx, "can't ask the search index whether it knows who signs in on the devices", "error", err)
		return nil
	}
	for _, f := range fields {
		if has.Fields[f.IndexPath()] == nil {
			return f
		}
	}
	return nil
}

// untilItKnows refuses what depends on who signs in on the devices as long as the index doesn't know that. It's for answers that can't have a
// warning with them: a search for what isn't the company's finds every device until then.
func (s *Server) untilItKnows(ctx context.Context, q *query.Query, facets ...query.Facet) error {
	fields := q.AllForAdmins()
	for _, f := range facets {
		if f.Field.Admins {
			fields = append(fields, f.Field)
		}
	}
	f := s.unknown(ctx, fields)
	if f == nil {
		return nil
	}
	return refuse(connect.CodeFailedPrecondition, "the search index is being built anew, and until that's done it doesn't know who signs in on which device. So %s: can't be used for this yet; try again in a few minutes", f.Name)
}

// askIndex sends a request to the index, once it's this one's turn.
func (s *Server) askIndex(ctx context.Context, path string, body, out any) error {
	if s.cfg.Search == nil {
		return errNoSearch
	}
	select {
	case s.searches <- struct{}{}:
		defer func() { <-s.searches }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := s.cfg.Search.Do(ctx, http.MethodPost, path, body, out); err != nil {
		return s.indexProblem(ctx, err)
	}
	return nil
}

var errNoSearch = connect.NewError(connect.CodeUnavailable, errors.New("this installation has no search index"))

// errLate is for an answer that's about a part of the devices only, though it looks like a whole one.
var errLate = refuse(connect.CodeUnavailable, "the search index took too long; try again, or ask for less")

// indexProblem says what's wrong when the index doesn't answer.
func (s *Server) indexProblem(ctx context.Context, err error) error {
	var answer *opensearch.Error
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case opensearch.NotFound(err):
		return refuse(connect.CodeUnavailable, "the search index is still being built")
	case errors.As(err, &answer) && answer.Status < 500 && answer.Status != http.StatusTooManyRequests:
		return err // it's our own mistake
	}
	s.log.WarnContext(ctx, "the search index doesn't answer", "error", err)
	return refuse(connect.CodeUnavailable, "the search index isn't available right now")
}

// onlyHolder returns the one device that has an address, or if nobody has it, the one that
// last did. It returns "" if there are several, or none. now says that somebody has it.
func (s *Server) onlyHolder(ctx context.Context, addr netip.Addr) (id string, now bool, err error) {
	for _, state := range []string{hostindex.StateOpen, hostindex.StateLastKnown} {
		f, err := s.ask(ctx, hostindex.Object{
			"query": mine(ctx, hostindex.Holders(addr, state)), "size": 2, "_source": []string{"device_id"},
		})
		if err != nil {
			return "", false, err
		}
		now := state == hostindex.StateOpen
		switch len(f.Hits.Hits) {
		case 0:
		case 1:
			return f.Hits.Hits[0].Source.DeviceID, now, nil
		default:
			return "", now, nil
		}
	}
	return "", false, nil
}

// namedBy returns the one switch that has an address in the name of an interface (see infrastructure_named_addresses), or "" if
// none has, or several do.
func (s *Server) namedBy(ctx context.Context, addr netip.Addr) (string, error) {
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT d.device_id FROM infrastructure_named_addresses n JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE n.org_id = $1 AND n.ip = $2 AND d.device_id IS NOT NULL AND `+inventory.InService("d")+` LIMIT 2`, caller(ctx).orgID, addr.Unmap())
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return "", fmt.Errorf("looking for the switch that names an address: %w", err)
	}
	if len(ids) != 1 {
		return "", nil
	}
	return ids[0], nil
}

var statuses = map[string]apiv1.Status{
	"active": apiv1.Status_STATUS_ACTIVE, "stale": apiv1.Status_STATUS_STALE,
	"provisional": apiv1.Status_STATUS_PROVISIONAL, "retired": apiv1.Status_STATUS_RETIRED,
}

// hit describes a device that a query found, with what matched first. Its name comes from calledAs.
func hit(d indexer.Document, matches []hostindex.Match, marks *hostindex.Highlight, now time.Time) *apiv1.Hit {
	h := &apiv1.Hit{
		DeviceId: d.DeviceID, Status: statuses[d.Status], Site: named(d.Site), Vendors: d.Vendors, ProbableVendors: d.ProbableVendors,
		Randomized: d.Randomized, HasVuln: d.HasVuln, Macs: d.MACs, Tags: d.Tags, RuleTags: d.RuleTags, IsNew: d.IsNew(now), Person: d.Person, PersonFullName: d.PersonName, Ownership: d.Ownership, Use: d.Use,
		FirstSeenAt: timestamp(&d.FirstSeen), LastSeenAt: timestamp(&d.LastSeen),
		AddressCount: count(d.Bindings), ServiceCount: count(d.Services), LocationCount: count(d.Locations),
	}
	if r := d.Reading; r != nil {
		if r.Power == "battery" {
			h.ReadingSummary = append(h.ReadingSummary, "On battery")
		}
		if len(r.Runtime) > 0 {
			h.ReadingSummary = append(h.ReadingSummary, fmt.Sprintf("About %.0f min left", r.Runtime[0]))
		}
		if len(r.Toner) > 0 {
			h.ReadingSummary = append(h.ReadingSummary, fmt.Sprintf("Toner %d%% left", int(slices.Min(r.Toner))))
		}
		if len(r.Ink) > 0 {
			h.ReadingSummary = append(h.ReadingSummary, fmt.Sprintf("Ink %d%% left", int(slices.Min(r.Ink))))
		}
		if len(r.Volume) > 0 {
			h.ReadingSummary = append(h.ReadingSummary, fmt.Sprintf("Disk %d%% full", int(slices.Max(r.Volume))))
		}
		if r.Stale == "stale" {
			h.ReadingSummary = append(h.ReadingSummary, "Readings overdue")
		}
	}
	if d.Kind != nil {
		h.Type = d.Kind.Type
	}
	hitFacts(h, d.Facts)
	if w := d.WorstVuln; w != nil {
		h.WorstVulnerability = &apiv1.WorstVulnerability{CveId: w.ID, Exploited: w.KEV, Severity: w.Severity}
	}
	matched := map[*query.Group]map[int]hostindex.Match{query.Binding: {}, query.Service: {}, query.Location: {}}
	for _, m := range matches {
		if in := matched[m.Group]; in != nil {
			in[m.Offset] = m
		}
	}
	for _, i := range matchedFirst(len(d.Bindings), matched[query.Binding], hitAddresses) {
		b := d.Bindings[i]
		_, ok := matched[query.Binding][i]
		h.Addresses = append(h.Addresses, &apiv1.HitAddress{
			Ip: b.IP, AddressSpace: named(&b.Space), LastKnown: b.State == hostindex.StateLastKnown, Contested: b.Contested, Matched: ok,
		})
	}
	for _, i := range differentFirst(d.Services, matchedFirst(len(d.Services), matched[query.Service], len(d.Services)), hitServices) {
		m, ok := matched[query.Service][i]
		h.Services = append(h.Services, &apiv1.HitService{
			Service: service(d.Services[i]), Matched: ok,
			Marks: findMarks(d.Services[i].Data, m.Highlight["services.data"], marks),
		})
	}
	for _, i := range matchedFirst(len(d.Locations), matched[query.Location], hitLocations) {
		l := d.Locations[i]
		_, ok := matched[query.Location][i]
		x := &apiv1.HitLocation{Switch: &apiv1.Named{Id: l.Switch.ID, Name: l.Switch.Name}, Port: l.Switch.Port, Matched: ok}
		if l.VLAN != nil {
			x.Vlan = proto.Uint32(uint32(*l.VLAN)) //nolint:gosec // at most 4094
		}
		h.Locations = append(h.Locations, x)
	}
	return h
}

// aroundWord is how much of a note there is on each side of a word that was found in it, in characters.
const aroundWord = 40

// foundWords says where a device has what somebody typed, as far as a hit doesn't show it anyway. Tags are all there.
func foundWords(d indexer.Document, places []hostindex.Place) []*apiv1.FoundWord {
	var out []*apiv1.FoundWord
	add := func(place apiv1.FoundWord_Place, text string, word string) {
		w := &apiv1.FoundWord{Place: place, Text: text}
		if start, end, ok := foldedIn(text, word); ok {
			span := query.Span{Start: start, End: end}.UTF16(text)
			w.Mark = textRange(span.Start, span.End)
		}
		if !slices.ContainsFunc(out, func(o *apiv1.FoundWord) bool { return o.GetPlace() == place && o.GetText() == text }) {
			out = append(out, w)
		}
	}
	for _, p := range places {
		words := p.Word.Words()
		if len(words) == 0 {
			continue
		}
		last := words[len(words)-1]
		switch p.Field.Type {
		case query.MAC:
			part, _, _ := p.Word.MACPart()
			for _, mac := range d.MACs {
				if strings.Contains(mac, part) {
					add(apiv1.FoundWord_PLACE_MAC, mac, part)
					break
				}
			}
		case query.Words:
			place, values := apiv1.FoundWord_PLACE_MAKER, d.Maker
			if p.Field.IndexPath() == "model" {
				place, values = apiv1.FoundWord_PLACE_MODEL, d.Model
			}
			if i := slices.IndexFunc(values, func(v string) bool { _, _, ok := foldedIn(v, last); return ok }); i >= 0 {
				add(place, values[i], last)
			}
		case query.Part:
			if p.Field.Group == query.Location {
				for _, l := range d.Locations {
					if l.Port == nil {
						continue
					}
					if _, _, ok := foldedIn(l.Port.Description, last); ok {
						add(apiv1.FoundWord_PLACE_PORT, l.Port.Description, last)
						break
					}
				}
				continue
			}
			if p.Field.IndexPath() == "note" {
				add(apiv1.FoundWord_PLACE_NOTE, around(d.Note, last, aroundWord), last)
				continue
			}
			i := slices.IndexFunc(d.Hostnames, func(n string) bool { _, _, ok := foldedIn(n, last); return ok })
			if i > 0 { // the first one is the name that's shown
				add(apiv1.FoundWord_PLACE_NAME, d.Hostnames[i], last)
			}
		}
	}
	return out
}

// foldedIn finds a word in a text, whatever the case.
func foldedIn(text, word string) (start, end int, ok bool) {
	n := utf8.RuneCountInString(word)
	for i := range text {
		end := i
		for range n {
			if end == len(text) {
				return 0, 0, false
			}
			_, size := utf8.DecodeRuneInString(text[end:])
			end += size
		}
		if strings.EqualFold(text[i:end], word) {
			return i, end, true
		}
	}
	return 0, 0, false
}

// around cuts a line out of a text, with a word in it and some characters on each side.
func around(text, word string, some int) string {
	text = strings.Join(strings.Fields(text), " ")
	start, end, _ := foldedIn(text, word)
	before, after := []rune(text[:start]), []rune(text[end:])
	left, right := "", ""
	if len(before) > some {
		before, left = before[len(before)-some:], "…"
	}
	if len(after) > some {
		after, right = after[:some], "…"
	}
	return left + string(before) + text[start:end] + string(after) + right
}

// exploitedServices is the name of the inner hits that say which services have a vulnerability that's
// known to be exploited. The names of a query's own parts start with a number.
const exploitedServices = "exploited"

// ears are the ports that Panoptes hears announcements on. That a device sends some doesn't make its
// port one to show.
var ears = []int{137, 1900, 5353}

// hitOpenPorts sums up the services of a device by port.
func hitOpenPorts(d indexer.Document, matches []hostindex.Match, exploited map[int]bool, now time.Time) (list []*apiv1.OpenPort, more uint32) {
	matched := map[int]bool{}
	for _, m := range matches {
		if m.Group == query.Service {
			matched[m.Offset] = true
		}
	}
	type key struct {
		port      int
		transport string
	}
	ports := map[key]*apiv1.OpenPort{}
	for i, s := range d.Services {
		heard := s.Source != "active"
		if s.Port <= 0 || heard && !matched[i] && s.Transport == "udp" && slices.Contains(ears, s.Port) {
			continue
		}
		k := key{s.Port, s.Transport}
		p := ports[k]
		if p == nil {
			p = &apiv1.OpenPort{Port: uint32(s.Port), Transport: s.Transport, Heard: true} //nolint:gosec // up to 65535
			ports[k] = p
			list = append(list, p)
		}
		p.Heard = p.GetHeard() && heard
		p.Matched = p.GetMatched() || matched[i]
		p.Exploited = p.GetExploited() || exploited[i]
		p.NoLogin = p.GetNoLogin() || s.Access == "open"
		p.CertificateExpired = p.GetCertificateExpired() || s.SSL != nil && s.SSL.Cert != nil && !s.SSL.Cert.Expires.IsZero() && s.SSL.Cert.Expires.Before(now)
	}
	byNumber := func(a, b *apiv1.OpenPort) int {
		return cmp.Or(cmp.Compare(a.GetPort(), b.GetPort()), strings.Compare(a.GetTransport(), b.GetTransport()))
	}
	if len(list) > hitPorts {
		rank := func(p *apiv1.OpenPort) int {
			switch {
			case p.GetMatched():
				return 0
			case p.GetExploited() || p.GetNoLogin() || p.GetCertificateExpired():
				return 1
			case !p.GetHeard():
				return 2
			}
			return 3
		}
		slices.SortFunc(list, func(a, b *apiv1.OpenPort) int { return cmp.Or(cmp.Compare(rank(a), rank(b)), byNumber(a, b)) })
		for _, p := range list[hitPorts:] {
			if !p.GetHeard() {
				more++
			}
		}
		list = list[:hitPorts]
	}
	slices.SortFunc(list, byNumber)
	return list, more
}

func count[T any](list []T) uint32 { return uint32(len(list)) } //nolint:gosec // documents have thousands at most

func named(r *indexer.Ref) *apiv1.Named {
	if r == nil {
		return nil
	}
	return &apiv1.Named{Id: r.ID, Name: r.Name}
}

// matchedFirst returns the positions of the first few of n things: those that matched, and
// then the others.
func matchedFirst(n int, matched map[int]hostindex.Match, most int) []int {
	var first, rest []int
	for i := range n {
		if _, ok := matched[i]; ok {
			first = append(first, i)
		} else if len(rest) < most {
			rest = append(rest, i)
		}
	}
	all := append(first, rest...)
	return all[:min(len(all), most)]
}

// differentFirst returns the first few of some services by their positions, with those last that only say again what one before them
// says, at another address. A router has the same page at each of its own.
func differentFirst(services []indexer.Service, positions []int, most int) []int {
	type what struct {
		port                                        int
		transport, protocol, product, version, page string
	}
	seen := map[what]bool{}
	var first, again []int
	for _, i := range positions {
		s := services[i]
		w := what{port: s.Port, transport: s.Transport, protocol: s.Protocol, product: s.Product, version: s.Version}
		if s.HTTP != nil {
			w.page = s.HTTP.Title
		}
		// What was only announced has no address.
		if s.IP != "" && seen[w] {
			again = append(again, i)
			continue
		}
		seen[w] = true
		first = append(first, i)
	}
	all := append(first, again...)
	return all[:min(len(all), most)]
}

// findMarks turns copies of a text with marks around some words into the words' positions.
func findMarks(text string, copies []string, marks *hostindex.Highlight) []*apiv1.TextRange {
	var all []*apiv1.TextRange
	for _, marked := range copies {
		var plain strings.Builder
		var found []*apiv1.TextRange
		at := 0 // in UTF-16 units
		add := func(s string) {
			plain.WriteString(s)
			for _, r := range s {
				at += utf16.RuneLen(r)
			}
		}
		for {
			before, rest, ok := strings.Cut(marked, marks.Before)
			add(before)
			if !ok {
				break
			}
			word, after, ok := strings.Cut(rest, marks.After)
			if !ok {
				break
			}
			start := at
			add(word)
			found = append(found, textRange(start, at))
			marked = after
		}
		if plain.String() == text { // or else the positions mean nothing
			all = append(all, found...)
		}
	}
	slices.SortFunc(all, func(a, b *apiv1.TextRange) int {
		return cmp.Or(cmp.Compare(a.GetStart(), b.GetStart()), cmp.Compare(a.GetEnd(), b.GetEnd()))
	})
	// Different parts of a query can find the same words, or ones that overlap.
	var out []*apiv1.TextRange
	for _, r := range all {
		if last := len(out) - 1; last >= 0 && r.GetStart() <= out[last].GetEnd() {
			out[last].End = max(out[last].GetEnd(), r.GetEnd())
			continue
		}
		out = append(out, r)
	}
	return out
}

var readingKinds = map[string]apiv1.Reading_Kind{
	indexer.SupplyLeft: apiv1.Reading_KIND_SUPPLY_LEFT, indexer.WasteFull: apiv1.Reading_KIND_WASTE_FULL, indexer.PagesPrinted: apiv1.Reading_KIND_PAGES_PRINTED,
}

// service describes a service, as the index or the database has it.
func service(s indexer.Service) *apiv1.Service {
	out := &apiv1.Service{
		Key: serviceKey(s), Port: uint32(s.Port), Transport: s.Transport, Protocol: s.Protocol, Source: s.Source, Data: s.Data, //nolint:gosec // up to 65535
		Fields:      fieldValues(s, query.Service, "port", "transport", "protocol", "source", "data", "http.html", "ssl", "service.first_seen", "has_screenshot", "screenshot.ocr_text", "vuln.unchecked"),
		FirstSeenAt: timestamp(&s.FirstSeen), LastSeenAt: timestamp(&s.LastSeen), Ip: s.IP, Access: s.Access, PassedOn: s.PassedOn, AskedAs: s.AskedAs, OtherSites: uint32(s.OtherSites), //nolint:gosec // a job has 32 at most

	}
	if s.Unchecked != nil && *s.Unchecked {
		out.Unchecked = apiv1.UncheckedReason_UNCHECKED_REASON_NO_VERSION
	}
	if s.HTTP != nil {
		out.HttpServer, out.HttpLocation = s.HTTP.Server, s.HTTP.Location
	}
	if p := s.Screenshot; p != nil {
		out.Screenshot = &apiv1.Screenshot{Id: p.ID, TakenAt: timestamp(&p.TakenAt), OcrText: p.Text}
	}
	if s.Self != nil {
		for _, r := range s.Self.Readings {
			out.Readings = append(out.Readings, &apiv1.Reading{Kind: readingKinds[r.Kind], Name: r.Name, Value: r.Value, SomeLeft: r.Some})
		}
		out.ReadingsAt = timestamp(s.Self.ReadAt)
	}
	if s.SSH != nil {
		out.SshKeyOthers = uint32(s.SSH.Others) //nolint:gosec // it's a count of devices
	}
	out.OtherTlsVersionsUntried = s.SSL != nil && s.SSL.OnlyAgreed
	if s.SSL != nil && s.SSL.Cert != nil {
		c := s.SSL.Cert
		out.Certificate = &apiv1.Certificate{
			IssuedAt: timestamp(&c.Issued), ExpiresAt: timestamp(&c.Expires), SelfSigned: c.SelfSigned, Subject: c.Subject.DN, Issuer: c.Issuer.DN,
		}
	}
	return out
}

// serviceKey tells apart the services of one device. It's a hash, because what tells them
// apart can be long.
func serviceKey(s indexer.Service) string {
	var instance string // what tells several on one port apart
	switch {
	case s.Source == "active":
		instance = s.IP
	case s.MDNS != nil:
		instance = s.MDNS.Service + "\x00" + s.MDNS.Name
	case s.UPnP != nil:
		instance = s.UPnP.USN
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%d %s %s %s %q", s.Port, s.Transport, s.Protocol, s.Source, instance))
	return hex.EncodeToString(sum[:8])
}

// fieldValues lists the values that part of a document has for the filters on a group, in
// the order of the filters. The part is encoded first, because that's how the filters know
// their way around it. What only administrators get to see isn't there, whoever asks.
func fieldValues(part any, group *query.Group, but ...string) []*apiv1.FilterValue {
	raw, err := json.Marshal(part)
	if err != nil {
		return nil // a time that can't be encoded, which no filter value is
	}
	var fields map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber() // a hash has to look the way that the filter takes it, and not like 1.2e+09
	if d.Decode(&fields) != nil {
		return nil
	}
	var out []*apiv1.FilterValue
	for _, f := range query.Default().Fields(indexer.Phase) {
		if f.Reading() || f.Admins || f.Group != group || slices.Contains(but, f.Name) || f.Type == query.Everything {
			continue
		}
		path := f.IndexPath()
		if group != nil {
			path = strings.TrimPrefix(path, group.Path+".")
		}
		for _, v := range valuesAt(fields, path) {
			out = append(out, &apiv1.FilterValue{Filter: f.Name, Value: v})
		}
	}
	return out
}

func valuesAt(v any, path string) []string {
	first, rest, more := strings.Cut(path, ".")
	if path != "" {
		m, ok := v.(map[string]any)
		if !ok || m[first] == nil {
			return nil
		}
		if !more {
			rest = ""
		}
		return valuesAt(m[first], rest)
	}
	switch v := v.(type) {
	case string:
		return []string{v}
	case []any:
		var out []string
		for _, x := range v {
			out = append(out, valuesAt(x, "")...)
		}
		return out
	case nil, map[string]any:
		return nil
	default:
		return []string{fmt.Sprint(v)}
	}
}
