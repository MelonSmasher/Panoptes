package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/trends"
)

const (
	maxPeriod     = 800 // days
	defaultPeriod = 30
	// How many lines a trend has, and how many differences two days.
	defaultLines, maxLines             = 10, 50
	defaultDifferences, maxDifferences = 50, 500
)

type trendService struct{ *Server }

var (
	errNoTrend  = refuse(connect.CodeNotFound, "there's no such trend")
	errNoFilter = refuse(connect.CodeInvalidArgument, "the trend isn't broken down by that filter")
)

// valueNames are what to call the values that a series always has.
var valueNames = map[string]map[string]string{
	"status":        {"active": "Seen that day", "provisional": "Seen that day, known only by address", "stale": "Not seen that day"},
	"changes":       {"new": "New", "randomized": "New, with a random MAC address", "baseline": "Found at the first look", "gone": "Gone"},
	"visitors":      {"seen": "Seen that day"},
	"site":          {"": "No site"},
	"type":          {"": "Unknown type"},
	"vendor":        {"": "Unknown vendor"},
	"certificate":   {"expired": "Expired", "30d": "Expires within 30 days", "later": "Expires later"},
	"vulnerability": {"kev": "Known to be exploited", "critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "unknown": "Not rated"},
}

// line is one kind of number that goes through time: a built-in series, or a tracked search, by one
// of its filters or as a whole.
type line struct {
	trendID, filter string
	series          *trends.Series
	// search is the search as it is now, for a tracked one, and field its filter's.
	search *query.Query
	field  *query.Field
}

func (l *line) read(ctx context.Context, q db.Querier, orgID string, from, until trends.Day) ([]trends.Counted, error) {
	if l.series != nil {
		return trends.Read(ctx, q, orgID, l.series.ID, from, until)
	}
	return trends.ReadSearch(ctx, q, orgID, l.trendID, l.filter, from, until)
}

// folds reports whether values that only differ in their case are the same.
func (l *line) folds() bool {
	return l.filter != "" || l.series != nil && (l.series.ID == "vendor" || l.series.ID == "product")
}

func (l *line) few() []string {
	switch {
	case l.series != nil:
		return l.series.Few
	case l.filter == "":
		return []string{trends.Devices}
	}
	return nil
}

func (l *line) find(value string, from, until trends.Day) string {
	switch {
	case l.series != nil:
		return l.series.Find(value, from, until)
	case l.search.Err() != nil:
		return ""
	case l.field == nil:
		return l.search.Text
	}
	q := narrowed(l.search, l.field.With(value))
	if parseSaved(q).Err() != nil {
		return ""
	}
	return q
}

func (l *line) findNew(value string, after, until trends.Day) string {
	if l.series != nil {
		return l.series.FindNew(value, after, until)
	}
	q := l.find(value, until, until)
	if q == "" {
		return ""
	}
	return fmt.Sprintf("%s first_seen:>=%s", q, after+1)
}

// label says what to call a value. sites are their names.
func (l *line) label(value string, sites map[string]string) string {
	if l.series == nil {
		if l.filter == "" {
			return "Devices"
		}
		return value
	}
	if l.series.ID == "site" && sites[value] != "" {
		return sites[value]
	}
	return cmp.Or(valueNames[l.series.ID][value], value)
}

// trackedSearches returns the tracked searches that a user can see, by name: one, or all of them if
// id is empty. None may be about what only administrators get to see. Should one be, or have been, nobody else sees any of its numbers,
// even if it's their own search: they could have been an administrator when they saved it.
func trackedSearches(ctx context.Context, q db.Querier, who user, id string) ([]*apiv1.Trend, map[string]*query.Query, error) {
	rows, _ := q.Query(ctx, `
		SELECT s.search_id, s.name, s.normalized, t.filters, t.problem, ARRAY(SELECT q.normalized FROM trend_search_queries q WHERE (q.org_id, q.search_id) = (t.org_id, t.search_id)) FROM trend_searches t JOIN saved_searches s USING (org_id, search_id)
		WHERE t.org_id = $1 AND (s.shared OR s.owner_id = $2) AND ($3 = '' OR s.search_id = $3) ORDER BY lower(s.name), s.search_id`, who.orgID, who.id, id)
	searches := map[string]*query.Query{}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Trend, error) {
		t := &apiv1.Trend{}
		var normalized string
		var earlier []string
		err := row.Scan(&t.TrendId, &t.Name, &normalized, &t.Filters, &t.Problem, &earlier)
		if !who.may(admins) && slices.ContainsFunc(append(earlier, normalized), func(q string) bool { return parseSaved(q).ForAdmins() != nil }) {
			return nil, err
		}
		t.SavedSearch, searches[t.GetTrendId()] = &apiv1.Named{Id: t.GetTrendId(), Name: t.GetName()}, parseSaved(normalized)
		return t, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("listing tracked searches: %w", err)
	}
	return slices.DeleteFunc(list, func(t *apiv1.Trend) bool { return t == nil }), searches, nil
}

// lines returns everything that a trend counts.
func (s *Server) lines(ctx context.Context, q db.Querier, who user, id string) ([]*line, error) {
	if series := trends.Lookup(id); series != nil {
		return []*line{{trendID: id, series: series}}, nil
	}
	if id == "" {
		return nil, errNoTrend
	}
	list, searches, err := trackedSearches(ctx, q, who, id)
	if err != nil {
		return nil, err
	}
	if len(list) != 1 {
		return nil, errNoTrend
	}
	return linesOf(list[0], searches[id]), nil
}

// linesOf returns everything that's counted of a tracked search.
func linesOf(t *apiv1.Trend, search *query.Query) []*line {
	out := []*line{{trendID: t.GetTrendId(), search: search}}
	for _, f := range t.GetFilters() {
		if field := query.Default().Lookup(f); field != nil {
			out = append(out, &line{trendID: t.GetTrendId(), filter: f, search: search, field: field})
		}
	}
	return out
}

func siteNames(ctx context.Context, q db.Querier, orgID string) (map[string]string, error) {
	return namesOf(ctx, q, `SELECT site_id, name FROM sites WHERE org_id = $1`, orgID)
}

func namesOf(ctx context.Context, q db.Querier, sql, orgID string) (map[string]string, error) {
	rows, _ := q.Query(ctx, sql, orgID)
	out := map[string]string{}
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { out[id] = name; return nil }); err != nil {
		return nil, fmt.Errorf("looking up names: %w", err)
	}
	return out, nil
}

// trendDay describes a day, whatever was counted.
func trendDay(c *trends.Counted, eyes, sites map[string]string) *apiv1.TrendDay {
	d := &apiv1.TrendDay{Day: c.Day.String(), CountedAt: timestamp(&c.At), Complete: c.Complete}
	for _, o := range c.Outages {
		d.Outages = append(d.Outages, &apiv1.TrendDay_Outage{
			Eye: &apiv1.Named{Id: o.EyeID, Name: cmp.Or(eyes[o.EyeID], o.EyeID)}, Site: &apiv1.Named{Id: o.SiteID, Name: cmp.Or(sites[o.SiteID], o.SiteID)}, Minutes: o.Minutes,
		})
	}
	return d
}

func parseDay(s string) (trends.Day, error) {
	d, err := trends.ParseDay(s)
	if err != nil {
		return 0, refuse(connect.CodeInvalidArgument, "%s", err)
	}
	return d, nil
}

func parsePeriod(p *apiv1.Period) (from, until trends.Day, err error) {
	if from, err = parseDay(p.GetFrom()); err != nil {
		return 0, 0, err
	}
	if until, err = parseDay(p.GetUntil()); err != nil {
		return 0, 0, err
	}
	if until < from {
		return 0, 0, refuse(connect.CodeInvalidArgument, "the period ends before it starts")
	}
	if until-from >= maxPeriod {
		return 0, 0, refuse(connect.CodeInvalidArgument, "a period has up to %d days", maxPeriod)
	}
	return from, until, nil
}

// ListTrends implements the service.
func (s trendService) ListTrends(ctx context.Context, _ *connect.Request[apiv1.ListTrendsRequest]) (*connect.Response[apiv1.ListTrendsResponse], error) {
	who := caller(ctx)
	inventory, searches, err := trends.Spans(ctx, s.pool, who.orgID)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListTrendsResponse{KeptDays: uint32(s.cfg.TrendsKeptDays)} //nolint:gosec // New has checked it
	for _, b := range trends.BuiltIn() {
		t := &apiv1.Trend{TrendId: b.ID, Name: b.Name}
		if inventory != nil {
			t.FirstDay, t.LastDay = inventory.First.String(), inventory.Last.String()
		}
		resp.Trends = append(resp.Trends, t)
	}
	tracked, _, err := trackedSearches(ctx, s.pool, who, "")
	if err != nil {
		return nil, err
	}
	for _, t := range tracked {
		addSpan(t, searches)
	}
	resp.Trends = append(resp.Trends, tracked...)
	return connect.NewResponse(resp), nil
}

func addSpan(t *apiv1.Trend, searches map[string]trends.Span) {
	if span, ok := searches[t.GetTrendId()]; ok {
		t.FirstDay, t.LastDay = span.First.String(), span.Last.String()
	}
}

// GetTrend implements the service.
func (s trendService) GetTrend(ctx context.Context, req *connect.Request[apiv1.GetTrendRequest]) (*connect.Response[apiv1.GetTrendResponse], error) {
	r, who := req.Msg, caller(ctx)
	size := int(cmp.Or(r.GetSize(), defaultLines))
	if size > maxLines || len(r.GetValues()) > maxLines {
		return nil, refuse(connect.CodeInvalidArgument, "a trend can have up to %d lines", maxLines)
	}
	until := trends.DayOf(s.now())
	from := until - defaultPeriod + 1
	var err error
	if r.GetPeriod() != nil {
		if from, until, err = parsePeriod(r.GetPeriod()); err != nil {
			return nil, err
		}
	}
	all, err := s.lines(ctx, s.pool, who, r.GetTrendId())
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(all, func(l *line) bool { return l.filter == r.GetFilter() })
	if i < 0 {
		return nil, errNoFilter
	}
	l := all[i]

	days, err := l.read(ctx, s.pool, who.orgID, from, until)
	if err != nil {
		return nil, err
	}
	both := days
	var others []trends.Counted
	var otherFrom, otherUntil trends.Day
	if r.GetCompareWith() != nil {
		if otherFrom, otherUntil, err = parsePeriod(r.GetCompareWith()); err != nil {
			return nil, err
		}
		if others, err = l.read(ctx, s.pool, who.orgID, otherFrom, otherUntil); err != nil {
			return nil, err
		}
		both = slices.Concat(days, others)
	}
	values := slices.Clone(r.GetValues())
	if l.folds() {
		name := trends.Fold(days, others)
		for i := range values {
			values[i] = name(values[i])
		}
	}
	if len(values) == 0 {
		values = trends.Top(l.few(), both, size)
	}
	sites, err := siteNames(ctx, s.pool, who.orgID)
	if err != nil {
		return nil, err
	}
	eyes, err := namesOf(ctx, s.pool, `SELECT eye_id, name FROM eyes WHERE org_id = $1`, who.orgID)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.GetTrendResponse{Period: trendPeriod(l, days, values, eyes, sites)}
	if others != nil {
		resp.Compared = trendPeriod(l, others, values, eyes, sites)
	}
	if l.series != nil {
		return connect.NewResponse(resp), nil
	}
	periods := [][2]trends.Day{{from, until}}
	if others != nil {
		periods = append(periods, [2]trends.Day{otherFrom, otherUntil})
		from, until = min(from, otherFrom), max(until, otherUntil)
	}
	list, err := trends.Changes(ctx, s.pool, who.orgID, l.trendID, from, until)
	if err != nil {
		return nil, err
	}
	for _, c := range changesThatMatter(list, periods) {
		resp.QueryChanges = append(resp.QueryChanges, &apiv1.GetTrendResponse_QueryChange{Day: c.Day.String(), Query: c.Query})
	}
	return connect.NewResponse(resp), nil
}

// changesThatMatter returns the changes of a search that are within one of one or two periods, and the
// last one between the two if it makes a difference. all starts with what it was at first.
func changesThatMatter(all []trends.Change, periods [][2]trends.Day) []trends.Change {
	if len(all) == 0 {
		return nil
	}
	// was returns which change made it what it was on a day.
	was := func(day trends.Day) int {
		n := 0
		for i, c := range all {
			if c.Day <= day {
				n = i
			}
		}
		return n
	}
	between := -1
	if len(periods) == 2 {
		first, second := periods[0], periods[1]
		if second[0] < first[0] {
			first, second = second, first
		}
		if before, after := was(first[1]), was(second[0]); second[0] > first[1] && all[before].Query != all[after].Query {
			between = after
		}
	}
	var out []trends.Change
	for i, c := range all {
		if i == between || i > 0 && slices.ContainsFunc(periods, func(p [2]trends.Day) bool { return c.Day > p[0] && c.Day <= p[1] }) {
			out = append(out, c)
		}
	}
	return out
}

func trendPeriod(l *line, days []trends.Counted, values []string, eyes, sites map[string]string) *apiv1.TrendPeriod {
	p := &apiv1.TrendPeriod{}
	for i := range days {
		p.Days = append(p.Days, trendDay(&days[i], eyes, sites))
	}
	for _, v := range values {
		one := &apiv1.TrendLine{Value: v, Label: l.label(v, sites), Query: l.find(v, days[0].Day, days[len(days)-1].Day)}
		var sum, known float64
		for i := range days {
			n, ok := days[i].Devices(v)
			if !ok {
				one.Devices = append(one.Devices, -1)
				continue
			}
			one.Devices = append(one.Devices, int32(min(n, math.MaxInt32))) //nolint:gosec // just limited
			sum, known = sum+float64(n), known+1
		}
		if known > 0 {
			average := sum / known
			one.Average = &average
		}
		p.Lines = append(p.Lines, one)
	}
	return p
}

// CompareDays implements the service.
func (s trendService) CompareDays(ctx context.Context, req *connect.Request[apiv1.CompareDaysRequest]) (*connect.Response[apiv1.CompareDaysResponse], error) {
	r, who := req.Msg, caller(ctx)
	size := int(cmp.Or(r.GetSize(), defaultDifferences))
	if size > maxDifferences {
		return nil, refuse(connect.CodeInvalidArgument, "at most %d differences can be listed", maxDifferences)
	}
	from, err := parseDay(r.GetFrom())
	if err != nil {
		return nil, err
	}
	until, err := parseDay(r.GetUntil())
	if err != nil {
		return nil, err
	}
	if until <= from {
		return nil, refuse(connect.CodeInvalidArgument, "the second day has to be after the first")
	}
	ids := slices.Clone(r.GetTrendIds())
	if len(ids) == 0 {
		for _, b := range trends.BuiltIn() {
			ids = append(ids, b.ID)
		}
	}
	// Those that came or went on a day aren't a part of those that did on another.
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == "changes" })
	if len(ids) > trends.MaxTracked {
		return nil, refuse(connect.CodeInvalidArgument, "at most %d trends can be compared at once", trends.MaxTracked)
	}
	sites, err := siteNames(ctx, s.pool, who.orgID)
	if err != nil {
		return nil, err
	}
	eyes, err := namesOf(ctx, s.pool, `SELECT eye_id, name FROM eyes WHERE org_id = $1`, who.orgID)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.CompareDaysResponse{NewQuery: trends.NewBetween(from, until), GoneQuery: trends.GoneBetween(from, until)}
	// What the days themselves were like is the same for every series.
	for _, d := range []struct {
		day trends.Day
		to  **apiv1.TrendDay
	}{{from, &resp.From}, {until, &resp.Until}} {
		c, err := trends.Read(ctx, s.pool, who.orgID, "status", d.day, d.day)
		if err != nil {
			return nil, err
		}
		*d.to = trendDay(&c[0], eyes, sites)
	}
	lines, searches, err := s.allLines(ctx, s.pool, who, ids)
	if err != nil {
		return nil, err
	}
	changed, err := trends.Changed(ctx, s.pool, who.orgID, searches, from, until)
	if err != nil {
		return nil, err
	}
	pairs, err := trends.ReadPairs(ctx, s.pool, who.orgID, searches, from, until)
	if err != nil {
		return nil, err
	}
	for _, l := range lines {
		p := pairs[[2]string{l.trendID, l.filter}]
		if p == nil || slices.Contains(changed, l.trendID) { // the two numbers would be about different searches
			continue
		}
		two := []trends.Counted{p.Before, p.After}
		if l.folds() {
			trends.Fold(two)
		}
		resp.Differences = append(resp.Differences, differences(l, &two[0], &two[1], sites)...)
	}
	slices.SortStableFunc(resp.Differences, func(a, b *apiv1.CompareDaysResponse_Difference) int {
		size := func(d *apiv1.CompareDaysResponse_Difference) uint32 {
			return max(d.GetBefore(), d.GetAfter()) - min(d.GetBefore(), d.GetAfter())
		}
		return cmp.Compare(size(b), size(a))
	})
	if resp.More = len(resp.GetDifferences()) > size; resp.GetMore() {
		resp.Differences = resp.GetDifferences()[:size]
	}
	return connect.NewResponse(resp), nil
}

// allLines returns everything that some trends count, and which of them are tracked searches.
func (s *Server) allLines(ctx context.Context, q db.Querier, who user, ids []string) (lines []*line, tracked []string, err error) {
	slices.Sort(ids)
	var list []*apiv1.Trend
	var searches map[string]*query.Query
	for _, id := range slices.Compact(ids) {
		if series := trends.Lookup(id); series != nil {
			lines = append(lines, &line{trendID: id, series: series})
			continue
		}
		if searches == nil {
			if list, searches, err = trackedSearches(ctx, q, who, ""); err != nil {
				return nil, nil, err
			}
		}
		i := slices.IndexFunc(list, func(t *apiv1.Trend) bool { return t.GetTrendId() == id })
		if i < 0 {
			return nil, nil, errNoTrend
		}
		lines, tracked = append(lines, linesOf(list[i], searches[id])...), append(tracked, id)
	}
	return lines, tracked, nil
}

func differences(l *line, before, after *trends.Counted, sites map[string]string) []*apiv1.CompareDaysResponse_Difference {
	values := append(before.Values(), after.Values()...)
	slices.Sort(values)
	var out []*apiv1.CompareDaysResponse_Difference
	for _, v := range slices.Compact(values) {
		was, ok := before.Devices(v)
		is, ok2 := after.Devices(v)
		if !ok || !ok2 || was == is {
			continue
		}
		d := &apiv1.CompareDaysResponse_Difference{
			TrendId: l.trendID, Filter: l.filter, Value: v, Label: l.label(v, sites), Query: l.find(v, after.Day, after.Day),
			Before: uint32(min(was, math.MaxUint32)), After: uint32(min(is, math.MaxUint32)), //nolint:gosec // just limited, and never negative
			BeforeComplete: before.Complete, AfterComplete: after.Complete,
		}
		if is > was {
			d.NewQuery = l.findNew(v, before.Day, after.Day)
		}
		out = append(out, d)
	}
	return out
}

// TrackSearch implements the service.
func (s trendService) TrackSearch(ctx context.Context, req *connect.Request[apiv1.TrackSearchRequest]) (*connect.Response[apiv1.TrackSearchResponse], error) {
	who, id := caller(ctx), req.Msg.GetSavedSearchId()
	facets, err := trends.Filters(req.Msg.GetFilters())
	if err != nil {
		return nil, refuse(connect.CodeInvalidArgument, "%s", err)
	}
	var filters []string
	for _, f := range facets {
		if f.Field.Admins {
			return nil, refuse(connect.CodeInvalidArgument, "%s: can't be tracked, since only administrators may know what it finds", f.Field.Name)
		}
		filters = append(filters, f.Field.Name) // it may have been asked for by another name
	}
	dropped := []string{}
	for _, name := range req.Msg.GetRemoveFilters() {
		if f := query.Default().Lookup(name); f != nil {
			name = f.Name
		}
		if slices.Contains(filters, name) {
			return nil, refuse(connect.CodeInvalidArgument, "the filter %s is to be added and removed", name)
		}
		dropped = append(dropped, name)
	}
	resp := &apiv1.TrackSearchResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		// Before the search itself, as UpdateSavedSearch does. They'd wait for each other otherwise.
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		saved, err := editSaved(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := forEverybody(parseSaved(saved.GetNormalized()), "a tracked search is counted for as long as it's there, whoever becomes its owner"); err != nil {
			return err
		}
		before, _, err := trackedSearches(ctx, tx, who, id)
		if err != nil {
			return err
		}
		if err := trends.Drop(ctx, tx, who.orgID, id, dropped); err != nil {
			return err
		}
		switch err := trends.Track(ctx, tx, who.orgID, id, filters, s.now()); {
		case errors.Is(err, trends.ErrTooMany):
			return refuse(connect.CodeResourceExhausted, "up to %d searches can be tracked; stop tracking another one first", trends.MaxTracked)
		case errors.Is(err, trends.ErrTooManyFilters):
			return refuse(connect.CodeInvalidArgument, "a search can be broken down by up to %d filters; remove another one first", trends.MaxFilters)
		case err != nil:
			return err
		}
		list, _, err := trackedSearches(ctx, tx, who, id)
		if err != nil {
			return err
		}
		if len(list) != 1 {
			return errNoSavedSearch
		}
		_, spans, err := trends.Spans(ctx, tx, who.orgID)
		if err != nil {
			return err
		}
		addSpan(list[0], spans)
		resp.Trend = list[0]
		if !saved.GetSettings().GetShared() {
			leaveOut(ctx) // it's nobody else's business
			return nil
		}
		by, name := facts{"filters": append(listOf{}, list[0].GetFilters()...)}, saved.GetSettings().GetName()
		if len(before) == 0 {
			return s.record(ctx, tx, logged{"search.tracked", id, name, compare(nil, by)})
		}
		return s.recordChange(ctx, tx, "search.tracked", id, name, facts{"filters": append(listOf{}, before[0].GetFilters()...)}, by)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "tracks a saved search", "search", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// UntrackSearch implements the service.
func (s trendService) UntrackSearch(ctx context.Context, req *connect.Request[apiv1.UntrackSearchRequest]) (*connect.Response[apiv1.UntrackSearchResponse], error) {
	who, id := caller(ctx), req.Msg.GetSavedSearchId()
	err := s.write(ctx, func(tx pgx.Tx) error {
		saved, err := editSaved(ctx, tx, id)
		if err != nil {
			return err
		}
		was, err := trends.Untrack(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !was {
			return refuse(connect.CodeNotFound, "this search isn't tracked")
		}
		if !saved.GetSettings().GetShared() {
			leaveOut(ctx) // it's nobody else's business
			return nil
		}
		return s.record(ctx, tx, logged{"search.untracked", id, saved.GetSettings().GetName(), nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "stopped tracking a saved search", "search", id, "by", who.id)
	return connect.NewResponse(&apiv1.UntrackSearchResponse{}), nil
}

// defaultTrendsKept is in days.
const defaultTrendsKept = int(trends.DefaultKept / (24 * time.Hour))
