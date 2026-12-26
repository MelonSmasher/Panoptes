//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/trends"
)

func (b *browser) trends() apiv1connect.TrendServiceClient {
	return apiv1connect.NewTrendServiceClient(b, b.f.web.URL)
}

// counted stores a day of acme, ago days before today.
func (f *fixture) counted(ago int, outages string, series map[string]string) {
	f.t.Helper()
	day := trends.DayOf(noon) - trends.Day(ago) //nolint:gosec // it's small
	f.exec(`INSERT INTO trend_days (org_id, day, counted_at, complete, outages) VALUES ('acme', $1::date, $2, $3, $4)`, day.Start(), noon, ago > 0, outages)
	for id, counts := range series {
		f.exec(`INSERT INTO trend_counts (org_id, series, day, counts, cut) VALUES ('acme', $1, $2::date, $3, $4)`, id, day.Start(), counts, id == "vendor")
	}
}

func TestIntegrationTrends(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.counted(3, `[]`, map[string]string{"status": `{"active": 10}`, "vendor": `{"Acme": 5, "Example Corp": 9}`, "site": `{"hq": 10}`,
		"changes": `{"new": 3}`, "product": `{"nginx": 3}`}) // new ones are others each day, and it's the same product
	f.counted(1, `[{"eye": "east", "site": "hq", "minutes": 90}, {"eye": "gone", "site": "x", "minutes": 1}]`, map[string]string{"status": `{"active": 4, "stale": 6}`})
	f.counted(0, `[]`, map[string]string{"status": `{"active": 12, "stale": 6}`, "vendor": `{"Acme": 7}`, "site": `{"hq": 11, "": 1}`, "changes": `{"new": 9}`, "product": `{"NGINX": 3}`})
	day := func(ago int) string { return (trends.DayOf(noon) - trends.Day(ago)).String() } //nolint:gosec // it's small
	b := f.as("acme-member").trends()

	list := call(t, b.ListTrends, &apiv1.ListTrendsRequest{})
	if got := list.GetTrends(); len(got) != len(trends.BuiltIn()) || got[0].GetTrendId() != "status" || got[0].GetFirstDay() != day(3) || got[0].GetLastDay() != day(0) || list.GetKeptDays() != 732 {
		t.Errorf("the trends are %v", list)
	}
	if got := call(t, f.as("other-member").trends().ListTrends, &apiv1.ListTrendsRequest{}).GetTrends()[0]; got.GetFirstDay() != "" {
		t.Errorf("another organization has numbers: %v", got)
	}

	got := call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "status", Period: &apiv1.Period{From: day(3), Until: day(0)}})
	average := func(v float64) *float64 { return &v }
	want := &apiv1.TrendPeriod{
		Days: []*apiv1.TrendDay{
			{Day: day(3), CountedAt: at(0), Complete: true}, {Day: day(2)},
			{Day: day(1), CountedAt: at(0), Complete: true, Outages: []*apiv1.TrendDay_Outage{
				{Eye: &apiv1.Named{Id: "east", Name: "acme East"}, Site: &apiv1.Named{Id: "hq", Name: "acme HQ"}, Minutes: 90},
				{Eye: &apiv1.Named{Id: "gone", Name: "gone"}, Site: &apiv1.Named{Id: "x", Name: "x"}, Minutes: 1},
			}},
			{Day: day(0), CountedAt: at(0)},
		},
		Lines: []*apiv1.TrendLine{
			{Value: "active", Label: "Seen that day", Query: "-status:provisional last_seen:>=" + day(0), Devices: []int32{10, -1, 4, 12}, Average: average(26.0 / 3)},
			{Value: "provisional", Label: "Seen that day, known only by address", Query: "status:provisional last_seen:>=" + day(0), Devices: []int32{0, -1, 0, 0}, Average: average(0)},
			{Value: "stale", Label: "Not seen that day", Query: "last_seen:<" + day(0), Devices: []int32{0, -1, 6, 6}, Average: average(4)},
		},
	}
	if diff := cmp.Diff(want, got.GetPeriod(), protocmp.Transform()); diff != "" || got.GetCompared() != nil {
		t.Errorf("the status (-want +got):\n%s", diff)
	}

	// The same lines in both periods. What was too rare to be kept isn't 0.
	got = call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "vendor", Period: &apiv1.Period{From: day(0), Until: day(0)}, CompareWith: &apiv1.Period{From: day(3), Until: day(2)}, Size: 2})
	acme := `vendor:"Example Corp" last_seen:>=` + day(0)
	if a, c := got.GetPeriod().GetLines(), got.GetCompared().GetLines(); len(a) != 2 || len(c) != 2 || a[0].GetValue() != "Acme" || c[0].GetValue() != "Acme" ||
		a[1].GetQuery() != acme || a[1].GetDevices()[0] != -1 || a[1].Average != nil || c[1].GetDevices()[0] != 9 || c[1].GetDevices()[1] != -1 {
		t.Errorf("the vendors are %v", got)
	}
	if got := call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "type", Values: []string{"", "printer"}}).GetPeriod().GetLines(); got[0].GetLabel() != "Unknown type" || got[0].GetQuery() != "" ||
		got[1].GetQuery() != "device.type:printer last_seen:>="+day(0) || got[1].Average != nil {
		t.Errorf("by type, there's %v", got)
	}
	if got := call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "status"}).GetPeriod(); len(got.GetDays()) != 30 || got.GetDays()[29].GetDay() != day(0) {
		t.Errorf("without a period, there are the days %v", got.GetDays())
	}
	for what, r := range map[string]*apiv1.GetTrendRequest{
		"backwards":           {TrendId: "status", Period: &apiv1.Period{From: day(0), Until: day(1)}},
		"for ever":            {TrendId: "status", Period: &apiv1.Period{From: "2000-01-01", Until: day(1)}},
		"on no day":           {TrendId: "status", Period: &apiv1.Period{From: "x", Until: day(1)}},
		"with too many lines": {TrendId: "status", Size: 51},
		"by a filter":         {TrendId: "status", Filter: "port"},
	} {
		refused(t, "a trend "+what, b.GetTrend, r, connect.CodeInvalidArgument, "")
	}
	refused(t, "no such trend", b.GetTrend, &apiv1.GetTrendRequest{TrendId: "x"}, connect.CodeNotFound, "")
	refused(t, "no trend at all", b.GetTrend, &apiv1.GetTrendRequest{}, connect.CodeNotFound, "")

	diff := call(t, b.CompareDays, &apiv1.CompareDaysRequest{From: day(3), Until: day(0)})
	wanted := []*apiv1.CompareDaysResponse_Difference{
		{BeforeComplete: true, TrendId: "status", Value: "stale", Label: "Not seen that day", After: 6, Query: "last_seen:<" + day(0)},
		{BeforeComplete: true, TrendId: "status", Value: "active", Label: "Seen that day", Before: 10, After: 12, Query: "-status:provisional last_seen:>=" + day(0), NewQuery: "-status:provisional last_seen:>=" + day(0) + " first_seen:>=" + day(2)},
		{BeforeComplete: true, TrendId: "vendor", Value: "Acme", Label: "Acme", Before: 5, After: 7, Query: "vendor:Acme last_seen:>=" + day(0), NewQuery: "vendor:Acme last_seen:>=" + day(0) + " first_seen:>=" + day(2)},
		{BeforeComplete: true, TrendId: "site", Label: "No site", After: 1},
		{BeforeComplete: true, TrendId: "site", Value: "hq", Label: "acme HQ", Before: 10, After: 11, Query: "site:hq last_seen:>=" + day(0), NewQuery: "site:hq last_seen:>=" + day(0) + " first_seen:>=" + day(2)},
	}
	if d := cmp.Diff(wanted, diff.GetDifferences(), protocmp.Transform(), protocmp.SortRepeated(func(a, b *apiv1.CompareDaysResponse_Difference) bool {
		return a.GetTrendId()+a.GetValue() < b.GetTrendId()+b.GetValue()
	})); d != "" || diff.GetMore() || diff.GetDifferences()[0].GetValue() != "stale" || diff.GetNewQuery() != trends.NewBetween(trends.DayOf(noon)-3, trends.DayOf(noon)) {
		t.Errorf("the differences (-want +got):\n%s\n%v", d, diff)
	}
	if got := call(t, b.CompareDays, &apiv1.CompareDaysRequest{From: day(3), Until: day(2)}); len(got.GetDifferences()) != 0 || got.GetUntil().GetCountedAt() != nil {
		t.Errorf("compared with a day that nobody counted: %v", got)
	}
	if got := call(t, b.CompareDays, &apiv1.CompareDaysRequest{From: day(3), Until: day(0), TrendIds: []string{"status", "status"}, Size: 1}); len(got.GetDifferences()) != 1 || !got.GetMore() {
		t.Errorf("one difference of one trend: %v", got)
	}
	if l := call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "product", Values: []string{"Nginx"}, Period: &apiv1.Period{From: day(3), Until: day(0)}}).GetPeriod().GetLines(); len(l) != 1 || l[0].GetValue() != "NGINX" || !slices.Equal(l[0].GetDevices(), []int32{3, -1, -1, 3}) {
		t.Errorf("a product in several spellings: %v", l)
	}
	if l := call(t, b.GetTrend, &apiv1.GetTrendRequest{TrendId: "port", Values: []string{"nonsense"}}).GetPeriod().GetLines(); len(l) != 1 || l[0].GetQuery() != "" {
		t.Errorf("what isn't a port: %v", l)
	}
	refused(t, "a day with itself", b.CompareDays, &apiv1.CompareDaysRequest{From: day(0), Until: day(0)}, connect.CodeInvalidArgument, "after")
}

func TestIntegrationTrackedSearches(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	member, admin := f.as("acme-member"), f.as("acme-admin")
	private, shared := member.save("Mine", "port:22", false), admin.save("SSH", "port:22 OR port:2222", true)

	made := call(t, member.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: private, Filters: []string{"vendor"}}).GetTrend()
	if diff := cmp.Diff(&apiv1.Trend{TrendId: private, Name: "Mine", SavedSearch: &apiv1.Named{Id: private, Name: "Mine"}, Filters: []string{"vendor"}}, made, protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
	refused(t, "somebody else's", member.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: shared}, connect.CodePermissionDenied, "")
	refused(t, "a private one", admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: private}, connect.CodeNotFound, "")
	refused(t, "by times", member.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: private, Filters: []string{"last_seen"}}, connect.CodeInvalidArgument, "every day")
	call(t, admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: shared, Filters: []string{"vendor"}})
	seen := func(b *browser) int {
		return len(call(t, b.trends().ListTrends, &apiv1.ListTrendsRequest{}).GetTrends()) - len(trends.BuiltIn())
	}
	if seen(member) != 2 || seen(admin) != 1 || seen(f.as("other-admin")) != 0 {
		t.Error("somebody sees tracked searches that they shouldn't, or misses some")
	}
	refused(t, "a private trend", admin.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: private}, connect.CodeNotFound, "")

	today := trends.DayOf(noon)
	for ago, n := range []int{5, 3, 2} {
		day := today - trends.Day(ago) //nolint:gosec // it's small
		f.exec(`INSERT INTO trend_search_counts (org_id, search_id, filter, day, counted_at, complete, counts, cut) VALUES
			('acme', $1, '', $2::date, $3, true, jsonb_build_object('devices', $4::integer), false), ('acme', $1, 'vendor', $2::date, $3, true, jsonb_build_object('Acme', $4::integer), false)`, shared, day.Start(), noon, n)
	}
	f.exec(`INSERT INTO trend_search_queries (org_id, search_id, day, normalized) VALUES ('acme', $1, $2::date, 'port:21'), ('acme', $1, $3::date, 'port:22')`, shared, (today - 2).Start(), (today - 1).Start())
	got := call(t, member.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: shared, Period: &apiv1.Period{From: (today - 2).String(), Until: today.String()}})
	if l := got.GetPeriod().GetLines(); len(l) != 1 || l[0].GetValue() != "devices" || l[0].GetLabel() != "Devices" || cmp.Diff([]int32{2, 3, 5}, l[0].GetDevices()) != "" {
		t.Errorf("the total is %v", l)
	}
	if c := got.GetQueryChanges(); len(c) != 1 || c[0].GetDay() != (today-1).String() || c[0].GetQuery() != "port:22" {
		t.Errorf("it was changed %v", c)
	}
	got = call(t, member.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: shared, Filter: "vendor", Period: &apiv1.Period{From: today.String(), Until: today.String()}})
	l := got.GetPeriod().GetLines()
	if len(l) != 1 || l[0].GetValue() != "Acme" || len(got.GetQueryChanges()) != 0 {
		t.Fatalf("by vendor, it's %v", got)
	}
	if a, w := parseSaved(l[0].GetQuery()), parseSaved("(port:22 OR port:2222) last_seen:<30d vendor:Acme"); a.Err() != nil || a.Normalized != w.Normalized {
		t.Errorf("the vendor's query is %s, want %s", a.Normalized, w.Normalized)
	}
	compare := func(from, until trends.Day) []*apiv1.CompareDaysResponse_Difference {
		return call(t, member.trends().CompareDays, &apiv1.CompareDaysRequest{From: from.String(), Until: until.String(), TrendIds: []string{shared}}).GetDifferences()
	}
	// The day itself is complete, and the last count of this search failed.
	f.counted(1, `[]`, map[string]string{"status": `{"active": 4}`})
	f.exec(`UPDATE trend_search_counts SET complete = false WHERE search_id = $1 AND day = $2::date`, shared, (today - 1).Start())
	for _, d := range compare(today-1, today) {
		if d.GetBeforeComplete() || !d.GetAfterComplete() {
			t.Errorf("a day that was cut short, and one that wasn't: %v", d)
		}
	}
	if d := compare(today-1, today); len(d) != 2 || d[0].GetBefore() != 3 || d[0].GetAfter() != 5 || d[0].GetNewQuery() == "" {
		t.Errorf("since yesterday: %v", d)
	}
	if d := compare(today-2, today); len(d) != 0 {
		t.Errorf("since it was another search: %v", d)
	}

	// Changed after the first of two periods, and before the second.
	got = call(t, member.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: shared, Period: &apiv1.Period{From: today.String(), Until: today.String()}, CompareWith: &apiv1.Period{From: (today - 2).String(), Until: (today - 2).String()}})
	if c := got.GetQueryChanges(); len(c) != 1 || c[0].GetDay() != (today-1).String() || c[0].GetQuery() != "port:22" {
		t.Errorf("between the two periods, it was changed %v", c)
	}

	// Another filter leaves the first one's numbers alone, until somebody removes it.
	again := func(add, remove []string) []string {
		t.Helper()
		return call(t, admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: shared, Filters: add, RemoveFilters: remove}).GetTrend().GetFilters()
	}
	counted := func() int {
		t.Helper()
		return len(call(t, member.trends().CompareDays, &apiv1.CompareDaysRequest{From: (today - 1).String(), Until: today.String(), TrendIds: []string{shared, "changes"}}).GetDifferences())
	}
	if list := again([]string{"port"}, nil); !slices.Equal(list, []string{"vendor", "port"}) || counted() != 2 {
		t.Errorf("with another filter, it's broken down by %q, with %d differences", list, counted())
	}
	refused(t, "too many", admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: shared, Filters: []string{"device.type", "tag", "site", "product"}}, connect.CodeInvalidArgument, "remove another")
	refused(t, "both at once", admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: shared, Filters: []string{"port"}, RemoveFilters: []string{"port"}}, connect.CodeInvalidArgument, "added and removed")
	if list := again(nil, []string{"vendor", "gone-by-now"}); !slices.Equal(list, []string{"port"}) || counted() != 1 {
		t.Errorf("without the first one, it's broken down by %q, with %d differences", list, counted())
	}

	f.exec(`UPDATE trend_searches SET problem = 'x' WHERE search_id = $1`, shared)
	for _, one := range call(t, member.trends().ListTrends, &apiv1.ListTrendsRequest{}).GetTrends() {
		if (one.GetProblem() == "x") != (one.GetTrendId() == shared) {
			t.Errorf("%s has the problem %q", one.GetName(), one.GetProblem())
		}
	}

	refused(t, "stopping somebody else's", member.trends().UntrackSearch, &apiv1.UntrackSearchRequest{SavedSearchId: shared}, connect.CodePermissionDenied, "")
	call(t, admin.trends().UntrackSearch, &apiv1.UntrackSearchRequest{SavedSearchId: shared})
	refused(t, "stopping it twice", admin.trends().UntrackSearch, &apiv1.UntrackSearchRequest{SavedSearchId: shared}, connect.CodeNotFound, "isn't tracked")
}

// Whoever changes a saved search waits for their turn first, and then for the search. Whoever has it counted every day has to do
// the same, or the two wait for each other.
func TestIntegrationTrackingWaitsForItsTurn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	a := f.as("acme-admin")
	id := a.save("Telnet", "port:23", true)
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var me int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid() FROM organizations WHERE org_id = 'acme' FOR NO KEY UPDATE`).Scan(&me); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := a.trends().TrackSearch(ctx, connect.NewRequest(&apiv1.TrackSearchRequest{SavedSearchId: id}))
		done <- err
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var waiting bool
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("it doesn't wait for its turn")
		}
	}
	if _, err := tx.Exec(ctx, `SELECT FROM saved_searches WHERE org_id = 'acme' AND search_id = $1 FOR UPDATE NOWAIT`, id); err != nil {
		t.Errorf("it has the search already, while it waits for its turn: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Error(err)
	}
}
