//go:build integration

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/query"
	"github.com/melonsmasher/panoptes/internal/query/hostindex"
	"github.com/melonsmasher/panoptes/internal/trends"
)

// Administrators find devices by whose they are. Nobody else learns anything about that from the search, whichever way they ask.
func TestIntegrationSearchForWhose(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	keys := map[string]string{`EXAMPLE\sam`: "S-1-5-21-1-1-1-7", `EXAMPLE\sam.lee`: "S-1-5-21-1-1-1-8", "---": "---"}
	is := func(id, person, ownership, use string) indexer.Device {
		f.device("acme", id, "active")
		return searchable("acme", id, time.Hour, func(d *indexer.Device) {
			d.Person, d.PersonID, d.Ownership, d.Use, d.Note = person, keys[person], ownership, use, "by the window"
			if id == "laptop" { // a directory knows them
				d.PersonName, d.PersonDepartment = "Samuel Leeward", "Library Services"
			}
			if id == "phone" {
				d.SigninRefused, d.SigninReasons = noon.Add(-48*time.Hour), []string{"password expired", "wrong password"}
			}
		})
	}
	x.store(is("phone", `EXAMPLE\sam`, "personal", "main"), is("laptop", `EXAMPLE\sam.lee`, "company", "main"), is("room", "", "company", "shared"), is("tablet", "", "unknown", "early"), is("printer", "", "", ""), is("booth", "---", "", "main"))
	admin, member := f.as("acme-admin"), f.as("acme-member")
	for text, want := range map[string]string{
		"person:sam": "laptop phone", "person:SAM -person:lee": "phone", `person:"EXAMPLE\\sam.lee"`: "laptop", "ownership:company": "laptop room", "ownership:unknown": "tablet",
		"use:shared,early": "room tablet", "-ownership:company": "booth phone printer tablet",
		// The page of an account leads to its own devices, and not to those of whoever has a longer name.
		"person.id:S-1-5-21-1-1-1-7": "phone", `person.id:S-1-5-21-1-1-1-8,"example\\SAM"`: "laptop", `person.id:"---"`: "booth", "all:sam": "", "sam": "",
		"person:leeward": "laptop", `person:"samuel leeward"`: "laptop", "person:sam -person:samuel": "phone", "department:library": "laptop", `department:"Library Services"`: "laptop",
		"person:library": "", "department:sam": "", "all:leeward": "", "leeward": "", "all:library": "",
		"signin.refused:<7d": "phone", "signin.refused:<1d": "", `signin.reason:"password expired"`: "phone", `signin.reason:"account locked"`: "", "all:expired": "", "expired": "",
	} {
		_, ids := admin.find(&apiv1.SearchRequest{Query: text})
		if got := strings.Fields(ids); !slices.Equal(slices.Sorted(slices.Values(got)), strings.Fields(want)) {
			t.Errorf("%s finds %q, want %s", text, got, want)
		}
	}
	if resp, _ := admin.find(&apiv1.SearchRequest{Query: "department:library"}); resp.GetHits()[0].GetPersonFullName() != "Samuel Leeward" || resp.GetHits()[0].GetPerson() != `EXAMPLE\sam.lee` {
		t.Errorf("a hit with a full name: %v", resp.GetHits()[0])
	}
	// Whoever counts by person has everybody once.
	for _, b := range call(t, admin.search().Count, &apiv1.CountRequest{Facets: []*apiv1.FacetRequest{{Filter: "person", Size: 9}}}).GetFacets()[0].GetBuckets() {
		if strings.Contains(b.GetValue(), "Leeward") {
			t.Errorf("by person, there's %s, too", b.GetValue())
		}
	}
	resp, _ := admin.find(&apiv1.SearchRequest{Query: "ownership:personal"})
	if h := resp.GetHits(); len(h) != 1 || h[0].GetPerson() != `EXAMPLE\sam` || h[0].GetOwnership() != "personal" || h[0].GetUse() != "main" {
		t.Errorf("a hit: %v", h)
	}

	for _, text := range []string{"person:sam", "person.id:S-1-5-21-1-1-1-7", "department:library", "ownership:company", "-use:shared", "signin.refused:<7d", `signin.reason:"password expired"`} {
		resp, _ := member.find(&apiv1.SearchRequest{Query: text})
		filter, _, _ := strings.Cut(strings.TrimPrefix(text, "-"), ":")
		if e := resp.GetQuery().GetErrors(); len(e) != 1 || e[0].GetMessage() != "Only administrators can search for "+filter+":" || len(resp.GetHits()) != 0 {
			t.Errorf("a member who asks for %s gets %v", text, resp)
		}
		if e := call(t, member.search().Parse, &apiv1.ParseRequest{Query: text}).GetQuery().GetErrors(); len(e) != 1 {
			t.Errorf("%s is explained to a member", text)
		}
		refused(t, "all that it finds", member.search().ListFound, &apiv1.ListFoundRequest{Query: text}, connect.CodeInvalidArgument, "Only administrators")
		if r := call(t, member.search().Report, &apiv1.ReportRequest{Query: text, Filters: []string{"vendor"}}); len(r.GetQuery().GetErrors()) != 1 {
			t.Errorf("a member's report about %s: %v", text, r)
		}
		refused(t, "saving it", member.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: "x", Query: text}}, connect.CodeInvalidArgument, "Only administrators")
		if got, err := member.download(text, "json", ""); err != nil || got.status != http.StatusBadRequest || !strings.Contains(got.body, "Only administrators") {
			t.Errorf("exporting %s for a member: %+v, %v", text, got, err)
		}
	}
	for _, text := range []string{"", "note:window", "window"} { // a note is shown where it's what was found
		resp, _ = member.find(&apiv1.SearchRequest{Query: text})
		if len(resp.GetHits()) != 6 {
			t.Errorf("%q finds %d for a member", text, len(resp.GetHits()))
		}
		for _, h := range resp.GetHits() {
			if h.GetPerson() != "" || h.GetPersonFullName() != "" || h.GetOwnership() != "" || h.GetUse() != "" {
				t.Errorf("with %q, a member sees %v", text, h)
			}
		}
	}
	refused(t, "a facet", member.search().Count, &apiv1.CountRequest{Facets: []*apiv1.FacetRequest{{Filter: "person", Size: 5}}}, connect.CodeInvalidArgument, "")
	refused(t, "a report", member.search().Report, &apiv1.ReportRequest{Filters: []string{"person"}}, connect.CodeInvalidArgument, "")
	for _, one := range call(t, member.search().ListFilters, &apiv1.ListFiltersRequest{}).GetFilters() {
		if slices.Contains(indexer.People, one.GetName()) || one.GetName() == "department" || strings.HasPrefix(one.GetName(), "signin.") {
			t.Errorf("a member is offered %s:", one.GetName())
		}
	}
	// What's explained is the same for both, down to which words a device is only called.
	one, other := call(t, admin.search().Parse, &apiv1.ParseRequest{Query: "window port:22"}), call(t, member.search().Parse, &apiv1.ParseRequest{Query: "window port:22"})
	if !strings.Contains(one.String(), "called:true") || !proto.Equal(one, other) {
		t.Errorf("a word is explained as %v, and to a member as %v", one, other)
	}
	// What everybody sees can't be about that either, though an administrator makes it.
	mine := &apiv1.SavedSearchSettings{Name: "Sam's", Query: "port:22 OR person:sam"}
	saved := call(t, admin.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: mine}).GetSearch().GetSavedSearchId()
	refused(t, "tracking it", admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: saved}, connect.CodeInvalidArgument, "whoever becomes its owner, and only administrators")
	refused(t, "sharing it", admin.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: saved, Settings: &apiv1.SavedSearchSettings{Name: "Sam's", Query: mine.GetQuery(), Shared: true}}, connect.CodeInvalidArgument, "everybody sees a shared search")
	refused(t, "a tag for it", admin.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("ours", "ownership:company")}, connect.CodeInvalidArgument, "only administrators")
	if doc := call(t, member.devices().GetDocument, &apiv1.GetDocumentRequest{DeviceId: "phone"}).GetJson(); strings.Contains(doc, "sam") || strings.Contains(doc, "S-1-5") || strings.Contains(doc, "personal") || strings.Contains(doc, "expired") || strings.Contains(doc, "signin") {
		t.Errorf("the raw data has %s", doc)
	}
	if doc := call(t, member.devices().GetDocument, &apiv1.GetDocumentRequest{DeviceId: "laptop"}).GetJson(); strings.Contains(doc, "sam") || strings.Contains(doc, "Leeward") || strings.Contains(doc, "Library") {
		t.Errorf("the raw data with a full name has %s", doc)
	}
	if doc := call(t, admin.devices().GetDocument, &apiv1.GetDocumentRequest{DeviceId: "phone"}).GetJson(); !strings.Contains(doc, `EXAMPLE\\sam`) {
		t.Errorf("an administrator's has %s", doc)
	}
	for who, b := range map[string]*browser{"a member": member, "an administrator": admin} {
		body := b.file("", "json", "device")
		if strings.Contains(body, "sam") != (b == admin) || strings.Contains(body, "S-1-5") != (b == admin) || strings.Contains(body, "Leeward") != (b == admin) || strings.Contains(body, "Library") != (b == admin) {
			t.Errorf("the file for %s: %s", who, body)
		}
	}
	for _, hidden := range [][]string{
		scriptKey{}.hidden(),
		scriptKey{vulns: true, notes: true}.hidden(),
	} {
		for _, field := range indexer.People {
			if !slices.Contains(hidden, field) {
				t.Errorf("a script's index request doesn't exclude %s", field)
			}
		}
	}
}

// A person's page has what's theirs, and where else they've signed in.
func TestIntegrationPerson(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-admin")
	now := f.clock.now().UTC()
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	sign := func(days int, mac, sid, account string) {
		t.Helper()
		at := now.AddDate(0, 0, -days)
		f.exec(`INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
			VALUES ('acme', 'east', $1::text::macaddr, 'person', $2, 'Staff', ($3::timestamptz AT TIME ZONE 'UTC')::date, $3, $3, 1, 1, 1, $4, '', '', 'Wi-Fi', '', '')`, mac, sid, at, account)
		f.exec(`INSERT INTO signin_seen AS s (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies) VALUES ('acme', 'east', $1::text::macaddr, 'person', $2, $4, $3, $3, true, '{}')
			ON CONFLICT (org_id, server_id, mac, kind, identity_key) DO UPDATE SET first_at = least(s.first_at, EXCLUDED.first_at), last_at = greatest(s.last_at, EXCLUDED.last_at)`, mac, sid, at, account)
	}
	for id, mac := range map[string]string{"laptop": "02:00:5e:00:56:01", "shared": "02:00:5e:00:56:02", "given": "02:00:5e:00:56:03", "old": "02:00:5e:00:56:04"} {
		f.device("acme", id, "active")
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, mac, id)
	}
	for d := range 6 {
		sign(d, "02:00:5e:00:56:01", "S-1-5-21-1-1-1-7", `EXAMPLE\sam`)
	}
	sign(3, "02:00:5e:00:56:02", "S-1-5-21-1-1-1-7", `EXAMPLE\sam`)
	sign(40, "02:00:5e:00:56:04", "S-1-5-21-1-1-1-7", `EXAMPLE\samantha`) // what the account was called before
	f.device("acme", "left", "active")
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '02:00:5e:00:56:05', 'left')`)
	sign(90, "02:00:5e:00:56:05", "S-1-5-21-1-1-1-3", `example\Sam`) // somebody else, who had the name until they left
	f.exec(`INSERT INTO signin_days SELECT org_id, server_id, mac, kind, 'S-1-5-21-1-1-1-9', policy, day, first_at, last_at, total, number, ticks, 'EXAMPLE\before', nas, nas_address, port, authentication, provider FROM signin_days LIMIT 1`)
	call(t, b.whose().SetWhose, &apiv1.SetWhoseRequest{DeviceIds: []string{"given"}, Person: proto.String("Room 12")})
	f.exec(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, since, at_least, points, days, last_at, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
		VALUES ('acme', 'laptop', 'company', 'main', 'S-1-5-21-1-1-1-7', 'EXAMPLE\sam', '2026-12-01', true, 6, 6, now(), '', 0, false, '[]', false, false, now())`)
	get := func(name string) *apiv1.GetPersonResponse {
		t.Helper()
		return call(t, b.whose().GetPerson, &apiv1.GetPersonRequest{Name: name})
	}
	for _, name := range []string{`example\SAM`, `EXAMPLE\samantha`} {
		p := get(name)
		d := p.GetDevices()
		// Nobody else was called samantha, and the page says it of the name that led there.
		if p.GetOthersHadIt() != (name == `example\SAM`) {
			t.Errorf("%s: others have had that name: %v", name, p.GetOthersHadIt())
		}
		if p.GetName() != `EXAMPLE\sam` || p.GetAccountId() != "S-1-5-21-1-1-1-7" || len(d) != 3 || p.GetTotal() != 1 || p.GetTotalOthers() != 2 || p.GetLast().GetDevice().GetId() != "laptop" || p.GetLast().GetDevice().GetName() == "" {
			t.Fatalf("%s: %v", name, p)
		}
		if d[0].GetDevice().GetId() != "laptop" || !d[0].GetTheirs() || d[0].GetDays() != 6 || d[0].GetSince() == nil || !d[0].GetAtLeast() || d[0].GetOwnership() != apiv1.Ownership_OWNERSHIP_COMPANY || d[0].GetByHand() != nil {
			t.Errorf("the laptop: %v", d[0])
		}
		if d[1].GetDevice().GetId() != "shared" || d[1].GetTheirs() || d[1].GetDays() != 1 || d[2].GetDevice().GetId() != "old" {
			t.Errorf("the shared one: %v", d[1])
		}
	}
	if p := get("room 12"); p.GetOthersHadIt() || p.GetAccountId() != "" || len(p.GetDevices()) != 1 || p.GetDevices()[0].GetByHand().GetBy() == "" || p.GetDevices()[0].GetLast() != nil {
		t.Errorf("a name by hand: %v", p)
	}
	refused(t, "nobody", b.whose().GetPerson, &apiv1.GetPersonRequest{Name: `EXAMPLE\nobody`}, connect.CodeNotFound, "nobody called that")
	// Only signin_days would know this one, and it isn't asked: it has millions of rows, and the page asks again each minute.
	refused(t, "a name from long ago", b.whose().GetPerson, &apiv1.GetPersonRequest{Name: `EXAMPLE\before`}, connect.CodeNotFound, "nobody called that")
	refused(t, "a member", f.as("acme-member").whose().GetPerson, &apiv1.GetPersonRequest{Name: `EXAMPLE\sam`}, connect.CodePermissionDenied, "")
	if got := call(t, b.whose().ListPeople, &apiv1.ListPeopleRequest{Search: "room"}).GetAccounts(); !slices.Equal(got, []string{"Room 12"}) {
		t.Errorf("names by hand among the people: %q", got)
	}
}

// Each of the two lists has its own pages, and where somebody signed in last is known whichever page that's on.
func TestIntegrationAPersonWithManyDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-admin")
	now := f.clock.now().UTC()
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'east')`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', 'd' || lpad(n::text, 3, '0'), 1, 'mac', 'active', $1, false, $1, $1, $1 FROM generate_series(1, 450) n`, now)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) SELECT 'acme', ('02005e00' || lpad(to_hex(n), 4, '0'))::macaddr, 'd' || lpad(n::text, 3, '0') FROM generate_series(1, 450) n`)
	// They signed in on the last one last, and that's one of the others.
	f.exec(`INSERT INTO signin_seen (org_id, server_id, mac, kind, identity_key, account, first_at, last_at, whole, policies)
		SELECT 'acme', 'east', ('02005e00' || lpad(to_hex(n), 4, '0'))::macaddr, 'person', 'S-1-5-21-1-1-1-7', 'EXAMPLE\sam', $1, $1::timestamptz - (451 - n) * interval '1 hour', true, '{}' FROM generate_series(1, 450) n`, now)
	f.exec(`INSERT INTO device_whose (org_id, device_id, ownership, use, person, account, at_least, points, days, computer, computers, maybe_anew, policies, barred, unsure, changed_at)
		SELECT 'acme', 'd' || lpad(n::text, 3, '0'), 'company', 'main', 'S-1-5-21-1-1-1-7', 'EXAMPLE\sam', false, 6, 6, '', 0, false, '[]', false, false, now() FROM generate_series(1, 230) n`)
	seen := map[string]bool{}
	for page, want := range [][2]int{{200, 200}, {30, 20}, {0, 0}} {
		p := call(t, b.whose().GetPerson, &apiv1.GetPersonRequest{Name: `EXAMPLE\sam`, Page: uint32(page + 1)}) //nolint:gosec // small
		var got [2]int
		for _, d := range p.GetDevices() {
			if seen[d.GetDevice().GetId()] {
				t.Errorf("%s is on two pages", d.GetDevice().GetId())
			}
			seen[d.GetDevice().GetId()] = true
			got[map[bool]int{true: 0, false: 1}[d.GetTheirs()]]++
		}
		if got != want || p.GetTotal() != 230 || p.GetTotalOthers() != 220 || p.GetLast().GetDevice().GetId() != "d450" {
			t.Errorf("page %d has %v of %d and %d, and the last sign-in was on %v", page+1, got, p.GetTotal(), p.GetTotalOthers(), p.GetLast())
		}
	}
	if len(seen) != 450 {
		t.Errorf("all pages have %d devices", len(seen))
	}
}

// A search that's tracked is counted for as long as it's there. So it can't become one about people in any order, and if one ever did, only
// administrators see its numbers, whoever it belongs to.
func TestIntegrationTrackedThenAboutPeople(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'second', 'second', 'admin', password_hash FROM users WHERE username = 'acme-admin'`)
	admin, second := f.as("acme-admin"), f.as("second")
	change := func(b *browser, id, text string, shared bool) (*connect.Response[apiv1.UpdateSavedSearchResponse], error) {
		return b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: &apiv1.SavedSearchSettings{Name: "Laptops", Query: text, Shared: shared}}))
	}
	id := admin.save("Laptops", "port:22", false)
	for _, filter := range []string{"person", "person.id", "department", "ownership", "use"} {
		refused(t, "tracking by "+filter, admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: id, Filters: []string{filter}}, connect.CodeInvalidArgument, "only administrators")
	}
	call(t, admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: id, Filters: []string{"vendor"}})
	for _, text := range []string{"person:sam", "port:22 OR ownership:personal", "-use:shared"} {
		if _, err := change(admin, id, text, false); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "stop tracking it first") {
			t.Errorf("a tracked search becomes %s: %v", text, err)
		}
	}
	if _, err := change(admin, id, "port:2222", false); err != nil {
		t.Errorf("another query for a tracked search: %v", err)
	}
	// The other way round: it becomes one first.
	call(t, admin.trends().UntrackSearch, &apiv1.UntrackSearchRequest{SavedSearchId: id})
	if _, err := change(admin, id, "person:sam", false); err != nil {
		t.Errorf("once it isn't tracked: %v", err)
	}
	refused(t, "tracking it then", admin.trends().TrackSearch, &apiv1.TrackSearchRequest{SavedSearchId: id}, connect.CodeInvalidArgument, "only administrators")

	// Whatever way there was into the tables: by its query now, or only by one from before, after which it has been shared.
	today := trends.DayOf(noon)
	list := func(b *browser) int {
		return len(call(t, b.trends().ListTrends, &apiv1.ListTrendsRequest{}).GetTrends()) - len(trends.BuiltIn())
	}
	for i, now := range []string{"person:sam", "person:sam", "port:22"} {
		f.exec(`UPDATE saved_searches SET query = $2, normalized = $2, shared = $3 WHERE search_id = $1`, id, now, now == "port:22")
		f.exec(`INSERT INTO trend_searches (org_id, search_id, filters, changed_at) VALUES ('acme', $1, '{vendor}', now()) ON CONFLICT DO NOTHING`, id)
		if i > 0 { // at first, it hasn't been counted yet
			f.exec(`INSERT INTO trend_search_queries (org_id, search_id, day, normalized) VALUES ('acme', $1, $2::date, 'person:sam'), ('acme', $1, $3::date, $4) ON CONFLICT (org_id, search_id, day) DO UPDATE SET normalized = EXCLUDED.normalized`, id, (today - 1).Start(), today.Start(), now)
		}
		if list(admin) != 1 {
			t.Errorf("%s: an administrator doesn't see it", now)
		}
		f.exec(`UPDATE users SET role = 'member' WHERE username = 'acme-admin'`)
		if list(admin) != 0 {
			t.Errorf("%s: they still see it, and aren't an administrator any more", now)
		}
		refused(t, "its numbers", admin.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: id}, connect.CodeNotFound, "")
		refused(t, "comparing them", admin.trends().CompareDays, &apiv1.CompareDaysRequest{From: (today - 1).String(), Until: today.String(), TrendIds: []string{id}}, connect.CodeNotFound, "")
		if now == "port:22" && (list(f.as("acme-member")) != 0 || list(second) != 1) {
			t.Error("a shared one shows a member what it was before, or an administrator nothing")
		}
		f.exec(`UPDATE users SET role = 'admin' WHERE username = 'acme-admin'`)
	}
}

// Whoever loses the role while they save a search about people hasn't saved it.
func TestIntegrationSavingWithoutTheRole(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	admin := f.as("acme-admin")
	id := admin.save("Laptops", "port:22", false)
	about := &apiv1.SavedSearchSettings{Name: "Sam's", Query: "person:sam"}
	for name, save := range map[string]func() error{
		"a new one": func() error {
			_, err := admin.saved().CreateSavedSearch(t.Context(), connect.NewRequest(&apiv1.CreateSavedSearchRequest{Settings: about}))
			return err
		},
		"another query": func() error {
			_, err := admin.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: about}))
			return err
		},
	} {
		tx, err := f.pool.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `UPDATE users SET role = 'member' WHERE username = 'acme-admin'`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- save() }()
		for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
			if err := f.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, int32(tx.Conn().PgConn().PID())).Scan(&waiting); err != nil { //nolint:gosec // a process number
				t.Fatal(err)
			}
		}
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "Only administrators") {
			t.Errorf("%s: %v", name, err)
		}
		f.exec(`UPDATE users SET role = 'admin' WHERE username = 'acme-admin'`)
	}
}

// After an upgrade, the index from before answers until the new one is complete, and has nobody's name in it.
func TestIntegrationAnIndexFromBefore(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	old := &index{t, x.os, x.name + "_before"}
	body := hostindex.Index(query.ForUser(false), indexer.Phase)
	body["settings"].(hostindex.Object)["index.number_of_shards"] = 1
	if err := x.os.Do(t.Context(), http.MethodPut, "/"+old.name, body, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.os.Do(context.WithoutCancel(t.Context()), http.MethodDelete, "/"+old.name, nil, nil) })
	for _, one := range []struct {
		x    *index
		want int
	}{{x, 0}, {old, 1}} {
		f := newFixture(t, withIndex(one.x))
		f.organizations()
		one.x.store(searchable("acme", "laptop", 0, func(d *indexer.Device) {
			if one.want == 0 {
				d.Person, d.Ownership = `EXAMPLE\sam`, "company"
			}
		}))
		b := f.as("acme-admin")
		resp, _ := b.find(&apiv1.SearchRequest{Query: "person:sam"})
		if w := resp.GetQuery().GetWarnings(); len(w) != one.want || one.want > 0 && !strings.Contains(w[0].GetMessage(), "built anew") {
			t.Errorf("in %s: %v", one.x.name, w)
		}
		if resp, _ = b.find(&apiv1.SearchRequest{Query: "port:22"}); len(resp.GetQuery().GetWarnings()) != 0 {
			t.Errorf("about something else: %v", resp.GetQuery().GetWarnings())
		}
		// Until then, what isn't the company's is every device. Whatever can't say that along with its answer has none.
		resp, ids := b.find(&apiv1.SearchRequest{Query: "-ownership:company"})
		if w := resp.GetQuery().GetWarnings(); (ids == "laptop") != (one.want > 0) || len(w) != one.want || one.want > 0 && !strings.HasSuffix(w[0].GetMessage(), "So don't go by what ownership: finds yet") {
			t.Errorf("in %s, what isn't the company's is %q: %v", one.x.name, ids, w)
		}
		got := map[string]error{}
		_, got["all that it finds"] = b.search().ListFound(t.Context(), connect.NewRequest(&apiv1.ListFoundRequest{Query: "-ownership:company"}))
		_, got["a report about it"] = b.search().Report(t.Context(), connect.NewRequest(&apiv1.ReportRequest{Query: "-ownership:company", Filters: []string{"vendor"}}))
		_, got["a report by people"] = b.search().Report(t.Context(), connect.NewRequest(&apiv1.ReportRequest{Filters: []string{"vendor", "person"}}))
		for what, err := range got {
			if one.want == 0 && err != nil || one.want > 0 && (connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "being built anew")) {
				t.Errorf("in %s, %s: %v", one.x.name, what, err)
			}
		}
		file, err := b.download("-ownership:company", "json", "")
		if err != nil || (file.status == http.StatusOK) != (one.want == 0) || strings.Contains(file.body, "being built anew") != (one.want > 0) {
			t.Errorf("in %s, a file: %+v, %v", one.x.name, file, err)
		}
		if one.want > 0 {
			call(t, b.search().ListFound, &apiv1.ListFoundRequest{Query: "port:22"})
			call(t, b.search().Report, &apiv1.ReportRequest{Filters: []string{"vendor"}})
		}
	}
}

// An index from before can know some of what only administrators may use, and not the rest. Each such filter is asked about, also if another one comes first.
func TestIntegrationAnIndexThatKnowsSome(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	old := &index{t, x.os, x.name + "_some"}
	body := hostindex.Index(query.ForUser(false), indexer.Phase)
	body["settings"].(hostindex.Object)["index.number_of_shards"] = 1
	known, all := body["mappings"].(hostindex.Object)["properties"].(hostindex.Object), hostindex.Index(query.Default(), indexer.Phase)["mappings"].(hostindex.Object)["properties"].(hostindex.Object)
	known["person"] = all["person"]
	if err := x.os.Do(t.Context(), http.MethodPut, "/"+old.name, body, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = x.os.Do(context.WithoutCancel(t.Context()), http.MethodDelete, "/"+old.name, nil, nil) })
	f := newFixture(t, withIndex(old))
	f.organizations()
	old.store(searchable("acme", "laptop", 0, func(d *indexer.Device) { d.Person = `EXAMPLE\sam` }))
	b := f.as("acme-admin")
	if resp, ids := b.find(&apiv1.SearchRequest{Query: "person:sam"}); ids != "laptop" || len(resp.GetQuery().GetWarnings()) != 0 {
		t.Fatalf("what it knows: %q, %v", ids, resp.GetQuery().GetWarnings())
	}
	n := 0
	for _, field := range query.Default().Fields(indexer.Phase) {
		if !field.Admins || field.Name == "person" {
			continue
		}
		n++
		example := field.With(field.Example)
		if field.Type.Comparable() { // an age isn't written in quotes
			example = field.Name + ":" + field.Example
		}
		text := "person:sam -" + example
		resp, _ := b.find(&apiv1.SearchRequest{Query: text})
		if w := resp.GetQuery().GetWarnings(); len(w) != 1 || !strings.HasSuffix(w[0].GetMessage(), "So don't go by what "+field.Name+": finds yet") {
			t.Errorf("%s: %v", text, w)
		}
		if _, err := b.search().ListFound(t.Context(), connect.NewRequest(&apiv1.ListFoundRequest{Query: text})); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), field.Name+":") {
			t.Errorf("changing all that %s finds: %v", text, err)
		}
		if _, err := b.search().Report(t.Context(), connect.NewRequest(&apiv1.ReportRequest{Query: "person:sam", Filters: []string{"vendor", field.Name}})); field.CanFacet() && (connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), field.Name+":")) {
			t.Errorf("a report by %s: %v", field.Name, err)
		}
	}
	if n < 5 {
		t.Errorf("only %d filters were tried", n)
	}
}

// A file takes minutes. Whoever loses the role on the way gets no more of what only administrators see.
func TestIntegrationExportAfterTheRole(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	var devices []indexer.Device
	for i := range exportPage + 1 {
		devices = append(devices, searchable("acme", fmt.Sprintf("d%04d", i), 0, func(d *indexer.Device) { d.Person = `EXAMPLE\sam` }))
	}
	x.store(devices...)
	to, err := url.Parse(os.Getenv("PANOPTES_TEST_OS"))
	if err != nil {
		t.Fatal(err)
	}
	var f *fixture
	var pages, at atomic.Int32
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(to) }}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_search" && pages.Add(1) == at.Load() {
			if _, err := f.pool.Exec(r.Context(), `UPDATE users SET role = 'viewer' WHERE username = 'acme-admin'`); err != nil {
				t.Error(err)
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()
	client, err := opensearch.New(opensearch.Config{URLs: []string{front.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f = newFixture(t, func(c *Config) { c.Search, c.Index = client, x.name })
	f.organizations()
	admin := f.as("acme-admin")
	for page := range int32(3) {
		pages.Store(0)
		at.Store(page)
		got, err := admin.download("", "json", "")
		whole := err == nil && got.status == http.StatusOK && strings.Contains(got.body, "sam")
		if whole != (page == 0) || page == 1 && strings.Contains(got.body, "sam") {
			t.Errorf("without the role from page %d on: status %d, %d bytes, %v", page, got.status, len(got.body), err)
		}
		f.exec(`UPDATE users SET role = 'admin' WHERE username = 'acme-admin'`)
	}
}
