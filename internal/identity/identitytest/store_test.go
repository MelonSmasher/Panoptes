package identitytest

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

var t0 = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)

func addr(s string) identity.AddrKey {
	return identity.AddrKey{Space: "s1", IP: netip.MustParseAddr(s)}
}

func device(id identity.DeviceID, version int64) identity.Device {
	return identity.Device{
		ID: id, Org: "org1", Version: version, Kind: identity.KindMAC, Status: identity.StatusActive,
		FirstSeen: t0, LastSeen: t0,
	}
}

func TestCommitRefusesAnOldVersion(t *testing.T) {
	t.Parallel()
	s := New()
	if err := s.Commit(&identity.Changes{Devices: []identity.DeviceChange{{Device: device("d1", 1)}}}); err != nil {
		t.Fatal(err)
	}
	stale := &identity.Changes{
		Devices:   []identity.DeviceChange{{Device: device("d1", 2), BaseVersion: 7}},
		Addresses: []identity.Address{{Key: addr("192.0.2.1"), Generation: 3}},
	}
	if err := s.Commit(stale); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("Commit = %v, want a version conflict", err)
	}
	if s.Address(addr("192.0.2.1")).Generation != 0 {
		t.Error("a refused commit still wrote an address")
	}
}

func TestLoadsOnlyWhatIsAskedFor(t *testing.T) {
	t.Parallel()
	s, ctx := New(), context.Background()
	s.PutDevice(device("d1", 1))
	for i, b := range []identity.Binding{
		{ID: "old", ClosedAt: t0.Add(1 * time.Hour)},
		{ID: "last", ClosedAt: t0.Add(2 * time.Hour), LastObserved: t0.Add(time.Hour)},
		{ID: "open"},
	} {
		b.Addr, b.Device, b.OpenedAt = addr([]string{"192.0.2.1", "192.0.2.1", "192.0.2.2"}[i]), "d1", t0
		s.PutBinding(b)
	}
	ids := func(rows []identity.Binding, err error) string {
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, b := range rows {
			out = append(out, string(b.ID))
		}
		return strings.Join(out, " ")
	}
	if got := ids(s.CurrentBindings(ctx, []identity.DeviceID{"d1"})); got != "last open" {
		t.Errorf("CurrentBindings = %q, want the open one and the last known one", got)
	}
	at := []identity.AddrSince{{Addr: addr("192.0.2.1"), Since: t0.Add(90 * time.Minute)}}
	if got := ids(s.BindingsAt(ctx, at)); got != "last" {
		t.Errorf("BindingsAt = %q, want the one closed since", got)
	}
	if got, err := s.Devices(ctx, "org2", nil, []identity.DeviceID{"d1"}); err != nil || len(got) != 0 {
		t.Errorf("another organization loaded %v, %v", got, err)
	}
}

func TestCheckFindsBrokenRows(t *testing.T) {
	t.Parallel()
	s := New()
	if err := s.Check(); err != nil {
		t.Errorf("an empty store: %v", err)
	}
	s.PutDevice(device("d1", 1))
	for _, id := range []identity.BindingID{"b1", "b2"} {
		s.PutBinding(identity.Binding{ID: id, Addr: addr("192.0.2.1"), Device: "d1", MAC: identity.MAC{0, 1}, Generation: 1, OpenedAt: t0})
	}
	s.PutAddress(identity.Address{Key: addr("192.0.2.1"), Generation: 1})
	if err := s.Check(); err == nil || !strings.Contains(err.Error(), "both open") {
		t.Errorf("two open bindings at one address: %v", err)
	}
}

func TestAnswersAndClaims(t *testing.T) {
	t.Parallel()
	s, ctx, k := New(), context.Background(), addr("192.0.2.1")
	answer := func(hour int) identity.Answer {
		return identity.Answer{Addr: k, At: t0.Add(time.Duration(hour) * time.Hour), Method: identity.MethodIPSweep, Reporter: "eye1"}
	}
	if err := s.Commit(&identity.Changes{AddAnswers: []identity.Answer{answer(3), answer(1), answer(2), answer(4)}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(&identity.Changes{RemoveAnswers: []identity.Answer{answer(4)}}); err != nil {
		t.Fatal(err)
	}
	if got := s.Record(k); len(got) != 3 || got[0] != answer(1) || got[2] != answer(3) {
		t.Errorf("Record = %v, want the three that are left, in time order", got)
	}
	load := func() int {
		rows, err := s.Answers(ctx, []identity.AddrSince{{Addr: k, Since: t0.Add(3 * time.Hour)}})
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	if n := load(); n != 1 {
		t.Errorf("Answers since the third hour returned %d rows, want 1", n)
	}
	s.PutAddress(identity.Address{Key: k, Claim: &identity.Claim{Since: t0.Add(2 * time.Hour), Last: t0.Add(3 * time.Hour), HoldUntil: t0.Add(9 * time.Hour)}})
	if n := load(); n != 2 {
		t.Errorf("Answers returned %d rows, want 2: a pending claim needs all of its own", n)
	}
	for hour, want := range map[int]int{8: 0, 9: 1} {
		rows, err := s.Addresses(ctx, identity.Keys{DueBy: t0.Add(time.Duration(hour) * time.Hour)})
		if err != nil || len(rows) != want {
			t.Errorf("claims due by hour %d: %v, %v; want %d", hour, rows, err, want)
		}
	}
}

func TestAliasesAreOneStepLong(t *testing.T) {
	t.Parallel()
	s := New()
	for _, a := range []identity.Alias{{Old: "d1", New: "d2"}, {Old: "d2", New: "d3"}} {
		if err := s.Commit(&identity.Changes{Aliases: []identity.Alias{a}}); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []identity.DeviceID{"d1", "d2", "d3"} {
		if got := s.Resolve(id); got != "d3" {
			t.Errorf("Resolve(%s) = %s, want d3", id, got)
		}
	}
}

func TestCurrentBindingsKeepsTheLastIPv4(t *testing.T) {
	t.Parallel()
	s := New()
	for i, ip := range []string{"192.0.2.1", "192.0.2.2", "2001:db8::1"} {
		s.PutBinding(identity.Binding{
			ID: identity.BindingID(ip), Addr: addr(ip), Device: "d1", OpenedAt: t0, LastObserved: t0.Add(time.Duration(i) * time.Minute),
			ClosedAt: t0.Add(time.Duration(5-i) * time.Hour), // when they ended doesn't matter
		})
	}
	rows, err := s.CurrentBindings(context.Background(), []identity.DeviceID{"d1"})
	if err != nil || len(rows) != 2 || rows[0].ID != "192.0.2.2" || rows[1].ID != "2001:db8::1" {
		t.Errorf("CurrentBindings = %v, %v; want the last of each family", rows, err)
	}
}

// A claim needs the last sweep of each range, however long ago it was.
func TestSweepsKeepsTheLastOfEachRange(t *testing.T) {
	t.Parallel()
	s := New()
	sweep := func(id, rng string, space identity.SpaceID, hour int) identity.Sweep {
		start := t0.Add(time.Duration(hour) * time.Hour)
		return identity.Sweep{
			ID: id, Range: rng, Space: space, Prefix: netip.MustParsePrefix("192.0.2.0/24"),
			StartedAt: start, FinishedAt: start.Add(time.Minute),
		}
	}
	if err := s.Commit(&identity.Changes{Sweeps: []identity.Sweep{
		sweep("a1", "a", "s1", 1), sweep("a2", "a", "s1", 2), sweep("b1", "b", "s1", 5), sweep("c1", "c", "s2", 5),
	}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Sweeps(context.Background(), "org1", []identity.SpaceID{"s1"}, t0.Add(4*time.Hour))
	if err != nil || len(rows) != 2 || rows[0].ID != "a2" || rows[1].ID != "b1" {
		t.Errorf("Sweeps = %v, %v; want a2 and b1", rows, err)
	}
}

// Evidence can concern a binding after its end: up to the end of its last freshness
// window, or to the last answer it was credited with.
func TestBindingsAtGoesByRelevance(t *testing.T) {
	t.Parallel()
	s, hour := New(), func(n int) time.Time { return t0.Add(time.Duration(n) * time.Hour) }
	for _, b := range []identity.Binding{
		{ID: "ended", ClosedAt: hour(1)},
		{ID: "window", ClosedAt: hour(1), Seen: []identity.Span{{Until: hour(3)}}},
		{ID: "answer", ClosedAt: hour(1), Sources: []identity.Source{{Last: hour(3)}}},
	} {
		b.Addr, b.OpenedAt = addr("192.0.2.1"), t0
		s.PutBinding(b)
	}
	load := func(since int) string {
		rows, err := s.BindingsAt(context.Background(), []identity.AddrSince{{Addr: addr("192.0.2.1"), Since: hour(since)}})
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, b := range rows {
			ids = append(ids, string(b.ID))
		}
		return strings.Join(ids, " ")
	}
	if got := load(2); got != "answer window" {
		t.Errorf("BindingsAt = %q, want the two that are still relevant", got)
	}
	// Whether anybody had the address since takes the last one that did, however old.
	if got := load(9); got != "answer" {
		t.Errorf("BindingsAt = %q, want the one that ended last, by ID", got)
	}
}

func TestInfrastructureMACs(t *testing.T) {
	t.Parallel()
	s := New()
	owned, added, other := identity.MustParseMAC("00:00:5e:00:53:01"), identity.MustParseMAC("00:00:5e:00:53:02"), identity.MustParseMAC("00:00:5e:00:53:03")
	s.AddInfrastructureMAC(added)
	for id, m := range map[identity.DeviceID]identity.MAC{"switch": owned, "host": other} {
		d := device(id, 1)
		d.MACs = []identity.DeviceMAC{{MAC: m}}
		if id == "switch" {
			d.Kind = identity.KindInfrastructure
		}
		s.PutDevice(d)
	}
	got, err := s.InfrastructureMACs(t.Context(), "org1", []identity.MAC{owned, added, other})
	if err != nil || !slices.Equal(got, []identity.MAC{owned, added}) {
		t.Errorf("got %v and %v, want the switch's own and the one that was added", got, err)
	}
}

// What's kept of routers' tables is returned the way identity.RouterLoader describes.
func TestRouterRows(t *testing.T) {
	t.Parallel()
	s, ctx := New(), context.Background()
	at := func(minute int) time.Time { return t0.Add(time.Duration(minute) * time.Minute) }
	r1, r2 := identity.Table{Router: "r1"}, identity.Table{Router: "r2", Context: "guest"}
	ch := &identity.Changes{Listings: []identity.Listing{
		{ID: "ended", Table: r1, Addr: addr("192.0.2.1"), First: at(0), Last: at(5), End: at(10)},
		{ID: "running", Table: r1, Addr: addr("192.0.2.2"), Floor: at(5), First: at(10), Last: at(15)},
		{ID: "elsewhere", Table: r2, Addr: addr("192.0.2.1"), First: at(7), Last: at(7)},
	}}
	for _, m := range []int{10, 0, 5, 15} { // in any order
		ch.PollTimes = append(ch.PollTimes, identity.PollTime{Table: r1, At: at(m)})
	}
	ch.PollTimes = append(ch.PollTimes, identity.PollTime{Table: r2, At: at(7)})
	ch.Unsettled = []identity.Unsettled{{Addr: addr("192.0.2.2"), Since: at(10)}}
	if err := s.Commit(ch); err != nil {
		t.Fatal(err)
	}
	if err := s.Check(); err != nil {
		t.Fatal(err)
	}

	times := func(since int) string {
		list, err := s.PollTimes(ctx, "org1", []identity.TableSince{{Table: r1, Since: at(since)}})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range list {
			out = append(out, p.At.Sub(t0).String())
		}
		return strings.Join(out, " ")
	}
	for since, want := range map[int]string{0: "0s 5m0s 10m0s 15m0s", 10: "5m0s 10m0s 15m0s", 12: "10m0s 15m0s", 99: "15m0s"} {
		if got := times(since); got != want {
			t.Errorf("polls since %d = %q, want %q: those from then on, and the one before", since, got, want)
		}
	}

	listed := func(addrs []identity.AddrKey, tables ...identity.TableSince) string {
		list, err := s.Listings(ctx, "org1", addrs, tables)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, l := range list {
			out = append(out, string(l.ID)+" until "+l.Last.Sub(t0).String())
		}
		return strings.Join(out, ", ")
	}
	if got := listed([]identity.AddrKey{addr("192.0.2.1")}); got != "elsewhere until 7m0s, ended until 5m0s" {
		t.Errorf("listings of an address = %q", got)
	}
	if got := listed(nil, identity.TableSince{Table: r1, Since: at(10)}); got != "running until 15m0s" {
		t.Errorf("listings of a table since it ended one = %q", got)
	}
	if got := listed(nil, identity.TableSince{Table: r1, Since: at(9)}); got != "ended until 5m0s, running until 15m0s" {
		t.Errorf("listings of a table since before that = %q", got)
	}

	// Only what's asked for, unless it's for the timer.
	for timer, want := range map[bool]int{false: 0, true: 1} {
		if list, err := s.Unsettled(ctx, "org1", []identity.AddrKey{addr("192.0.2.1")}, timer); err != nil || len(list) != want {
			t.Errorf("unsettled addresses (timer %v) = %v, %v", timer, list, err)
		}
	}
	if err := s.Commit(&identity.Changes{Settled: []identity.AddrKey{addr("192.0.2.2")}, RemoveListings: []identity.ListingID{"elsewhere"}}); err != nil {
		t.Fatal(err)
	}
	if list, err := s.Unsettled(ctx, "org1", nil, true); err != nil || len(list) != 0 {
		t.Errorf("after it settled: %v, %v", list, err)
	}

	s.ForgetPolls(at(12))
	if got := times(0); got != "15m0s" {
		t.Errorf("polls after cleaning up = %q", got)
	}
	if got := len(s.AllListings(addr("192.0.2.1"))) + len(s.AllListings(addr("192.0.2.2"))); got != 1 {
		t.Errorf("%d listings are left, want the running one", got)
	}
}

// Which of the two is done first can't matter, so nothing may be in both lists.
func TestCommitRefusesToSettleAndUnsettle(t *testing.T) {
	t.Parallel()
	u := identity.Unsettled{Addr: addr("192.0.2.1"), Since: t0}
	if err := New().Commit(&identity.Changes{Unsettled: []identity.Unsettled{u}, Settled: []identity.AddrKey{u.Addr}}); err == nil {
		t.Error("an address was settled and unsettled at once")
	}
}

func TestDaysOutliveAMerge(t *testing.T) {
	t.Parallel()
	s := New()
	s.PutDevice(device("d1", 1))
	s.PutDevice(device("d2", 1))
	day := func(n int) time.Time { return t0.AddDate(0, 0, n) }
	merged := device("d1", 2)
	merged.Status, merged.MergedInto = identity.StatusMerged, "d2"
	for _, ch := range []*identity.Changes{
		{Days: []identity.DeviceDay{{Device: "d1", Day: day(0)}, {Device: "d2", Day: day(2)}}},
		{Days: []identity.DeviceDay{{Device: "d1", Day: day(0)}, {Device: "d1", Day: day(2)}}},
		{
			Devices: []identity.DeviceChange{{Device: merged, BaseVersion: 1}},
			Aliases: []identity.Alias{{Old: "d1", New: "d2", At: t0}},
		},
	} {
		if err := s.Commit(ch); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := s.SeenOn("d2"), []time.Time{day(0), day(2)}; !slices.Equal(got, want) {
		t.Errorf("SeenOn = %v, want %v", got, want)
	}
	if got := len(s.Days()); got != 3 {
		t.Errorf("%d days are kept, want 3", got)
	}
}

// Asking for the newest ones as well returns those from one moment before the rest, and no more.
func TestNewestSightings(t *testing.T) {
	t.Parallel()
	k := addr("192.0.2.1")
	at := func(hour int, last byte) identity.Sighting {
		return identity.Sighting{Addr: k, MAC: identity.MAC{2, 0, 0, 0, 0, last}, At: t0.Add(time.Duration(hour) * time.Hour)}
	}
	s := New()
	all := []identity.Sighting{at(1, 1), at(2, 1), at(2, 2), at(5, 1)}
	if err := s.Commit(&identity.Changes{Sightings: all}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		since  int
		newest bool
		want   []identity.Sighting
	}{{4, false, all[3:]}, {4, true, all[1:]}, {1, true, all}, {6, false, nil}, {6, true, all[3:]}} {
		got, err := s.Sightings(context.Background(), []identity.AddrSince{{Addr: k, Since: t0.Add(time.Duration(tc.since) * time.Hour), Newest: tc.newest}})
		if err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("since hour %d, newest %t: %v, %v, want %v", tc.since, tc.newest, got, err, tc.want)
		}
	}
	s.WholeLogs = true
	if got, err := s.Sightings(context.Background(), []identity.AddrSince{{Addr: k, Since: t0.Add(6 * time.Hour)}}); err != nil || !slices.Equal(got, all) {
		t.Errorf("whole logs: %v, %v", got, err)
	}
}

// A device that leaves another one takes along what isn't loaded: the addresses that it had with its MACs, and
// those without one that were still going on. Its alias goes, and older ones lead to it again.
func TestCommitOfAParting(t *testing.T) {
	t.Parallel()
	s := New()
	mac, other := identity.MustParseMAC("00:00:5e:00:53:01"), identity.MustParseMAC("00:00:5e:00:53:02")
	stays, back, older := device("stays", 1), device("back", 1), device("older", 1)
	stays.MACs = []identity.DeviceMAC{{MAC: other}}
	back.MACs = []identity.DeviceMAC{{MAC: mac, ByHand: true}}
	older.Status, older.MergedInto = identity.StatusMerged, "back"
	for _, d := range []identity.Device{stays, back, older} {
		s.PutDevice(d)
	}
	for id, b := range map[identity.BindingID]identity.Binding{
		"with its MAC":   {MAC: mac, ClosedAt: t0.Add(time.Hour)},
		"with another":   {MAC: other, ClosedAt: t0.Add(time.Hour)},
		"over by then":   {ClosedAt: t0.Add(time.Hour)},
		"ended later":    {ClosedAt: t0.Add(3 * time.Hour)},
		"still going on": {},
	} {
		b.ID, b.Addr, b.Device, b.OpenedAt = id, addr("192.0.2.1"), "stays", t0
		s.PutBinding(b)
	}
	if err := s.Commit(&identity.Changes{Aliases: []identity.Alias{{Old: "back", New: "stays"}, {Old: "older", New: "stays"}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(&identity.Changes{Partings: []identity.Parting{{From: "stays", To: "back", Addrs: []identity.AddrKey{addr("192.0.2.1")}, Since: t0.Add(2 * time.Hour), Undone: true}}}); err != nil {
		t.Fatal(err)
	}
	var moved []string
	for _, b := range s.AllBindings() {
		if b.Device == "back" {
			moved = append(moved, string(b.ID))
		}
	}
	slices.Sort(moved)
	if want := []string{"ended later", "still going on", "with its MAC"}; !slices.Equal(moved, want) {
		t.Errorf("%q went along, want %q", moved, want)
	}
	if a, b := s.Resolve("back"), s.Resolve("older"); a != "back" || b != "back" {
		t.Errorf("they lead to %q and %q, want back for both", a, b)
	}
	s.Undecide("back")
	if d, _ := s.Device("back"); d.MACs[0].ByHand {
		t.Error("it's still marked, though nobody has decided anything about it any more")
	}
}

// A merge's record has all that evidence can still change of both devices, and of what had been merged into them. Once it's
// undone, a device that was only known by its address goes with whoever had that address when it joined.
func TestRecordOfAMerge(t *testing.T) {
	t.Parallel()
	s := New()
	stays, goes, part, joined := device("stays", 1), device("goes", 1), device("part", 1), device("joined", 1)
	part.Status, part.MergedInto = identity.StatusMerged, "goes"
	joined.Kind, joined.Status, joined.StatusAt, joined.MergedInto = identity.KindProvisional, identity.StatusMerged, t0.Add(3*time.Hour), "stays"
	for _, d := range []identity.Device{stays, goes, part, joined, device("else", 1)} {
		s.PutDevice(d)
	}
	for id, b := range map[identity.BindingID]identity.Binding{
		"a": {Device: "stays", Addr: addr("192.0.2.1")}, "b": {Device: "goes", Addr: addr("192.0.2.2")}, "c": {Device: "part", Addr: addr("192.0.2.3"), ClosedAt: t0.Add(time.Hour)}, "d": {Device: "else", Addr: addr("192.0.2.4")},
	} {
		b.ID, b.OpenedAt = id, t0
		s.PutBinding(b)
	}
	if err := s.Commit(&identity.Changes{Aliases: []identity.Alias{{Old: "part", New: "goes"}}, Days: []identity.DeviceDay{{Device: "stays", Day: t0}, {Device: "goes", Day: t0}}}); err != nil {
		t.Fatal(err)
	}
	rec := s.MergeRecord("stays", "goes")
	var held []string
	for _, b := range rec.Held {
		held = append(held, string(b.ID))
	}
	if !slices.Equal(held, []string{"a", "b", "c"}) || !slices.Equal(rec.Goes, []identity.DeviceID{"goes", "part"}) || len(rec.Days) != 1 {
		t.Errorf("the record has the bindings %q, the devices %q and %d days", held, rec.Goes, len(rec.Days))
	}
	if err := s.Commit(&identity.Changes{Aliases: []identity.Alias{{Old: "goes", New: "stays"}, {Old: "joined", New: "stays", Addr: addr("192.0.2.2")}}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Commit(&identity.Changes{Partings: []identity.Parting{{From: "stays", To: "goes", Undone: true, Recorded: true, Merged: t0.Add(2 * time.Hour), Took: []time.Time{t0}}}}); err != nil {
		t.Fatal(err)
	}
	if got := s.Resolve("joined"); got != "goes" {
		t.Errorf("the one that joined leads to %s", got)
	}
}
