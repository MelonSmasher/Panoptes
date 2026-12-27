//go:build integration

package inventory

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const org = identity.OrgID("acme")

var start = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)

// twin applies the same evidence to Postgres and to the engine's in-memory store, and fails
// the test as soon as anything differs: what the engine makes of it, or what's stored.
type twin struct {
	pool  *pgxpool.Pool
	store *Store
	mem   *identitytest.Store
	// Each side has an engine of its own, which gives out the same IDs in the same order.
	pg, ram *identity.Engine
	// merged are the merges that nobody has undone yet.
	merged []merge
	// log is what was done, for a failure's message.
	log []string
}

// merge is a device that was merged into another, and what it had.
type merge struct {
	old identity.DeviceID
	had identity.SplitOff
	was identity.Past
}

func newTwin(t testing.TB, pool *pgxpool.Pool) *twin {
	t.Helper()
	seed(t, pool)
	must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'r1', 'router-1', '203.0.113.1', 'hq', 'lan', 'east'), ('acme', 'r2', 'router-2', '203.0.113.2', 'hq', 'lan', 'east')`)
	engine := func() *identity.Engine {
		n := 0
		e, err := identity.New(identity.Config{
			NewID:  func() string { n++; return fmt.Sprintf("id-%06d", n) },
			Expiry: 3 * 24 * time.Hour, RandomizedExpiry: 24 * time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	return &twin{pool: pool, store: New(dbtest.AppOf(pool), Config{}), mem: identitytest.New(), pg: engine(), ram: engine()}
}

// do runs one operation on both sides. It returns what changed, or the error if it was the
// same one on both.
func (w *twin) do(t testing.TB, what string, op func(*identity.Engine, identity.Loader) (*identity.Changes, error)) (*identity.Changes, error) {
	t.Helper()
	w.log = append(w.log, what)
	want, wantErr := op(w.ram, w.mem)
	if wantErr == nil {
		if err := w.mem.Commit(want); err != nil {
			t.Fatalf("%s: in memory: %v", what, err)
		}
		w.touch(want)
	}
	runs := 0
	var failed error // why it did
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		if runs++; runs > 1 {
			t.Fatalf("%s: the transaction ran again, though nobody else is there: %v", what, failed)
		}
		got, err := op(w.pg, tx)
		if err != nil {
			return err
		}
		if diff := cmp.Diff(want, got, equate...); diff != "" {
			t.Fatalf("%s: Postgres led to other changes than memory (-memory +postgres):\n%s", what, diff)
		}
		failed = tx.Write(ctx, got)
		return failed
	})
	if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) {
		t.Fatalf("%s: Postgres says %v, memory %v", what, err, wantErr)
	}
	return want, wantErr
}

func (w *twin) apply(t testing.TB, what string, b identity.Batch) *identity.Changes {
	t.Helper()
	ch, err := w.do(t, what, func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
		st, err := e.Load(t.Context(), l, b)
		if err != nil {
			return nil, err
		}
		return e.Apply(st, b)
	})
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return ch
}

func (w *twin) cover(t testing.TB, id string, c identity.Coverage) {
	t.Helper()
	w.mem.PutCoverage(c)
	must(t, w.pool, `INSERT INTO arp_coverage (org_id, range_id, covered_from, covered_until, address_space_id, cidr, skipped, sweep_interval)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`, org, id, c.From, timeOrNull(c.Until), c.Space, c.Prefix, append([]netip.Prefix{}, c.Skipped...), c.Interval)
}

var equate = []cmp.Option{
	// It only applies to slices and maps. Asked about every field, it takes half of the comparison's time.
	cmp.FilterPath(func(p cmp.Path) bool {
		k := p.Last().Type().Kind()
		return k == reflect.Slice || k == reflect.Map
	}, cmpopts.EquateEmpty()),
	cmp.Comparer(func(a, b netip.Addr) bool { return a == b }),
	cmp.Comparer(func(a, b netip.Prefix) bool { return a == b }),
}

// touch does in memory what a transaction does for the search index: a device whose address is in dispute gets a
// new version, though nothing in its own rows has changed.
func (w *twin) touch(ch *identity.Changes) {
	done := map[identity.DeviceID]bool{"": true}
	for _, d := range ch.Devices {
		done[d.Device.ID] = done[d.Device.ID] || d.Reindex
	}
	for _, x := range ch.Disputes {
		if x.Addr == (identity.AddrKey{}) {
			continue
		}
		for _, id := range []identity.DeviceID{x.Device, x.Other} {
			if d, ok := w.mem.Device(id); ok && !done[id] {
				d.Version, d.IndexedLastSeen = d.Version+1, d.LastSeen
				w.mem.PutDevice(d)
				done[id] = true
			}
		}
	}
}

// contents is every row that the engine cares about.
type contents struct {
	Devices   []identity.Device
	Bindings  []identity.Binding
	Addresses []identity.Address
	Answers   map[identity.AddrKey][]identity.Answer
	// PollTimes, Listings and Unsettled are what's kept of the routers' caches.
	PollTimes []identity.PollTime
	Listings  []identity.Listing
	Unsettled []identity.Unsettled
	Days      []identity.DeviceDay
}

// routerCaches are the routers' in the stories.
var routerCaches = []identity.Table{{Router: "r1"}, {Router: "r1", Context: "vrf lab"}, {Router: "r2"}}

func (c *contents) routers(ctx context.Context, l identity.RouterLoader) (err error) {
	var all []identity.TableSince
	for _, t := range routerCaches {
		all = append(all, identity.TableSince{Table: t})
	}
	if c.PollTimes, err = l.PollTimes(ctx, org, all); err != nil {
		return err
	}
	if c.Listings, err = l.Listings(ctx, org, nil, all); err != nil {
		return err
	}
	c.Unsettled, err = l.Unsettled(ctx, org, nil, true)
	return err
}

func (w *twin) memory() contents {
	c := contents{Devices: w.mem.AllDevices(), Bindings: w.mem.AllBindings(), Answers: map[identity.AddrKey][]identity.Answer{}, Days: w.mem.Days()}
	for _, a := range w.mem.AllAddresses() {
		if !blank(a) {
			c.Addresses = append(c.Addresses, a)
		}
		if list := w.mem.Record(a.Key); len(list) > 0 {
			c.Answers[a.Key] = list
		}
	}
	_ = c.routers(context.Background(), w.mem) // it can't fail
	return c
}

// blank reports whether an address record says nothing. Postgres has some of those: they're
// what gets locked.
func blank(a identity.Address) bool {
	return cmp.Equal(a, identity.Address{Key: a.Key}, equate...)
}

func (w *twin) postgres(t testing.TB) contents {
	t.Helper()
	c := contents{Answers: map[identity.AddrKey][]identity.Answer{}}
	err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) (err error) {
		if err := c.routers(ctx, tx); err != nil {
			return err
		}
		var keys identity.Keys
		rows, err := tx.Query(ctx, `SELECT address_space_id, ip FROM addresses WHERE org_id = $1`, org)
		if keys.Addrs, err = collect(rows, err, "keys", func(row pgx.CollectableRow) (k identity.AddrKey, err error) {
			return k, row.Scan((*string)(&k.Space), &k.IP)
		}); err != nil {
			return err
		}
		all, err := tx.Addresses(ctx, keys)
		if err != nil {
			return err
		}
		var from []identity.AddrSince
		for _, a := range all {
			if !blank(a) {
				c.Addresses = append(c.Addresses, a)
			}
			from = append(from, identity.AddrSince{Addr: a.Key})
		}
		answers, err := tx.Answers(ctx, from)
		if err != nil {
			return err
		}
		slices.SortFunc(answers, func(a, b identity.Answer) int { return a.At.Compare(b.At) })
		for _, a := range answers {
			c.Answers[a.Addr] = append(c.Answers[a.Addr], a)
		}
		if c.Bindings, err = tx.BindingsAt(ctx, from); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT device_id, day FROM device_days WHERE org_id = $1 ORDER BY device_id COLLATE "C", day`, org)
		if c.Days, err = collect(rows, err, "days", pgx.RowToStructByPos[identity.DeviceDay]); err != nil {
			return err
		}
		rows, err = tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1`, org)
		ids, err := collect(rows, err, "IDs", pgx.RowTo[string])
		if err != nil {
			return err
		}
		c.Devices, err = tx.Devices(ctx, org, nil, each(ids, func(id string) identity.DeviceID { return identity.DeviceID(id) }))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// compare checks that both sides hold the same rows, and that they make sense.
func (w *twin) compare(t testing.TB) {
	t.Helper()
	sorted := append([]cmp.Option{cmpopts.SortSlices(func(a, b identity.Name) bool {
		return a.Source+identity.NameSource(a.MAC.String())+identity.NameSource(a.Space) < b.Source+identity.NameSource(b.MAC.String())+identity.NameSource(b.Space)
	})}, equate...)
	if diff := cmp.Diff(w.memory(), w.postgres(t), sorted...); diff != "" {
		t.Fatalf("after %q, Postgres holds other rows than memory (-memory +postgres):\n%s", w.log[max(0, len(w.log)-5):], diff)
	}
	if err := w.mem.Check(); err != nil {
		t.Fatalf("after %q: %v", w.log, err)
	}
}

// ---------------------------------------------------------------- property test

// Environment variables that point the property test at other seeds, and at more of them.
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

func number(t *testing.T, name string, def uint64) uint64 {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// Property: whatever happens, and in whatever order it's heard of, the engine comes to the
// same conclusions on top of Postgres as it does on top of its in-memory store.
func TestIntegrationPropertyPostgresAgreesWithMemory(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 6); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			story(t, s)
		})
	}
}

var (
	macs = each([]string{
		"00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03",
		"02:00:5e:00:53:04", "da:00:5e:00:53:05", // randomized
		"00:00:5e:00:01:07", "00:00:5e:00:01:08", // virtual gateways
		"52:54:00:00:53:06",
	}, identity.MustParseMAC)
	ips = each([]string{
		"192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.10", "198.51.100.11", "2001:db8::10", "2001:db8::11", "192.0.2.255",
	}, netip.MustParseAddr)
	methods = []identity.Method{
		identity.MethodARPSweep, identity.MethodARPRefresh, identity.MethodNeighborTable, identity.MethodARP, identity.MethodND,
		identity.MethodDHCP, identity.MethodMDNS, identity.MethodSNMPNeighbors, identity.MethodIPv6Probe,
	}
)

func pick[T any](r *rand.Rand, list []T) T { return list[r.IntN(len(list))] }

func story(t *testing.T, s uint64) {
	r := rand.New(rand.NewPCG(s, 0x70616e6f))
	w := newTwin(t, dbtest.NewBeside(t, dbtest.Usual).Seen)
	// Some of its addresses are in a network for visitors.
	guests := func(_ identity.SpaceID, ip netip.Addr) identity.Place {
		if ip.AsSlice()[len(ip.AsSlice())-1]%4 == 1 {
			return identity.Place{Visitors: "guests"}
		}
		return identity.Place{Ordinary: ip.Is4()}
	}
	w.pg, w.ram = w.pg.Visiting(guests, 0), w.ram.Visiting(guests, 0)
	attached, routed := netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24")
	w.cover(t, "r1", identity.Coverage{Space: "lan", Prefix: attached, Interval: 30 * time.Minute, From: start, Until: start.Add(5 * 24 * time.Hour)})
	w.cover(t, "r1", identity.Coverage{Space: "lan", Prefix: attached, Interval: 20 * time.Minute, From: start.Add(5 * 24 * time.Hour), Skipped: []netip.Prefix{netip.MustParsePrefix("192.0.2.12/32")}})
	w.cover(t, "r2", identity.Coverage{Space: "lab", Prefix: attached, Interval: time.Hour, From: start})

	now, sweeps := start, 0
	var sent []identity.Batch
	for step := range 120 {
		now = now.Add(time.Duration(1+r.IntN(40)) * time.Minute)
		if r.IntN(25) == 0 {
			now = now.Add(time.Duration(r.IntN(40)) * time.Hour)
		}
		switch n := r.IntN(100); {
		case n < 8 && len(sent) > 0:
			b := pick(r, sent)
			b.Now = now
			w.apply(t, "an old batch, again", b)
		case n < 16:
			w.apply(t, "a timer", identity.Batch{Org: org, Now: now})
		case n < 24:
			w.absence(t, r, now)
		case n < 30:
			w.operate(t, r, now)
		default:
			b := w.batch(r, now, &sweeps, attached, routed)
			sent = append(sent, b)
			w.apply(t, fmt.Sprintf("batch %d", step), b)
		}
		if step%10 == 9 {
			w.compare(t)
		}
	}
	w.compare(t)
}

// batch makes up evidence, most of it recent.
func (w *twin) batch(r *rand.Rand, now time.Time, sweeps *int, attached, routed netip.Prefix) identity.Batch {
	at := func() time.Time {
		late := time.Duration(r.IntN(10)) * time.Minute
		if r.IntN(8) == 0 {
			late = time.Duration(r.IntN(48)) * time.Hour
		}
		return now.Add(-late).Add(time.Duration(r.IntN(1000)) * time.Microsecond)
	}
	b := identity.Batch{Org: org, Now: now}
	space := func() identity.SpaceID {
		if r.IntN(5) == 0 {
			return "lab"
		}
		return "lan"
	}
	for range r.IntN(8) {
		o := identity.Observation{
			Space: space(), Site: pick(r, []identity.SiteID{"hq", "branch", ""}), IP: pick(r, ips), MAC: pick(r, macs), Method: pick(r, methods),
			Reporter: pick(r, []string{"east", "west"}), ObservedAt: at(), ReceivedAt: now, Interval: pick(r, []time.Duration{0, 5 * time.Minute, 30 * time.Minute}),
			Baseline: r.IntN(6) == 0,
		}
		if r.IntN(3) == 0 {
			o.MAC, o.Method, o.NoBindingSource = identity.MAC{}, identity.MethodIPSweep, routed.Contains(o.IP)
		}
		b.Observations = append(b.Observations, o)
	}
	for range r.IntN(3) {
		n := identity.NameObservation{
			Space: space(), Source: pick(r, []identity.NameSource{identity.NameDHCP, identity.NameMDNS, identity.NameNetBIOS}),
			Name: pick(r, []string{"alpha", "beta.local", "Gamma"}), Reporter: "east", ObservedAt: at(), ReceivedAt: now, Reflected: r.IntN(6) == 0,
		}
		if n.Source == identity.NameMDNS {
			n.IP = pick(r, ips)
		} else {
			n.MAC = pick(r, macs)
		}
		b.Names = append(b.Names, n)
	}
	for range r.IntN(3) {
		l := identity.LookupObservation{
			Space: space(), IP: pick(r, ips), Reporter: pick(r, []string{"east", "west"}), LookedUpAt: at(), ReceivedAt: now,
			Outcome: pick(r, []identity.Outcome{identity.LookupNames, identity.LookupNoName, identity.LookupFailed}),
		}
		if l.Outcome == identity.LookupNames {
			l.Names = []string{pick(r, []string{"a.example.com", "b.example.com."}), "c.example.com"}
		}
		b.Lookups = append(b.Lookups, l)
	}
	if r.IntN(3) == 0 {
		*sweeps++
		from := at()
		s := identity.Sweep{
			ID: fmt.Sprintf("sweep-%d", *sweeps), Range: "r1", Space: "lan", Prefix: attached,
			StartedAt: from, FinishedAt: from.Add(time.Minute), ReceivedFrom: now, ReceivedUntil: now,
		}
		if r.IntN(4) == 0 {
			s.Range, s.Space = "r2", "lab"
		}
		if r.IntN(4) == 0 {
			s.Skipped = []netip.Prefix{netip.MustParsePrefix("192.0.2.11/32")}
		}
		b.Sweeps = append(b.Sweeps, s)
	}
	for range max(0, r.IntN(4)-1) {
		p := identity.CachePoll{Table: pick(r, routerCaches), StartedAt: at(), ReceivedAt: now, Interval: 5 * time.Minute, Baseline: r.IntN(6) == 0}
		for _, ip := range ips {
			if r.IntN(3) > 0 {
				x := identity.CacheEntry{Space: "lan", Site: pick(r, []identity.SiteID{"hq", "branch", ""}), IP: ip, MAC: pick(r, macs[:4])}
				if p.Table.Context != "" {
					x.Space = "lab"
				}
				p.Entries = append(p.Entries, x)
			}
		}
		b.CachePolls = append(b.CachePolls, p)
	}
	if r.IntN(3) == 0 {
		b.Chances = append(b.Chances, identity.Chance{Space: "lan", Prefix: routed, Since: at()})
	}
	return b
}

// absence closes some bindings, and marks the devices that have none left as stale.
func (w *twin) absence(t testing.TB, r *rand.Rand, now time.Time) {
	t.Helper()
	a := identity.Absence{Org: org}
	open := map[identity.DeviceID]int{}
	for _, b := range w.mem.AllBindings() {
		if !b.Open() {
			continue
		}
		open[b.Device]++
		if r.IntN(3) == 0 && !b.Contested {
			a.Closed = append(a.Closed, identity.Closure{Binding: b.ID, Addr: b.Addr, At: b.LastObserved.Add(time.Hour)})
			open[b.Device]--
		}
	}
	for _, d := range w.mem.AllDevices() {
		if d.Status == identity.StatusActive && open[d.ID] == 0 && r.IntN(2) == 0 {
			a.Stale = append(a.Stale, identity.Staleness{Device: d.ID, At: now})
		}
	}
	if _, err := w.do(t, "absence", func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
		st, err := e.LoadAbsence(t.Context(), l, a)
		if err != nil {
			return nil, err
		}
		return e.ApplyAbsence(st, a, now)
	}); err != nil {
		t.Fatal(err)
	}
}

// operate does something that a user or a periodic job would.
func (w *twin) operate(t testing.TB, r *rand.Rand, now time.Time) {
	t.Helper()
	all := w.mem.AllDevices()
	if len(all) == 0 {
		return
	}
	one, two := pick(r, all), pick(r, all)
	var op func(e *identity.Engine, st *identity.State) (*identity.Changes, error)
	what, ids := "", []identity.DeviceID{one.ID}
	had := identity.SplitOff{}
	for _, m := range one.MACs {
		had.MACs = append(had.MACs, identity.OwnedMAC{MAC: m.MAC, Space: m.Space})
	}
	for _, b := range w.mem.AllBindings() {
		if b.Device == one.ID && b.MAC.IsZero() && !slices.Contains(had.Addrs, b.Addr) {
			had.Addrs = append(had.Addrs, b.Addr)
		}
	}
	n := r.IntN(5)
	switch n {
	case 3:
		if len(w.merged) == 0 {
			return
		}
		i := r.IntN(len(w.merged))
		last := w.merged[i]
		w.merged = slices.Delete(w.merged, i, i+1)
		into, _ := w.mem.Device(w.mem.Resolve(last.old))
		last.had = last.had.Left(each(into.MACs, func(m identity.DeviceMAC) identity.OwnedMAC { return identity.OwnedMAC{MAC: m.MAC, Space: m.Space} }))
		old, _ := w.mem.Device(last.old)
		if r.IntN(8) == 0 {
			last.was.Record = nil // from before there were any
		}
		_, _ = w.do(t, "an undone merge", func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
			st, err := e.LoadUnmerge(t.Context(), l.(identity.UndoLoader), org, into.ID, last.old, last.was.Record, old.StatusAt)
			if err != nil {
				return nil, err
			}
			return e.Unmerge(st, last.old, last.had, last.was, now)
		})
		return
	case 0, 4:
		what, ids = "a merge", append(ids, two.ID)
		op = func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
			return e.Merge(st, one.ID, two.ID, now)
		}
	case 1:
		if len(one.MACs) == 0 {
			return
		}
		m, space := pick(r, one.MACs), pick(r, []identity.SpaceID{"", "lab"})
		what = "a split"
		op = func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
			_, ch, err := e.Split(st, one.ID, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: m.MAC, Space: space}}}, now)
			return ch, err
		}
	default:
		what = "expiry"
		for _, d := range all {
			ids = append(ids, d.ID)
		}
		op = func(e *identity.Engine, st *identity.State) (*identity.Changes, error) { return e.Expire(st, now) }
	}
	past := two.Past(&one)
	// One that is a part of another device by now can't be merged, so nobody asks for a record.
	if n%4 == 0 && one.ID != two.ID && one.Status != identity.StatusMerged && two.Status != identity.StatusMerged {
		past.Record = w.mem.MergeRecord(two.ID, one.ID)
		if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			rec, err := tx.Record(ctx, two.ID, one.ID)
			if err != nil {
				return err
			}
			if diff := cmp.Diff(past.Record, &rec.Record, equate...); diff != "" {
				t.Fatalf("the record of a merge is another one in Postgres (-memory +postgres):\n%s", diff)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// An operation that isn't possible fails in the same way on both sides, and changes nothing.
	_, err := w.do(t, what, func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
		st, err := e.LoadDevices(t.Context(), l, org, ids...)
		if err != nil {
			return nil, err
		}
		return op(e, st)
	})
	if n%4 == 0 && err == nil {
		w.merged = append(w.merged, merge{one.ID, had, past})
	}
}

// ---------------------------------------------------------------- the rows themselves

// fill sets every field below v to something that isn't zero. A field that the engine grows
// is then in the test below by itself, and fails it until it's stored.
func fill(v reflect.Value, n *int) {
	*n++
	switch x := v.Addr().Interface().(type) {
	case *time.Time:
		*x = start.Add(time.Duration(*n) * time.Minute)
		return
	case *netip.Addr:
		*x = netip.AddrFrom4([4]byte{192, 0, 2, byte(*n)})
		return
	case *netip.Prefix:
		*x = netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(*n)}), 32)
		return
	case *identity.MAC:
		*x = identity.MAC{0, 0, 0x5e, 0, 0x53, byte(*n)}
		return
	case *time.Duration:
		*x = time.Duration(*n) * time.Second
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			fill(v.Field(i), n)
		}
	case reflect.Slice:
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fill(v.Index(0), n)
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), n)
		}
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fill(v.Elem(), n)
	case reflect.String:
		v.SetString(fmt.Sprintf("s%d", *n))
	case reflect.Int64:
		v.SetInt(int64(*n))
	case reflect.Bool:
		v.SetBool(true)
	default:
		panic(fmt.Sprintf("fill: %s", v.Type()))
	}
}

func filled[T any]() T {
	var v T
	n := 0
	fill(reflect.ValueOf(&v).Elem(), &n)
	return v
}

func TestIntegrationEveryFieldIsStored(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})

	other := identity.Device{ID: "other", Org: org, Version: 1, Kind: identity.KindProvisional, Status: identity.StatusActive, StatusAt: start, FirstSeen: start, LastSeen: start, IndexedLastSeen: start}
	dev := filled[identity.Device]()
	// What has to be right for the tables to take it.
	dev.ID, dev.Org, dev.Kind, dev.Status, dev.MergedInto, dev.Site = "dev", org, identity.KindMAC, identity.StatusMerged, other.ID, "hq"
	dev.LastSeen = dev.FirstSeen.Add(time.Hour)
	dev.Names[0].Source = identity.NameDHCP

	key := identity.AddrKey{Space: "lan", IP: ips[0]}
	open := filled[identity.Binding]()
	open.ID, open.Addr, open.Device, open.ClosedAt, open.CloseReason = "open", key, other.ID, time.Time{}, ""
	closed := filled[identity.Binding]()
	closed.ID, closed.Addr, closed.Device, closed.Contested = "closed", key, "dev", false
	closed.CloseReason, closed.ClosedAt = identity.CloseTaken, closed.OpenedAt.Add(time.Hour)

	addr := filled[identity.Address]()
	addr.Key, addr.Provisional = key, ""
	addr.Router, addr.Answered, addr.Failed, addr.Polled, addr.Shared, addr.Jobs = "", time.Time{}, time.Time{}, false, nil, nil // the engine never writes these
	claimed := identity.Address{Key: identity.AddrKey{Space: "lan", IP: ips[1]}, Provisional: other.ID}

	answer := filled[identity.Answer]()
	answer.Addr = key
	sighting := filled[identity.Sighting]()
	sighting.Addr = key
	sweep := filled[identity.Sweep]()
	sweep.Space, sweep.Prefix, sweep.Skipped = "lan", netip.MustParsePrefix("192.0.2.0/24"), []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")}
	sweep.ReceivedFrom, sweep.ReceivedUntil = time.Time{}, time.Time{} // they're left out
	must(t, pool, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'r1', 'router-1', '203.0.113.1', 'hq', 'lan')`)
	listing := filled[identity.Listing]()
	listing.Table.Router, listing.Addr = "r1", key
	running := listing
	running.ID, running.End = "running", time.Time{}
	polled := identity.PollTime{Table: listing.Table, At: running.Last}
	unsettled := filled[identity.Unsettled]()
	unsettled.Addr, unsettled.Announced = key, "dev"

	ch := &identity.Changes{
		Devices:   []identity.DeviceChange{{Device: other}, {Device: dev}},
		Bindings:  []identity.Binding{open, closed},
		Addresses: []identity.Address{addr, claimed}, AddAnswers: []identity.Answer{answer},
		Sightings: []identity.Sighting{sighting}, Sweeps: []identity.Sweep{sweep},
		PollTimes: []identity.PollTime{polled}, Listings: []identity.Listing{listing, running}, Unsettled: []identity.Unsettled{unsettled},
	}
	if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		// We built the changes by hand. Lock both addresses as Engine.Load
		// would before writing any devices or MACs.
		locked, err := tx.Addresses(ctx, identity.Keys{Org: org, Addrs: []identity.AddrKey{key, claimed.Key}})
		if err != nil {
			return err
		}
		if len(locked) != len(ch.Addresses) {
			return fmt.Errorf("locked %d addresses, want %d", len(locked), len(ch.Addresses))
		}
		return tx.Write(ctx, ch)
	}); err != nil {
		t.Fatal(err)
	}
	must(t, pool, `UPDATE devices SET notes = 'by the window' WHERE device_id = 'dev'`) // which makes it curated

	err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		same := func(what string, want, got any, err error) {
			t.Helper()
			if err != nil {
				t.Errorf("%s: %v", what, err)
			} else if diff := cmp.Diff(want, got, equate...); diff != "" {
				t.Errorf("%s (-written +read):\n%s", what, diff)
			}
		}
		addrs, err := tx.Addresses(ctx, identity.Keys{Org: org, Addrs: []identity.AddrKey{claimed.Key, key}})
		same("addresses", []identity.Address{addr, claimed}, addrs, err)
		devices, err := tx.Devices(ctx, org, []identity.MAC{dev.MACs[0].MAC}, []identity.DeviceID{other.ID, "nobody"})
		same("devices", []identity.Device{dev, other}, devices, err)
		long := []identity.AddrSince{{Addr: key, Since: start}}
		bindings, err := tx.BindingsAt(ctx, long)
		same("bindings", []identity.Binding{closed, open}, bindings, err)
		answers, err := tx.Answers(ctx, long)
		same("answers", []identity.Answer{answer}, answers, err)
		sightings, err := tx.Sightings(ctx, long)
		same("sightings", []identity.Sighting{sighting}, sightings, err)
		sweeps, err := tx.Sweeps(ctx, org, []identity.SpaceID{"lan"}, start.Add(100*24*time.Hour)) // only because it's the newest
		same("sweeps", []identity.Sweep{sweep}, sweeps, err)
		cache := []identity.TableSince{{Table: listing.Table, Since: polled.At.Add(time.Hour)}} // the newest one before that
		polls, err := tx.PollTimes(ctx, org, cache)
		same("when routers were polled", []identity.PollTime{polled}, polls, err)
		listings, err := tx.Listings(ctx, org, []identity.AddrKey{key}, nil)
		slices.SortFunc(listings, func(a, b identity.Listing) int { return b.End.Compare(a.End) })
		same("everything that routers list at an address", []identity.Listing{listing, running}, listings, err)
		listings, err = tx.Listings(ctx, org, nil, cache)
		same("what a router lists now", []identity.Listing{running}, listings, err)
		held, err := tx.Unsettled(ctx, org, []identity.AddrKey{key}, false)
		same("unsettled addresses", []identity.Unsettled{unsettled}, held, err)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The newest sweep of a range counts, however long ago it was. Older ones only do if they're recent.
func TestIntegrationNewestSweepsCount(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	for _, s := range []struct {
		id, rng, space string
		hour           int
	}{
		{"office-1", "office", "lan", 1}, {"office-20", "office", "lan", 20}, {"office-30", "office", "lan", 30},
		{"annex-1", "annex", "lan", 1}, {"annex-2", "annex", "lan", 2}, {"annex-2-too", "annex", "lan", 2},
		{"lab-1", "lab", "lab", 1},
		{"moved-1", "moved", "lan", 1}, {"moved-2", "moved", "lab", 2}, // its newest one is of another network
	} {
		must(t, d.App, `INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
			VALUES ('acme', $1, $2, $3, '192.0.2.0/24', $4::timestamptz, $4::timestamptz + interval '1 minute')`, s.id, s.rng, s.space, start.Add(time.Duration(s.hour)*time.Hour))
	}
	store := New(d.App, Config{})
	if err := store.Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		list, err := tx.Sweeps(ctx, "acme", []identity.SpaceID{"lan"}, start.Add(10*time.Hour))
		var got []string
		for _, s := range list {
			got = append(got, s.ID)
		}
		if want := []string{"annex-2", "annex-2-too", "office-20", "office-30"}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- transactions

func seen(mac identity.MAC, ip netip.Addr, at time.Time) identity.Batch {
	return identity.Batch{Org: org, Now: at, Observations: []identity.Observation{{
		Space: "lan", Site: "hq", IP: ip, MAC: mac, Method: identity.MethodARP, Reporter: "east", ObservedAt: at, ReceivedAt: at,
	}}}
}

func realEngine(t testing.TB) *identity.Engine {
	t.Helper()
	n := 0
	e, err := identity.New(identity.Config{NewID: func() string { n++; return fmt.Sprintf("%s-%d", t.Name()[:8], n) }})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func applyTo(ctx context.Context, e *identity.Engine, tx *Tx, b identity.Batch) error {
	st, err := e.Load(ctx, tx, b)
	if err != nil {
		return err
	}
	ch, err := e.Apply(st, b)
	if err != nil {
		return err
	}
	return tx.Write(ctx, ch)
}

// The events and index triggers go into the outbox and the events log with the change, or not
// at all.
func TestIntegrationEventsGoWithTheChange(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store, engine := New(dbtest.AppOf(pool), Config{Vendor: func(identity.MAC) string { return "Example Corp" }}), realEngine(t)
	broken := errors.New("broken")
	counts := func(want ...int) {
		t.Helper()
		for i, table := range []string{"devices", "bindings", "events", "outbox"} {
			var n int
			if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != want[i] {
				t.Errorf("there are %d %s, want %d", n, table, want[i])
			}
		}
	}
	b := seen(macs[0], ips[0], start)
	err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		if err := applyTo(ctx, engine, tx, b); err != nil {
			return err
		}
		return broken
	})
	if !errors.Is(err, broken) {
		t.Fatalf("Update: %v, want the function's own error", err)
	}
	counts(0, 0, 0, 0)

	if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error { return applyTo(ctx, engine, tx, b) }); err != nil {
		t.Fatal(err)
	}
	counts(1, 1, 1, 2)

	var id, device, typ, outboxID, vendor string
	var raw, payload []byte
	if err := pool.QueryRow(t.Context(), `SELECT e.event_id, e.device_id, e.type, e.event, o.id, o.payload, m.vendor
		FROM events e, outbox o, device_macs m WHERE o.subject LIKE 'evt.%'`).Scan(&id, &device, &typ, &raw, &outboxID, &payload, &vendor); err != nil {
		t.Fatal(err)
	}
	var ev eventsv1.Event
	if err := proto.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if typ != "device.new" || wire.EventType(&ev) != typ || ev.GetEventId() != id || ev.GetDeviceId() != device || !ev.GetOccurredAt().AsTime().Equal(start) {
		t.Errorf("the events log has %s %s for %s: %v", typ, id, device, &ev)
	}
	if outboxID != id || string(payload) != string(raw) {
		t.Error("the outbox has another event than the log")
	}
	if vendor != "Example Corp" {
		t.Errorf("the vendor is %q", vendor)
	}
}

// Two transactions want the same new MAC, or the same address, at the same time. One waits
// for the other, and then works with what it left behind.
func TestIntegrationConcurrentUpdatesTakeTurns(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	const writers = 4
	done := make(chan error, writers)
	for n := range writers {
		go func() {
			ids := 0
			engine, err := identity.New(identity.Config{NewID: func() string { ids++; return fmt.Sprintf("w%d-%d", n, ids) }})
			if err != nil {
				done <- err
				return
			}
			store := New(dbtest.AppOf(pool), Config{})
			for i := range 25 {
				b := seen(macs[(n+i)%3], ips[i%2], start.Add(time.Duration(i*writers+n)*time.Minute))
				if err := store.Update(context.Background(), org, func(ctx context.Context, tx *Tx) error { return applyTo(ctx, engine, tx, b) }); err != nil {
					done <- fmt.Errorf("writer %d, batch %d: %w", n, i, err)
					return
				}
			}
			done <- nil
		}()
	}
	for range writers {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	var devices, macRows, news, triggers int
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM devices), (SELECT count(*) FROM device_macs),
		(SELECT count(*) FROM events WHERE type = 'device.new'), (SELECT count(DISTINCT subject) FROM outbox WHERE subject LIKE 'idx.%')`).
		Scan(&devices, &macRows, &news, &triggers); err != nil {
		t.Fatal(err)
	}
	if devices != 3 || macRows != 3 || news != 3 || triggers != 3 {
		t.Errorf("%d devices, %d MACs, %d device.new events and triggers for %d devices, want 3 of each", devices, macRows, news, triggers)
	}
	// Nobody's evidence was lost: every sighting is in the devices' times and sightings.
	var sightings int
	var last time.Time
	if err := pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM sightings), (SELECT max(last_seen) FROM devices)`).Scan(&sightings, &last); err != nil {
		t.Fatal(err)
	}
	if want := start.Add((25*writers - 1) * time.Minute); sightings != 25*writers || !last.Equal(want) {
		t.Errorf("%d sightings, the last at %v, want %d and %v", sightings, last, 25*writers, want)
	}
}

// Someone who changes a device without taking its lock first is noticed by the version.
func TestIntegrationUpdateNoticesAnotherVersion(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store, engine := New(dbtest.AppOf(pool), Config{}), realEngine(t)
	b := seen(macs[0], ips[0], start)
	if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error { return applyTo(ctx, engine, tx, b) }); err != nil {
		t.Fatal(err)
	}
	runs := 0
	err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		runs++
		b := seen(macs[0], ips[1], start.Add(time.Hour))
		st, err := engine.Load(ctx, tx, b)
		if err != nil {
			return err
		}
		ch, err := engine.Apply(st, b)
		if err != nil {
			return err
		}
		if runs == 1 {
			ch.Devices[0].BaseVersion++ // as if it had moved on
		}
		return tx.Write(ctx, ch)
	})
	if err != nil || runs != 2 {
		t.Errorf("Update ran %d times and returned %v, want 2 and no error", runs, err)
	}
}

// Evidence that's older than the newest is news about how a device was seen, and not about the
// device itself.
func TestIntegrationUnchangedDevicesAreLeftAlone(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store, engine := New(dbtest.AppOf(pool), Config{}), realEngine(t)
	versions := func() (device, mac string) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT d.xmin::text, m.xmin::text FROM public.devices d JOIN public.device_macs m USING (org_id, device_id) WHERE org_id = 'acme'`).Scan(&device, &mac); err != nil {
			t.Fatal(err)
		}
		return device, mac
	}
	take := func(at time.Time, method identity.Method) {
		t.Helper()
		b := seen(macs[0], ips[0], at)
		b.Observations[0].Method = method
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error { return applyTo(ctx, engine, tx, b) }); err != nil {
			t.Fatal(err)
		}
	}
	take(start, identity.MethodARPSweep)
	take(start.Add(time.Minute), identity.MethodARPSweep)
	device, mac := versions()
	take(start.Add(30*time.Second), identity.MethodARP)
	after, macAfter := versions()
	if after != device {
		t.Error("the device was written again as it was")
	}
	if macAfter == mac {
		t.Error("who has seen the MAC isn't up to date")
	}
	take(start.Add(2*time.Minute), identity.MethodARP)
	if now, _ := versions(); now == device {
		t.Error("the device doesn't have when it was last seen")
	}
}

// What users said about a device outlives a merge, and so does what it announced.
func TestIntegrationMergeKeepsWhatUsersSaid(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	w := newTwin(t, pool)
	w.apply(t, "two devices", identity.Batch{Org: org, Now: start, Observations: append(seen(macs[0], ips[0], start).Observations, seen(macs[1], ips[1], start).Observations...)})
	all := w.mem.AllDevices()
	from, into := all[0].ID, all[1].ID
	must(t, pool, `UPDATE devices SET known = true, notes = 'printer' WHERE device_id = $1`, from)
	must(t, pool, `UPDATE devices SET notes = 'second floor' WHERE device_id = $1`, into)
	for _, x := range [][]any{{from, "a"}, {from, "b"}, {into, "b"}} {
		must(t, pool, `INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', $1, $2)`, x...)
	}
	const service = `INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
		VALUES ('acme', $1, 'mdns', 'tcp', $2, 'x', 'lan', '192.0.2.10', $3, 'east', $4, $4)`
	must(t, pool, service, from, 80, "newer", start.Add(time.Hour))
	must(t, pool, service, into, 80, "older", start)
	must(t, pool, service, from, 631, "only", start)

	if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		st, err := w.pg.LoadDevices(ctx, tx, org, from, into)
		if err != nil {
			return err
		}
		ch, err := w.pg.Merge(st, from, into, start.Add(2*time.Hour))
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	}); err != nil {
		t.Fatal(err)
	}
	var known bool
	var notes, tags, services, alias string
	if err := pool.QueryRow(t.Context(), `SELECT known, notes,
			(SELECT string_agg(tag, ',' ORDER BY tag) FROM device_tags WHERE device_id = d.device_id),
			(SELECT string_agg(port || ' ' || data, ',' ORDER BY port) FROM passive_services WHERE device_id = d.device_id),
			(SELECT new_device_id FROM device_aliases WHERE old_device_id = $2)
		FROM devices d WHERE device_id = $1`, into, from).Scan(&known, &notes, &tags, &services, &alias); err != nil {
		t.Fatal(err)
	}
	if !known || notes != "second floor\n\nprinter" || tags != "a,b" || services != "80 newer,631 only" || alias != string(into) {
		t.Errorf("the device that's left: known=%v notes=%q tags=%s services=%q, and the alias leads to %s", known, notes, tags, services, alias)
	}
}

// Once a merge is undone, what each device announced is its own again, and a polled device lets go of the
// addresses that aren't its own. An older merge leads where it did before.
func TestIntegrationUndoneMergeGivesEverythingBack(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	w := newTwin(t, pool)
	b := identity.Batch{Org: org, Now: start}
	for i := range 3 {
		b.Observations = append(b.Observations, seen(macs[i], ips[i], start).Observations...)
	}
	w.apply(t, "three devices", b)
	var ids []identity.DeviceID
	for _, m := range macs[:3] {
		for _, d := range w.mem.AllDevices() {
			if d.MACs[0].MAC == m {
				ids = append(ids, d.ID)
			}
		}
	}
	first, old, into := ids[0], ids[1], ids[2]
	for i, id := range ids {
		must(t, pool, `INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
			VALUES ('acme', $1, 'mdns', 'tcp', $2, 'x', 'lan', $3, '', 'east', $4, $4)`, id, 80+i, ips[i], start)
	}
	both := func(what string, ids []identity.DeviceID, op func(*identity.Engine, *identity.State) (*identity.Changes, error)) {
		t.Helper()
		if _, err := w.do(t, what, func(e *identity.Engine, l identity.Loader) (*identity.Changes, error) {
			st, err := e.LoadDevices(t.Context(), l, org, ids...)
			if err != nil {
				return nil, err
			}
			return op(e, st)
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		w.compare(t)
	}
	both("the first merge", ids[:2], func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
		return e.Merge(st, first, old, start.Add(time.Hour))
	})
	both("the second merge", ids[1:], func(e *identity.Engine, st *identity.State) (*identity.Changes, error) {
		return e.Merge(st, old, into, start.Add(2*time.Hour))
	})
	must(t, pool, `UPDATE infrastructure_devices SET device_id = $1 WHERE infrastructure_device_id = 'r1'`, into)
	must(t, pool, `UPDATE addresses SET router_device_id = $1 WHERE ip = ANY($2)`, into, ips[1:3])
	rows := func() string {
		t.Helper()
		var s string
		if err := pool.QueryRow(t.Context(), `SELECT concat_ws('; ',
			(SELECT string_agg(old_device_id || ' is ' || new_device_id, ', ' ORDER BY old_device_id) FROM device_aliases),
			(SELECT string_agg(port || ' of ' || device_id, ', ' ORDER BY port) FROM passive_services),
			(SELECT string_agg(host(ip) || ' of ' || router_device_id, ', ' ORDER BY ip) FROM addresses WHERE router_device_id IS NOT NULL))`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if got, want := rows(), fmt.Sprintf("%s is %s, %s is %s; 80 of %s, 81 of %s, 82 of %s; 192.0.2.11 of %s, 192.0.2.12 of %s", first, into, old, into, into, into, into, into, into); got != want {
		t.Errorf("while they're one: %s\nwant %s", got, want)
	}
	if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		st, err := w.pg.LoadDevices(ctx, tx, org, old)
		if err != nil {
			return err
		}
		ch, err := w.pg.Unmerge(st, old, identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: macs[0]}, {MAC: macs[1]}}}, identity.Past{}, start.Add(3*time.Hour))
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := rows(), fmt.Sprintf("%s is %s; 80 of %s, 81 of %s, 82 of %s; 192.0.2.12 of %s", first, old, old, old, into, into); got != want {
		t.Errorf("after the second merge was undone: %s\nwant %s", got, want)
	}

	decided := func() (n int) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM device_macs WHERE by_hand`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := decided(); n != 3 {
		t.Errorf("a user has decided about %d MACs, want 3", n)
	}
	if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error { return tx.Undecide(ctx, old, into) }); err != nil {
		t.Fatal(err)
	}
	if n := decided(); n != 0 {
		t.Errorf("a user has decided about %d MACs, though that was taken back", n)
	}
}

// Whatever goes by a MAC address follows whoever has that after a split, and what goes by an address whoever had it then:
// also the history, and what a device that was merged before had until then.
func TestIntegrationHistoryGoesAlong(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	w := newTwin(t, pool)
	at := func(hours int) time.Time { return start.Add(time.Duration(hours) * time.Hour) }
	b := identity.Batch{Org: org, Now: at(0)}
	for i := range 2 {
		b.Observations = append(b.Observations, seen(macs[i], ips[i], at(0)).Observations...)
	}
	w.apply(t, "two devices", b)
	owner := func(m identity.MAC) (id identity.DeviceID) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT device_id FROM device_macs WHERE mac = $1`, m.String()).Scan((*string)(&id)); err != nil {
			t.Fatal(err)
		}
		return id
	}
	one, two := owner(macs[0]), owner(macs[1])
	// The second one was at 198.51.100.10 before, long ago, and 198.51.100.11 a while ago. The first one was at both in between.
	for i, x := range []struct {
		table, ip string
		device    identity.DeviceID
		mac       identity.MAC
		from, to  int
	}{
		{"binding_history", "198.51.100.10", two, macs[1], -90, -80}, {"binding_history", "198.51.100.10", one, macs[0], -70, -60},
		{"bindings", "198.51.100.11", two, macs[1], -30, -20}, {"binding_history", "198.51.100.11", one, macs[0], -50, -40},
	} {
		only, value := ", earlier_macs, lookups", ", '{}', '[]'"
		if x.table == "bindings" {
			only, value = ", generation, relevant_until, last_bound, source_interval", ", 1, $6, $6, '15 minutes'"
		}
		must(t, pool, `INSERT INTO `+x.table+` (org_id, binding_id, address_space_id, ip, mac, device_id, opened_at, closed_at, close_reason, last_observed, sources`+only+`)
			VALUES ('acme', $1, 'lan', $2::text::inet, $3::text::macaddr, $4, $5, $6, 'absent', $6, '[]'`+value+`)`,
			fmt.Sprintf("old-%d", i), x.ip, x.mac.String(), x.device, at(x.from), at(x.to))
	}
	service := func(id identity.DeviceID, port int, ip string, hour int) {
		must(t, pool, `INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
			VALUES ('acme', $1, 'mdns', 'tcp', $2, 'x', 'lan', $3::text::inet, '', 'east', $4, $4)`, id, port, ip, at(hour))
		must(t, pool, `INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
			VALUES ('acme', $1, 'mdns', 'tcp', $2, 'x', 'lan', $3::text::inet, '', '{}', 'east', $4, $4, $4, 'expired')`, id, port, ip, at(hour))
	}
	service(two, 1, "198.51.100.10", -85)
	service(one, 2, "198.51.100.10", -65)
	service(two, 3, "198.51.100.11", -25)
	service(one, 4, ips[0].String(), 0)
	service(two, 5, ips[1].String(), 0)
	for _, x := range []struct {
		id  identity.DeviceID
		mac identity.MAC
	}{{one, macs[0]}, {two, macs[1]}} {
		must(t, pool, `INSERT INTO device_name_history (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $2::text::macaddr, 'lan', 'old', 'east', $3, $3)`,
			x.id, x.mac.String(), at(-10))
	}
	whose := func() string {
		t.Helper()
		var s string
		if err := pool.QueryRow(t.Context(), `WITH leads AS (SELECT d.device_id AS id, coalesce(a.new_device_id, d.device_id) AS here FROM devices d LEFT JOIN device_aliases a ON a.old_device_id = d.device_id)
			SELECT string_agg(what || ' of ' || here, ', ' ORDER BY what) FROM (
				SELECT host(ip) || ' ' || opened_at::text AS what, device_id AS id FROM bindings UNION ALL SELECT host(ip) || ' ' || opened_at::text, device_id FROM binding_history
				UNION ALL SELECT 'service ' || port, device_id FROM passive_services UNION ALL SELECT 'old service ' || port, device_id FROM passive_service_history
				UNION ALL SELECT 'name of ' || mac, device_id FROM device_name_history) x JOIN leads USING (id)`).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	op := func(what string, op func(*identity.State) (*identity.Changes, error), ids ...identity.DeviceID) {
		t.Helper()
		if err := w.store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			st, err := w.pg.LoadDevices(ctx, tx, org, ids...)
			if err != nil {
				return err
			}
			ch, err := op(st)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		}); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	was := whose()
	if !strings.Contains(was, string(one)) || !strings.Contains(was, string(two)) {
		t.Fatalf("before, it's %s", was)
	}
	off := identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: macs[1]}}}
	op("merging them", func(st *identity.State) (*identity.Changes, error) { return w.pg.Merge(st, two, one, at(1)) }, one, two)
	if got := whose(); strings.Contains(got, "of "+string(two)) {
		t.Errorf("while they're one: %s", got)
	}
	var made identity.DeviceID
	op("splitting it", func(st *identity.State) (ch *identity.Changes, err error) {
		made, ch, err = w.pg.Split(st, one, off, at(2))
		return ch, err
	}, one)
	if got, want := whose(), strings.ReplaceAll(was, string(two), string(made)); got != want {
		t.Errorf("after a split: %s\nwant %s", got, want)
	}
	op("undoing the split", func(st *identity.State) (*identity.Changes, error) { return w.pg.Merge(st, made, one, at(3)) }, one, made)
	op("undoing the merge", func(st *identity.State) (*identity.Changes, error) {
		return w.pg.Unmerge(st, two, off, identity.Past{}, at(4))
	}, two)
	if got := whose(); got != was {
		t.Errorf("after both are undone: %s\nwant %s", got, was)
	}
}

// In the middle of a contest, the engine asks for what was seen lately, and for the newest before that. Two hosts can
// have been seen at the same moment.
func TestIntegrationNewestSightingsBefore(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	seed(t, d.App)
	start := time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)
	for _, s := range []struct {
		ip, mac string
		hour    int
	}{
		{"192.0.2.1", "02:00:00:00:00:0a", 1},
		{"192.0.2.1", "02:00:00:00:00:0a", 30}, {"192.0.2.1", "02:00:00:00:00:0b", 30}, // on another day, so perhaps in another partition
		{"192.0.2.1", "02:00:00:00:00:0b", 60},
		{"192.0.2.2", "02:00:00:00:00:0c", 2}, {"192.0.2.2", "02:00:00:00:00:0c", 60},
		{"192.0.2.3", "02:00:00:00:00:0d", 70},
	} {
		must(t, d.App, `INSERT INTO sightings (org_id, address_space_id, ip, seen_at, mac) VALUES ('acme', 'lan', $1, $2, $3)`, s.ip, start.Add(time.Duration(s.hour)*time.Hour), s.mac)
	}
	addr := func(ip string) identity.AddrKey { return identity.AddrKey{Space: "lan", IP: netip.MustParseAddr(ip)} }
	since := start.Add(50 * time.Hour)
	store := New(d.App, Config{})
	if err := store.Update(t.Context(), "acme", func(ctx context.Context, tx *Tx) error {
		list, err := tx.Sightings(ctx, []identity.AddrSince{
			{Addr: addr("192.0.2.1"), Since: since, Newest: true}, {Addr: addr("192.0.2.2"), Since: since},
			{Addr: addr("192.0.2.3"), Since: since, Newest: true}, {Addr: addr("192.0.2.4"), Since: since, Newest: true},
		})
		var got []string
		for _, s := range list {
			got = append(got, fmt.Sprintf("%s %s %v", s.Addr.IP, s.MAC, s.At.Sub(start).Hours()))
		}
		slices.Sort(got)
		want := []string{
			"192.0.2.1 02:00:00:00:00:0a 30", "192.0.2.1 02:00:00:00:00:0b 30", "192.0.2.1 02:00:00:00:00:0b 60",
			"192.0.2.2 02:00:00:00:00:0c 60", "192.0.2.3 02:00:00:00:00:0d 70",
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("sightings (-want +got):\n%s", diff)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
