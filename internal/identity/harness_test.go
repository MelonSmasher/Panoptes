package identity_test

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
)

// Test addresses. The universal MACs are from the documentation block.
const (
	macA = "00:00:5e:00:53:0a"
	macB = "00:00:5e:00:53:0b"
	macC = "00:00:5e:00:53:0c"
	// macC2 is a third host for the tests in which macC is a switch's.
	macC2 = "00:00:5e:00:53:0d"
	// phone and phone2 are randomized.
	phone  = "da:a1:19:00:00:01"
	phone2 = "da:a1:19:00:00:02"
	vrrp   = "00:00:5e:00:01:07"

	ip1 = "192.0.2.1"
	ip2 = "192.0.2.2"
	ip3 = "192.0.2.3"
	v6a = "2001:db8::a"
	v6b = "2001:db8::b"
)

// window is the freshness window of everything a test observes, unless it says otherwise.
const window = 30 * time.Minute

// t0 is two hours before midnight, so that the tests see two days.
var t0 = time.Date(2026, 1, 5, 22, 0, 0, 0, time.UTC)

// at returns the time a number of minutes into the test.
func at(minute int) time.Time { return t0.Add(time.Duration(minute) * time.Minute) }

func key(ip string) identity.AddrKey { return keyIn("s1", ip) }

func keyIn(space identity.SpaceID, ip string) identity.AddrKey {
	return identity.AddrKey{Space: space, IP: netip.MustParseAddr(ip)}
}

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func mac(s string) identity.MAC { return identity.MustParseMAC(s) }

type option func(*identity.Observation)

func inSpace(id identity.SpaceID) option { return func(o *identity.Observation) { o.Space = id } }
func atSite(id identity.SiteID) option   { return func(o *identity.Observation) { o.Site = id } }
func by(reporter string) option          { return func(o *identity.Observation) { o.Reporter = reporter } }
func receivedAt(minute int) option {
	return func(o *identity.Observation) { o.ReceivedAt = at(minute) }
}
func every(d time.Duration) option { return func(o *identity.Observation) { o.Interval = d } }
func baseline() option             { return func(o *identity.Observation) { o.Baseline = true } }

// saw is a row that pairs an IP (or "") with a MAC, received as it happened.
func saw(m identity.Method, minute int, ip, hw string, opts ...option) identity.Observation {
	o := identity.Observation{
		Space: "s1", Site: "site1", Link: "vlan10", Method: m, Reporter: "eye1",
		ObservedAt: at(minute), ReceivedAt: at(minute), Interval: window,
	}
	if ip != "" {
		o.IP = netip.MustParseAddr(ip)
	}
	if hw != "" {
		o.MAC = mac(hw)
	}
	for _, f := range opts {
		f(&o)
	}
	return o
}

// arp is a reply to an ARP sweep.
func arp(minute int, ip, hw string, opts ...option) identity.Observation {
	return saw(identity.MethodARPSweep, minute, ip, hw, opts...)
}

// answer is an address that answered an IP sweep, in a range that has a binding source.
func answer(minute int, ip string, opts ...option) identity.Observation {
	return saw(identity.MethodIPSweep, minute, ip, "", opts...)
}

// noSource says that nothing in the range can supply a MAC.
func noSource() option { return func(o *identity.Observation) { o.NoBindingSource = true } }

// lab is an engine with an inventory.
type lab struct {
	*testing.T
	eng    *identity.Engine
	store  *identitytest.Store
	events []identity.Event // everything emitted so far
	ids    int
	// past is what devices were like before others were merged into them, by those.
	past map[identity.DeviceID]identity.Past
}

func newLab(t *testing.T, configure ...func(*identity.Config)) *lab {
	t.Helper()
	l := &lab{T: t, store: identitytest.New(), past: map[identity.DeviceID]identity.Past{}}
	cfg := identity.Config{NewID: func() string {
		l.ids++
		return fmt.Sprintf("id%04d", l.ids)
	}}
	for _, f := range configure {
		f(&cfg)
	}
	eng, err := identity.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.eng = eng
	return l
}

// run loads the state for a batch and applies it, without writing anything.
func (l *lab) run(b identity.Batch) *identity.Changes {
	l.Helper()
	st, err := l.eng.Load(context.Background(), l.store, b)
	if err != nil {
		l.Fatalf("Load: %v", err)
	}
	ch, err := l.eng.Apply(st, b)
	if err != nil {
		l.Fatalf("Apply: %v", err)
	}
	return ch
}

// batch applies a batch the way ingest does, then checks the inventory. Delivery is at
// least once, so it also checks that the same batch again changes nothing.
func (l *lab) batch(b identity.Batch) *identity.Changes {
	l.Helper()
	ch := l.run(b)
	l.commit(ch)
	if again := l.run(b); !again.Empty() {
		l.Fatalf("applying the same batch twice changed something: %s", show(again))
	}
	return ch
}

func (l *lab) commit(ch *identity.Changes) {
	l.Helper()
	if err := l.store.Commit(ch); err != nil {
		l.Fatalf("Commit: %v", err)
	}
	if err := l.store.Check(); err != nil {
		l.Fatalf("the inventory is broken: %v\nafter %s", err, show(ch))
	}
	l.events = append(l.events, ch.Events...)
}

// apply applies observations as one batch, processed when the last one is received.
func (l *lab) apply(obs ...identity.Observation) *identity.Changes {
	l.Helper()
	b := identity.Batch{Org: "org1", Observations: obs}
	for _, o := range obs {
		if o.ReceivedAt.After(b.Now) {
			b.Now = o.ReceivedAt
		}
	}
	return l.batch(b)
}

// sweepOf is a complete ARP sweep of the test network, a minute long.
func sweepOf(started int) identity.Sweep {
	return identity.Sweep{
		ID: fmt.Sprintf("sweep-%d", started), Range: "range1", Space: "s1", Prefix: prefix("192.0.2.0/24"),
		StartedAt: at(started), FinishedAt: at(started + 1),
	}
}

// cycle reports an ARP sweep that found nobody new.
func (l *lab) cycle(started, now int) *identity.Changes {
	l.Helper()
	return l.batch(identity.Batch{Org: "org1", Now: at(now), Sweeps: []identity.Sweep{sweepOf(started)}})
}

// provisional returns an address's provisional device.
func (l *lab) provisional(ip string) identity.Device {
	l.Helper()
	d, ok := l.store.Device(l.store.Address(key(ip)).Provisional)
	if !ok {
		l.Fatalf("%s has no provisional device", ip)
	}
	return d
}

func (l *lab) byID(id identity.DeviceID) identity.Device {
	l.Helper()
	d, ok := l.store.Device(id)
	if !ok {
		l.Fatalf("no device %s", id)
	}
	return d
}

// seenOn lists the days on which a device was seen. The test starts on day 0.
func (l *lab) seenOn(id identity.DeviceID) string {
	var out []string
	for _, d := range l.store.SeenOn(id) {
		out = append(out, fmt.Sprint(int(d.Sub(t0.Truncate(24*time.Hour)).Hours()/24)))
	}
	return strings.Join(out, " ")
}

// record lists the minutes of the answers on an address's record.
func (l *lab) record(ip string) string {
	var out []string
	for _, a := range l.store.Record(key(ip)) {
		out = append(out, fmt.Sprint(int(a.At.Sub(t0).Minutes())))
	}
	return strings.Join(out, " ")
}

// names applies some names as one batch.
func (l *lab) names(names ...identity.NameObservation) *identity.Changes {
	l.Helper()
	b := identity.Batch{Org: "org1", Names: names}
	for _, n := range names {
		if n.ReceivedAt.After(b.Now) {
			b.Now = n.ReceivedAt
		}
	}
	return l.batch(b)
}

// named is a name for the device with a MAC, or for whoever has an address.
func named(src identity.NameSource, minute int, who, name string) identity.NameObservation {
	n := identity.NameObservation{
		Space: "s1", Source: src, Name: name, Reporter: "eye1", ObservedAt: at(minute), ReceivedAt: at(minute),
	}
	if ip, err := netip.ParseAddr(who); err == nil {
		n.IP = ip
	} else {
		n.MAC = mac(who)
	}
	return n
}

// looked is a reverse DNS lookup by eye1. Without names, the server said there are none.
func looked(minute int, ip string, names ...string) identity.LookupObservation {
	o := identity.LookupObservation{
		Space: "s1", IP: netip.MustParseAddr(ip), Reporter: "eye1", LookedUpAt: at(minute), ReceivedAt: at(minute),
		Outcome: identity.LookupNames, Names: names,
	}
	if len(names) == 0 {
		o.Outcome = identity.LookupNoName
	}
	return o
}

// lookups applies some lookups as one batch.
func (l *lab) lookups(list ...identity.LookupObservation) *identity.Changes {
	l.Helper()
	b := identity.Batch{Org: "org1", Lookups: list}
	for _, o := range list {
		if o.ReceivedAt.After(b.Now) {
			b.Now = o.ReceivedAt
		}
	}
	return l.batch(b)
}

// merge and split are the user's operations.
func (l *lab) merge(from, into identity.DeviceID, minute int) (*identity.Changes, error) {
	l.Helper()
	return l.mergeWith(l.eng.Merge, from, into, minute)
}

func (l *lab) mergeWith(merge func(*identity.State, identity.DeviceID, identity.DeviceID, time.Time) (*identity.Changes, error), from, into identity.DeviceID, minute int) (*identity.Changes, error) {
	l.Helper()
	stays, _ := l.store.Device(into)
	goes, _ := l.store.Device(from)
	was := stays.Past(&goes)
	was.Record = l.store.MergeRecord(into, from)
	l.past[from] = was
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", from, into)
	if err != nil {
		l.Fatalf("LoadDevices: %v", err)
	}
	ch, err := merge(st, from, into, at(minute))
	if err == nil {
		l.commit(ch)
	}
	return ch, err
}

func (l *lab) split(id identity.DeviceID, hw string, space identity.SpaceID, minute int) (identity.DeviceID, *identity.Changes, error) {
	l.Helper()
	st, err := l.eng.LoadDevices(context.Background(), l.store, "org1", id)
	if err != nil {
		l.Fatalf("LoadDevices: %v", err)
	}
	made, ch, err := l.eng.Split(st, id, part(hw, space), at(minute))
	if err == nil {
		l.commit(ch)
	}
	return made, ch, err
}

// part is one MAC, as what's split off.
func part(hw string, space identity.SpaceID) identity.SplitOff {
	return identity.SplitOff{MACs: []identity.OwnedMAC{{MAC: mac(hw), Space: space}}}
}

// unmerge undoes a merge. It gives a device back what it had before, as far as that's still there.
func (l *lab) unmerge(old identity.DeviceID, off identity.SplitOff, minute int) (*identity.Changes, error) {
	l.Helper()
	st, err := l.eng.LoadUnmerge(context.Background(), l.store, "org1", l.store.Resolve(old), old, l.past[old].Record, l.byID(old).StatusAt)
	if err != nil {
		l.Fatalf("LoadUnmerge: %v", err)
	}
	ch, err := l.eng.Unmerge(st, old, off, l.past[old], at(minute))
	if err == nil {
		l.commit(ch)
	}
	return ch, err
}

func show(ch *identity.Changes) string { return fmt.Sprintf("%+v", *ch) }

// device returns the device that owns a MAC.
func (l *lab) device(hw string) identity.Device {
	l.Helper()
	d, ok := l.find(hw)
	if !ok {
		l.Fatalf("no device has MAC %s", hw)
	}
	return d
}

func (l *lab) find(hw string) (identity.Device, bool) {
	for _, d := range l.store.AllDevices() {
		if slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool { return m.MAC == mac(hw) }) {
			return d, true
		}
	}
	return identity.Device{}, false
}

// holder returns an address's open binding.
func (l *lab) holder(ip string) identity.Binding {
	l.Helper()
	b, ok := l.store.Holder(key(ip))
	if !ok {
		l.Fatalf("nobody holds %s", ip)
	}
	return b
}

// history prints an address's bindings in order, as "0a[0-30]" with minutes for closed ones
// and "0a[0-]" for the open one, named by the MAC's last octet.
func (l *lab) history(ip string) string {
	var rows []identity.Binding
	for _, b := range l.store.AllBindings() {
		if b.Addr == key(ip) {
			rows = append(rows, b)
		}
	}
	slices.SortStableFunc(rows, func(a, b identity.Binding) int { return a.OpenedAt.Compare(b.OpenedAt) })
	var out []string
	for _, b := range rows {
		name, end := "ip", ""
		if !b.MAC.IsZero() {
			name = b.MAC.String()[15:]
		}
		if !b.Open() {
			end = fmt.Sprint(int(b.ClosedAt.Sub(t0).Minutes()))
		}
		out = append(out, fmt.Sprintf("%s[%d-%s]", name, int(b.OpenedAt.Sub(t0).Minutes()), end))
	}
	return strings.Join(out, " ")
}

// closeAbsent closes an address's binding the way the absence rules do.
func (l *lab) closeAbsent(ip string, minute int) *identity.Changes {
	l.Helper()
	b := l.holder(ip)
	return l.absence(minute, identity.Absence{Closed: []identity.Closure{{Binding: b.ID, Addr: b.Addr, At: at(minute)}}})
}

// goStale marks a device stale the way the absence rules do.
func (l *lab) goStale(id identity.DeviceID, minute int) *identity.Changes {
	l.Helper()
	return l.absence(minute, identity.Absence{Stale: []identity.Staleness{{Device: id, At: at(minute)}}})
}

func (l *lab) absence(minute int, a identity.Absence) *identity.Changes {
	l.Helper()
	a.Org = "org1"
	st, err := l.eng.LoadAbsence(context.Background(), l.store, a)
	if err != nil {
		l.Fatalf("LoadAbsence: %v", err)
	}
	ch, err := l.eng.ApplyAbsence(st, a, at(minute))
	if err != nil {
		l.Fatalf("ApplyAbsence: %v", err)
	}
	l.commit(ch)
	return ch
}

// types lists the types of some events, in order.
func types(events []identity.Event) string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, strings.TrimPrefix(string(e.Type), "device."))
	}
	return strings.Join(out, " ")
}

func (l *lab) want(what string, got, want any) {
	l.Helper()
	if d := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Addr{}), cmpopts.EquateEmpty()); d != "" {
		l.Errorf("%s (-want +got):\n%s", what, d)
	}
}
