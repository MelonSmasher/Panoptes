package absence_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/identitytest"
)

const (
	macA = "00:00:5e:00:53:0a"
	macB = "00:00:5e:00:53:0b"

	ip1 = "192.0.2.1"
	ip2 = "192.0.2.2"
	v6a = "2001:db8::a"
)

// interval is how often a test's sweeps run, and freshness the default freshness interval.
const (
	interval  = 30 * time.Minute
	freshness = time.Hour
)

var t0 = time.Date(2026, 1, 5, 0, 0, 0, 0, time.UTC)

// at returns the time a number of minutes into the test.
func at(minute int) time.Time { return t0.Add(time.Duration(minute) * time.Minute) }

func minute(t time.Time) int { return int(t.Sub(t0).Minutes()) }

func key(ip string) identity.AddrKey {
	return identity.AddrKey{Space: "s1", IP: netip.MustParseAddr(ip)}
}

func mac(s string) identity.MAC { return identity.MustParseMAC(s) }

// world is an inventory with the absence rules at work on it.
type world struct {
	*identitytest.Store
	eng   *identity.Engine
	rules *absence.Rules
	ids   int

	runs    []absence.Run
	watches []absence.Watch
	gaps    []absence.Gap
	posts   []absence.Post
	others  map[absence.Speaker]bool
	answers map[identity.AddrKey]absence.Answer
	events  []identity.Event

	ruleSince time.Time
	states    time.Time                  // since when it counts whom the router reaches
	mute      bool                       // the router doesn't tell
	telling   map[string]absence.Telling // since when each router tells
	every     time.Duration              // how often a router is read
	constant  bool                       // the router calls everybody reachable
	says      map[string]string          // the same for single routers, by reporter: "mute", "constant", or it tells
	outside   bool                       // the addresses aren't in any range yet
	stated    map[string]time.Time       // since when it's told of an entry, by router and address
	asked     time.Time                  // the earliest time from which runs, watches or gaps were wanted
	long      []absence.Glimpse          // from before the test
}

var (
	_ absence.Loader        = (*world)(nil)
	_ absence.PostLoader    = (*world)(nil)
	_ absence.SpeakerLoader = (*world)(nil)
	_ absence.GlimpseLoader = (*world)(nil)
	_ absence.ReachLoader   = (*world)(nil)
)

func (w *world) Glimpses(_ context.Context, _ identity.OrgID, ids []identity.DeviceID, methods []identity.Method, since time.Time) (map[identity.DeviceID][]absence.Glimpse, error) {
	out := map[identity.DeviceID][]absence.Glimpse{}
	for _, b := range w.AllBindings() {
		for _, s := range b.Sources {
			if slices.Contains(ids, b.Device) && b.Addr.IP.Is4() && slices.Contains(methods, s.Method) && s.Last.After(since) {
				out[b.Device] = append(out[b.Device], absence.Glimpse{Space: b.Addr.Space, IP: b.Addr.IP, MAC: b.MAC, Reporter: s.Reporter, Last: s.Last})
			}
		}
	}
	for _, g := range w.long {
		if d, known := w.owner(g.MAC.String()); known && slices.Contains(ids, d.ID) {
			out[d.ID] = append(out[d.ID], g)
		}
	}
	return out, nil
}

func (w *world) Reached(_ context.Context, _ identity.OrgID, bindings []identity.Binding) (map[identity.BindingID]absence.Reach, error) {
	out := map[identity.BindingID]absence.Reach{}
	for _, b := range bindings {
		var o absence.Reach
		for _, l := range w.AllListings(b.Addr) {
			if l.MAC != b.MAC {
				continue
			}
			sign := w.LastReached(l.Table, b.Addr, b.MAC)
			x := w.telling[l.Table.Router]
			if from := w.stated[l.Table.Router+b.Addr.IP.String()]; from.IsZero() {
				x.From = time.Time{}
			} else if from.After(x.From) && !x.From.IsZero() {
				x.From = from
			}
			if x.Router = l.Table.Router; l.End.IsZero() {
				o.Routers = append(o.Routers, x)
			} else if open := slices.ContainsFunc(w.AllListings(b.Addr), func(o identity.Listing) bool { return o.Table == l.Table && o.MAC == l.MAC && o.End.IsZero() }); open {
				// it has it again
			} else if before := l.End.Add(-absence.StillThere); x.From.IsZero() || x.From.After(before) || !x.Reached.After(before) {
				o.Forgotten = later(o.Forgotten, l.End) // it had kept it until then
			}
			if sign.After(o.Last) {
				o.Last = sign
			}
		}
		if len(o.Routers) > 0 {
			out[b.ID] = o
		}
	}
	return out, nil
}

func (w *world) SpeakForOthers(context.Context, identity.OrgID, []identity.MAC) (map[absence.Speaker]bool, error) {
	return w.others, nil
}

func (w *world) Posts(context.Context, identity.OrgID) ([]absence.Post, error) { return w.posts, nil }

func newWorld() (*world, error) {
	w := &world{Store: identitytest.New(), answers: map[identity.AddrKey]absence.Answer{}}
	var err, err2 error
	w.eng, err = identity.New(identity.Config{NewID: func() string {
		w.ids++
		return fmt.Sprintf("id%04d", w.ids)
	}})
	w.rules, err2 = absence.New(absence.Config{})
	w.PutCoverage(identity.Coverage{
		Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"), Interval: interval, From: t0.Add(-time.Hour),
	})
	return w, errors.Join(err, err2)
}

func (w *world) Bindings(_ context.Context, q absence.Query) ([]identity.Binding, error) {
	var out []identity.Binding
	for _, b := range w.AllBindings() {
		if q.Selects(b) {
			out = append(out, b)
		}
	}
	return out, nil
}

func (w *world) Devices(_ context.Context, org identity.OrgID, ids []identity.DeviceID, quietSince time.Time) ([]identity.Device, error) {
	var out []identity.Device
	for _, d := range w.AllDevices() {
		holds := slices.ContainsFunc(w.AllBindings(), func(b identity.Binding) bool { return b.Device == d.ID && b.Open() })
		quiet := !quietSince.IsZero() && d.Status == identity.StatusActive && !d.LastSeen.After(quietSince) && !holds
		if d.Org == org && (quiet || slices.Contains(ids, d.ID)) {
			out = append(out, d)
		}
	}
	return out, nil
}

func (w *world) Runs(_ context.Context, _ identity.OrgID, near []absence.Near) ([]absence.Run, error) {
	for _, n := range near {
		w.wanted(n.Since)
	}
	var out []absence.Run
	for _, r := range w.runs {
		if slices.ContainsFunc(near, func(n absence.Near) bool {
			return n.Space == r.Space && n.Prefix.Overlaps(r.Prefix) && !r.FinishedAt.Before(n.Since)
		}) {
			out = append(out, r)
		}
	}
	return out, nil
}

func (w *world) Answers(_ context.Context, _ identity.OrgID, addrs []identity.AddrKey) ([]absence.Answer, error) {
	var out []absence.Answer
	for _, k := range addrs {
		if a, ok := w.answers[k]; ok {
			out = append(out, a)
		}
	}
	return out, nil
}

func (w *world) wanted(since time.Time) {
	if w.asked.IsZero() || since.Before(w.asked) {
		w.asked = since
	}
}

func (w *world) Watches(_ context.Context, _ identity.OrgID, since time.Time) ([]absence.Watch, error) {
	w.wanted(since)
	var out []absence.Watch
	for _, x := range w.watches {
		if x.Until.IsZero() || !x.Until.Before(since) {
			out = append(out, x)
		}
	}
	return out, nil
}

func (w *world) Gaps(_ context.Context, _ identity.OrgID, since time.Time) ([]absence.Gap, error) {
	w.wanted(since)
	var out []absence.Gap
	for _, x := range w.gaps {
		if !x.Until.Before(since) {
			out = append(out, x)
		}
	}
	return out, nil
}

func (w *world) commit(ch *identity.Changes) error {
	w.events = append(w.events, ch.Events...)
	return errors.Join(w.Commit(ch), w.Check())
}

// observe applies evidence the way ingest does.
func (w *world) observe(now time.Time, sweeps []identity.Sweep, obs ...identity.Observation) error {
	b := identity.Batch{Org: "org1", Now: now, Observations: obs, Sweeps: sweeps}
	st, err := w.eng.Load(context.Background(), w.Store, b)
	if err != nil {
		return err
	}
	ch, err := w.eng.Apply(st, b)
	if err != nil {
		return err
	}
	return w.commit(ch)
}

// decide applies the absence rules, and has the identity engine carry them out.
func (w *world) decide(now time.Time, runs ...absence.Run) (identity.Absence, error) {
	ctx := context.Background()
	for _, r := range runs {
		if !slices.ContainsFunc(w.runs, func(o absence.Run) bool { return o.ID == r.ID }) {
			w.runs = append(w.runs, r)
		}
	}
	gone, err := w.rules.Decide(ctx, w, absence.Batch{Org: "org1", Now: now, Runs: runs, RuleSince: w.ruleSince, StatesSince: w.states})
	if err != nil {
		return gone, err
	}
	st, err := w.eng.LoadAbsence(ctx, w.Store, gone)
	if err != nil {
		return gone, err
	}
	ch, err := w.eng.ApplyAbsence(st, gone, now)
	if err != nil {
		return gone, err
	}
	return gone, w.commit(ch)
}

// lab is a world whose failures end the test.
type lab struct {
	*testing.T
	*world
}

func newLab(t *testing.T) *lab {
	t.Helper()
	w, err := newWorld()
	if err != nil {
		t.Fatal(err)
	}
	// Unless a test says otherwise, eye1 is always listening.
	w.watches = []absence.Watch{{Reporter: "eye1", From: t0.Add(-time.Hour)}}
	return &lab{t, w}
}

func (l *lab) want(what string, got, want any) {
	l.Helper()
	if d := cmp.Diff(want, got, cmpopts.EquateComparable(netip.Addr{}), cmpopts.EquateEmpty()); d != "" {
		l.Errorf("%s (-want +got):\n%s", what, d)
	}
}

// saw is a row that pairs an IP with a MAC, received as it happened. Without a MAC, it's an
// answer to an IP sweep.
func saw(m identity.Method, minute int, ip, hw string) identity.Observation {
	o := identity.Observation{
		Space: "s1", Site: "site1", Link: "vlan10", Method: m, Reporter: "eye1",
		ObservedAt: at(minute), ReceivedAt: at(minute), Interval: interval, NoBindingSource: true,
	}
	if ip != "" {
		o.IP = netip.MustParseAddr(ip)
	}
	if hw != "" {
		o.MAC = mac(hw)
	}
	return o
}

func (l *lab) see(obs ...identity.Observation) {
	l.Helper()
	now := t0
	for _, o := range obs {
		if o.ReceivedAt.After(now) {
			now = o.ReceivedAt
		}
	}
	if err := l.observe(now, nil, obs...); err != nil {
		l.Fatal(err)
	}
}

// answers is a host that answers an IP sweep.
func (l *lab) answer(minute int, ip string, probe absence.Probe) {
	l.Helper()
	l.see(saw(identity.MethodIPSweep, minute, ip, ""))
	l.answers[key(ip)] = absence.Answer{Addr: key(ip), Probe: probe, At: at(minute)}
}

type option func(*absence.Run)

func by(reporter string) option { return func(r *absence.Run) { r.Reporter = reporter } }
func over(prefix string) option {
	return func(r *absence.Run) { r.Prefix = netip.MustParsePrefix(prefix) }
}
func ports(list ...uint16) option { return func(r *absence.Run) { r.TCPPorts = list } }
func blanket() option             { return func(r *absence.Run) { r.BlanketResponder = true } }
func failed(reason string) option {
	return func(r *absence.Run) { r.Complete, r.Reason = false, reason }
}
func inSpace(s identity.SpaceID) option { return func(r *absence.Run) { r.Space = s } }
func skipping(prefix string) option {
	return func(r *absence.Run) { r.Skipped = append(r.Skipped, netip.MustParsePrefix(prefix)) }
}

func silent(ip, hw string) option {
	return func(r *absence.Run) {
		r.Silent = append(r.Silent, absence.Pair{IP: netip.MustParseAddr(ip), MAC: mac(hw)})
	}
}

// run is a complete run of a method, a minute long, that found nobody.
func run(m identity.Method, started int, opts ...option) absence.Run {
	r := absence.Run{
		Reporter: "eye1", Method: m, Range: "range1", Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"),
		StartedAt: at(started), FinishedAt: at(started + 1), Complete: true,
	}
	for _, f := range opts {
		f(&r)
	}
	r.ID = fmt.Sprintf("%s-%s-%s-%d", r.Reporter, r.Method, r.Range, started)
	return r
}

func arpSweep(started int, opts ...option) absence.Run {
	return run(identity.MethodARPSweep, started, opts...)
}

// miss reports runs that finished, and returns what the rules decided after the last one.
func (l *lab) miss(runs ...absence.Run) identity.Absence {
	l.Helper()
	var gone identity.Absence
	for _, r := range runs {
		gone = l.decided(r.FinishedAt, r)
	}
	return gone
}

// tick is what the timer does.
func (l *lab) tick(minute int) identity.Absence {
	l.Helper()
	return l.decided(at(minute))
}

func (l *lab) decided(now time.Time, runs ...absence.Run) identity.Absence {
	l.Helper()
	gone, err := l.decide(now, runs...)
	if err != nil {
		l.Fatal(err)
	}
	// What's decided is done, so asking again finds nothing.
	again, err := l.decide(now, runs...)
	if err != nil {
		l.Fatal(err)
	}
	l.want("the same batch again", len(again.Closed)+len(again.Stale), 0)
	return gone
}

// binding describes an address's newest binding: "open", or the minute it closed at.
func (l *lab) binding(ip string) string {
	l.Helper()
	out := "none"
	var newest time.Time
	for _, b := range l.AllBindings() {
		if b.Addr != key(ip) || b.OpenedAt.Before(newest) {
			continue
		}
		newest, out = b.OpenedAt, "open"
		if !b.Open() {
			out = fmt.Sprintf("closed at %d", minute(b.ClosedAt))
			if b.CloseReason == identity.CloseUnwatched {
				out += ", unwatched"
			}
		}
	}
	return out
}

// owner returns the device that has a MAC.
func (w *world) owner(hw string) (identity.Device, bool) {
	for _, d := range w.AllDevices() {
		if slices.ContainsFunc(d.MACs, func(m identity.DeviceMAC) bool { return m.MAC == mac(hw) }) {
			return d, true
		}
	}
	return identity.Device{}, false
}

func (l *lab) device(hw string) identity.Device {
	l.Helper()
	d, ok := l.owner(hw)
	if !ok {
		l.Fatalf("no device has MAC %s", hw)
	}
	return d
}

// unwatched returns who had seen a device last, if it went stale because nobody looks any more.
func (l *lab) unwatched(d identity.Device) (by []string) {
	for _, e := range l.events {
		if e.Type == identity.EventStale && e.Device == d.ID {
			by = e.Unwatched
		}
	}
	return by
}

// post has an eye look at the test network from one minute to another, or if that's zero, for
// good.
func post(reporter string, from, until int) absence.Post {
	p := absence.Post{Reporter: reporter, Space: "s1", Prefix: netip.MustParsePrefix("192.0.2.0/24"), From: at(from)}
	if until > 0 {
		p.Until = at(until)
	}
	return p
}

// away is somebody who left for good.
func away(reporter string, minute int) absence.Post {
	return absence.Post{Reporter: reporter, Until: at(minute)}
}

// status describes a device: "active", or "stale" and the minute since when.
func (l *lab) status(d identity.Device) string {
	if d.Status == identity.StatusStale {
		return fmt.Sprintf("stale at %d", minute(d.StatusAt))
	}
	return string(d.Status)
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
