package eye

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/collect"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

const (
	// askDaily is how often a network is asked who answers in SNMPv3, unless the config says otherwise.
	askDaily = 24 * time.Hour
	// askWithin is the time in which the first run starts, at random: many eyes can get a config at once.
	askWithin = 30 * time.Second
)

// asked is a network in the plan in which every address is asked for its SNMPv3 engine, or a look at some of them.
type asked struct {
	snmp.Network
	// exclude is never asked.
	exclude []netip.Prefix
	// near are the networks in it that the host is in, and elsewhere the interfaces in other address spaces.
	near      []near
	elsewhere []string
}

// key tells apart the runs of a network, and each look in it. No ID in a config has a space.
func (a *asked) key() string {
	if a.Look != "" {
		return a.ID + " " + a.Look
	}
	return a.ID
}

func (a *asked) leave(ip netip.Addr) bool {
	return slices.ContainsFunc(a.exclude, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// addDiscovery puts a network in the plan, unless there's something wrong with it.
func (p *planner) addDiscovery(d *enrollv1.EngineDiscovery, ranges []*enrollv1.Range, exclusions []*enrollv1.Exclusion) {
	id := d.GetDiscoveryId()
	prefix, ok := prefixOf(d.GetPrefix())
	if !ok || d.GetAddressSpaceId() == "" {
		p.bad("", "", "a network to ask for SNMPv3 has no valid address or no address space")
		return
	}
	out := asked{Network: snmp.Network{ID: id, Space: d.GetAddressSpaceId(), Prefix: prefix, Every: askDaily, Rate: p.collect.RoutedRate}}
	if d.GetInterval() != nil {
		out.Every = d.GetInterval().AsDuration()
	}
	if err := out.Validate(); err != nil {
		p.bad("", "", "%v", err)
		return
	}
	attached := func(r *enrollv1.Range) (netip.Prefix, bool) {
		at, ok := prefixOf(r.GetPrefix())
		return at, ok && r.GetAttached() != nil && at.Overlaps(prefix)
	}
	if !collect.Ours(prefix, p.collect.OwnedSpace) && !slices.ContainsFunc(ranges, func(r *enrollv1.Range) bool {
		at, ok := attached(r)
		return ok && r.GetAddressSpaceId() == d.GetAddressSpaceId() && at.Bits() <= prefix.Bits()
	}) {
		p.bad("", "", "nobody in %v is asked for SNMPv3: it isn't private, and isn't declared as owned", prefix)
		return
	}
	for _, x := range exclusions {
		if no, ok := prefixOf(x.GetPrefix()); ok && (x.AddressSpaceId == nil || x.GetAddressSpaceId() == d.GetAddressSpaceId()) && no.Overlaps(prefix) {
			out.exclude = append(out.exclude, no)
		}
	}
	// The host sends there directly, whichever address space is meant. So those would be other hosts, with exclusions of
	// their own.
	for _, r := range ranges {
		if at, ok := attached(r); ok && r.GetAddressSpaceId() != d.GetAddressSpaceId() {
			out.exclude = append(out.exclude, at)
		}
	}
	for _, b := range d.GetLeftAloneIps() {
		if ip, ok := netip.AddrFromSlice(b); ok && ip.Is4() {
			out.exclude = append(out.exclude, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	for _, a := range p.around.Central {
		out.exclude = append(out.exclude, netip.PrefixFrom(a, a.BitLen()))
	}
	// Which way each message goes is looked up right before it's sent. See asker.way.
	out.near, out.elsewhere = nearIn(ranges, d.GetAddressSpaceId(), prefix), p.named.elsewhere(d.GetAddressSpaceId())
	p.asks = append(p.asks, out)
	if l := d.GetLook(); l.GetLookId() != "" {
		look := out
		look.Look, look.Only = l.GetLookId(), []netip.Addr{}
		look.Every = forgetAsked // once, for as long as it's remembered
		for _, b := range l.GetIps() {
			if ip, ok := netip.AddrFromSlice(b); ok && prefix.Contains(ip) {
				look.Only = append(look.Only, ip)
			}
		}
		p.asks = append(p.asks, look)
	}
}

// upcoming are the addresses from this one on that are noted before they're asked, as many as in a stretch.
func (a *asked) upcoming(ip netip.Addr, done map[netip.Addr]bool) []span {
	if a.Look != "" {
		var all []span
		for _, o := range slices.SortedFunc(slices.Values(a.Only), netip.Addr.Compare) {
			if len(all) < stretch && !o.Less(ip) && !done[o] && !a.leave(o) {
				all = append(all, span{o, o})
			}
		}
		return all
	}
	last := ip
	for range stretch - 1 {
		if next := last.Next(); a.Prefix.Contains(next) {
			last = next
		}
	}
	return []span{{ip, last}}
}

// asker asks the networks of a plan, each at its own times.
type asker struct {
	ask   func(context.Context, snmp.Network, func(netip.Addr) (int, bool), func() error) *envelopev1.SnapshotChunk
	guard func() error
	// way returns the number of the interface that a message to an address goes out through, or an error unless it would go
	// to one host now, and through an interface where the eye may send. A network can have several of the host's inside, and
	// other ways to parts of it, so that's for each address.
	way  func(netip.Addr, snmp.Ways) (int, error)
	keep func(configVersion uint64, snapshot *envelopev1.SnapshotChunk)
	past *askLog
	// lately keeps anybody from being asked again and again.
	lately *lately
	log    *slog.Logger

	mu      sync.Mutex
	running map[string]*asking
	turns   turns
	// last is when the last question went out. Whoever has the turn has it.
	last time.Time

	// done are the addresses that a look has asked, by its key, for when it's cut short and goes on later. It's gone
	// after a restart, and then they're asked once more. See lately.
	doneMu sync.Mutex
	done   map[string]map[netip.Addr]bool
}

// looksAtOnce is how many looks can go on at the same time, each in another network. Only one of them sends, and the
// others wait for the last answers.
const looksAtOnce = 5

// turns see to it that all networks together have one pace. A run of a large network takes half an hour, and a look at
// a few addresses doesn't wait for that: the run stands still meanwhile. Nobody has the turn just to wait for answers.
type turns struct {
	// run is held by the network that's being gone through, looking by each look that goes on, and asking by whoever
	// sends now.
	run, looking, asking chan struct{}
	// looks is how many are waiting to send.
	looks atomic.Int32
}

func take(ctx context.Context, turn chan struct{}) bool {
	select {
	case <-ctx.Done():
		return false
	case turn <- struct{}{}:
		return true
	}
}

type asking struct {
	what asked
	// version is that of the newest config that has it like this.
	version atomic.Uint64
	stop    context.CancelFunc
	done    chan struct{}
	// giveWay lets looks go first, right before a message, and returns an error if it can't go on after that. nil: there
	// are no others.
	giveWay func() error
	// allSent gives the turn back, because there's nothing more to send. nil: there was none.
	allSent func()
}

// apply puts the networks of a plan in force. What has changed is stopped before it returns, so nothing is sent any
// more to what's been excluded. A network that was asked a while ago isn't asked again before it's time, whatever has
// changed about it, and also if the eye has restarted since.
func (a *asker) apply(version uint64, next []asked) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for id, r := range a.running {
		i := slices.IndexFunc(next, func(n asked) bool { return n.key() == id })
		if i >= 0 && reflect.DeepEqual(next[i], r.what) {
			r.version.Store(version)
			continue
		}
		r.stop()
		<-r.done
		delete(a.running, id)
	}
	for _, n := range next {
		if a.running[n.key()] != nil {
			continue
		}
		if a.running == nil {
			a.running = map[string]*asking{}
			a.turns.run, a.turns.looking, a.turns.asking = make(chan struct{}, 1), make(chan struct{}, looksAtOnce), make(chan struct{}, 1)
		}
		now := time.Now()
		at := a.past.next(n, now)
		if n.Look == "" {
			at = latestOf(at, now.Add(rand.N(askWithin))) //nolint:gosec // it only spreads them
		}
		ctx, cancel := context.WithCancel(context.Background())
		r := &asking{what: n, stop: cancel, done: make(chan struct{})}
		r.version.Store(version)
		a.running[n.key()] = r
		go a.repeat(ctx, r, at)
	}
}

func (a *asker) stop() { a.apply(0, nil) }

func (a *asker) repeat(ctx context.Context, r *asking, at time.Time) {
	defer close(r.done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(at)):
		}
		if at = a.inTurn(ctx, r); ctx.Err() != nil {
			return
		}
	}
}

// inTurn asks a network or makes a look once it's its turn.
func (a *asker) inTurn(ctx context.Context, r *asking) (next time.Time) {
	look, slot := r.what.Look != "", a.turns.run
	if look {
		slot = a.turns.looking
	}
	if !take(ctx, slot) {
		return
	}
	defer func() { <-slot }()
	if look {
		a.turns.looks.Add(1)
	}
	has := take(ctx, a.turns.asking)
	if look {
		a.turns.looks.Add(-1)
	}
	if !has {
		return
	}
	r.allSent = func() {
		if has {
			has = false
			<-a.turns.asking
		}
	}
	defer func() { r.allSent() }()
	r.giveWay = func() error {
		if look || a.turns.looks.Load() == 0 {
			return nil
		}
		<-a.turns.asking
		if has = take(ctx, a.turns.asking); !has {
			return context.Cause(ctx)
		}
		return a.guard() // it was looked at before that
	}
	return a.once(ctx, r)
}

// once asks a network, if that's possible now, and returns when to do it again.
func (a *asker) once(ctx context.Context, r *asking) time.Time {
	if a.guard() != nil {
		return time.Now().Add(soon) // the heartbeat says why nothing runs
	}
	if err := a.past.begin(r.what, time.Now()); err != nil {
		// After a restart, it would ask again. So it waits until it can remember.
		a.log.ErrorContext(ctx, "a network isn't asked for SNMPv3", "network", r.what.Prefix, "error", err)
		return time.Now().Add(soon)
	}
	version := r.version.Load()
	done := a.doneBefore(r.what)
	var stopped error // for good, or an address would be left out, and nobody would know
	// missed says that somebody wasn't asked who could be, by this run or in the hour before.
	missed := false
	enough := func(ip netip.Addr) bool {
		enough, really := a.lately.enough(r.what.Space, ip, time.Now())
		missed = missed || enough && !really
		return enough
	}
	var noted []span
	network := r.what.Network
	network.AllSent = r.allSent
	c := a.ask(ctx, network, func(ip netip.Addr) (int, bool) {
		if r.what.leave(ip) || done[ip] {
			return 0, false
		}
		if enough(ip) {
			return 0, false
		}
		if stopped == nil && r.giveWay != nil {
			stopped = r.giveWay()
		}
		if stopped == nil {
			stopped = a.pace(ctx, network.Rate)
		}
		if stopped != nil {
			return 0, false
		}
		if enough(ip) { // a look has gone first
			return 0, false
		}
		index, err := a.way(ip, waysTo(ip, r.what.near, r.what.elsewhere))
		if err == nil && !slices.ContainsFunc(noted, func(s span) bool { return s.contains(ip) }) {
			noted = r.what.upcoming(ip, done)
			if err = a.lately.announce(r.what.Space, noted, time.Now()); err != nil {
				noted = nil
			}
		}
		if err != nil {
			missed = missed || !errors.Is(err, errNotOneHost) // such as the host itself
			a.log.DebugContext(ctx, "an address isn't asked for SNMPv3", "address", ip, "reason", err)
			return 0, false
		}
		a.lately.note(r.what.Space, ip, time.Now())
		return index, true
	}, func() error { return cmp.Or(stopped, a.guard()) })
	if to := c.GetHeader().GetTarget().GetRange(); to != nil && missed {
		to.AskedAll = proto.Bool(false)
	}
	a.keep(version, c) // it's on the disk after that, or a crash would lose it, and nobody would ask again before tomorrow: see end
	if look := c.GetHeader().GetTarget().GetAddresses(); done != nil {
		for _, b := range slices.Concat(look.GetAskedIps(), look.GetUnsettledIps()) {
			if ip, ok := netip.AddrFromSlice(b); ok {
				done[ip] = true
			}
		}
	}
	// It isn't complete if the guard has gone meanwhile, or the host's network, or if the config has changed.
	if err := a.past.end(r.what, c.GetHeader().GetComplete(), time.Now()); err != nil {
		a.log.WarnContext(ctx, "after a restart, a network is asked for SNMPv3 again too early", "network", r.what.Prefix, "error", err)
	}
	return a.past.next(r.what, time.Now())
}

// pace waits until the next question may go out. Each run and each look keeps to it by itself. This is for when they take
// turns.
func (a *asker) pace(ctx context.Context, rate int) error {
	next := a.last.Add(time.Second / time.Duration(min(cmp.Or(rate, snmp.AskRate), snmp.AskRate)))
	if wait := time.Until(next); wait > 0 {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(wait):
		}
	}
	a.last = time.Now()
	return nil
}

// doneBefore are the addresses that a look has asked before it was cut short. Older looks in the network are over.
func (a *asker) doneBefore(n asked) map[netip.Addr]bool {
	if n.Look == "" {
		return nil
	}
	a.doneMu.Lock()
	defer a.doneMu.Unlock()
	for key := range a.done {
		if key != n.key() && strings.HasPrefix(key, n.ID+" ") {
			delete(a.done, key)
		}
	}
	if a.done == nil {
		a.done = map[string]map[netip.Addr]bool{}
	}
	if a.done[n.key()] == nil {
		a.done[n.key()] = map[netip.Addr]bool{}
	}
	return a.done[n.key()]
}

func latestOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
