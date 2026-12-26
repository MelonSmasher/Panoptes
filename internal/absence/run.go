package absence

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Run is a finished run of a method whose silence can mean something: arp_sweep, arp_refresh
// or ip_sweep.
type Run struct {
	// ID is the snapshot's, and Range the range's. Reporter is the eye that did the run.
	ID       string
	Reporter string
	Method   identity.Method
	Range    string
	Space    identity.SpaceID
	// Prefix is what the run covered, apart from Skipped: what it left out on purpose. The
	// network and broadcast addresses are never probed, and needn't be listed.
	Prefix  netip.Prefix
	Skipped []netip.Prefix

	StartedAt, FinishedAt time.Time
	// ReceivedFrom and ReceivedUntil are when the message bus received the first and the last
	// of the run's messages. Only Record needs them.
	ReceivedFrom, ReceivedUntil time.Time

	// Complete says that the run got through its whole target and, for an IP sweep, that the
	// path checks passed. If it didn't, Reason says why, and it covered nothing.
	Complete bool
	Reason   string

	// Silent lists the pairs that an arp_refresh probed without getting an answer.
	Silent []Pair

	// TCPPorts are the ports that an ip_sweep was set to try after ICMP.
	TCPPorts []uint16
	// BlanketResponder says that something seemed to answer for the whole of an ip_sweep's
	// range. Then answers over TCP prove nothing, and neither does their absence.
	BlanketResponder bool
}

// Pair is an address, and the MAC it was expected to have.
type Pair struct {
	IP  netip.Addr
	MAC identity.MAC
}

// Probe is what an IP sweep got an answer with: a TCP port, or ICMP.
type Probe uint16

// ProbeICMP is an ICMP echo.
const ProbeICMP Probe = 0

// Answer is the newest answer that an address gave to an IP sweep. The caller keeps one for
// each address, and leaves out answers that prove nothing, such as those over TCP in a range
// with a blanket responder.
type Answer struct {
	Addr  identity.AddrKey
	Probe Probe
	At    time.Time
}

// runKey says which runs can be compared: those of one eye, looking in one way at one range.
type runKey struct {
	reporter string
	method   identity.Method
	rng      string
	space    identity.SpaceID
}

func (r Run) key() runKey { return runKey{r.Reporter, r.Method, r.Range, r.Space} }

// inRuns reports whether a method works in runs that can find an address silent.
func inRuns(m identity.Method) bool {
	return m == identity.MethodARPSweep || m == identity.MethodARPRefresh || m == identity.MethodIPSweep
}

// Record returns a run in the form to store it in. If the eye's clock is fast, the run's times
// are clamped as the identity engine clamps those of its rows. Otherwise the run would seem to
// have begun after its own answers, and to have missed everyone.
func (r *Rules) Record(run Run, now time.Time) Run {
	if run.ReceivedFrom.IsZero() {
		run.ReceivedFrom = now
	}
	if run.ReceivedUntil.IsZero() {
		run.ReceivedUntil = now
	}
	run.StartedAt, run.FinishedAt = r.clamp(run.StartedAt, run.ReceivedFrom), r.clamp(run.FinishedAt, run.ReceivedUntil)
	run.FinishedAt = latest(run.StartedAt, run.FinishedAt)
	run.ReceivedFrom, run.ReceivedUntil = time.Time{}, time.Time{}
	return run
}

// RecordGap returns a gap in the form to store it in, given when its marker was received. A
// fast clock would otherwise put it in the future, where it explains nothing.
func (r *Rules) RecordGap(g Gap, received time.Time) Gap {
	g.From, g.Until = r.clamp(g.From, received), r.clamp(g.Until, received)
	return g
}

// clamp limits how far ahead of its arrival a time can be.
func (r *Rules) clamp(t, received time.Time) time.Time {
	t = stamp(t)
	if limit := stamp(received).Add(r.cfg.ClockTolerance); t.After(limit) {
		return limit
	}
	return t
}

// probed reports whether the run asked for an address, or would have if it had got that far.
func (r Run) probed(k identity.AddrKey) bool {
	if k.Space != r.Space || !k.IP.Is4() || !r.Prefix.Contains(k.IP) ||
		slices.ContainsFunc(r.Skipped, func(p netip.Prefix) bool { return p.Contains(k.IP) }) {
		return false
	}
	return r.Prefix.Bits() > 30 || (r.Prefix.Contains(k.IP.Prev()) && r.Prefix.Contains(k.IP.Next()))
}

// covered reports whether the run would have shown whoever has the binding, had they been
// there and willing to answer. answer is the address's newest answer to an IP sweep, if any.
func (r Run) covered(b *identity.Binding, answer *Answer) bool {
	if !r.Complete || !r.probed(b.Addr) {
		return false
	}
	switch r.Method {
	case identity.MethodARPSweep:
		return true
	case identity.MethodARPRefresh:
		return slices.Contains(r.Silent, Pair{IP: b.Addr.IP, MAC: b.MAC})
	case identity.MethodIPSweep:
		// If only TCP answers are in doubt, a host that answers ICMP isn't.
		return !r.BlanketResponder || (answer != nil && answer.Probe == ProbeICMP)
	}
	return false
}

// answered reports whether somebody has answered an IP sweep at the address since the run began. If
// nobody could tell who, because the router that knows couldn't be polled, say, then the binding
// wasn't confirmed. But the address wasn't missing either.
func (r Run) answered(answer *Answer) bool {
	return r.Method == identity.MethodIPSweep && answer != nil && !answer.At.Before(r.StartedAt)
}

// canMiss reports whether finding nothing at the binding's address is a miss. It leaves out
// whether the binding was confirmed alive since the run began. finds are the eyes whose ARP sweeps
// have found the host before, wherever that was.
func (r Run) canMiss(b *identity.Binding, answer *Answer, finds []string) bool {
	if !r.covered(b, answer) {
		return false
	}
	// Only a method like these confirms an IPv4 binding. If none ever has, there's no reason to
	// expect an answer, unless the host is known to give one. A router can have learned that it's
	// back in the few minutes that it was, and go on listing it. But some networks keep their
	// hosts from answering each other, and there, a router is all there is.
	if b.LastConfirmedAlive.IsZero() {
		return r.Method == identity.MethodARPSweep && slices.Contains(finds, r.Reporter)
	}
	if r.Method != identity.MethodIPSweep {
		return true
	}
	if r.answered(answer) {
		return false
	}
	return answer != nil && slices.ContainsFunc(b.Sources, func(s identity.Source) bool { return s.Method == r.Method }) &&
		RepeatsProbe(answer.Probe, r.TCPPorts)
}

// RepeatsProbe reports whether an IP sweep repeats the probe that
// previously got an answer. ICMP is always tried before any TCP ports.
func RepeatsProbe[T ~uint16 | ~int32](probe Probe, ports []T) bool {
	return probe == ProbeICMP || slices.Contains(ports, T(probe))
}

// runs are runs by where they looked. There can be a hundred thousand of them, because something hasn't been
// decided for weeks, and as many bindings to decide about. Each only has to do with those around its address
// that began since it was last seen.
type runs struct {
	at map[area][]*Run // in order
	// sizes are the lengths of the prefixes in there, the longest first, and within has, for a prefix, the
	// runs in all that contain it.
	sizes  []int
	within map[area][]*Run
}

// area is a range, by its addresses.
type area struct {
	space  identity.SpaceID
	prefix netip.Prefix
}

func (a area) compare(o area) int {
	return cmp.Or(cmp.Compare(a.space, o.space), a.prefix.Compare(o.prefix))
}

// inOrder sorts runs by when they started, and drops repeats.
func inOrder(list []Run) *runs {
	list = slices.Clone(list)
	slices.SortFunc(list, func(a, b Run) int { return a.compare(&b) })
	list = slices.CompactFunc(list, func(a, b Run) bool { return a.ID == b.ID })
	rs := &runs{at: map[area][]*Run{}, within: map[area][]*Run{}}
	for i := range list {
		r := &list[i]
		a := area{r.Space, r.Prefix.Masked()}
		if rs.at[a] == nil && !slices.Contains(rs.sizes, a.prefix.Bits()) {
			rs.sizes = append(rs.sizes, a.prefix.Bits())
		}
		rs.at[a] = append(rs.at[a], r)
	}
	slices.SortFunc(rs.sizes, func(a, b int) int { return cmp.Compare(b, a) })
	return rs
}

func (r *Run) compare(o *Run) int {
	return cmp.Or(r.StartedAt.Compare(o.StartedAt), r.FinishedAt.Compare(o.FinishedAt), cmp.Compare(r.ID, o.ID))
}

// around returns the runs in ranges that an address is in which began after a time, in order.
func (rs *runs) around(k identity.AddrKey, since time.Time) []*Run {
	if rs == nil || !k.IP.Is4() {
		return nil
	}
	// Of two prefixes with the address in them, one contains the other. So the longest says which there are.
	var found []area
	for _, bits := range rs.sizes {
		if p, err := k.IP.Prefix(bits); err == nil && rs.at[area{k.Space, p}] != nil {
			found = append(found, area{k.Space, p})
		}
	}
	if len(found) == 0 {
		return nil
	}
	list, known := rs.within[found[0]]
	if !known {
		if list = rs.at[found[0]]; len(found) > 1 {
			list = nil
			for _, a := range found {
				list = append(list, rs.at[a]...)
			}
			slices.SortFunc(list, (*Run).compare)
		}
		rs.within[found[0]] = list
	}
	first, _ := slices.BinarySearchFunc(list, since, func(r *Run, t time.Time) int {
		if r.StartedAt.After(t) {
			return 1
		}
		return -1
	})
	return list[first:]
}

// Coverage is how a range has been swept lately, by any eye. A blank one, with only Space and
// Range set, is a range that never has been.
type Coverage struct {
	Space identity.SpaceID
	Range string
	// CompleteAt is when the newest complete sweep finished. While it's zero, the range is new
	// coverage.
	CompleteAt time.Time
	// LastRun is the newest sweep, whether or not it was complete, and LastAt is when it
	// finished. If it wasn't, Reason says why.
	LastRun   string
	LastAt    time.Time
	Succeeded bool
	Reason    string
}

// Add returns the coverage with a run taken into account. The order of runs doesn't matter.
// Refreshes don't cover a range, and are ignored.
func (c Coverage) Add(r Run) Coverage {
	if r.Space != c.Space || r.Range != c.Range || (r.Method != identity.MethodARPSweep && r.Method != identity.MethodIPSweep) {
		return c
	}
	if r.Complete {
		c.CompleteAt = latest(c.CompleteAt, r.FinishedAt)
	}
	if r.FinishedAt.After(c.LastAt) || (r.FinishedAt.Equal(c.LastAt) && r.ID > c.LastRun) {
		c.LastRun, c.LastAt, c.Succeeded, c.Reason = r.ID, r.FinishedAt, r.Complete, r.Reason
	}
	return c
}
