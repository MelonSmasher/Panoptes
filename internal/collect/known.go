package collect

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// forgetAfter is how many complete runs in a row a pair can miss before the eye stops
// asking for it. The binding closes centrally after two, and a sweep finds the host again if
// it comes back.
const forgetAfter = 3

// Anyone on a link can make up addresses and MACs, and answer for them. So there are limits, and
// whoever the eye has known for longer comes first: nobody loses their place to somebody new.
const (
	// maxIPv6Known is how many IPv6 pairs are remembered for an interface.
	maxIPv6Known = 1 << 14
	// maxPerMAC is how many of them can have the same MAC. One host has a handful of addresses, and
	// one with containers on it can have a lot more.
	maxPerMAC = 256
)

// knownHosts is what the eye remembers of the hosts it has found. It's only in memory:
// after a restart, the next sweep fills it again.
type knownHosts struct {
	mu     sync.Mutex
	links  map[string]*linkHosts // by interface
	sweeps map[string]lastSweep  // by range ID
}

// linkHosts are the pairs that are known on one interface.
type linkHosts struct {
	pairs map[arpPair]*knownPair
	// shares is how many pairs an IPv4 address has, and how many a MAC has over IPv6. The keys have
	// only the one or the other.
	shares map[arpPair]int
	ipv6   int // pairs
	// silent is how many of the IPv6 pairs have never answered.
	silent int
	// over are the MACs that there was no room for another address of, since the last look.
	over map[macAddr]bool
}

// atLimit returns the MACs with more IPv6 addresses than the eye remembers since it was last
// called, in order.
func (k *knownHosts) atLimit(link string) []macAddr {
	k.mu.Lock()
	defer k.mu.Unlock()
	h := k.on(link)
	defer func() { h.over = nil }()
	return sortedMACs(h.over)
}

func sortedMACs(set map[macAddr]bool) []macAddr {
	return slices.SortedFunc(maps.Keys(set), func(a, b macAddr) int { return bytes.Compare(a[:], b[:]) })
}

// manyAddresses says which MACs have more IPv6 addresses than there's room for. That's no reason to
// worry if it's a router, a VPN gateway or a host with many containers.
func manyAddresses(macs []macAddr, so string) string {
	var names []string
	for _, m := range macs[:min(len(macs), 3)] {
		names = append(names, m.String())
	}
	who, have := strings.Join(names, " and "), "has"
	if len(macs) > 1 {
		have = "each have"
	}
	if more := len(macs) - len(names); more > 0 {
		who += fmt.Sprintf(" and %d others", more)
	}
	return fmt.Sprintf("%s %s more than %d IPv6 addresses, as a router or a gateway that answers for others can; %s", who, have, maxPerMAC, so)
}

// share returns what a pair counts towards, and how many there can be.
func (p arpPair) share() (of arpPair, most int) {
	if p.ip.Is4() {
		return arpPair{ip: p.ip}, maxMACsPerIP
	}
	return arpPair{mac: p.mac}, maxPerMAC
}

// add makes room for a pair that isn't known yet. It returns nil if there's none. One that has
// answered can take the place of one that never has.
func (h *linkHosts) add(p arpPair, answered bool) *knownPair {
	of, most := p.share()
	if h.shares[of] >= most {
		if p.ip.Is6() {
			if h.over == nil {
				h.over = map[macAddr]bool{}
			}
			h.over[p.mac] = true
		}
		return nil
	}
	if p.ip.Is6() {
		if h.ipv6 >= maxIPv6Known {
			if !answered || h.silent == 0 {
				return nil
			}
			for other, known := range h.pairs {
				if other.ip.Is6() && known.answered.IsZero() {
					h.remove(other)
					break
				}
			}
		}
		h.ipv6++
		h.silent++
	}
	h.shares[of]++
	known := &knownPair{}
	h.pairs[p] = known
	return known
}

func (h *linkHosts) remove(p arpPair) {
	of, _ := p.share()
	if h.shares[of]--; h.shares[of] == 0 {
		delete(h.shares, of)
	}
	if p.ip.Is6() {
		h.ipv6--
		if h.pairs[p].answered.IsZero() {
			h.silent--
		}
	}
	delete(h.pairs, p)
}

// lastSweep is the last complete IP sweep of a range.
type lastSweep struct {
	answered []netip.Addr
	blanket  bool
	at       time.Time
}

type knownPair struct {
	since, answered time.Time // the first and the last time that it did
	misses          int       // complete runs that asked it since then
	itself          bool      // its MAC has sent an answer, and not somebody else for it
}

// A voucher tells who's behind the answers of a run. The MAC that an answer is about is only written
// in it, and anybody can write any. Some honestly answer for others, such as an access point for its
// clients. But a device that answers by itself needs nobody to do that. Otherwise, one device could
// put any number of addresses down to another one, until that counts as answering for others itself, or
// have it look as if it were still there.
//
// Nobody can answer for many others either. Those could be any number of devices that don't exist, at
// all the free addresses.
type voucher struct {
	itself map[macAddr]bool    // MACs that have sent their own answers, now or before
	forIt  map[arpPair]macAddr // answers that somebody else has sent, and who
	many   map[macAddr]int     // how many of those each has sent
	made   int                 // answers that were left out
	maker  macAddr             // who sent the last one of those
}

// maxAnsweredFor is how many devices one can answer for. From this many on, ingest takes it for one that
// answers for everybody.
const maxAnsweredFor = 16

func newVoucher() voucher {
	return voucher{itself: map[macAddr]bool{}, forIt: map[arpPair]macAddr{}, many: map[macAddr]int{}}
}

func (k *knownHosts) voucher(link string) voucher {
	k.mu.Lock()
	defer k.mu.Unlock()
	v := newVoucher()
	for p, known := range k.on(link).pairs {
		if known.itself {
			v.itself[p.mac] = true
		}
	}
	return v
}

// isMadeUp reports whether an answer about a pair, in a frame from a MAC, doesn't count.
func (v *voucher) isMadeUp(p arpPair, from macAddr) bool {
	if from == p.mac || !v.itself[p.mac] && v.many[from] <= maxAnsweredFor {
		return false
	}
	v.made, v.maker = v.made+1, from
	return true
}

// heard notes an answer that counts. again is whether the pair has answered before in this run.
func (v *voucher) heard(p arpPair, from macAddr, again bool) {
	if _, gateway := identity.ParseVirtualGateway(identity.MAC(p.mac)); gateway {
		return // it's the MAC of whichever router has it now, and that can answer with its own
	}
	switch {
	case from == p.mac:
		v.itself[p.mac] = true
		delete(v.forIt, p)
	case !again:
		v.forIt[p] = from
		v.many[from]++
	}
}

// late reports whether an answer that counted turned out not to, because the device itself has answered
// since, or because its sender has answered for too many.
func (v *voucher) late(p arpPair) bool {
	from, other := v.forIt[p]
	if !other || !v.itself[p.mac] && v.many[from] <= maxAnsweredFor {
		return false
	}
	v.made, v.maker = v.made+1, from
	return true
}

// note says so if there were any.
func (v *voucher) note(r *run) {
	if v.made == 0 {
		return
	}
	r.note(envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL,
		"%d answers were left out, because their sender isn't the device that they're about, and that one answers for itself, or there are more than %d of them; the last one was sent by %v",
		v.made, maxAnsweredFor, v.maker)
}

// answeredItself notes that a pair's MAC has sent an answer.
func (k *knownHosts) answeredItself(link string, p arpPair) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if known := k.on(link).pairs[p]; known != nil {
		known.itself = true
	}
}

func newKnownHosts() *knownHosts {
	return &knownHosts{links: map[string]*linkHosts{}, sweeps: map[string]lastSweep{}}
}

// on returns what's known on an interface. The caller holds mu.
func (k *knownHosts) on(link string) *linkHosts {
	if k.links[link] == nil {
		k.links[link] = &linkHosts{pairs: map[arpPair]*knownPair{}, shares: map[arpPair]int{}}
	}
	return k.links[link]
}

// answered notes that a pair answered an ARP request.
func (k *knownHosts) answered(link string, p arpPair, at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	h := k.on(link)
	known := h.pairs[p]
	if known == nil {
		if known = h.add(p, true); known == nil {
			return
		}
	}
	if known.answered.IsZero() {
		known.since = at
		if p.ip.Is6() {
			h.silent--
		}
	}
	if at.After(known.answered) {
		known.answered = at
	}
	known.misses = 0
}

// heard notes a pair that the eye has learned of without asking.
func (k *knownHosts) heard(link string, p arpPair) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if h := k.on(link); h.pairs[p] == nil {
		h.add(p, false)
	}
}

// missed notes that a pair stayed silent through a complete run that asked it.
func (k *knownHosts) missed(link string, p arpPair) {
	k.mu.Lock()
	defer k.mu.Unlock()
	h := k.on(link)
	known := h.pairs[p]
	if known == nil {
		return
	}
	if known.misses++; known.misses >= forgetAfter {
		h.remove(p)
	}
}

// has is whether a pair has answered the eye, and hasn't been given up since.
func (k *knownHosts) has(link string, p arpPair) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	known := k.on(link).pairs[p]
	return known != nil && !known.answered.IsZero()
}

// pairs returns the pairs known on a link whose addresses are in p, in order.
func (k *knownHosts) pairs(link string, p netip.Prefix) []arpPair {
	k.mu.Lock()
	defer k.mu.Unlock()
	var in []arpPair
	for pair := range k.on(link).pairs {
		if p.Contains(pair.ip) {
			in = append(in, pair)
		}
	}
	slices.SortFunc(in, arpPair.compare)
	return in
}

// haveAnswered returns the pairs known on a link whose addresses are in p, and that have answered
// the eye.
func (k *knownHosts) haveAnswered(link string, p netip.Prefix) map[arpPair]bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	in := map[arpPair]bool{}
	for pair, known := range k.on(link).pairs {
		if p.Contains(pair.ip) && !known.answered.IsZero() {
			in[pair] = true
		}
	}
	return in
}

// foremost returns at most n of the pairs known on a link whose addresses are in p, in order of
// their addresses. Those that have been answering for the longest come first. Of those that never
// have, it's the ones that were asked the least.
func (k *knownHosts) foremost(link string, p netip.Prefix, n int) []arpPair {
	all := k.pairs(link, p)
	if len(all) <= n {
		return all
	}
	k.mu.Lock()
	known := make(map[arpPair]knownPair, len(all))
	for _, pair := range all {
		if of := k.on(link).pairs[pair]; of != nil {
			known[pair] = *of
		}
	}
	k.mu.Unlock()
	slices.SortStableFunc(all, func(a, b arpPair) int {
		x, y := known[a], known[b]
		switch {
		case x.since.IsZero() != y.since.IsZero():
			return cmp.Compare(y.since.Unix(), x.since.Unix())
		case x.since.IsZero():
			return cmp.Compare(x.misses, y.misses)
		}
		return x.since.Compare(y.since)
	})
	all = all[:n]
	slices.SortFunc(all, arpPair.compare)
	return all
}

// swept notes what a complete IP sweep of a range found.
func (k *knownHosts) swept(rangeID string, answered []netip.Addr, blanket bool, at time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.sweeps[rangeID] = lastSweep{answered, blanket, at}
}

// lastSweep returns the addresses that answered the last complete IP sweep of a range.
func (k *knownHosts) lastSweep(rangeID string) ([]netip.Addr, time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	last := k.sweeps[rangeID]
	return slices.Clone(last.answered), last.at
}

func (k *knownHosts) wasBlanket(rangeID string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.sweeps[rangeID].blanket
}
