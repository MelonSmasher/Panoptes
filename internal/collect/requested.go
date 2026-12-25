package collect

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A host that asks a DHCP server for an address says so to everybody, but the server's answer often goes to the host
// alone. Some hosts never say after that which address they have. So the eye asks who has the one that was asked for.
// Only the answer counts, and it's captured like any other. If somebody else answers, that's who has it.

const (
	// requestedWait is how long a host has to take its address, and to say by itself that it has it, before the
	// eye asks. requestedAgain is how long after that it asks once more if nobody has answered.
	requestedWait  = 2 * time.Second
	requestedAgain = 30 * time.Second
	// requestedRest is how long it takes until another request of the same MAC for the same address counts, and
	// requestedTurns how many addresses one can ask for in that time. A phone that comes from another network asks for the
	// one that it had there first, and once the server has said no, for another.
	requestedRest  = 10 * time.Minute
	requestedTurns = 3
	// maxRequested is how many MACs are remembered for an interface, and requestedAtOnce how many addresses are asked
	// for in a second. Anybody can make up requests.
	maxRequested    = 1024
	requestedAtOnce = 5
)

// requested are the addresses that hosts on an interface have asked a DHCP server for.
type requested struct {
	mu   sync.Mutex
	from map[macAddr]*request
}

type request struct {
	ip    netip.Addr
	at    time.Time // when the first of its addresses was asked for
	turns int       // how many those are
	next  time.Time // when to ask, or zero if there's nothing to ask any more
	last  bool      // that's the second time
}

// heard notes a request, if that's what an event is. wanted says whether anybody may ask for an address at all: others don't
// count, and don't keep one from counting that comes right after.
func (r *requested) heard(event *envelopev1.PassiveEvent, from macAddr, at time.Time, wanted func(netip.Addr) bool) {
	d := event.GetDhcp()
	// What a relay passes on is about a host on another link.
	if d.GetType() != envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST || !slices.Equal(d.GetClientMac(), from[:]) || len(d.GetRelayIp()) > 0 {
		return
	}
	// In a renewal, it's the address that the host has.
	ip, ok := netip.AddrFromSlice(d.GetRequestedIp())
	if !ok || ip.IsUnspecified() {
		ip, ok = netip.AddrFromSlice(d.GetClientIp())
	}
	if !ok || ip.IsUnspecified() || !ip.Is4() || !wanted(ip) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if old := r.from[from]; old != nil && at.Sub(old.at) < requestedRest {
		if ip != old.ip && old.turns < requestedTurns {
			r.from[from] = &request{ip: ip, at: old.at, turns: old.turns + 1, next: at.Add(requestedWait)}
		}
		return
	}
	if len(r.from) >= maxRequested {
		maps.DeleteFunc(r.from, func(_ macAddr, old *request) bool { return at.Sub(old.at) >= requestedRest })
		if len(r.from) >= maxRequested {
			return
		}
	}
	if r.from == nil {
		r.from = map[macAddr]*request{}
	}
	r.from[from] = &request{ip: ip, at: at, turns: 1, next: at.Add(requestedWait)}
}

// sighted notes that somebody has shown that they have an address, so there's no need to ask for it.
func (r *requested) sighted(ip netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, q := range r.from {
		if q.ip == ip {
			q.next = time.Time{}
		}
	}
}

// due returns some addresses that it's time to ask for, those that have waited longest first.
func (r *requested) due(now time.Time) []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	var list []*request
	for _, q := range r.from {
		if !q.next.IsZero() && !q.next.After(now) {
			list = append(list, q)
		}
	}
	slices.SortFunc(list, func(a, b *request) int { return cmp.Or(a.next.Compare(b.next), a.ip.Compare(b.ip)) })
	var out []netip.Addr
	for _, q := range list {
		// Two hosts can ask for the same one.
		if !slices.Contains(out, q.ip) {
			if len(out) == requestedAtOnce {
				break
			}
			out = append(out, q.ip)
		}
		if q.next = now.Add(requestedAgain); q.last {
			q.next = time.Time{}
		}
		q.last = true
	}
	return out
}

// askRequested asks who has the addresses that hosts have asked a DHCP server for, if they're in one of the eye's
// ranges on the interface.
func (l *listener) askRequested(ctx context.Context, at *post) error {
	for _, ip := range l.requested.due(l.e.clk.Now()) {
		own, err := at.link.addressIn(addrPrefix(ip))
		if err != nil || !l.e.inRange(l.iface.Name, ip) {
			continue
		}
		if err := waitFor(ctx, questions, l.byRequest); err != nil {
			return err
		}
		if err := at.askARP(ctx, own, ip, broadcastMAC); err != nil && !errors.Is(err, errExcluded) {
			return err
		}
	}
	return nil
}

// inRange reports whether an address is in one of the ranges that the config in force has on an interface.
func (e *Engine) inRange(name string, ip netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now != nil && slices.ContainsFunc(e.now.cfg.Ranges, func(r Range) bool { return r.Interface == name && r.Prefix.Contains(ip) })
}
