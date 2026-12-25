package dial

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/time/rate"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

// A router keeps an entry for each connection that goes through it, for minutes, and a small one only has room for a few
// thousand. When that's full, nobody behind it gets anywhere. So all that goes through routers shares one
// limit, over all jobs, and over all workers of an address space: the server divides it among them.
//
// A worker can't see which way its packets take. So it takes for granted that there's a router, unless the address is in
// a network of one of its own interfaces, or the host has taken a connection whose packets no router passes on. That it
// refuses one proves nothing: a firewall on the way can do that in the host's name, before it looks at how far a packet may go.

const (
	// DefaultRouted is how many connections a minute go through routers, until the server says something else.
	DefaultRouted = 30 * 60
	// nearFor is how long it's good for that a host answered such a packet.
	nearFor = time.Hour
	// knockWait is how long a host has to answer it.
	knockWait = time.Second
	// maxNear is how many hosts are remembered.
	maxNear = 1 << 16
)

// knocks are the ports that such packets go to first, if the job tries them anyway. Any other one that turns out to be open is
// good as well, see proves.
var knocks = []uint16{22, 445, 139, 62078}

// proves reports whether a connection to a port can show that a host is near. Routers and proxies often take those to
// some ports in place of others.
func proves(port uint16) bool {
	return port != 8080 && port != 3128 && !slices.Contains(contract.Usual(enrichv1.Transport_TRANSPORT_TCP), port)
}

// comparedProves reports whether a web or DNS TCP port that came out of comparison against empty controls as the
// target's own can prove that the host is near with a hop-limited connection.
func comparedProves(port uint16) bool {
	switch port {
	case 53, 80, 443, 853, 8080:
		return true
	}
	return false
}

type routers struct {
	mu     sync.Mutex
	limits map[string]*rate.Limiter // by address space
	near   map[spot]time.Time       // until when it's good
}

type spot struct {
	space string
	ip    netip.Addr
}

func perMinute(n int) (rate.Limit, int) { return rate.Limit(float64(n) / 60), max(1, n/600) }

// SetRouted says how many connections a minute this worker may start through routers in each address space. One that
// isn't in there gets DefaultRouted.
func (g *Gate) SetRouted(limits map[string]int) {
	g.routers.mu.Lock()
	defer g.routers.mu.Unlock()
	for space := range g.routers.limits {
		if _, ok := limits[space]; !ok {
			g.routers.set(space, DefaultRouted)
		}
	}
	for space, n := range limits {
		g.routers.set(space, n)
	}
}

func (r *routers) set(space string, n int) *rate.Limiter {
	if n <= 0 {
		n = DefaultRouted
	}
	limit, burst := perMinute(n)
	l := r.limits[space]
	if l == nil {
		l = rate.NewLimiter(limit, burst)
		l.AllowN(time.Now(), burst) // nothing is saved up: a worker that has just started may have used it before
		if r.limits == nil {
			r.limits = map[string]*rate.Limiter{}
		}
		r.limits[space] = l
		return l
	}
	if l.Limit() != limit { // whoever is waiting goes on as before
		l.SetLimit(limit)
		l.SetBurst(burst)
	}
	return l
}

func (r *routers) limit(space string) *rate.Limiter {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.limits[space]; l != nil {
		return l
	}
	return r.set(space, DefaultRouted)
}

// waitFor waits for a connection's turn. If that's more than a second away, it doesn't queue up for it but tries again,
// because the limit can change by a lot: a worker that has just joined has next to nothing until the others know of it.
func waitFor(ctx context.Context, l *rate.Limiter) error {
	for {
		turn := l.Reserve()
		wait := turn.Delay()
		mine := wait <= time.Second
		if !mine {
			turn.Cancel()
			wait = time.Second
		}
		select {
		case <-ctx.Done():
			turn.Cancel()
			return ctx.Err()
		case <-time.After(wait):
		}
		if mine {
			return nil
		}
	}
}

func (r *routers) isNear(s spot) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Now().Before(r.near[s])
}

func (r *routers) setNear(s spot) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.near == nil || len(r.near) >= maxNear {
		r.near = map[spot]time.Time{} // they're found out again
	}
	r.near[s] = time.Now().Add(nearFor)
}

// routed reports whether there may be a router on the way to an address.
func (d *Dialer) routed(ip netip.Addr) bool { return d.Near(ip) == "" }

// Near returns what shows that there's no router on the way to an address, or nothing if nothing does.
func (d *Dialer) Near(ip netip.Addr) string {
	ip = ip.Unmap().WithZone("")
	var nets []netip.Prefix
	if d.nets != nil {
		nets = d.nets()
	}
	switch {
	case slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(ip) }):
		return "it's in a network of this host"
	case d.near[ip]:
		return "the job is only for a host that is"
	case d.gate.routers.isNear(spot{d.rules.space, ip}):
		return "it took a connection that no router passes on"
	}
	return ""
}

// ProveNear checks whether a target whose web or DNS ports came out of comparison as its own is on a
// directly attached network. It only accepts TCP web/DNS ports with a finished, non-wordless compared
// answer and at least contract.MaxControls real empty controls. For each candidate port, it opens a
// hop-limited connection to the target while simultaneously checking that every control stays silent at
// the same hop limit — catching transparent proxies, captive portals, and stand-in routers.
func (d *Dialer) ProveNear(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ctx.Err() != nil {
		return false
	}
	if !d.routed(ip) {
		return true
	}
	if !d.rules.targets[ip] {
		return false
	}
	controls := d.controls[ip]
	if len(controls) < contract.MaxControls {
		return false
	}
	var ports []uint16
	for _, s := range services {
		if s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || !s.GetCompared() || s.GetUnfinished() || contract.Wordless(s) {
			continue
		}
		p := s.GetPort()
		if p == 0 || p > 65535 {
			continue
		}
		port := uint16(p) //nolint:gosec // bounded to 1..65535 above
		if comparedProves(port) && !slices.Contains(ports, port) {
			ports = append(ports, port)
		}
	}
	if len(ports) == 0 {
		return false
	}
	cd := *d
	cd.rules.targets, cd.near = map[netip.Addr]bool{}, map[netip.Addr]bool{}
	for _, cip := range controls {
		cd.rules.targets[cip] = true
	}
	for _, port := range ports {
		if d.provePort(ctx, &cd, ip, controls, port) {
			d.gate.routers.setNear(spot{d.rules.space, ip})
			return true
		}
	}
	return false
}

func (d *Dialer) provePort(ctx context.Context, cd *Dialer, ip netip.Addr, controls []netip.Addr, port uint16) bool {
	probeCtx, cancel := context.WithTimeout(ctx, knockWait)
	defer cancel()

	targetDone := make(chan bool, 1)
	go func() {
		c, err := d.dialWithin(probeCtx, "tcp", netip.AddrPortFrom(ip, port), d.gate.cfg.NearHops)
		if err == nil {
			_ = c.Close()
		} else {
			cancel()
		}
		targetDone <- err == nil
	}()

	controlDone := make(chan bool, len(controls))
	for _, cip := range controls {
		go func() {
			c, err := cd.dialWithin(probeCtx, "tcp", netip.AddrPortFrom(cip, port), d.gate.cfg.NearHops)
			if err == nil {
				_ = c.Close()
			}
			// A control must remain silent (ErrSilent or knockWait timeout while parent ctx is still alive).
			// An open connection, immediate reset, TCP RST (ErrClosed), or refusal/exclusion fails closed.
			silent := ctx.Err() == nil && (errors.Is(err, ErrSilent) || errors.Is(err, context.DeadlineExceeded))
			if !silent {
				cancel()
			}
			controlDone <- silent
		}()
	}

	ok := <-targetDone
	for range controls {
		if !<-controlDone {
			ok = false
		}
	}
	return ok && ctx.Err() == nil
}

// opened notes that a target has taken a connection. If it isn't known yet whether it's near, the same port can tell. One
// or two are enough: a host that's behind a router stays there.
func (d *Dialer) opened(ctx context.Context, to netip.AddrPort) {
	if !proves(to.Port()) || !d.rules.targets[to.Addr()] || !d.routed(to.Addr()) {
		return
	}
	d.tries.mu.Lock()
	if d.tries.of == nil {
		d.tries.of = map[netip.Addr]int{}
	}
	d.tries.of[to.Addr()]++
	again := d.tries.of[to.Addr()] <= 2
	d.tries.mu.Unlock()
	if again {
		d.knock(ctx, to.Addr(), []uint16{to.Port()})
	}
}

// tries is how often opened has looked for each target of a job.
type tries struct {
	mu sync.Mutex
	of map[netip.Addr]int
}

// knock finds out whether a host is on a network of the worker's host although it doesn't look like that, such as for
// a worker in a container. It connects to some ports with packets that no router passes on. If the host takes one of the
// connections, there's none in between.
//
// These don't wait for the routers' limit: none of them gets that far. If they did, and other jobs kept that busy, every
// host would come out as far away, and keep it busy in turn.
func (d *Dialer) knock(ctx context.Context, ip netip.Addr, ports []uint16) {
	ctx, cancel := context.WithTimeout(ctx, knockWait)
	defer cancel()
	near := make(chan bool, len(ports))
	for _, port := range ports {
		go func() {
			conn, err := d.dialWithin(ctx, "tcp", netip.AddrPortFrom(ip, port), d.gate.cfg.NearHops)
			if err == nil {
				_ = conn.Close()
			}
			near <- err == nil
		}()
	}
	// All of them come to an end, and none is left behind when this returns.
	for range ports {
		if <-near {
			d.gate.routers.setNear(spot{d.rules.space, ip.Unmap()})
			cancel()
		}
	}
}
