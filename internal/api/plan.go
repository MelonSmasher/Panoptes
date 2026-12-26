package api

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// plan is which eye collects where in an organization: what has to be true of all ranges
// together. What a single one has to look like is checkRange's business.
type plan struct {
	eyes   map[string]planEye
	ranges []planRange
	owned  []netip.Prefix
}

type planEye struct {
	ID, Name string
	// Routed is the address space of its routed ranges.
	Routed string
	// Rate is how many packets a second all of its IP sweeps together send.
	Rate int
}

type planRange struct {
	id, eye, space string
	attached       bool
	iface          string // for an attached one
	anchor         netip.Addr
	cidr           netip.Prefix
	every          time.Duration // between two sweeps. 0: it isn't swept
	ports          int           // how many TCP ports it's tried on
	rate           int           // its own limit. 0: none
}

func loadPlan(ctx context.Context, tx db.Querier, orgID string) (*plan, error) {
	p := &plan{eyes: map[string]planEye{}}
	rows, err := tx.Query(ctx, `SELECT eye_id, name, routed_address_space_id, routed_packets_per_second FROM eyes WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("reading the eyes: %w", err)
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[planEye])
	if err != nil {
		return nil, fmt.Errorf("reading the eyes: %w", err)
	}
	for _, e := range eyes {
		p.eyes[e.ID] = e
	}
	rows, err = tx.Query(ctx, `
		SELECT range_id, eye_id, address_space_id, kind = 'attached', coalesce(interface, ''), anchor, cidr, sweep_every, cardinality(tcp_ports), coalesce(packets_per_second, 0)
		FROM ranges WHERE org_id = $1 ORDER BY cidr, range_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("reading the ranges: %w", err)
	}
	p.ranges, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (r planRange, err error) {
		var anchor *netip.Addr
		var every *time.Duration
		err = row.Scan(&r.id, &r.eye, &r.space, &r.attached, &r.iface, &anchor, &r.cidr, &every, &r.ports, &r.rate)
		if anchor != nil {
			r.anchor = *anchor
		}
		if every != nil {
			r.every = *every
		}
		return r, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading the ranges: %w", err)
	}
	rows, err = tx.Query(ctx, `SELECT cidr FROM owned_networks WHERE org_id = $1`, orgID)
	if err != nil {
		return nil, fmt.Errorf("reading the owned networks: %w", err)
	}
	if p.owned, err = pgx.CollectRows(rows, pgx.RowTo[netip.Prefix]); err != nil {
		return nil, fmt.Errorf("reading the owned networks: %w", err)
	}
	return p, nil
}

// fits checks that a range goes together with the others. If it's one of them already, it
// takes the place of what it was.
func (p *plan) fits(r planRange) error {
	p.ranges = slices.DeleteFunc(p.ranges, func(o planRange) bool { return o.id == r.id })
	if err := p.ours(r); err != nil {
		return err
	}
	for _, o := range p.ranges {
		switch {
		case o.eye == r.eye && o.attached && r.attached && o.iface == r.iface && o.space != r.space:
			return refuse(connect.CodeInvalidArgument, "the range %s is on %s too, but in another address space; an interface is only in one", o.cidr, r.iface)
		case !o.cidr.Overlaps(r.cidr):
		case o.space == r.space && o.eye != r.eye && o.cidr == r.cidr:
			// Two eyes look at the same network.
		case o.space == r.space:
			return refuse(connect.CodeAlreadyExists, "%s overlaps %s, which %s collects from already", r.cidr, o.cidr, p.eyes[o.eye].Name)
		case o.eye == r.eye && o.attached != r.attached:
			// The host sends to an attached network directly, whichever address space is meant.
			return refuse(connect.CodeInvalidArgument, "%s overlaps %s; an eye can't reach one of them through a router if its host is attached to the other", r.cidr, o.cidr)
		}
	}
	p.ranges = append(p.ranges, r)
	return p.finishes(r.eye)
}

// ours checks that a routed range isn't somebody else's part of the internet, and neither is
// its anchor. A default route covers everything, so the eye's host wouldn't notice.
func (p *plan) ours(r planRange) error {
	if r.attached {
		return nil
	}
	allowed := append(slices.Clone(notInternet), p.owned...)
	for _, n := range []netip.Prefix{r.cidr, netip.PrefixFrom(r.anchor, r.anchor.BitLen())} {
		if !within(n, allowed) {
			what := n.String()
			if n != r.cidr {
				what = "the anchor " + r.anchor.String()
			}
			return refuse(connect.CodeInvalidArgument, "%s is on the internet; if it belongs to you, add its network to the owned networks first", what)
		}
	}
	return nil
}

// notInternet is private and shared address space (RFC 1918 and RFC 6598).
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	shared,
}

// shared is what internet providers use between themselves and their customers. An organization can use
// it too, but an address in it that's behind a router can also be the provider's.
var shared = netip.MustParsePrefix("100.64.0.0/10")

// within reports whether all of a network is inside one of these.
func within(n netip.Prefix, all []netip.Prefix) bool {
	return slices.ContainsFunc(all, func(p netip.Prefix) bool { return p.Bits() <= n.Bits() && p.Overlaps(n) })
}

// neverSwept says which addresses a network has that nobody ever sweeps. It returns "" if
// there are none.
func neverSwept(n netip.Prefix) string {
	for _, special := range []struct{ cidr, name string }{
		{"0.0.0.0/8", "unspecified"}, {"127.0.0.0/8", "loopback"}, {"169.254.0.0/16", "link-local"}, {"224.0.0.0/3", "multicast or reserved"},
		{"::/127", "unspecified or loopback"}, {"fe80::/10", "link-local"}, {"ff00::/8", "multicast"},
	} {
		if n.Overlaps(netip.MustParsePrefix(special.cidr)) {
			return special.name
		}
	}
	return ""
}

// How the eyes sweep, going by internal/collect.
const (
	// arpRate is how many packets a second an eye sends on an interface.
	arpRate = 100
	// An eye tries so many addresses at once in one sweep, and has so many connects open in all
	// of its sweeps.
	sweepWorkers, maxConnects = 1024, 1024
	// A silent address gets echoes requests, and one connect to each port, which take this long.
	echoes      = 2
	echoWait    = time.Second
	connectWait = 1800 * time.Millisecond
	// Of the packets that an eye may send, a fifth are echo requests, and two fifths are the
	// first SYNs of connects. The rest is for the second ones.
	echoShare, connectShare = 0.2, 0.4
)

// load is what a sweep takes up of an eye if nothing answers, which is the slowest case.
type load struct {
	// takes is how long the sweep takes when nothing else runs.
	takes time.Duration
	// shared is for how long it keeps the limit busy that it shares with other sweeps: that of
	// its interface, or that of all of the eye's IP sweeps.
	shared time.Duration
}

func (r planRange) load(eyeRate int) load {
	addresses := math.Exp2(float64(r.cidr.Addr().BitLen() - r.cidr.Bits()))
	seconds := func(s float64) time.Duration { return time.Duration(min(s, 1e9) * float64(time.Second)) }
	if r.every == 0 || (r.attached && !r.cidr.Addr().Is4()) {
		return load{}
	}
	if r.attached {
		own := float64(arpRate)
		if r.rate > 0 {
			own = min(own, float64(r.rate))
		}
		return load{takes: seconds(addresses/own) + echoWait, shared: seconds(addresses / arpRate)}
	}
	at := func(rate float64) float64 {
		connects := min(rate*connectShare, maxConnects/connectWait.Seconds())
		return max(addresses*echoes/(rate*echoShare), addresses*float64(r.ports)/connects)
	}
	own := float64(eyeRate)
	if r.rate > 0 {
		own = min(own, float64(r.rate))
	}
	one := echoes*echoWait + time.Duration(r.ports)*connectWait
	return load{
		takes:  seconds(max(at(own), addresses*one.Seconds()/sweepWorkers)) + one,
		shared: seconds(at(float64(eyeRate))),
	}
}

// finishes checks that an eye can finish every sweep before the next one is due, even if
// nothing answers.
func (p *plan) finishes(eyeID string) error {
	eye := p.eyes[eyeID]
	busy := map[string]float64{} // by interface, or "" for the routed ranges
	for _, r := range p.ranges {
		if r.eye != eyeID || r.every == 0 {
			continue
		}
		l := r.load(eye.Rate)
		if l.takes > r.every {
			return refuse(connect.CodeInvalidArgument, "sweeping %s takes about %s if nothing answers, so it can't be done every %s; sweep it less often%s",
				r.cidr, spoken(l.takes), spoken(r.every), map[bool]string{true: "", false: ", try fewer ports, or let the eye send more"}[r.attached])
		}
		busy[r.iface] += l.shared.Seconds() / r.every.Seconds()
		if busy[r.iface] <= 1 {
			continue
		}
		if r.attached {
			return refuse(connect.CodeInvalidArgument, "%s can't sweep all of its ranges on %s in time; sweep some of them less often", eye.Name, r.iface)
		}
		return refuse(connect.CodeInvalidArgument,
			"%s can't sweep all of its routed ranges in time; sweep some of them less often, try fewer ports, or let the eye send more", eye.Name)
	}
	return nil
}

// asOften returns how often an eye can sweep a range next to its others: as often as it's set to, or the next best in whole minutes.
// If there's no room at all, it's left as it is, and finishes says why.
func (p *plan) asOften(r planRange) time.Duration {
	if r.every == 0 {
		return 0
	}
	rate, room := p.eyes[r.eye].Rate, 1.0
	for _, o := range p.ranges {
		if o.id != r.id && o.eye == r.eye && o.iface == r.iface && o.every > 0 {
			room -= o.load(rate).shared.Seconds() / o.every.Seconds()
		}
	}
	l := r.load(rate)
	if room <= 0 {
		return r.every
	}
	if max(l.takes.Seconds(), l.shared.Seconds()/room) <= r.every.Seconds() {
		return r.every
	}
	// It leaves a tenth of the room, or nobody could add another range after it.
	needs := max(l.takes.Seconds(), l.shared.Seconds()/(0.9*room))
	if needs >= (maxMinutes-1)*60 {
		return r.every
	}
	return (time.Duration(needs*float64(time.Second)) + time.Minute).Truncate(time.Minute)
}

// spoken is a duration for a person to read, such as "17 minutes".
func spoken(d time.Duration) string {
	unit := func(n float64, name string) string {
		if n = math.Round(n); n != 1 {
			name += "s"
		}
		return fmt.Sprintf("%.0f %s", n, name)
	}
	switch {
	case d < time.Minute:
		return unit(max(d.Seconds(), 1), "second")
	case d < 2*time.Hour:
		return unit(d.Minutes(), "minute")
	case d < 48*time.Hour:
		return unit(d.Hours(), "hour")
	}
	return unit(d.Hours()/24, "day")
}
