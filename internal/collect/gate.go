package collect

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"
)

var errExcluded = errors.New("the address is excluded")

// A gate decides whether and when a run may send to an address. No collector sends anything
// without asking it, so exclusions, rates and stopping only have to be right here.
//
// Its methods wait until one packet may be sent. They fail if the address is excluded, or if
// ctx ends first. Send right after they return, and nothing more than they say.
type gate struct {
	kind     kind
	excluded addrSet

	// link is for everything on an attached link, and paces for what goes to the ranges there that
	// have a rate of their own right now.
	link  *limiter
	paces func() []pace
	// echo and syn are for probes of routed ranges. The one that all of them share comes last.
	echo, syn []*limiter

	entries *entries
}

// pace is the limit of a range that's to get less than its link.
type pace struct {
	prefix netip.Prefix
	limit  *limiter
}

// clear is for one frame on an attached link.
func (g *gate) clear(ctx context.Context, to netip.Addr) error { return g.clearWithin(ctx, to) }

// clearWithin is the same for a frame that has limits of its own besides.
func (g *gate) clearWithin(ctx context.Context, to netip.Addr, own ...*limiter) error {
	if g.excluded.contains(to) {
		return errExcluded
	}
	limits := slices.Clone(own)
	for _, p := range g.paces() {
		if p.prefix.Contains(to) {
			limits = append(limits, p.limit)
		}
	}
	return waitFor(ctx, g.kind, append(limits, g.link)...)
}

// clearGroup is for one frame to a whole group of hosts on an attached link. There's no
// address to check: hosts that are excluded get it too, and what they answer is ignored. If it has a limit
// of its own, that counts as well.
func (g *gate) clearGroup(ctx context.Context, own ...*limiter) error {
	return waitFor(ctx, g.kind, append(own, g.link)...)
}

// clearEcho is for one echo request through the host's network stack.
func (g *gate) clearEcho(ctx context.Context, to netip.Addr) error {
	return g.clearTracked(ctx, to, g.echo, func(t conntrackTable) time.Duration { return t.icmpTimeout })
}

// clearConnect is for one TCP connect, with the second SYN that the kernel may send.
func (g *gate) clearConnect(ctx context.Context, to netip.Addr) error {
	return g.clearTracked(ctx, to, g.syn, func(t conntrackTable) time.Duration { return t.synTimeout })
}

// clearTracked also waits for room in the connection tracking table. timeout picks how long
// the kernel keeps the probe's entry there.
func (g *gate) clearTracked(ctx context.Context, to netip.Addr, limits []*limiter, timeout func(conntrackTable) time.Duration) error {
	if g.excluded.contains(to) {
		return errExcluded
	}
	if err := g.entries.take(ctx); err != nil {
		return err
	}
	if err := waitFor(ctx, g.kind, limits...); err != nil {
		g.entries.release()
		return err
	}
	g.entries.sent(timeout)
	return nil
}
