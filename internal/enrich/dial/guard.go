// Package dial opens every connection that a worker makes to a device. There's no other way
// out: whatever finds services or reads from them gets a Dialer for its job, and nothing else
// to connect with.
//
// The Dialer only connects to the job's targets. It looks at the address that the kernel is
// about to connect to, after any name has been resolved, so it doesn't matter whether that
// came from the job, a redirect, a DNS server that changes its mind, or an odd spelling. It
// keeps to the job's rate and the worker's own, and it puts an end to connections that go on
// for too long or say too much.
//
// People exclude a device because connecting to it does harm, so an exclusion counts right away.
// The Dialer goes by Limits, which are kept up to date while jobs run: it looks at them before
// each connection, and hangs up on whatever has just been excluded. When they're out of date, it
// connects to nothing until they aren't.
package dial

import (
	"fmt"
	"net/netip"
)

// Why says why an address was refused.
type Why string

const (
	// Forbidden: no worker ever connects there, such as loopback, or it's the worker's own or
	// belongs to Panoptes. Or the worker isn't assigned to the address space.
	Forbidden Why = "forbidden"
	// Excluded: it's in one of the job's exclusions, or of those that count now.
	Excluded Why = "excluded"
	// NotATarget: the job isn't about it.
	NotATarget Why = "not a target"
	// Guarded: the firewall guard on the worker's host drops everything that's sent there, so trying it would only
	// make the device look as if it were asleep.
	Guarded Why = "not let through by the firewall guard on this host"
)

// RefusedError means that the address may not be connected to. No packet was sent.
type RefusedError struct {
	Addr netip.Addr
	Why  Why
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("refused to connect to %s: %s", e.Addr, e.Why)
}

// never are addresses that aren't a single device on somebody's network, whatever a job says.
var never = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), // link-local, with the usual metadata address
	netip.MustParsePrefix("224.0.0.0/3"),    // multicast, reserved and broadcast
	netip.MustParsePrefix("::/8"),           // unspecified, loopback, and IPv4 addresses in disguise, such as NAT64
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"), // the old site-local addresses
	netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("2001::/32"), // Teredo, with an IPv4 address inside
	netip.MustParsePrefix("2002::/16"), // 6to4, likewise
	// The metadata addresses that some clouds put in ordinary ranges.
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("100.100.100.200/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

func in(list []netip.Prefix, ip netip.Addr) bool {
	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// rules say where one job may connect.
type rules struct {
	targets    map[netip.Addr]bool
	own        []netip.Prefix
	exclusions []netip.Prefix // as of when the job was issued
	space      string
	limits     *Limits // as of now
	lets       func(netip.Addr) bool
	block      bool // enforce block-only stops in addition to regular limits
}

// check returns a RefusedError unless ip is one of the targets, and nothing speaks against it. If
// it isn't known right now what's excluded, the error is ErrOutdated.
func (r *rules) check(ip netip.Addr) error {
	refuse := func(why Why) error { return &RefusedError{Addr: ip, Why: why} }
	if !ip.IsValid() || ip.Zone() != "" {
		return refuse(Forbidden)
	}
	// An IPv4 address in IPv6 clothes gets IPv4 packets sent.
	ip = ip.Unmap()
	switch {
	case in(never, ip) || in(r.own, ip):
		return refuse(Forbidden)
	case in(r.exclusions, ip):
		return refuse(Excluded)
	case !r.targets[ip]:
		return refuse(NotATarget)
	}
	if r.block {
		if err := r.limits.CheckBlock(r.space, ip); err != nil {
			return err
		}
	} else if err := r.limits.Check(r.space, ip); err != nil {
		return err
	}
	// Last, because it's the only one that somebody could want to change.
	if r.lets != nil && !r.lets(ip) {
		return refuse(Guarded)
	}
	return nil
}
