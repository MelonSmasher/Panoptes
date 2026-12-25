package identity

import (
	"cmp"
	"errors"
	"net/netip"
)

type (
	// OrgID is an organization. One State only ever holds one organization's rows.
	OrgID string
	// SpaceID is an address space: a routing domain where an IP address is unique.
	SpaceID string
	// SiteID is a physical or administrative location.
	SiteID string
	// LinkID is one layer-2 segment within an address space, such as a VLAN interface.
	LinkID string
)

// AddrKey is an IP address together with the scope it's unique in. Link is set only for
// link-local addresses, which are unique per segment and not per address space.
type AddrKey struct {
	Space SpaceID
	Link  LinkID
	IP    netip.Addr
}

var (
	// ErrNotAnAddress means the IP can't belong to one host: it's missing, unspecified,
	// loopback, multicast or the limited broadcast address.
	ErrNotAnAddress = errors.New("identity: not a host address")
	// ErrNoLink means a link-local address came without the link it's scoped to.
	ErrNoLink = errors.New("identity: link-local address without a link")
)

// ScopeAddr returns the key for ip: scoped to the address space, and for a link-local
// address to the link too. IPv4-mapped addresses and zones are normalized away.
func ScopeAddr(space SpaceID, link LinkID, ip netip.Addr) (AddrKey, error) {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return AddrKey{}, ErrNotAnAddress
	}
	if !ip.IsLinkLocalUnicast() {
		return AddrKey{Space: space, IP: ip}, nil
	}
	if link == "" {
		return AddrKey{}, ErrNoLink
	}
	return AddrKey{Space: space, Link: link, IP: ip}, nil
}

// Bindable reports whether the address can be stored as an address-space binding, and
// used as an enrichment target. Link-local addresses can't: they're evidence for the MAC
// and its liveness only. That goes for IPv4 link-local addresses as well, because the
// same one can be in use on every segment.
func (k AddrKey) Bindable() bool {
	return k.IP.IsValid() && !k.IP.IsLinkLocalUnicast()
}

// Compare orders keys by space, link and address.
func (k AddrKey) Compare(o AddrKey) int {
	return cmp.Or(cmp.Compare(k.Space, o.Space), cmp.Compare(k.Link, o.Link), k.IP.Compare(o.IP))
}
