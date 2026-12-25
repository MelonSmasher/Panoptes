package contract

import (
	"slices"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

const maxPort = 65535

// PortSet is a set of ports. The zero value is empty.
type PortSet struct{ bits [(maxPort + 1) / 64]uint64 }

// Ports returns the set with these ports.
func Ports(ports ...uint16) *PortSet {
	s := &PortSet{}
	for _, p := range ports {
		s.Add(p)
	}
	return s
}

// PortsIn returns the ports of a message's list. It fails if the list isn't in order, or has
// ranges that overlap or touch.
func PortsIn(ranges []*enrichv1.PortRange) (*PortSet, error) {
	s := &PortSet{}
	next := uint32(1) // the lowest port that the next range may start at
	for _, r := range ranges {
		if r.GetFirst() < next || r.GetLast() < r.GetFirst() || r.GetLast() > maxPort {
			return nil, malformed("a bad list of ports, at %d-%d", r.GetFirst(), r.GetLast())
		}
		for p := r.GetFirst(); p <= r.GetLast(); p++ {
			s.Add(uint16(p)) //nolint:gosec // it's at most maxPort
		}
		next = r.GetLast() + 2
	}
	return s, nil
}

// Add adds a port. There's no port 0, so that one is ignored.
func (s *PortSet) Add(p uint16) {
	if p != 0 {
		s.bits[p/64] |= 1 << (p % 64)
	}
}

// Has reports whether the port is in the set.
func (s *PortSet) Has(p uint16) bool { return s.bits[p/64]&(1<<(p%64)) != 0 }

// Within reports whether every port of the set is in the other one too.
func (s *PortSet) Within(other *PortSet) bool {
	for i, b := range s.bits {
		if b&^other.bits[i] != 0 {
			return false
		}
	}
	return true
}

// Remove takes a port out.
func (s *PortSet) Remove(p uint16) { s.bits[p/64] &^= 1 << (p % 64) }

// List returns the ports in order.
func (s *PortSet) List() []uint16 {
	var list []uint16
	for i, b := range s.bits {
		if b == 0 {
			continue
		}
		for j := range 64 {
			if b&(1<<j) != 0 {
				list = append(list, uint16(i*64+j)) //nolint:gosec // it's at most maxPort
			}
		}
	}
	return list
}

// Ranges returns the ports the way that messages list them.
func (s *PortSet) Ranges() []*enrichv1.PortRange {
	var list []*enrichv1.PortRange
	for _, p := range s.List() {
		n := uint32(p)
		if len(list) > 0 && list[len(list)-1].GetLast() == n-1 {
			list[len(list)-1].Last = n
			continue
		}
		list = append(list, &enrichv1.PortRange{First: n, Last: n})
	}
	return list
}

// UDPPort returns the port that a probe is for. It's zero for one that this program doesn't
// know.
func UDPPort(p enrichv1.UdpProbe) uint16 {
	return map[enrichv1.UdpProbe]uint16{
		enrichv1.UdpProbe_UDP_PROBE_DNS:     53,
		enrichv1.UdpProbe_UDP_PROBE_NTP:     123,
		enrichv1.UdpProbe_UDP_PROBE_NETBIOS: 137,
		enrichv1.UdpProbe_UDP_PROBE_SNMP:    161,
		enrichv1.UdpProbe_UDP_PROBE_SSDP:    1900,
		enrichv1.UdpProbe_UDP_PROBE_MDNS:    5353,
	}[p]
}

// UDPProbes lists the probes that this program knows, in the order of their ports.
func UDPProbes() []enrichv1.UdpProbe {
	var list []enrichv1.UdpProbe
	for n := range enrichv1.UdpProbe_name {
		if p := enrichv1.UdpProbe(n); UDPPort(p) != 0 {
			list = append(list, p)
		}
	}
	slices.SortFunc(list, func(a, b enrichv1.UdpProbe) int { return int(UDPPort(a)) - int(UDPPort(b)) })
	return list
}
