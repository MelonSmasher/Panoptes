package collect

import (
	"encoding/binary"
	"net/netip"

	"golang.org/x/sys/unix"
)

// appendUDP writes an Ethernet frame with a UDP packet in it, over IPv4 or IPv6.
func appendUDP(b []byte, from, to macAddr, src, dst netip.AddrPort, ttl uint8, payload []byte) []byte {
	size := uint16(8 + len(payload)) //nolint:gosec // ours fit in a frame
	udp := binary.BigEndian.AppendUint16(nil, src.Port())
	udp = binary.BigEndian.AppendUint16(udp, dst.Port())
	udp = binary.BigEndian.AppendUint16(udp, size)
	udp = append(append(udp, 0, 0), payload...)
	if src.Addr().Is6() {
		start := len(b) + ethernetHeader + ipv6Header
		b = appendIPv6(b, from, to, src.Addr(), dst.Addr(), unix.IPPROTO_UDP, ttl, udp, 6)
		neverZero(b[start+6:])
		return b
	}

	s, d := src.Addr().As4(), dst.Addr().As4()
	pseudo := uint32(size) + unix.IPPROTO_UDP
	for _, a := range [][4]byte{s, d} {
		pseudo += uint32(binary.BigEndian.Uint16(a[:])) + uint32(binary.BigEndian.Uint16(a[2:]))
	}
	binary.BigEndian.PutUint16(udp[6:], checksum(udp, pseudo))
	neverZero(udp[6:])

	header := []byte{0x45, 0, 0, 0, 0, 0, 0x40, 0, ttl, unix.IPPROTO_UDP, 0, 0} // may not be fragmented
	binary.BigEndian.PutUint16(header[2:], 20+size)
	header = append(append(header, s[:]...), d[:]...)
	binary.BigEndian.PutUint16(header[10:], checksum(header, 0))

	b = append(b, to[:]...)
	b = append(b, from[:]...)
	b = binary.BigEndian.AppendUint16(b, unix.ETH_P_IP)
	return append(append(b, header...), udp...)
}

// neverZero writes a UDP checksum of zero the other way that it can be written. Zero itself
// means that there's no checksum.
func neverZero(sum []byte) {
	if sum[0] == 0 && sum[1] == 0 {
		sum[0], sum[1] = 0xff, 0xff
	}
}

// groupMAC is the MAC address that a multicast group's packets go to.
func groupMAC(group netip.Addr) macAddr {
	b := group.AsSlice()
	if group.Is4() {
		return macAddr{0x01, 0, 0x5e, b[1] & 0x7f, b[2], b[3]}
	}
	return macAddr{0x33, 0x33, b[12], b[13], b[14], b[15]}
}

// parseUDP finds the UDP packet in a frame. It must be whole: a fragment isn't.
func parseUDP(frame []byte) (src, dst netip.AddrPort, payload []byte, ok bool) {
	if len(frame) < ethernetHeader {
		return src, dst, nil, false
	}
	var from, to netip.Addr
	var udp []byte
	switch b := frame[ethernetHeader:]; binary.BigEndian.Uint16(frame[12:]) {
	case unix.ETH_P_IP:
		if len(b) < 20 || b[0]>>4 != 4 {
			return src, dst, nil, false
		}
		header, size := int(b[0]&0xf)*4, int(binary.BigEndian.Uint16(b[2:]))
		if header < 20 || size < header || len(b) < size || b[9] != unix.IPPROTO_UDP || binary.BigEndian.Uint16(b[6:])&0x3fff != 0 {
			return src, dst, nil, false
		}
		from, to, udp = netip.AddrFrom4([4]byte(b[12:])), netip.AddrFrom4([4]byte(b[16:])), b[header:size]
	case unix.ETH_P_IPV6:
		p, ok := parseIPv6(frame)
		if !ok || p.next != unix.IPPROTO_UDP {
			return src, dst, nil, false
		}
		from, to, udp = p.src, p.dst, p.payload
	}
	if len(udp) < 8 {
		return src, dst, nil, false
	}
	size := int(binary.BigEndian.Uint16(udp[4:]))
	if size < 8 || size > len(udp) {
		return src, dst, nil, false
	}
	return netip.AddrPortFrom(from, binary.BigEndian.Uint16(udp)),
		netip.AddrPortFrom(to, binary.BigEndian.Uint16(udp[2:])), udp[8:size], true
}
