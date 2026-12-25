package lldpcdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The types of CDP's values.
const (
	cdpDeviceID            = 0x0001
	cdpAddresses           = 0x0002
	cdpPortID              = 0x0003
	cdpCapabilities        = 0x0004
	cdpVersion             = 0x0005
	cdpPlatform            = 0x0006
	cdpNativeVLAN          = 0x000a
	cdpManagementAddresses = 0x0016
)

// How CDP's lists of addresses name a protocol: the kind of number, its length, and the
// number.
var (
	cdpIPv4 = []byte{1, 1, 0xcc}
	cdpIPv6 = []byte{2, 8, 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x86, 0xdd}
)

// ParseCDP reads a CDP message: what follows the SNAP header, without the frame's padding.
// The package comment says what it returns. The message's checksum isn't checked: the
// Ethernet card has already checked the whole frame's.
func ParseCDP(payload []byte) (event *envelopev1.CdpEvent, malformed []string, err error) {
	if len(payload) < 4 {
		return nil, nil, fmt.Errorf("the message is %d bytes long, and its header is 4", len(payload))
	}
	if version := payload[0]; version != 1 && version != 2 {
		return nil, nil, fmt.Errorf("the message is of version %d, not 1 or 2", version)
	}
	var p problems
	single := newValues(&p)
	for rest := payload[4:]; len(rest) > 0; {
		if len(rest) < 4 {
			p.add("the message ends with %d stray bytes", len(rest))
			break
		}
		// The length includes this header.
		kind, n := binary.BigEndian.Uint16(rest), int(binary.BigEndian.Uint16(rest[2:]))
		if n < 4 || n > len(rest) {
			p.add("a value of type %d has the length %d, and %d bytes are left", kind, n, len(rest))
			break
		}
		v := rest[4:n]
		rest = rest[n:]
		switch kind {
		case cdpDeviceID:
			single.set(kind, "device ID", v)
		case cdpAddresses:
			single.set(kind, "list of addresses", v)
		case cdpPortID:
			single.set(kind, "port ID", v)
		case cdpCapabilities:
			single.set(kind, "list of capabilities", v)
		case cdpVersion:
			single.set(kind, "software version", v)
		case cdpPlatform:
			single.set(kind, "platform", v)
		case cdpNativeVLAN:
			single.set(kind, "native VLAN", v)
		case cdpManagementAddresses:
			single.set(kind, "list of management addresses", v)
		}
	}

	device := single.text(cdpDeviceID)
	if device == nil {
		if len(p) > 0 {
			return nil, nil, fmt.Errorf("the message has no device ID that can be read: %s", p[0])
		}
		return nil, nil, errors.New("the message has no device ID")
	}
	system := &envelopev1.CdpSystem{
		DeviceId: *device,
		PortId:   single.text(cdpPortID),
		Platform: single.text(cdpPlatform),
		Version:  single.text(cdpVersion),
	}
	if v, ok := single.get(cdpCapabilities); ok {
		if len(v) == 4 {
			const last = envelopev1.CdpCapability_CDP_CAPABILITY_REMOTELY_MANAGED
			system.Capabilities = &envelopev1.CdpCapabilities{Capabilities: bits(binary.BigEndian.Uint32(v), last)}
		} else {
			p.add("the list of capabilities is %d bytes long, not 4", len(v))
		}
	}
	if v, ok := single.get(cdpNativeVLAN); ok {
		if len(v) == 2 {
			system.NativeVlanId = proto.Uint32(uint32(binary.BigEndian.Uint16(v)))
		} else {
			p.add("the native VLAN is %d bytes long, not 2", len(v))
		}
	}
	if v, ok := single.get(cdpAddresses); ok {
		system.Ips = p.addresses(v)
	}
	if v, ok := single.get(cdpManagementAddresses); ok {
		system.ManagementIps = p.addresses(v)
	}
	return &envelopev1.CdpEvent{TtlSeconds: uint32(payload[1]), System: system}, p, nil
}

// addresses reads a list of addresses: how many there are, and then for each a protocol, a
// length and the address. Those that aren't IP are left out.
func (p *problems) addresses(v []byte) [][]byte {
	if len(v) < 4 {
		p.add("a list of addresses is %d bytes long, and its header is 4", len(v))
		return nil
	}
	count := binary.BigEndian.Uint32(v)
	v = v[4:]
	var ips [][]byte
	for i := range count {
		// The protocol's number, with the two bytes before it, and the address's length.
		if len(v) < 2 || len(v) < 2+int(v[1])+2 {
			p.add("a list of addresses stops after %d of %d", i, count)
			break
		}
		protocol, rest := v[:2+int(v[1])], v[2+int(v[1]):]
		n := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		if n > len(rest) {
			p.add("a list of addresses stops after %d of %d", i, count)
			break
		}
		isV4 := bytes.Equal(protocol, cdpIPv4)
		if isV4 || bytes.Equal(protocol, cdpIPv6) {
			if b, ok := ip(rest[:n], isV4); ok {
				ips = append(ips, b)
			} else {
				p.add("an address isn't one: it's %d bytes long, or an IPv4 address in IPv6 form", n)
			}
		}
		v = rest[n:]
	}
	return ips
}
