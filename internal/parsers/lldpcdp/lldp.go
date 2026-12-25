package lldpcdp

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The types of LLDP's values (IEEE 802.1AB, clause 8). The first three have to come first,
// in this order.
const (
	lldpEnd               = 0
	lldpChassisID         = 1
	lldpPortID            = 2
	lldpTTL               = 3
	lldpPortDescription   = 4
	lldpSystemName        = 5
	lldpSystemDescription = 6
	lldpCapabilities      = 7
	lldpManagementAddress = 8
)

// Address families, as LLDP numbers them.
const (
	familyIPv4 = 1
	familyIPv6 = 2
)

// ParseLLDP reads an LLDP message: what follows the EtherType. Padding after its end doesn't
// matter. The package comment says what it returns.
func ParseLLDP(payload []byte) (event *envelopev1.LldpEvent, malformed []string, err error) {
	rest := payload
	var required [3][]byte
	for i, name := range []string{"chassis ID", "port ID", "time to live"} {
		kind, v, after, err := lldpValue(rest)
		if err != nil {
			return nil, nil, fmt.Errorf("the message has no %s: %w", name, err)
		}
		if int(kind) != lldpChassisID+i {
			return nil, nil, fmt.Errorf("the message has a value of type %d where its %s should be", kind, name)
		}
		required[i], rest = v, after
	}
	chassis, err := lldpID(required[0], lldpIDKinds{
		mac:     uint8(envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS),
		network: uint8(envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the chassis ID: %w", err)
	}
	port, err := lldpID(required[1], lldpIDKinds{
		mac:     uint8(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS),
		network: uint8(envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_NETWORK_ADDRESS),
	})
	if err != nil {
		return nil, nil, fmt.Errorf("the port ID: %w", err)
	}
	if n := len(required[2]); n != 2 {
		return nil, nil, fmt.Errorf("the time to live is %d bytes long, not 2", n)
	}
	system := &envelopev1.LldpSystem{
		ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype(required[0][0]), Value: chassis},
		PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype(required[1][0]), Value: port},
	}
	event = &envelopev1.LldpEvent{TtlSeconds: uint32(binary.BigEndian.Uint16(required[2])), System: system}
	if event.TtlSeconds == 0 {
		// The port is going away. Anything else in the message has no meaning.
		return event, nil, nil
	}

	var p problems
	single := newValues(&p)
	for len(rest) > 0 {
		kind, v, after, err := lldpValue(rest)
		if err != nil {
			p.add("%v", err)
			break
		}
		if kind == lldpEnd {
			break
		}
		rest = after
		switch kind {
		case lldpChassisID, lldpPortID, lldpTTL:
			// The standard discards such a message, and it can't be told which one is true.
			return nil, nil, fmt.Errorf("the message has a second value of type %d", kind)
		case lldpPortDescription:
			single.set(kind, "port description", v)
		case lldpSystemName:
			single.set(kind, "system name", v)
		case lldpSystemDescription:
			single.set(kind, "system description", v)
		case lldpCapabilities:
			single.set(kind, "list of capabilities", v)
		case lldpManagementAddress:
			if a := p.managementAddress(v); a != nil {
				system.ManagementAddresses = append(system.ManagementAddresses, a)
			}
		}
	}
	system.PortDescription = single.text(lldpPortDescription)
	system.SystemName = single.text(lldpSystemName)
	system.SystemDescription = single.text(lldpSystemDescription)
	if v, ok := single.get(lldpCapabilities); ok {
		if len(v) == 4 {
			const last = envelopev1.LldpCapability_LLDP_CAPABILITY_TWO_PORT_MAC_RELAY
			system.Capabilities = &envelopev1.LldpCapabilities{
				Supported: bits(uint32(binary.BigEndian.Uint16(v)), last),
				Enabled:   bits(uint32(binary.BigEndian.Uint16(v[2:])), last),
			}
		} else {
			p.add("the list of capabilities is %d bytes long, not 4", len(v))
		}
	}
	return event, p, nil
}

// lldpValue takes the first value off a message: 7 bits of type, 9 of length, and the value.
func lldpValue(b []byte) (kind uint16, v, rest []byte, err error) {
	if len(b) < 2 {
		return 0, nil, nil, fmt.Errorf("the message stops after %d bytes of a value's header", len(b))
	}
	header := binary.BigEndian.Uint16(b)
	kind, n := header>>9, int(header&0x1ff)
	b = b[2:]
	if n > len(b) {
		return 0, nil, nil, fmt.Errorf("the message stops inside a value of type %d: its length is %d, and %d bytes are left", kind, n, len(b))
	}
	return kind, b[:n], b[n:], nil
}

// lldpIDKinds are the subtypes that hold addresses. Chassis and port IDs number them
// differently, but both have seven subtypes.
type lldpIDKinds struct{ mac, network uint8 }

// lldpID checks a chassis or port ID, and copies what follows its subtype. The contract
// promises the length of an address, and an event can't do without either ID, so a bad one
// is an error.
func lldpID(v []byte, kinds lldpIDKinds) ([]byte, error) {
	if len(v) < 2 || len(v) > 256 {
		return nil, fmt.Errorf("it's %d bytes long, not 2 to 256", len(v))
	}
	kind, id := v[0], v[1:]
	switch {
	case kind < 1 || kind > 7:
		return nil, fmt.Errorf("subtype %d doesn't exist", kind)
	case kind == kinds.mac && len(id) != 6:
		return nil, fmt.Errorf("its MAC address is %d bytes long", len(id))
	case kind == kinds.network && id[0] == familyIPv4 && len(id) != 5,
		kind == kinds.network && id[0] == familyIPv6 && len(id) != 17,
		kind == kinds.network && len(id) == 1:
		return nil, fmt.Errorf("its network address, of family %d, is %d bytes long", id[0], len(id)-1)
	}
	return bytes.Clone(id), nil
}

// managementAddress returns nil for an address that isn't IP, which is no problem, and for a
// malformed one, which is.
func (p *problems) managementAddress(v []byte) *envelopev1.LldpManagementAddress {
	// The length of the address and its family, those two, how the interface is numbered, and
	// its number. An object identifier follows, which the contract has no field for.
	if len(v) < 1 || int(v[0]) < 2 || len(v) < 1+int(v[0])+5 {
		p.add("a management address stops too soon, after %d bytes", len(v))
		return nil
	}
	n := int(v[0])
	family, address, interfaceNumber := v[1], v[2:1+n], v[1+n:]
	if family != familyIPv4 && family != familyIPv6 {
		return nil
	}
	b, ok := ip(address, family == familyIPv4)
	if !ok {
		p.add("a management address of family %d isn't one: it's %d bytes long, or an IPv4 address in IPv6 form", family, len(address))
		return nil
	}
	a := &envelopev1.LldpManagementAddress{Ip: b}
	const isIfIndex = 2
	if interfaceNumber[0] == isIfIndex {
		a.IfIndex = proto.Uint32(binary.BigEndian.Uint32(interfaceNumber[1:]))
	}
	return a
}
