package lldpcdp

import (
	"encoding/binary"
	"net"
	"net/netip"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// These build frames, malformed ones too, without any of the parser's code.

func addr(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func mac(s string) []byte {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func join(parts ...[]byte) []byte {
	var all []byte
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

func u16(n uint16) []byte { return binary.BigEndian.AppendUint16(nil, n) }
func u32(n uint32) []byte { return binary.BigEndian.AppendUint32(nil, n) }

// tlv is a value in LLDP.
func tlv(kind byte, value ...[]byte) []byte {
	v := join(value...)
	return join(u16(uint16(kind)<<9|uint16(len(v))), v)
}

func sub(kind byte, id string) []byte { return append([]byte{kind}, id...) }

// The values every LLDP message starts with.
var (
	chassis = tlv(1, []byte{4}, mac("02:00:5e:00:01:01"))
	port    = tlv(2, sub(5, "lag1"))
	ttl     = tlv(3, u16(120))
	begin   = join(chassis, port, ttl)
	end     = tlv(0)
)

func capabilities(supported, enabled uint16) []byte { return tlv(7, u16(supported), u16(enabled)) }

// management is a management address, numbered as numbering says, with an empty object
// identifier after it.
func management(family byte, address []byte, numbering byte, number uint32) []byte {
	return tlv(8, []byte{byte(1 + len(address)), family}, address, []byte{numbering}, u32(number), []byte{0})
}

// value is a value in CDP.
func value(kind uint16, v ...[]byte) []byte {
	b := join(v...)
	return join(u16(kind), u16(uint16(4+len(b))), b)
}

func cdpMessage(values ...[]byte) []byte {
	return join([]byte{2, 180, 0x5e, 0x5e}, join(values...))
}

func cdpList(count uint32, addresses ...[]byte) []byte { return join(u32(count), join(addresses...)) }

func cdpAddress(protocol, address []byte) []byte {
	return join(protocol, u16(uint16(len(address))), address)
}

var (
	protocolV4 = []byte{1, 1, 0xcc}
	protocolV6 = []byte{2, 8, 0xaa, 0xaa, 3, 0, 0, 0, 0x86, 0xdd}
	// protocolCLNP is one that isn't IP.
	protocolCLNP = []byte{1, 1, 0x81}
)

const (
	lldpGroup = "01:80:c2:00:00:0e"
	cdpGroup  = "01:00:0c:cc:cc:cc"
)

// frame puts what follows the source address, up to the message, in front of the message.
func frame(to string, source string, header []byte, message []byte) []byte {
	return join(mac(to), mac(source), header, message)
}

func vlanTag(id uint16) []byte { return join(u16(0x8100), u16(id)) }

func lldpFrame(source string, message []byte) []byte {
	return frame(lldpGroup, source, u16(0x88cc), message)
}

func cdpFrame(source string, message []byte) []byte {
	return frame(cdpGroup, source, join(u16(uint16(8+len(message))), []byte{0xaa, 0xaa, 3, 0, 0, 0x0c, 0x20, 0}), message)
}

func lldpEvent(ttl uint32, change func(*envelopev1.LldpSystem)) *envelopev1.LldpEvent {
	s := &envelopev1.LldpSystem{
		ChassisId: &envelopev1.LldpChassisId{
			Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: mac("02:00:5e:00:01:01"),
		},
		PortId: &envelopev1.LldpPortId{
			Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte("lag1"),
		},
	}
	if change != nil {
		change(s)
	}
	return &envelopev1.LldpEvent{TtlSeconds: ttl, System: s}
}
