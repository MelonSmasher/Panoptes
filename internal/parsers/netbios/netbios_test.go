package netbios

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var desk = padded("DESK-12", 0)

// Packets that say something odd, but still say it clearly.
func TestOddPackets(t *testing.T) {
	t.Parallel()
	at := func(address string) []*envelopev1.NetbiosName {
		return []*envelopev1.NetbiosName{{Name: "DESK-12", Group: proto.Bool(false), Ip: ip(address)}}
	}
	registration := envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION
	status := envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE
	one := address(0, "192.0.2.10")
	for _, tt := range []struct {
		name     string
		payload  []byte
		want     *envelopev1.NetbiosEvent
		problems []string
	}{
		{
			"a host with several addresses registers one",
			claimPacket(15<<11, desk, one),
			&envelopev1.NetbiosEvent{Type: registration, Names: at("192.0.2.10")}, nil,
		},
		{
			"the RFC's other number for a refresh",
			claimPacket(9<<11, desk, one),
			&envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH, Names: at("192.0.2.10")}, nil,
		},
		{
			"the name is written out again, instead of pointed to",
			join(header(registerPacket, 1, 0, 0, 1), question(wire(desk), 0x20), record(wire(desk), 0x20, one)),
			&envelopev1.NetbiosEvent{Type: registration, Names: at("192.0.2.10")}, nil,
		},
		{
			"a name in a scope, which the record's name has too",
			join(header(registerPacket, 1, 0, 0, 1),
				question(join(wire(desk)[:33], []byte("\x07example\x03com\x00")), 0x20),
				record(join(wire(desk)[:33], []byte{0xc0, 12 + 33}), 0x20, one)),
			&envelopev1.NetbiosEvent{Type: registration, Names: at("192.0.2.10")}, nil,
		},
		{
			"an answer that repeats the question",
			join(header(answerPacket, 1, 1, 0, 0), question(wire(desk), 0x20), record(toQuestion, 0x20, one)),
			&envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY_RESPONSE, Names: at("192.0.2.10")}, nil,
		},
		{
			"more than one answer",
			join(header(answerPacket, 0, 2, 0, 0), record(wire(desk), 0x20, one), record(wire(desk), 0x20, one)),
			&envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY_RESPONSE, Names: at("192.0.2.10")},
			[]string{"the packet has 2 answers, and only the first is read"},
		},
		{
			"an address and a half",
			claimPacket(registerPacket, desk, join(one, u16(0), []byte{192})),
			&envelopev1.NetbiosEvent{Type: registration, Names: at("192.0.2.10")},
			[]string{"the list of addresses ends with 3 stray bytes"},
		},
		{
			"an address of zero is what the packet says",
			claimPacket(registerPacket, desk, address(0, "0.0.0.0")),
			&envelopev1.NetbiosEvent{Type: registration, Names: at("0.0.0.0")}, nil,
		},
		{
			"a query for everybody",
			join(header(queryPacket, 1, 0, 0, 0), question(wire(append([]byte{'*'}, make([]byte, 15)...)), 0x20)),
			&envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY, Names: []*envelopev1.NetbiosName{{Name: "*"}}}, nil,
		},
		{
			"a zero byte inside a name",
			join(header(queryPacket, 1, 0, 0, 0), question(wire(padded("A\x00B", 0)), 0x20)),
			&envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY, Names: []*envelopev1.NetbiosName{{Name: "A\uFFFDB"}}}, nil,
		},
		{
			"a name of all 15 characters, with a space inside",
			join(header(queryPacket, 1, 0, 0, 0), question(wire(padded("FRONT DESK 1234", 0x03)), 0x20)),
			&envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY,
				Names: []*envelopev1.NetbiosName{{Name: "FRONT DESK 1234", Suffix: 3}},
			}, nil,
		},
		{
			"a node status without statistics",
			statusPacket(1, statusName("DESK-12", 0, unique)),
			&envelopev1.NetbiosEvent{Type: status, Names: []*envelopev1.NetbiosName{{Name: "DESK-12", Group: proto.Bool(false)}}},
			[]string{"the node status has no MAC address"},
		},
		{
			"a node status whose name is being given up",
			statusPacket(1, statusName("DESK-12", 0, unique|0x1000), mac("02:00:5e:00:00:0a")),
			&envelopev1.NetbiosEvent{Type: status, UnitMac: mac("02:00:5e:00:00:0a")}, nil,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := Parse(tt.payload)
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(tt.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.problems, problems); diff != "" {
				t.Errorf("problems (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNoEvent(t *testing.T) {
	t.Parallel()
	one := address(0, "192.0.2.10")
	good := claimPacket(registerPacket, desk, one)
	named := func(name []byte) []byte {
		return join(header(queryPacket, 1, 0, 0, 0), question(name, 0x20))
	}
	lower := wire(desk)
	lower[5] = 'a'
	for _, tt := range []struct {
		name        string
		payload     []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"half a header", good[:11], false},
		{"only a header", good[:12], false},
		{"stops inside the name", good[:30], false},
		{"stops inside the question", good[:12+34+2], false},
		{"stops inside the record", good[:12+34+4+2+5], false},
		{"stops inside the address", good[:len(good)-1], false},

		{"a refusal", claimPacket(flagResponse|5<<11|6, desk, one), true},
		{"an acknowledged registration", join(header(flagResponse|5<<11, 0, 1, 0, 0), record(wire(desk), 0x20, one)), true},
		{"a name server that asks for patience", join(header(flagResponse|7<<11, 0, 1, 0, 0), record(wire(desk), 0x20, one)), true},
		{"no such name", join(header(answerPacket|3, 0, 1, 0, 0), record(wire(desk), 0x0a)), true},
		{"a redirection to a name server", join(header(flagResponse, 0, 0, 1, 1), record(wire(desk), 0x02)), true},
		{"a node status query", join(header(queryPacket, 1, 0, 0, 0), question(wire(desk), 0x21)), true},
		{"an operation that doesn't exist", claimPacket(3<<11, desk, one), true},

		{"a query for another type", join(header(queryPacket, 1, 0, 0, 0), question(wire(desk), 1)), false},
		{"no question", header(queryPacket, 0, 0, 0, 0), false},
		{"two questions", join(header(queryPacket, 2, 0, 0, 0), question(wire(desk), 0x20), question(wire(desk), 0x20)), false},
		{"a registration without an address", join(header(registerPacket, 1, 0, 0, 0), question(wire(desk), 0x20)), false},
		{"a registration of another name", join(header(registerPacket, 1, 0, 0, 1),
			question(wire(desk), 0x20), record(wire(padded("OTHER", 0)), 0x20, one)), false},
		{"a registration with a node status", join(header(registerPacket, 1, 0, 0, 1),
			question(wire(desk), 0x20), record(toQuestion, 0x21, one)), false},
		{"an answer of another type", join(header(answerPacket, 0, 1, 0, 0), record(wire(desk), 1, one)), false},
		{"an answer with no address", join(header(answerPacket, 0, 1, 0, 0), record(wire(desk), 0x20)), false},
		{"an empty node status", join(header(answerPacket, 0, 1, 0, 0), record(wire(desk), 0x21)), false},

		{"an empty name", named([]byte{0}), false},
		{"a name that's too short", named(join([]byte{2}, []byte("EE"), []byte{0})), false},
		{"a name with other letters", named(lower), false},
		{"a label that's too long", named(append([]byte{64}, make([]byte, 65)...)), false},
		{"a name that points to itself", named([]byte{0xc0, 12}), false},
		{"a name that points ahead", named(join([]byte{0xc0, 14}, wire(desk))), false},
		{"a name that points into the header, and on to a pointer", join(
			[]byte{0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0xc0, 10}, []byte{0xc0, 10, 0, 0x20, 0, 1}), false},
		{"a pointer without its second byte", append(header(queryPacket, 1, 0, 0, 0), 0xc0), false},
	} {
		checkNoEvent(t, tt.name, tt.payload, tt.notReported, func(b []byte) (bool, []string, error) {
			e, problems, err := Parse(b)
			return e == nil, problems, err
		})
	}
}

func checkNoEvent(t *testing.T, name string, input []byte, notReported bool, parse func([]byte) (none bool, problems []string, err error)) {
	t.Helper()
	none, problems, err := parse(input)
	if !none || problems != nil || err == nil {
		t.Errorf("%s: no event: %v, problems %q, error %v", name, none, problems, err)
	}
	if errors.Is(err, ErrNotReported) != notReported {
		t.Errorf("%s: %v; is it ErrNotReported? want %v", name, err, notReported)
	}
}

func TestFrameNoEvent(t *testing.T) {
	t.Parallel()
	frame := broadcast.frame(t, claimPacket(registerPacket, desk, address(0, "192.0.2.10")))
	change := func(at int, to ...byte) []byte {
		b := bytes.Clone(frame)
		copy(b[at:], to)
		return b
	}
	tunnel := slices.Concat(frame[:14], frame[14:34], frame[14:])
	tunnel[14+9] = 4 // the outer header's protocol: IPv4
	copy(tunnel[14+2:], u16(uint16(len(tunnel)-14)))
	for _, tt := range []struct {
		name        string
		frame       []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"half an Ethernet header", frame[:10], false},
		{"half an IP header", frame[:20], false},
		{"half a UDP header", frame[:38], false},
		{"half a packet", frame[:60], false},
		{"IPv6", change(12, 0x86, 0xdd), true},
		{"TCP", change(14+9, 6), true},
		{"the first fragment", change(14+6, 0x20, 0), true},
		{"other ports", change(34, 0, 138, 0, 138), true},
		{"a tunnel", tunnel, true},
	} {
		checkNoEvent(t, tt.name, tt.frame, tt.notReported, func(b []byte) (bool, []string, error) {
			e, problems, err := ParseFrame(b)
			return e == nil, problems, err
		})
	}
}
