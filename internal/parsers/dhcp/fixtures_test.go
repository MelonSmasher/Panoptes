package dhcp

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const fixtureDir = "parsers-dhcp"

// A fixture is a frame in the fixture bank, and what it should be read as.
type fixture struct {
	name, note string
	packet     packet
	payload    []byte
	v4         *envelopev1.DhcpEvent
	v6         *envelopev1.Dhcpv6Event
	problems   []string
}

func (f fixture) want() *envelopev1.PassiveEvent {
	e := &envelopev1.PassiveEvent{Source: f.packet.source()}
	if f.v4 != nil {
		e.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP
		e.Event = &envelopev1.PassiveEvent_Dhcp{Dhcp: f.v4}
	} else {
		e.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCPV6
		e.Event = &envelopev1.PassiveEvent_Dhcpv6{Dhcpv6: f.v6}
	}
	return e
}

func bankFixtures() []fixture {
	longName := strings.Repeat("a", 200) + "." + strings.Repeat("b", 100)
	request := message4{options: join(
		opt(53, 3), text4(12, "desk-12"), text4(60, "example-dhcp-1.0"), opt(55, 1, 3, 6, 15, 119, 252), end)}
	requested := func() *envelopev1.DhcpEvent {
		return &envelopev1.DhcpEvent{
			Type:                 envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
			TransactionId:        xid,
			ClientMac:            mac("02:00:5e:00:00:0a"),
			Hostname:             proto.String("desk-12"),
			VendorClass:          proto.String("example-dhcp-1.0"),
			ParameterRequestList: []uint32{1, 3, 6, 15, 119, 252},
		}
	}
	renew := message6(5,
		opt6(1, clientDUID), opt6(2, serverDUID),
		opt6(3, u32(1), u32(0), u32(0), address6("2001:db8:0:30::10a", 0, 0)))
	renewed := func() *envelopev1.Dhcpv6Event {
		return &envelopev1.Dhcpv6Event{
			Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW,
			TransactionId: 0x5e0001,
			ClientDuid:    clientDUID,
			ServerDuid:    serverDUID,
			Addresses:     []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8:0:30::10a")}},
		}
	}
	relayed := renewed()
	relayed.RelayLinkIp, relayed.RelayPeerIp = ip("2001:db8:0:30::1"), ip("fe80::5eff:fe00:a")

	return []fixture{
		{
			name: "v4_request", note: "a client takes an offer; the end of the frame is Ethernet padding",
			packet: fromClient.with(func(p *packet) { p.trailer = 18 }),
			payload: message4{options: join(
				opt(53, 3), join([]byte{61, 7, 1}, mac("02:00:5e:00:00:0a")), opt(50, 192, 0, 2, 10), opt(54, 192, 0, 2, 1),
				text4(12, "desk-12"), join([]byte{81, 24, 5, 0, 0}, []byte("\x07desk-12\x07example\x03com\x00")),
				text4(60, "example-dhcp-1.0"), opt(55, 1, 3, 6, 15, 119, 252), end, make([]byte, 20))}.bytes(),
			v4: &envelopev1.DhcpEvent{
				Type:                 envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST,
				TransactionId:        xid,
				ClientMac:            mac("02:00:5e:00:00:0a"),
				ServerIp:             ip("192.0.2.1"),
				RequestedIp:          ip("192.0.2.10"),
				Hostname:             proto.String("desk-12"),
				Fqdn:                 proto.String("desk-12.example.com"),
				VendorClass:          proto.String("example-dhcp-1.0"),
				ClientId:             join([]byte{1}, mac("02:00:5e:00:00:0a")),
				ParameterRequestList: []uint32{1, 3, 6, 15, 119, 252},
			},
		},
		{
			name: "v4_ack_relayed", note: "a server's answer through a relay, with the zero byte some servers put after a domain name",
			packet: fromRouter,
			payload: message4{op: 2, client: "192.0.2.11", your: "192.0.2.11", relay: "192.0.2.1", mac: "02:00:5e:00:00:0b",
				options: join(opt(53, 5), opt(54, 198, 51, 100, 53), opt(51, 0, 1, 0x51, 0x80), opt(1, 255, 255, 255, 0),
					opt(3, 192, 0, 2, 1), opt(6, 198, 51, 100, 53, 198, 51, 100, 54), text4(15, "example.com\x00"), end)}.bytes(),
			v4: &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK,
				TransactionId: xid,
				ClientMac:     mac("02:00:5e:00:00:0b"),
				ClientIp:      ip("192.0.2.11"),
				YourIp:        ip("192.0.2.11"),
				RelayIp:       ip("192.0.2.1"),
				ServerIp:      ip("198.51.100.53"),
				LeaseSeconds:  proto.Uint32(86400),
				RouterIps:     [][]byte{ip("192.0.2.1")},
				DnsServerIps:  [][]byte{ip("198.51.100.53"), ip("198.51.100.54")},
				DomainName:    proto.String("example.com"),
			},
		},
		{
			name: "v4_vlan_tags", note: "a request inside two VLAN tags",
			packet:  fromClient.with(func(p *packet) { p.vlans = []uint16{100, 30} }),
			payload: request.bytes(),
			v4:      requested(),
		},
		{
			name: "v4_overload", note: "a server ran out of room, and its options go on in the file field and then in the server name field",
			packet: fromRouter,
			payload: message4{op: 2, your: "192.0.2.10",
				options: join(opt(52, 3), opt(53, 2), end),
				file:    join(opt(54, 192, 0, 2, 1), opt(3, 192, 0, 2, 1), text4(15, "example."), end),
				server:  join(text4(15, "com"), opt(6, 192, 0, 2, 53), end)}.bytes(),
			v4: &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_OFFER,
				TransactionId: xid,
				ClientMac:     mac("02:00:5e:00:00:0a"),
				YourIp:        ip("192.0.2.10"),
				ServerIp:      ip("192.0.2.1"),
				RouterIps:     [][]byte{ip("192.0.2.1")},
				DnsServerIps:  [][]byte{ip("192.0.2.53")},
				DomainName:    proto.String("example.com"),
			},
		},
		{
			name: "v4_split_option", note: "a vendor class of 301 bytes in two pieces, with another option in between",
			packet: fromClient,
			payload: message4{options: join(
				opt(53, 1), text4(60, longName[:255]), text4(12, "desk-12"), text4(60, longName[255:]), end)}.bytes(),
			v4: &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER,
				TransactionId: xid,
				ClientMac:     mac("02:00:5e:00:00:0a"),
				Hostname:      proto.String("desk-12"),
				VendorClass:   proto.String(longName),
			},
		},
		{
			name: "v4_invalid_text", note: "a host name in Latin-1, which isn't valid UTF-8",
			packet:  fromClient,
			payload: message4{options: join(opt(53, 1), text4(12, "caf\xe9"), end)}.bytes(),
			v4: &envelopev1.DhcpEvent{
				Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER,
				TransactionId: xid,
				ClientMac:     mac("02:00:5e:00:00:0a"),
				Hostname:      proto.String("caf\uFFFD"),
			},
		},
		{
			name: "v4_cut_short", note: "a capture that stops inside the last option",
			packet:  fromClient.with(func(p *packet) { p.cut = 3 }),
			payload: request.bytes(),
			v4: func() *envelopev1.DhcpEvent {
				e := requested()
				e.ParameterRequestList = nil
				return e
			}(),
			problems: []string{
				"the frame was cut short",
				"the options stop inside option 55: its length is 6, and 4 bytes are left",
			},
		},
		{
			name: "v6_request", note: "a client asks for an address and a prefix",
			packet: fromClient6,
			payload: message6(3,
				opt6(1, clientDUID), opt6(2, serverDUID), opt6(8, u16(0)), opt6(6, u16(23), u16(24)),
				opt6(39, []byte{1}, []byte("\x07desk-12\x07example\x03com\x00")),
				opt6(16, u32(32473), u16(16), []byte("example-dhcp-1.0")),
				opt6(3, u32(1), u32(0), u32(0), address6("2001:db8:0:30::10a", 0, 0)),
				opt6(25, u32(1), u32(0), u32(0), prefix6("2001:db8:0:100::/56", 0, 0))),
			v6: &envelopev1.Dhcpv6Event{
				Type:              envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REQUEST,
				TransactionId:     0x5e0001,
				ClientDuid:        clientDUID,
				ServerDuid:        serverDUID,
				Addresses:         []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8:0:30::10a")}},
				Prefixes:          []*envelopev1.Dhcpv6Prefix{{Prefix: &envelopev1.IpPrefix{NetworkIp: ip("2001:db8:0:100::"), Length: 56}}},
				Fqdn:              proto.String("desk-12.example.com"),
				VendorClasses:     []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 32473, Classes: []string{"example-dhcp-1.0"}}},
				OptionRequestList: []uint32{23, 24},
			},
		},
		{
			name: "v6_renew", note: "a client asks to keep its address, heard straight from the client",
			packet: fromClient6, payload: renew, v6: renewed(),
		},
		{
			name: "v6_renew_relayed", note: "the same message from the relay",
			packet:  fromRouter6,
			payload: relay6(12, "2001:db8:0:30::1", "fe80::5eff:fe00:a", opt6(18, []byte("port-7")), opt6(9, renew)),
			v6:      relayed,
		},
		{
			name: "v6_reply_two_relays", note: "a server's answer inside two relays' messages; the inner one is the client's relay",
			packet: fromRouter6,
			payload: relay6(13, "2001:db8:0:99::1", "2001:db8:0:30::1", opt6(9,
				relay6(13, "::", "fe80::5eff:fe00:a", opt6(9,
					message6(7,
						opt6(1, clientDUID), opt6(2, serverDUID), opt6(23, ip("2001:db8::53")),
						opt6(4, u32(1), address6("2001:db8:0:30::10a", 3600, 7200)),
						opt6(25, u32(1), u32(1800), u32(2880), prefix6("2001:db8:0:100::/56", 3600, 7200))))))),
			v6: &envelopev1.Dhcpv6Event{
				Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REPLY,
				TransactionId: 0x5e0001,
				ClientDuid:    clientDUID,
				ServerDuid:    serverDUID,
				Addresses: []*envelopev1.Dhcpv6Address{{
					Ip: ip("2001:db8:0:30::10a"), PreferredLifetimeSeconds: 3600, ValidLifetimeSeconds: 7200,
				}},
				Prefixes: []*envelopev1.Dhcpv6Prefix{{
					Prefix:                   &envelopev1.IpPrefix{NetworkIp: ip("2001:db8:0:100::"), Length: 56},
					PreferredLifetimeSeconds: 3600, ValidLifetimeSeconds: 7200,
				}},
				DnsServerIps: [][]byte{ip("2001:db8::53")},
				RelayLinkIp:  ip("::"),
				RelayPeerIp:  ip("fe80::5eff:fe00:a"),
			},
		},
		{
			name: "v6_cut_short", note: "a capture that stops inside the client's address",
			packet: fromClient6.with(func(p *packet) { p.cut = 10 }), payload: renew,
			v6: &envelopev1.Dhcpv6Event{
				Type:          envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW,
				TransactionId: 0x5e0001,
				ClientDuid:    clientDUID,
				ServerDuid:    serverDUID,
			},
			problems: []string{
				"the frame was cut short",
				"the message stops inside option 3: its length is 40, and 30 bytes are left",
			},
		},
	}
}

func pcap(t testing.TB, frame []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := pcapgo.NewWriter(&b)
	if err := w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	info := gopacket.CaptureInfo{Timestamp: time.Unix(1767225600, 0), CaptureLength: len(frame), Length: len(frame)}
	if err := w.WritePacket(info, frame); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// frameIn returns the one frame of a capture in the fixture bank.
func frameIn(t testing.TB, name string) []byte {
	t.Helper()
	raw, err := fixtures.Read(fixtureDir + "/" + name + ".pcap")
	if err != nil {
		t.Fatal(err)
	}
	r, err := pcapgo.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	frame, _, err := r.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}
	return frame
}

// The captures in the fixture bank are the ones built here, and its manifest lists them.
func TestGoldenFixtures(t *testing.T) {
	type entry struct {
		Path   string `json:"path"`
		Source string `json:"source"`
		Note   string `json:"note"`
	}
	var manifest struct {
		Fixtures []entry `json:"fixtures"`
	}
	for _, f := range bankFixtures() {
		golden(t, f.name+".pcap", pcap(t, f.packet.frame(t, f.payload)))
		manifest.Fixtures = append(manifest.Fixtures, entry{Path: f.name + ".pcap", Source: "synthetic", Note: f.note})
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "MANIFEST.json", append(raw, '\n'))
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	if *update {
		path := filepath.Join("../../fixtures/data", fixtureDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := fixtures.Read(fixtureDir + "/" + name)
	if err != nil {
		t.Fatalf("%v; run: ws golden", err)
	}
	if !bytes.Equal(want, got) {
		t.Errorf("%s changed. If that's right, run: ws golden", name)
	}
}

func TestFixtures(t *testing.T) {
	t.Parallel()
	for _, f := range bankFixtures() {
		t.Run(f.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := ParseFrame(frameIn(t, f.name))
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(f.want(), got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(f.problems, problems); diff != "" {
				t.Errorf("problems (-want +got):\n%s", diff)
			}
		})
	}
}
