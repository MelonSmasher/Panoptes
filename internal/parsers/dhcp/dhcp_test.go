package dhcp

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A malformed option is left out and named, and everything else is still read.
func TestV4MalformedOptions(t *testing.T) {
	t.Parallel()
	base := func() *envelopev1.DhcpEvent {
		return &envelopev1.DhcpEvent{
			Type:          envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER,
			TransactionId: xid,
			ClientMac:     mac("02:00:5e:00:00:0a"),
			VendorClass:   proto.String("after"),
		}
	}
	for _, tt := range []struct {
		name    string
		options []byte
		want    func(*envelopev1.DhcpEvent)
		problem string
	}{
		{"a server identifier that's too short", opt(54, 192, 0, 2), nil, "option 54 is 3 bytes long, not 4"},
		{"a requested address that's too long", opt(50, 192, 0, 2, 1, 1), nil, "option 50 is 5 bytes long, not 4"},
		{"a lease time of two bytes", opt(51, 1, 1), nil, "option 51 is 2 bytes long, not 4"},
		{"a router and a half", opt(3, 192, 0, 2, 1, 192, 0), nil, "option 3 is 6 bytes long, which isn't a list of addresses"},
		{"no DNS servers in the option", opt(6), nil, "option 6 is 0 bytes long, which isn't a list of addresses"},
		{"a bad overload", opt(52, 4), nil, "option 52 (overload) isn't 1, 2 or 3"},
		{"a domain name without its flags", opt(81, 0, 0), nil, "option 81 (domain name) is 2 bytes long, and 3 is the least"},
		{"a domain name with a compression pointer", opt(81, 4, 0, 0, 0xc0, 0x0c), nil, "option 81 (domain name): a label's length is 192, and 63 is the most"},
		{"a domain name whose label is too long", opt(81, 4, 0, 0, 9, 'a'), nil, "option 81 (domain name): a label's length is 9, and 1 bytes are left"},
		{"a domain name with a dot in a label", opt(81, 4, 0, 0, 3, 'a', '.', 'b', 0), nil, "option 81 (domain name): a label has a dot in it"},
		{"a domain name with bytes after it", opt(81, 4, 0, 0, 1, 'a', 0, 1, 'b'), nil, "option 81 (domain name): 2 bytes follow the end of the name"},

		{"a domain name as text", join([]byte{81, 14, 0, 0, 0}, []byte("a.example.\x00")),
			func(e *envelopev1.DhcpEvent) { e.Fqdn = proto.String("a.example") }, ""},
		{"only the first part of a domain name", opt(81, 4, 0, 0, 1, 'a'),
			func(e *envelopev1.DhcpEvent) { e.Fqdn = proto.String("a") }, ""},
		{"a domain name that's empty", opt(81, 0, 0, 0),
			func(e *envelopev1.DhcpEvent) { e.Fqdn = proto.String("") }, ""},
		{"an empty host name isn't a missing one", opt(12),
			func(e *envelopev1.DhcpEvent) { e.Hostname = proto.String("") }, ""},
		{"an empty client ID isn't a missing one", opt(61),
			func(e *envelopev1.DhcpEvent) { e.ClientId = []byte{} }, ""},
		{"a zero byte inside a host name", text4(12, "a\x00b\x00\x00"),
			func(e *envelopev1.DhcpEvent) { e.Hostname = proto.String("a\uFFFDb") }, ""},
		{"padding between options", []byte{0, 0, 0},
			func(*envelopev1.DhcpEvent) {}, ""},
		{"an option nobody knows", opt(224, 1, 2, 3),
			func(*envelopev1.DhcpEvent) {}, ""},
		{"a server identifier of zero", opt(54, 0, 0, 0, 0),
			func(e *envelopev1.DhcpEvent) { e.ServerIp = ip("0.0.0.0") }, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := ParseV4(message4{options: join(opt(53, 1), tt.options, text4(60, "after"), end)}.bytes())
			if err != nil {
				t.Fatal(err)
			}
			want := base()
			if tt.want != nil {
				tt.want(want)
			}
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if got := strings.Join(problems, "\n"); got != tt.problem {
				t.Errorf("problems: %q, want %q", got, tt.problem)
			}
			if tt.name == "an empty client ID isn't a missing one" && got.ClientId == nil {
				t.Error("the client ID is unset")
			}
		})
	}
}

func TestV4Hardware(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		m       message4
		mac     []byte
		problem string
	}{
		{"Ethernet", message4{}, mac("02:00:5e:00:00:0a"), ""},
		{"another IEEE 802 network", message4{hardware: 6, length: 6}, mac("02:00:5e:00:00:0a"), ""},
		{"InfiniBand", message4{hardware: 32}, nil, ""},
		{"a longer address", message4{hardware: 1, length: 16}, nil, "the client's MAC address is 16 bytes long"},
		{"longer than its field", message4{hardware: 1, length: 255}, nil, "the client's MAC address is 255 bytes long"},
	} {
		tt.m.options = join(opt(53, 1), end)
		got, problems, err := ParseV4(tt.m.bytes())
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if !bytes.Equal(got.GetClientMac(), tt.mac) || strings.Join(problems, "\n") != tt.problem {
			t.Errorf("%s: read as %x, with problems %q", tt.name, got.GetClientMac(), problems)
		}
	}
}

// A piece that was cut off leaves its whole option out: the first piece alone would be a
// value that nobody sent.
func TestV4SplitOptionCutShort(t *testing.T) {
	t.Parallel()
	whole := message4{options: join(opt(53, 1), text4(12, "desk"), text4(12, "-12"))}.bytes()
	got, problems, err := ParseV4(whole[:len(whole)-1])
	if err != nil {
		t.Fatal(err)
	}
	if got.Hostname != nil || len(problems) != 1 {
		t.Errorf("the host name is %q, with problems %q", got.GetHostname(), problems)
	}
}

func TestV4OverloadOnlyFromTheOptions(t *testing.T) {
	t.Parallel()
	// The file field's own overload option is ignored, or a message could point at itself.
	got, problems, err := ParseV4(message4{
		file:    join(opt(52, 2), text4(12, "file"), end),
		server:  join(text4(12, "server"), end),
		options: join(opt(53, 1), opt(52, 1), end),
	}.bytes())
	if err != nil || len(problems) > 0 {
		t.Fatalf("%v, problems %q", err, problems)
	}
	if got.GetHostname() != "file" {
		t.Errorf("the host name is %q", got.GetHostname())
	}
}

func TestV4NoEvent(t *testing.T) {
	t.Parallel()
	noCookie := message4{options: join(opt(53, 1), end)}.bytes()
	noCookie[236] = 0
	for _, tt := range []struct {
		name        string
		payload     []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"shorter than the fixed part", noCookie[:239], false},
		{"BOOTP", noCookie, true},
		{"BOOTP with vendor extensions", message4{options: join(opt(1, 255, 255, 255, 0), end)}.bytes(), true},
		{"no options at all", message4{}.bytes(), false},
		{"neither a request nor a reply", message4{op: 3, options: join(opt(53, 1), end)}.bytes(), false},
		{"a type of zero", message4{options: join(opt(53, 0), end)}.bytes(), false},
		{"a type of two bytes", message4{options: join(opt(53, 1, 1), end)}.bytes(), false},
		{"two types", message4{options: join(opt(53, 1), opt(53, 3), end)}.bytes(), false},
		{"a type that was cut off", message4{options: []byte{53, 1}}.bytes(), false},
		{"a lease query", message4{options: join(opt(53, 10), end)}.bytes(), true},
		{"a client that sends an ACK", message4{op: 1, options: join(opt(53, 5), end)}.bytes(), false},
		{"a server that sends a DISCOVER", message4{op: 2, options: join(opt(53, 1), end)}.bytes(), false},
	} {
		checkNoEvent(t, tt.name, tt.notReported, func() (bool, []string, error) {
			e, problems, err := ParseV4(tt.payload)
			return e == nil, problems, err
		})
	}
}

func checkNoEvent(t *testing.T, name string, notReported bool, parse func() (none bool, problems []string, err error)) {
	t.Helper()
	none, problems, err := parse()
	if !none || problems != nil || err == nil {
		t.Errorf("%s: no event: %v, problems %q, error %v", name, none, problems, err)
	}
	if errors.Is(err, ErrNotReported) != notReported {
		t.Errorf("%s: %v; is it ErrNotReported? want %v", name, err, notReported)
	}
}

func TestV6MalformedOptions(t *testing.T) {
	t.Parallel()
	ia := func(options ...[]byte) []byte { return opt6(3, u32(1), u32(0), u32(0), join(options...)) }
	for _, tt := range []struct {
		name    string
		options []byte
		want    func(*envelopev1.Dhcpv6Event)
		problem string
	}{
		{"a DUID that's only a type", opt6(1, u16(3)), nil, "option 1 is 2 bytes long, and a DUID has 3 to 130"},
		{"a DUID that's too long", opt6(2, make([]byte, 131)), nil, "option 2 is 131 bytes long, and a DUID has 3 to 130"},
		{"two different servers", join(opt6(2, clientDUID), opt6(2, serverDUID)), nil, "option 2 is there more than once"},
		{"three servers are one problem", join(opt6(2, clientDUID), opt6(2, serverDUID), opt6(2, serverDUID)), nil, "option 2 is there more than once"},
		{"half an option request", opt6(6, []byte{0, 23, 0}), nil, "option 6 is 3 bytes long, which isn't a list of options"},
		{"half a DNS server", opt6(23, u32(1)), nil, "option 23 is 4 bytes long, which isn't a list of addresses"},
		{"an IPv4 DNS server", opt6(23, ip("::ffff:192.0.2.1"), ip("2001:db8::53")),
			func(e *envelopev1.Dhcpv6Event) { e.DnsServerIps = [][]byte{ip("2001:db8::53")} },
			"option 23 has an IPv4 address in IPv6 form"},
		{"an IA without its fixed part", opt6(3, u32(1)), nil, "option 3 is 4 bytes long, and its fixed part is 12"},
		{"a temporary IA without its fixed part", opt6(4), nil, "option 4 is 0 bytes long, and its fixed part is 4"},
		{"a prefix IA without its fixed part", opt6(25, u32(1)), nil, "option 25 is 4 bytes long, and its fixed part is 12"},
		{"a short address, and a good one", ia(opt6(5, ip("2001:db8::1")), address6("2001:db8::2", 1, 2)),
			func(e *envelopev1.Dhcpv6Event) {
				e.Addresses = []*envelopev1.Dhcpv6Address{{Ip: ip("2001:db8::2"), PreferredLifetimeSeconds: 1, ValidLifetimeSeconds: 2}}
			},
			"an address option is 16 bytes long, and 24 is the least"},
		{"an IPv4 address", ia(address6("::ffff:192.0.2.1", 1, 2)), nil, "an address option has an IPv4 address in IPv6 form"},
		{"an address that runs past its IA", ia(address6("2001:db8::1", 1, 2)[:20]), nil,
			"option 3 stops inside option 5: its length is 24, and 16 bytes are left"},
		{"stray bytes in an IA", ia([]byte{1, 2}), nil, "option 3 ends with 2 stray bytes"},
		{"a short prefix", opt6(25, make([]byte, 12), opt6(26, u32(1))), nil, "a prefix option is 4 bytes long, and 25 is the least"},
		{"a prefix of 129 bits", opt6(25, make([]byte, 12), opt6(26, u32(1), u32(2), []byte{129}, ip("2001:db8::"))), nil, "a prefix's length is 129"},
		{"a vendor class without a vendor", opt6(16, u16(1)), nil, "option 16 (vendor class) is 2 bytes long, and its fixed part is 4"},
		{"a vendor class that stops inside a text", opt6(16, u32(1), u16(3), []byte("ab")), nil, "option 16 (vendor class) stops inside a text"},
		{"a domain name without flags", opt6(39), nil, "option 39 (domain name) is empty"},
		{"a broken domain name", opt6(39, []byte{0, 5, 'a'}), nil, "option 39 (domain name): a label's length is 5, and 1 bytes are left"},

		{"a prefix with bits after its length", opt6(25, make([]byte, 12), opt6(26, u32(1), u32(2), []byte{32}, ip("2001:db8::1"))),
			func(e *envelopev1.Dhcpv6Event) {
				e.Prefixes = []*envelopev1.Dhcpv6Prefix{{
					Prefix:                   &envelopev1.IpPrefix{NetworkIp: ip("2001:db8::"), Length: 32},
					PreferredLifetimeSeconds: 1, ValidLifetimeSeconds: 2,
				}}
			}, ""},
		{"two vendor classes, one with bad text", join(opt6(16, u32(1)), opt6(16, u32(2), u16(1), []byte("a"), u16(2), []byte("b\xff"))),
			func(e *envelopev1.Dhcpv6Event) {
				e.VendorClasses = []*envelopev1.Dhcpv6VendorClass{{EnterpriseNumber: 1}, {EnterpriseNumber: 2, Classes: []string{"a", "b\uFFFD"}}}
			}, ""},
		{"an IA that only has a status", ia(opt6(13, u16(2))), func(*envelopev1.Dhcpv6Event) {}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := ParseV6(message6(7, tt.options, opt6(4, u32(9), address6("2001:db8::9", 0, 0))))
			if err != nil {
				t.Fatal(err)
			}
			want := &envelopev1.Dhcpv6Event{Type: envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REPLY, TransactionId: 0x5e0001}
			if tt.want != nil {
				tt.want(want)
			}
			// The option after the malformed one is still read.
			want.Addresses = append(want.Addresses, &envelopev1.Dhcpv6Address{Ip: ip("2001:db8::9")})
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if got := strings.Join(problems, "\n"); got != tt.problem {
				t.Errorf("problems: %q, want %q", got, tt.problem)
			}
		})
	}
}

func TestV6NoEvent(t *testing.T) {
	t.Parallel()
	const link, peer = "2001:db8::1", "fe80::1"
	for _, tt := range []struct {
		name        string
		payload     []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"half a transaction ID", []byte{1, 2, 3}, false},
		{"a type of zero", message6(0), false},
		{"a lease query", message6(14), true},
		{"a relay's message without addresses", []byte{12, 0, 1}, false},
		{"a relay's message with nothing inside", relay6(12, link, peer), false},
		{"a relay's message with an empty message inside", relay6(12, link, peer, opt6(9)), false},
		{"a relay's message with two inside", relay6(12, link, peer, opt6(9, message6(5)), opt6(9, message6(6))), false},
		{"a relay's message that was cut short", relay6(12, link, peer, opt6(9, message6(5)))[:40], false},
		// Read without its relay, this renewal would be the relay's own.
		{"a relay with an IPv4 address", relay6(12, "::ffff:192.0.2.1", peer, opt6(9, message6(5))), false},
		{"a relay's client with an IPv4 address", relay6(12, link, "::ffff:192.0.2.1", opt6(9, message6(5))), false},
	} {
		checkNoEvent(t, tt.name, tt.notReported, func() (bool, []string, error) {
			e, problems, err := ParseV6(tt.payload)
			return e == nil, problems, err
		})
	}
}

// However deep the relays go, reading them takes time in proportion to the message.
func TestV6ManyRelays(t *testing.T) {
	t.Parallel()
	msg := message6(1)
	for range 1500 {
		msg = relay6(12, "2001:db8::1", "2001:db8::2", opt6(9, msg))
	}
	got, problems, err := ParseV6(msg)
	if err != nil || len(problems) > 0 || got.RelayLinkIp == nil {
		t.Errorf("%v, problems %q, %v", got, problems, err)
	}
}

func TestFrameNoEvent(t *testing.T) {
	t.Parallel()
	discover := message4{options: join(opt(53, 1), end)}.bytes()
	frame := fromClient.frame(t, discover)
	change := func(at int, to ...byte) []byte {
		b := bytes.Clone(frame)
		copy(b[at:], to)
		return b
	}
	tunnel := join(frame[:14], frame[14:34], frame[14:])
	tunnel[14+9] = 4 // the outer header's protocol: IPv4
	copy(tunnel[14+2:], u16(uint16(len(tunnel)-14)))
	v6 := fromClient6.frame(t, message6(5))
	copy(v6[14+8:], ip("::ffff:192.0.2.1"))

	for _, tt := range []struct {
		name        string
		frame       []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"half an Ethernet header", frame[:10], false},
		{"half an IP header", frame[:20], false},
		{"half a UDP header", frame[:38], false},
		{"half a message", frame[:200], false},
		{"ARP", change(12, 0x08, 0x06), true},
		{"TCP", change(14+9, 6), true},
		{"the first fragment", change(14+6, 0x20, 0), true},
		{"a later fragment", change(14+6, 0, 9), true},
		{"other ports", change(34, 0, 53, 0, 53), true},
		{"DHCPv6's ports over IPv4", change(34, 2, 34, 2, 35), true},
		{"a tunnel", tunnel, true},
		{"a malformed message", change(42, 9), false},
		{"an IPv4 source in an IPv6 header", v6, false},
	} {
		checkNoEvent(t, tt.name, tt.notReported, func() (bool, []string, error) {
			e, problems, err := ParseFrame(tt.frame)
			return e == nil, problems, err
		})
	}
}

// One message can't fill a log.
func TestProblemsAreBounded(t *testing.T) {
	t.Parallel()
	bad := bytes.Repeat(opt6(4), 200)
	f := fromClient6.with(func(p *packet) { p.cut = 1 }).frame(t, message6(1, bad))
	_, problems, err := ParseFrame(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != maxProblems || !slices.Contains(problems, "the frame was cut short") {
		t.Errorf("%d problems: %q", len(problems), problems)
	}
}

func TestFingerprint(t *testing.T) {
	t.Parallel()
	for want, list := range map[string][]uint32{"": nil, "1": {1}, "1,3,6,15,119,252": {1, 3, 6, 15, 119, 252}} {
		if got := Fingerprint(list); got != want {
			t.Errorf("Fingerprint(%v) = %q, want %q", list, got, want)
		}
	}
}
