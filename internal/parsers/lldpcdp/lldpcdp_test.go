package lldpcdp

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A malformed value is left out and named, and everything else is still read.
func TestLLDPValues(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name    string
		values  []byte
		want    func(*envelopev1.LldpSystem)
		problem string
	}{
		{"two system names", join(tlv(5, []byte("a")), tlv(5, []byte("b"))), nil, "the system name is there more than once"},
		{"three system names are one problem", join(tlv(5, []byte("a")), tlv(5, []byte("b")), tlv(5, []byte("c"))), nil, "the system name is there more than once"},
		{"capabilities of five bytes", tlv(7, make([]byte, 5)), nil, "the list of capabilities is 5 bytes long, not 4"},
		{"an empty management address", tlv(8), nil, "a management address stops too soon, after 0 bytes"},
		{"a management address without a family", tlv(8, make([]byte, 12)), nil, "a management address stops too soon, after 12 bytes"},
		{"a management address without its interface", tlv(8, []byte{5, 1}, addr("192.0.2.1"), []byte{2, 0, 0}), nil, "a management address stops too soon, after 9 bytes"},
		{"an IPv4 address of three bytes", management(1, []byte{192, 0, 2}, 2, 1), nil,
			"a management address of family 1 isn't one: it's 3 bytes long, or an IPv4 address in IPv6 form"},
		{"an IPv4 address in IPv6 form", management(2, addr("::ffff:192.0.2.1"), 2, 1), nil,
			"a management address of family 2 isn't one: it's 16 bytes long, or an IPv4 address in IPv6 form"},

		{"an interface that's numbered some other way", management(1, addr("192.0.2.1"), 3, 7),
			func(s *envelopev1.LldpSystem) {
				s.ManagementAddresses = []*envelopev1.LldpManagementAddress{{Ip: addr("192.0.2.1")}}
			}, ""},
		{"no object identifier at all", tlv(8, []byte{5, 1}, addr("192.0.2.1"), []byte{2}, u32(7)),
			func(s *envelopev1.LldpSystem) {
				s.ManagementAddresses = []*envelopev1.LldpManagementAddress{{Ip: addr("192.0.2.1"), IfIndex: proto.Uint32(7)}}
			}, ""},
		{"an empty system name isn't a missing one", tlv(5),
			func(s *envelopev1.LldpSystem) { s.SystemName = proto.String("") }, ""},
		{"text that isn't valid UTF-8, and has zero bytes", tlv(6, []byte("caf\xe9\x00 1\x00\x00")),
			func(s *envelopev1.LldpSystem) { s.SystemDescription = proto.String("caf\uFFFD\uFFFD 1") }, ""},
		{"no capabilities, but it says so", capabilities(0, 0),
			func(s *envelopev1.LldpSystem) { s.Capabilities = &envelopev1.LldpCapabilities{} }, ""},
		{"every capability, and the bits after them", capabilities(0xffff, 0xf800|1),
			func(s *envelopev1.LldpSystem) {
				c := &envelopev1.LldpCapabilities{Enabled: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_OTHER}}
				for n := range 11 {
					c.Supported = append(c.Supported, envelopev1.LldpCapability(n+1))
				}
				s.Capabilities = c
			}, ""},
		{"a type nobody knows", tlv(100, []byte("what?")), func(*envelopev1.LldpSystem) {}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := ParseLLDP(join(begin, tt.values, tlv(4, []byte("after")), end, tlv(4, []byte("ignored"))))
			if err != nil {
				t.Fatal(err)
			}
			want := lldpEvent(120, tt.want)
			want.System.PortDescription = proto.String("after")
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if got := strings.Join(problems, "\n"); got != tt.problem {
				t.Errorf("problems: %q, want %q", got, tt.problem)
			}
		})
	}
}

// IDs are kept as they were sent, whatever their kind.
func TestLLDPIDs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name          string
		chassis, port []byte
	}{
		{"text", sub(7, "chassis \xff\x00"), sub(1, "to the\x00left")},
		{"MAC addresses", append([]byte{4}, mac("02:00:5e:00:01:01")...), append([]byte{3}, mac("02:00:5e:00:01:02")...)},
		{"IP addresses", append([]byte{5, 1}, addr("192.0.2.1")...), append([]byte{4, 2}, addr("2001:db8::1")...)},
		{"another family's addresses", []byte{5, 9, 1, 2, 3}, []byte{4, 9, 1, 2, 3}},
		{"the longest", sub(6, strings.Repeat("a", 255)), sub(6, strings.Repeat("b", 255))},
	} {
		got, problems, err := ParseLLDP(join(tlv(1, tt.chassis), tlv(2, tt.port), ttl))
		if err != nil || problems != nil {
			t.Errorf("%s: problems %q, %v", tt.name, problems, err)
			continue
		}
		s := got.GetSystem()
		if byte(s.GetChassisId().GetSubtype()) != tt.chassis[0] || !bytes.Equal(s.GetChassisId().GetValue(), tt.chassis[1:]) ||
			byte(s.GetPortId().GetSubtype()) != tt.port[0] || !bytes.Equal(s.GetPortId().GetValue(), tt.port[1:]) {
			t.Errorf("%s: read as %v", tt.name, s)
		}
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

func TestLLDPNoEvent(t *testing.T) {
	t.Parallel()
	for name, message := range map[string][]byte{
		"nothing":                           nil,
		"one byte":                          {2},
		"only an end":                       end,
		"no port ID":                        join(chassis, ttl, end),
		"no time to live":                   join(chassis, port, end),
		"the wrong order":                   join(port, chassis, ttl, end),
		"stops inside the port ID":          join(chassis, port[:4]),
		"stops before the time to live":     join(chassis, port),
		"a time to live of one byte":        join(chassis, port, tlv(3, []byte{120})),
		"an empty chassis ID":               join(tlv(1, []byte{4}), port, ttl),
		"a chassis ID without a kind":       join(tlv(1), port, ttl),
		"a chassis ID that's too long":      join(tlv(1, sub(7, strings.Repeat("a", 256))), port, ttl),
		"a chassis ID of kind 0":            join(tlv(1, sub(0, "a")), port, ttl),
		"a chassis ID of kind 8":            join(tlv(1, sub(8, "a")), port, ttl),
		"a MAC address of five bytes":       join(tlv(1, sub(4, "12345")), port, ttl),
		"a port's MAC address as text":      join(chassis, tlv(2, sub(3, "02:00:5e:00:01:01")), ttl),
		"an IPv4 address of three bytes":    join(tlv(1, []byte{5, 1, 192, 0, 2}), port, ttl),
		"an IPv6 address of four bytes":     join(chassis, tlv(2, []byte{4, 2, 192, 0, 2, 1}), ttl),
		"a network address without one":     join(tlv(1, []byte{5, 9}), port, ttl),
		"a second chassis ID":               join(begin, chassis, end),
		"a second time to live, much later": join(begin, tlv(5, []byte("router-1")), ttl, end),
	} {
		checkNoEvent(t, name, message, false, func(b []byte) (bool, []string, error) {
			e, problems, err := ParseLLDP(b)
			return e == nil, problems, err
		})
	}
}

func TestCDPValues(t *testing.T) {
	t.Parallel()
	v4 := cdpAddress(protocolV4, addr("192.0.2.1"))
	for _, tt := range []struct {
		name    string
		values  []byte
		want    func(*envelopev1.CdpSystem)
		problem string
	}{
		{"two platforms", join(value(6, []byte("a")), value(6, []byte("b"))), nil, "the platform is there more than once"},
		{"capabilities of two bytes", value(4, u16(1)), nil, "the list of capabilities is 2 bytes long, not 4"},
		{"a VLAN of four bytes", value(0x0a, u32(1)), nil, "the native VLAN is 4 bytes long, not 2"},
		{"a list without a count", value(2, u16(1)), nil, "a list of addresses is 2 bytes long, and its header is 4"},
		{"a list that claims four billion", value(2, cdpList(0xffffffff, v4)),
			func(s *envelopev1.CdpSystem) { s.Ips = [][]byte{addr("192.0.2.1")} }, "a list of addresses stops after 1 of 4294967295"},
		{"a list that stops inside a protocol", value(2, cdpList(1, []byte{2, 8, 0xaa})), nil, "a list of addresses stops after 0 of 1"},
		{"a list that stops inside an address", value(2, cdpList(2, v4, v4[:7])),
			func(s *envelopev1.CdpSystem) { s.Ips = [][]byte{addr("192.0.2.1")} }, "a list of addresses stops after 1 of 2"},
		{"an IPv4 address of five bytes, and a good one", value(0x16, cdpList(2, cdpAddress(protocolV4, []byte{1, 2, 3, 4, 5}), v4)),
			func(s *envelopev1.CdpSystem) { s.ManagementIps = [][]byte{addr("192.0.2.1")} },
			"an address isn't one: it's 5 bytes long, or an IPv4 address in IPv6 form"},
		{"an IPv4 address in IPv6 form", value(2, cdpList(1, cdpAddress(protocolV6, addr("::ffff:192.0.2.1")))), nil,
			"an address isn't one: it's 16 bytes long, or an IPv4 address in IPv6 form"},

		{"an empty list", value(2, cdpList(0)), func(*envelopev1.CdpSystem) {}, ""},
		{"no capabilities, but it says so", value(4, u32(0)),
			func(s *envelopev1.CdpSystem) { s.Capabilities = &envelopev1.CdpCapabilities{} }, ""},
		{"every capability, and the bits after them", value(4, u32(0xffffffff)),
			func(s *envelopev1.CdpSystem) {
				s.Capabilities = &envelopev1.CdpCapabilities{}
				for n := range 9 {
					s.Capabilities.Capabilities = append(s.Capabilities.Capabilities, envelopev1.CdpCapability(n+1))
				}
			}, ""},
		{"a VLAN of zero is what it says", value(0x0a, u16(0)),
			func(s *envelopev1.CdpSystem) { s.NativeVlanId = proto.Uint32(0) }, ""},
		{"text that isn't valid UTF-8", value(5, []byte("v1\xff\xfe\x00")),
			func(s *envelopev1.CdpSystem) { s.Version = proto.String("v1\uFFFD") }, ""},
		{"a type nobody knows", value(0x1234, []byte("what?")), func(*envelopev1.CdpSystem) {}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, problems, err := ParseCDP(cdpMessage(value(1, []byte("switch-1")), tt.values, value(3, []byte("after"))))
			if err != nil {
				t.Fatal(err)
			}
			want := &envelopev1.CdpEvent{TtlSeconds: 180, System: &envelopev1.CdpSystem{DeviceId: "switch-1", PortId: proto.String("after")}}
			if tt.want != nil {
				tt.want(want.System)
			}
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if got := strings.Join(problems, "\n"); got != tt.problem {
				t.Errorf("problems: %q, want %q", got, tt.problem)
			}
		})
	}
}

// Nothing says where the next value starts after one with an impossible length.
func TestCDPImpossibleLengths(t *testing.T) {
	t.Parallel()
	for problem, last := range map[string][]byte{
		"a value of type 3 has the length 3, and 9 bytes are left": join(u16(3), u16(3), []byte("Gi0/1")),
		"a value of type 3 has the length 0, and 4 bytes are left": join(u16(3), u16(0)),
		"a value of type 3 has the length 9, and 8 bytes are left": join(u16(3), u16(9), []byte("Gi0/")),
		"the message ends with 3 stray bytes":                      {0, 3, 0},
	} {
		got, problems, err := ParseCDP(cdpMessage(value(1, []byte("switch-1")), last))
		if err != nil || got.GetSystem().GetDeviceId() != "switch-1" || got.GetSystem().PortId != nil || len(problems) != 1 || problems[0] != problem {
			t.Errorf("%x: %v, problems %q, %v", last, got, problems, err)
		}
	}
}

func TestCDPNoEvent(t *testing.T) {
	t.Parallel()
	device := value(1, []byte("switch-1"))
	other := cdpMessage(device)
	other[0] = 3
	for name, message := range map[string][]byte{
		"nothing":               nil,
		"half a header":         {2, 180, 0},
		"only a header":         cdpMessage(),
		"another version":       other,
		"no device ID":          cdpMessage(value(3, []byte("Gi0/1"))),
		"two device IDs":        cdpMessage(device, device),
		"a device ID cut short": cdpMessage(device[:8]),
	} {
		checkNoEvent(t, name, message, false, func(b []byte) (bool, []string, error) {
			e, problems, err := ParseCDP(b)
			return e == nil, problems, err
		})
	}
}

func TestFrameNoEvent(t *testing.T) {
	t.Parallel()
	const source = "02:00:5e:00:01:01"
	lldp := lldpFrame(source, join(begin, end))
	cdp := cdpFrame(source, cdpMessage(value(1, []byte("switch-1"))))
	otherSNAP := bytes.Clone(cdp)
	otherSNAP[20], otherSNAP[21] = 0x20, 0x04 // DTP
	spanningTree := frame("01:80:c2:00:00:00", source, u16(38), join([]byte{0x42, 0x42, 3}, make([]byte, 43)))
	shortLength := bytes.Clone(cdp)
	copy(shortLength[12:], u16(7))
	for _, tt := range []struct {
		name        string
		frame       []byte
		notReported bool
	}{
		{"nothing", nil, false},
		{"half an Ethernet header", lldp[:13], false},
		{"half a VLAN tag", frame(lldpGroup, source, vlanTag(1), nil)[:15], false},
		{"half a second VLAN tag", frame(lldpGroup, source, join(vlanTag(1), u16(0x88a8)), []byte{0}), false},
		{"IPv4", frame(lldpGroup, source, u16(0x0800), make([]byte, 46)), true},
		{"another protocol of Cisco's", otherSNAP, true},
		{"spanning tree", spanningTree, true},
		{"half a SNAP header", cdp[:20], true},
		{"a length too small for the headers", shortLength, true},
		{"LLDP that's malformed", lldpFrame(source, end), false},
		{"CDP that's malformed", cdpFrame(source, cdpMessage()), false},
	} {
		checkNoEvent(t, tt.name, tt.frame, tt.notReported, func(b []byte) (bool, []string, error) {
			e, problems, err := ParseFrame(b)
			return e == nil, problems, err
		})
	}
}

// One frame can't fill a log.
func TestProblemsAreBounded(t *testing.T) {
	t.Parallel()
	_, problems, err := ParseLLDP(join(begin, bytes.Repeat(tlv(8), 200)))
	if err != nil || len(problems) != maxProblems {
		t.Errorf("%d problems, %v", len(problems), err)
	}
	bad := value(2, cdpList(100, bytes.Repeat(cdpAddress(protocolV4, nil), 100)))
	cut := cdpFrame("02:00:5e:00:01:01", cdpMessage(value(1, []byte("a")), bad, value(3, []byte("Gi0/1"))))
	_, problems, err = ParseFrame(cut[:len(cut)-1])
	if err != nil || len(problems) != maxProblems || problems[0] != "the frame was cut short" {
		t.Errorf("problems %q, %v", problems, err)
	}
}
