package lldpcdp

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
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

const fixtureDir = "parsers-lldpcdp"

// A fixture is a frame in the fixture bank, and what it should be read as.
type fixture struct {
	name, note string
	frame      []byte
	lldp       *envelopev1.LldpEvent
	cdp        *envelopev1.CdpEvent
	problems   []string
}

func (f fixture) want() *envelopev1.PassiveEvent {
	e := &envelopev1.PassiveEvent{Source: &envelopev1.PacketSource{Mac: f.frame[6:12]}}
	if f.lldp != nil {
		e.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP
		e.Event = &envelopev1.PassiveEvent_Lldp{Lldp: f.lldp}
	} else {
		e.Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP
		e.Event = &envelopev1.PassiveEvent_Cdp{Cdp: f.cdp}
	}
	return e
}

func bankFixtures() []fixture {
	const (
		router = "02:00:5e:00:01:01"
		phone  = "02:00:5e:00:00:14"

		bridgeBit = 0x04
		routerBit = 0x10
	)
	full := join(begin,
		tlv(4, []byte("to switch-1")), tlv(5, []byte("router-1")), tlv(6, []byte("Example Router OS 1.0")),
		capabilities(bridgeBit|routerBit, routerBit),
		management(1, addr("192.0.2.1"), 2, 1), management(2, addr("2001:db8:0:30::1"), 1, 0),
		management(6, mac(router), 2, 1),          // a MAC address, which isn't sent
		tlv(127, []byte{0, 0x80, 0xc2, 1, 0, 30}), // the port's VLAN, which isn't sent
	)
	fullEvent := lldpEvent(120, func(s *envelopev1.LldpSystem) {
		s.PortDescription = proto.String("to switch-1")
		s.SystemName = proto.String("router-1")
		s.SystemDescription = proto.String("Example Router OS 1.0")
		s.Capabilities = &envelopev1.LldpCapabilities{
			Supported: []envelopev1.LldpCapability{
				envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE, envelopev1.LldpCapability_LLDP_CAPABILITY_ROUTER,
			},
			Enabled: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_ROUTER},
		}
		s.ManagementAddresses = []*envelopev1.LldpManagementAddress{
			{Ip: addr("192.0.2.1"), IfIndex: proto.Uint32(1)},
			{Ip: addr("2001:db8:0:30::1")},
		}
	})
	phoneMessage := cdpMessage(
		value(1, []byte("phone-20")),
		value(2, cdpList(1, cdpAddress(protocolV4, addr("192.0.2.20")))),
		value(3, []byte("Port 1")),
		value(4, u32(0x490)), // a host and a phone, and a bit the contract has no name for
		value(5, []byte("phone-1.2.3\nbuilt for examples\x00")),
		value(6, []byte("Example IP Phone")),
		value(0x0a, u16(30)),
		value(0x0b, []byte{1}), // full duplex, which isn't sent
		value(0x16, cdpList(3,
			cdpAddress(protocolV4, addr("192.0.2.20")), cdpAddress(protocolCLNP, []byte{1, 2, 3}), cdpAddress(protocolV6, addr("2001:db8:0:30::14")))),
	)
	phoneEvent := func() *envelopev1.CdpEvent {
		return &envelopev1.CdpEvent{TtlSeconds: 180, System: &envelopev1.CdpSystem{
			DeviceId: "phone-20",
			PortId:   proto.String("Port 1"),
			Platform: proto.String("Example IP Phone"),
			Version:  proto.String("phone-1.2.3\nbuilt for examples"),
			Capabilities: &envelopev1.CdpCapabilities{Capabilities: []envelopev1.CdpCapability{
				envelopev1.CdpCapability_CDP_CAPABILITY_HOST, envelopev1.CdpCapability_CDP_CAPABILITY_PHONE,
			}},
			Ips:           [][]byte{addr("192.0.2.20")},
			ManagementIps: [][]byte{addr("192.0.2.20"), addr("2001:db8:0:30::14")},
			NativeVlanId:  proto.Uint32(30),
		}}
	}
	cutEvent := phoneEvent()
	cutEvent.System.ManagementIps = nil
	tagged := frame(lldpGroup, router, join(vlanTag(0), u16(0x88cc)), join(full, end))
	small := cdpFrame(phone, cdpMessage(value(1, []byte("phone-20")), value(3, []byte("Port 1"))))

	return []fixture{
		{
			name: "lldp_router", note: "a router's LLDP frame, with a management address of each kind",
			frame: lldpFrame(router, join(full, end)), lldp: fullEvent,
		},
		{
			name: "lldp_vlan_tag", note: "the same frame with a priority tag, which some switches add",
			frame: tagged, lldp: fullEvent,
		},
		{
			name: "lldp_smallest", note: "only the values that are required, and Ethernet padding in place of an end",
			frame: lldpFrame(router, join(begin, make([]byte, 24))), lldp: lldpEvent(120, nil),
		},
		{
			name: "lldp_goodbye", note: "a port that's going away; the name after its time to live means nothing",
			frame: lldpFrame(router, join(chassis, port, tlv(3, u16(0)), tlv(5, []byte("router-1")), end)), lldp: lldpEvent(0, nil),
		},
		{
			name: "lldp_cut_short", note: "a capture that stops inside the system's name",
			frame: lldpFrame(router, join(begin, tlv(4, []byte("to switch-1")), tlv(5, []byte("router-1"))[:6])),
			lldp:  lldpEvent(120, func(s *envelopev1.LldpSystem) { s.PortDescription = proto.String("to switch-1") }),
			problems: []string{
				"the message stops inside a value of type 5: its length is 8, and 4 bytes are left",
			},
		},
		{
			name: "cdp_phone", note: "a phone's CDP frame, with addresses of three protocols",
			frame: cdpFrame(phone, phoneMessage), cdp: phoneEvent(),
		},
		{
			name: "cdp_padding", note: "a CDP message smaller than an Ethernet frame can be, with bytes after it that aren't zero",
			frame: join(small, bytes.Repeat([]byte{0x5e}, 60-len(small))),
			cdp:   &envelopev1.CdpEvent{TtlSeconds: 180, System: &envelopev1.CdpSystem{DeviceId: "phone-20", PortId: proto.String("Port 1")}},
		},
		{
			name: "cdp_vlan_tag", note: "a CDP frame inside a VLAN tag",
			frame: frame(cdpGroup, phone, join(vlanTag(1), cdpFrame(phone, phoneMessage)[12:22]), phoneMessage), cdp: phoneEvent(),
		},
		{
			name: "cdp_cut_short", note: "a capture that stops inside the management addresses",
			frame: cdpFrame(phone, phoneMessage)[:14+8+len(phoneMessage)-20], cdp: cutEvent,
			problems: []string{
				"the frame was cut short",
				"a value of type 22 has the length 53, and 33 bytes are left",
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
		golden(t, f.name+".pcap", pcap(t, f.frame))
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
