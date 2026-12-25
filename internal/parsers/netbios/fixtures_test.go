package netbios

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

const fixtureDir = "parsers-netbios"

// A fixture is a frame in the fixture bank, and what it should be read as.
type fixture struct {
	name, note string
	packet     packet
	payload    []byte
	want       *envelopev1.NetbiosEvent
	problems   []string
}

const (
	unique = 0x0400
	group  = 0x8400
)

func bankFixtures() []fixture {
	desk := []*envelopev1.NetbiosName{{Name: "DESK-12", Group: proto.Bool(false), Ip: ip("192.0.2.10")}}
	statistics := append(mac("02:00:5e:00:00:0a"), make([]byte, 40)...)
	status := statusPacket(4,
		statusName("DESK-12", 0x00, unique), statusName("WORKGROUP", 0x00, group),
		statusName("DESK-12", 0x20, unique), statusName("\x01\x02__MSBROWSE__\x02", 0x01, group),
		statistics)
	return []fixture{
		{
			name: "registration", note: "a host takes its workstation name",
			packet:  broadcast,
			payload: claimPacket(registerPacket, padded("DESK-12", 0), address(0, "192.0.2.10")),
			want:    &envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION, Names: desk},
		},
		{
			name: "registration_group", note: "a host joins its workgroup, in a frame with a VLAN tag",
			packet:  broadcast.with(func(p *packet) { p.vlans = []uint16{30} }),
			payload: claimPacket(registerPacket, padded("WORKGROUP", 0x1e), address(0x8000, "192.0.2.10")),
			want: &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION,
				Names: []*envelopev1.NetbiosName{{Name: "WORKGROUP", Suffix: 0x1e, Group: proto.Bool(true), Ip: ip("192.0.2.10")}},
			},
		},
		{
			name: "refresh", note: "a host keeps its name",
			packet:  broadcast,
			payload: claimPacket(refreshPacket, padded("DESK-12", 0), address(0, "192.0.2.10")),
			want:    &envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH, Names: desk},
		},
		{
			name: "release", note: "a host gives up its name",
			packet:  broadcast,
			payload: claimPacket(releasePacket, padded("DESK-12", 0), address(0, "192.0.2.10")),
			want:    &envelopev1.NetbiosEvent{Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_RELEASE, Names: desk},
		},
		{
			name: "query", note: "a host looks for a file server; the end of the frame is Ethernet padding",
			packet:  broadcast.with(func(p *packet) { p.trailer = 6 }),
			payload: join(header(queryPacket, 1, 0, 0, 0), question(wire(padded("FILES-1", 0x20)), 0x20)),
			want: &envelopev1.NetbiosEvent{
				Type:  envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY,
				Names: []*envelopev1.NetbiosName{{Name: "FILES-1", Suffix: 0x20}},
			},
		},
		{
			name: "query_response", note: "a file server with two addresses answers a query",
			packet: toEye,
			payload: join(header(answerPacket, 0, 1, 0, 0),
				record(wire(padded("FILES-1", 0x20)), 0x20, address(0, "192.0.2.10"), address(0, "198.51.100.10"))),
			want: &envelopev1.NetbiosEvent{
				Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY_RESPONSE,
				Names: []*envelopev1.NetbiosName{
					{Name: "FILES-1", Suffix: 0x20, Group: proto.Bool(false), Ip: ip("192.0.2.10")},
					{Name: "FILES-1", Suffix: 0x20, Group: proto.Bool(false), Ip: ip("198.51.100.10")},
				},
			},
		},
		{
			name: "node_status", note: "every name of a host, in answer to the eye; one is the master browser's, with its control characters",
			packet: toEye, payload: status,
			want: &envelopev1.NetbiosEvent{
				Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE,
				Names: []*envelopev1.NetbiosName{
					{Name: "DESK-12", Suffix: 0x00, Group: proto.Bool(false)},
					{Name: "WORKGROUP", Suffix: 0x00, Group: proto.Bool(true)},
					{Name: "DESK-12", Suffix: 0x20, Group: proto.Bool(false)},
					{Name: "\x01\x02__MSBROWSE__\x02", Suffix: 0x01, Group: proto.Bool(true)},
				},
				UnitMac: mac("02:00:5e:00:00:0a"),
			},
		},
		{
			name: "node_status_odd", note: "a file server that doesn't know its MAC address, with a name in an old code page and one it lost to another host",
			packet: toEye,
			payload: statusPacket(3,
				statusName("B\x9aRO", 0x00, unique), statusName("FILES-1", 0x20, unique|0x0800),
				statusName("WORKGROUP", 0x00, group), make([]byte, 46)),
			want: &envelopev1.NetbiosEvent{
				Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE,
				Names: []*envelopev1.NetbiosName{
					{Name: "B\uFFFDRO", Suffix: 0x00, Group: proto.Bool(false)},
					{Name: "WORKGROUP", Suffix: 0x00, Group: proto.Bool(true)},
				},
				UnitMac: mac("00:00:00:00:00:00"),
			},
		},
		{
			name: "node_status_cut_short", note: "a capture that stops inside the third of four names",
			packet: toEye.with(func(p *packet) { p.cut = 46 + 18 + 10 }), payload: status,
			want: &envelopev1.NetbiosEvent{
				Type: envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE,
				Names: []*envelopev1.NetbiosName{
					{Name: "DESK-12", Suffix: 0x00, Group: proto.Bool(false)},
					{Name: "WORKGROUP", Suffix: 0x00, Group: proto.Bool(true)},
				},
			},
			problems: []string{
				"the frame was cut short",
				"the record's length is 119, and 45 bytes are left",
				"the node status stops after 2 of 4 names",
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
			want := &envelopev1.PassiveEvent{
				Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NETBIOS,
				Source:   f.packet.source(),
				Event:    &envelopev1.PassiveEvent_Netbios{Netbios: f.want},
			}
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(f.problems, problems); diff != "" {
				t.Errorf("problems (-want +got):\n%s", diff)
			}
		})
	}
}
