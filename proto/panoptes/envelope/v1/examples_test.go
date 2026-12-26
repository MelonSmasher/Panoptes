// Package envelope tests the contracts in this directory: the rules their comments state,
// and one worked example of every message. The generated code is in gen/go.
//
// The examples are built here, where addresses are readable, and written to the fixture
// bank as protojson for other packages to test against. `ws golden` regenerates them.
package envelope

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

var update = flag.Bool("update", false, "rewrite the example fixtures")

// fixtureDir is this lane's directory in the fixture bank.
const fixtureDir = "../../../../internal/fixtures/data/contracts"

// An example is one envelope, and the fixture that holds it.
type example struct {
	path string
	note string
	msg  *envelopev1.Envelope
}

// examples returns every example. Together they set every field of every message in the
// package, which TestEveryFieldHasAnExample checks.
func examples() []example {
	var all []example
	all = append(all, envelopeExamples()...)
	all = append(all, sweepExamples()...)
	all = append(all, snmpExamples()...)
	all = append(all, singleExample())
	all = append(all, passiveExamples()...)
	all = append(all, gapExamples()...)
	return all
}

func envelopeExamples() []example {
	area, err := anypb.New(wrapperspb.String("stands in for another area's message"))
	if err != nil {
		panic(err)
	}
	return []example{{
		path: "area_message.json",
		note: "a worker's message from another area's package, which a StringValue stands in for",
		msg: &envelopev1.Envelope{
			SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
			MessageId:     id(1),
			Producer: &envelopev1.Producer{
				Type:       envelopev1.ProducerType_PRODUCER_TYPE_WORKER,
				OrgId:      "org-example",
				ProducerId: "worker-1",
			},
			CreatedAt: at(0),
			Kind:      envelopev1.Kind_KIND_AREA_MESSAGE,
			Payload:   &envelopev1.Envelope_AreaMessage{AreaMessage: area},
		},
	}}
}

func sweepExamples() []example {
	arpSweep := func() *envelopev1.SnapshotHeader {
		return header(100, envelopev1.Method_METHOD_ARP_SWEEP, attachedRange())
	}
	pathLost := ipSweepHeader(103)
	pathLost.Complete = false
	pathLost.IpSweepRun.PathCheck.AnsweredAtEnd = false
	pathLost.Errors = []*envelopev1.SnapshotError{{
		Code:    envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_PATH,
		Message: "the anchor stopped answering before the end of the sweep",
		Subject: proto.String("198.51.100.1"),
	}}
	blanket := ipSweepHeader(105)
	blanket.IpSweepRun.BlanketResponder = true
	return []example{
		{
			path: "snapshots/arp_sweep_chunk_0.json",
			note: "first of the two chunks of one sweep, with two MACs answering for 192.0.2.11",
			msg: snapshot(10, &envelopev1.SnapshotChunk{Header: arpSweep(), ChunkCount: 2, Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{
				Rows: []*envelopev1.ArpSweepRow{
					{Ip: ip("192.0.2.10"), Mac: mac("02:00:5e:00:00:0a"), RepliedAt: at(100 * time.Millisecond)},
					{Ip: ip("192.0.2.11"), Mac: mac("02:00:5e:00:00:0b"), RepliedAt: at(110 * time.Millisecond)},
					{Ip: ip("192.0.2.11"), Mac: mac("02:00:5e:00:00:1b"), RepliedAt: at(112 * time.Millisecond)},
				},
			}}}),
		},
		{
			path: "snapshots/arp_sweep_chunk_1.json",
			note: "second of the two chunks of one sweep",
			msg: snapshot(11, &envelopev1.SnapshotChunk{Header: arpSweep(), ChunkIndex: 1, ChunkCount: 2, Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{
				Rows: []*envelopev1.ArpSweepRow{
					{Ip: ip("192.0.2.200"), Mac: mac("02:00:5e:00:00:c8"), RepliedAt: at(1900 * time.Millisecond)},
				},
			}}}),
		},
		{
			path: "snapshots/arp_sweep_empty.json",
			note: "a complete sweep that found nothing: the rows field is set and empty",
			msg:  snapshot(12, &envelopev1.SnapshotChunk{Header: header(101, envelopev1.Method_METHOD_ARP_SWEEP, attachedRange()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{}}}),
		},
		{
			path: "snapshots/arp_refresh.json",
			note: "192.0.2.10 replied and 192.0.2.11 is a miss",
			msg: snapshot(13, &envelopev1.SnapshotChunk{Header: header(102, envelopev1.Method_METHOD_ARP_REFRESH, attachedRange()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: &envelopev1.ArpRefreshRows{
				Rows: []*envelopev1.ArpRefreshRow{
					{Ip: ip("192.0.2.10"), Mac: mac("02:00:5e:00:00:0a"), RepliedAt: at(5 * time.Millisecond)},
					{Ip: ip("192.0.2.11"), Mac: mac("02:00:5e:00:00:0b")},
				},
			}}}),
		},
		{
			path: "snapshots/ip_sweep.json",
			note: "one row for each kind of answer",
			msg: snapshot(14, &envelopev1.SnapshotChunk{Header: ipSweepHeader(104), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_IpSweep{IpSweep: &envelopev1.IpSweepRows{
				Rows: []*envelopev1.IpSweepRow{
					{
						Ip: ip("198.51.100.10"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY,
						AnsweredAt: at(200 * time.Millisecond), RoundTrip: durationpb.New(850 * time.Microsecond),
					},
					{
						Ip: ip("198.51.100.11"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, TcpPort: proto.Uint32(443),
						AnsweredAt: at(1200 * time.Millisecond), RoundTrip: durationpb.New(2 * time.Millisecond),
					},
					{
						Ip: ip("198.51.100.12"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_RESET, TcpPort: proto.Uint32(22),
						AnsweredAt: at(1300 * time.Millisecond), RoundTrip: durationpb.New(3 * time.Millisecond),
					},
					{
						Ip: ip("198.51.100.13"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_PORT_UNREACHABLE, TcpPort: proto.Uint32(22),
						AnsweredAt: at(1400 * time.Millisecond), RoundTrip: durationpb.New(4 * time.Millisecond),
					},
				},
			}}}),
		},
		{
			path: "snapshots/engine_discovery.json",
			note: "one that names no maker, and one whose ID was made up at its last start",
			msg: snapshot(17, &envelopev1.SnapshotChunk{Header: header(132, envelopev1.Method_METHOD_ENGINE_DISCOVERY, askedRange()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{
				Rows: []*envelopev1.EngineDiscoveryRow{
					{Ip: ip("192.0.2.2"), Engine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04switch-1"), Boots: 3, Seconds: 86_400}, AnsweredAt: at(200 * time.Millisecond)},
					{Ip: ip("192.0.2.10"), Engine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x1f\x88\x80\x5e\x00\x53\x0a\x5e\x00\x53\x0a"), Boots: 1, Seconds: 3_600}, AnsweredAt: at(210 * time.Millisecond)},
				},
			}}}),
		},
		{
			path: "snapshots/engine_discovery_addresses.json",
			note: "a look at single addresses that was cut short: one has answered, one is silent, and one had no time to answer",
			msg: snapshot(18, &envelopev1.SnapshotChunk{Header: cutShort(133, envelopev1.Method_METHOD_ENGINE_DISCOVERY, &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: &envelopev1.AddressesTarget{
				DiscoveryId: "gear-lab", LookId: "look-1", AddressSpaceId: "as-example", AskedIps: [][]byte{ip("192.0.2.2"), ip("192.0.2.11")}, UnsettledIps: [][]byte{ip("192.0.2.12")},
			}}}), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: &envelopev1.EngineDiscoveryRows{
				Rows: []*envelopev1.EngineDiscoveryRow{{Ip: ip("192.0.2.2"), Engine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04switch-1"), Boots: 3, Seconds: 86_400}, AnsweredAt: at(200 * time.Millisecond)}},
			}}}),
		},
		{
			path: "snapshots/ip_sweep_path_lost.json",
			note: "an incomplete sweep: its rows are evidence, and its silences aren't misses",
			msg: snapshot(15, &envelopev1.SnapshotChunk{Header: pathLost, ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_IpSweep{IpSweep: &envelopev1.IpSweepRows{
				Rows: []*envelopev1.IpSweepRow{{
					Ip: ip("198.51.100.10"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_ICMP_ECHO_REPLY,
					AnsweredAt: at(200 * time.Millisecond), RoundTrip: durationpb.New(900 * time.Microsecond),
				}},
			}}}),
		},
		{
			path: "snapshots/ip_sweep_blanket.json",
			note: "something on the path answers for the whole range",
			msg: snapshot(16, &envelopev1.SnapshotChunk{Header: blanket, ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_IpSweep{IpSweep: &envelopev1.IpSweepRows{
				Rows: []*envelopev1.IpSweepRow{
					{
						Ip: ip("198.51.100.20"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, TcpPort: proto.Uint32(80),
						AnsweredAt: at(1200 * time.Millisecond), RoundTrip: durationpb.New(time.Millisecond),
					},
					{
						Ip: ip("198.51.100.21"), Answer: envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, TcpPort: proto.Uint32(80),
						AnsweredAt: at(1201 * time.Millisecond), RoundTrip: durationpb.New(time.Millisecond),
					},
				},
			}}}),
		},
		{
			path: "snapshots/ipv6_probe.json",
			note: "a link-local answer to the multicast echo, and a solicited global address",
			msg: snapshot(17, &envelopev1.SnapshotChunk{Header: header(106, envelopev1.Method_METHOD_IPV6_PROBE, eyeInterfaceTarget()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_Ipv6Probe{Ipv6Probe: &envelopev1.Ipv6ProbeRows{
				Rows: []*envelopev1.Ipv6ProbeRow{
					{
						Ip: ip("fe80::5eff:fe00:a"), Mac: mac("02:00:5e:00:00:0a"),
						Probe: envelopev1.Ipv6Probe_IPV6_PROBE_MULTICAST_ECHO, RepliedAt: at(20 * time.Millisecond),
					},
					{
						Ip: ip("2001:db8:0:30::a"), Mac: mac("02:00:5e:00:00:0a"),
						Probe: envelopev1.Ipv6Probe_IPV6_PROBE_NEIGHBOR_SOLICITATION, RepliedAt: at(400 * time.Millisecond),
					},
				},
			}}}),
		},
		{
			path: "snapshots/neighbor_table.json",
			note: "a stale entry that is an hour old, and one the kernel never resolved",
			msg: snapshot(18, &envelopev1.SnapshotChunk{Header: header(107, envelopev1.Method_METHOD_NEIGHBOR_TABLE, eyeInterfaceTarget()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_NeighborTable{NeighborTable: &envelopev1.NeighborTableRows{
				Rows: []*envelopev1.NeighborTableRow{
					{
						Ip: ip("192.0.2.10"), Mac: mac("02:00:5e:00:00:0a"),
						State: envelopev1.NeighborState_NEIGHBOR_STATE_REACHABLE, ConfirmedAt: at(-10 * time.Second),
					},
					{
						Ip: ip("192.0.2.12"), Mac: mac("02:00:5e:00:00:0c"),
						State: envelopev1.NeighborState_NEIGHBOR_STATE_STALE, ConfirmedAt: at(-time.Hour),
					},
					{Ip: ip("192.0.2.13"), State: envelopev1.NeighborState_NEIGHBOR_STATE_INCOMPLETE},
				},
			}}}),
		},
		{
			path: "snapshots/reverse_dns.json",
			note: "one row for each outcome, for addresses in a range",
			msg: snapshot(19, &envelopev1.SnapshotChunk{Header: header(108, envelopev1.Method_METHOD_REVERSE_DNS, attachedRange()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: &envelopev1.ReverseDnsRows{
				Rows: []*envelopev1.ReverseDnsRow{
					{
						Ip: ip("192.0.2.10"), LookedUpAt: at(10 * time.Millisecond),
						Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES,
						Names:   []string{"desk-12.example.com.", "Desk-12.lab.example.com."},
					},
					{
						Ip: ip("192.0.2.11"), LookedUpAt: at(20 * time.Millisecond),
						Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NO_NAME,
					},
					{
						Ip: ip("192.0.2.12"), LookedUpAt: at(1500 * time.Millisecond),
						Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_FAILED,
					},
				},
			}}}),
		},
		{
			path: "snapshots/reverse_dns_interface.json",
			note: "an IPv6 address that is in no range, found on an interface",
			msg: snapshot(32, &envelopev1.SnapshotChunk{Header: header(130, envelopev1.Method_METHOD_REVERSE_DNS, eyeInterfaceTarget()), ChunkCount: 1, Rows: &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: &envelopev1.ReverseDnsRows{
				Rows: []*envelopev1.ReverseDnsRow{{
					Ip: ip("2001:db8:0:30::a"), LookedUpAt: at(10 * time.Millisecond),
					Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES,
					Names:   []string{"desk-12.example.com."},
				}},
			}}}),
		},
	}
}

// ---------------------------------------------------------------- building blocks

// base is the moment every example happens around.
var base = time.Date(2026, time.January, 15, 10, 0, 0, 0, time.UTC)

func at(d time.Duration) *timestamppb.Timestamp { return timestamppb.New(base.Add(d)) }

// id returns a fixed ULID that is different for each n.
func id(n uint64) string {
	var u ulid.ULID
	if err := u.SetTime(ulid.Timestamp(base)); err != nil {
		panic(err)
	}
	binary.BigEndian.PutUint64(u[8:], n)
	return u.String()
}

func ip(s string) []byte { return netip.MustParseAddr(s).AsSlice() }

func mac(s string) []byte {
	hw, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func prefix(s string) *envelopev1.IpPrefix {
	p := netip.MustParsePrefix(s)
	return &envelopev1.IpPrefix{NetworkIp: p.Masked().Addr().AsSlice(), Length: uint32(p.Bits())}
}

func attachedRange() *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
		RangeId:        "range-lab",
		AddressSpaceId: "as-example",
		Prefix:         prefix("192.0.2.0/24"),
		InterfaceName:  proto.String("vlan30"),
		VlanId:         proto.Uint32(30),
		Skipped:        []*envelopev1.IpPrefix{prefix("192.0.2.2/32"), prefix("192.0.2.240/28")},
	}}}
}

// askedRange is a network in which everybody was asked who could be. Those in skipped are left alone.
func askedRange() *envelopev1.Target {
	t := attachedRange()
	t.GetRange().AskedAll = proto.Bool(true)
	return t
}

func routedRange() *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{
		RangeId:        "range-annex",
		AddressSpaceId: "as-example",
		Prefix:         prefix("198.51.100.0/24"),
	}}}
}

func eyeInterface() *envelopev1.EyeInterface {
	return &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("as-example")}
}

func eyeInterfaceTarget() *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: eyeInterface()}}
}

// header returns the header of a complete two-second run that started at base.
func header(run uint64, method envelopev1.Method, target *envelopev1.Target) *envelopev1.SnapshotHeader {
	return &envelopev1.SnapshotHeader{
		SnapshotId:  id(run),
		Method:      method,
		Target:      target,
		StartedAt:   at(0),
		CompletedAt: at(2 * time.Second),
		Complete:    true,
	}
}

// cutShort is the same for a run that a new config has ended.
func cutShort(run uint64, method envelopev1.Method, target *envelopev1.Target) *envelopev1.SnapshotHeader {
	h := header(run, method, target)
	h.Complete, h.Errors = false, []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "the eye has a new config"}}
	return h
}

func ipSweepHeader(run uint64) *envelopev1.SnapshotHeader {
	h := header(run, envelopev1.Method_METHOD_IP_SWEEP, routedRange())
	h.IpSweepRun = &envelopev1.IpSweepRun{
		TcpPorts:  []uint32{22, 80, 443},
		PathCheck: &envelopev1.PathCheck{AnchorIp: ip("198.51.100.1"), AnsweredAtStart: true, AnsweredAtEnd: true},
	}
	return h
}

// fromEye wraps a payload the way an eye does; the caller sets the kind and payload.
func fromEye(n uint64) *envelopev1.Envelope {
	return &envelopev1.Envelope{
		SchemaVersion: envelopev1.SchemaVersion_SCHEMA_VERSION_1,
		MessageId:     id(n),
		Producer: &envelopev1.Producer{
			Type:       envelopev1.ProducerType_PRODUCER_TYPE_EYE,
			OrgId:      "org-example",
			SiteId:     proto.String("site-example"),
			ProducerId: "eye-1",
		},
		CreatedAt:     at(3 * time.Second),
		ConfigVersion: proto.Uint64(7),
	}
}

func snapshot(n uint64, c *envelopev1.SnapshotChunk) *envelopev1.Envelope {
	e := fromEye(n)
	e.Kind = envelopev1.Kind_KIND_SNAPSHOT
	e.Payload = &envelopev1.Envelope_Snapshot{Snapshot: c}
	return e
}

// ---------------------------------------------------------------- the fixtures

type manifestEntry struct {
	Path   string `json:"path"`
	Source string `json:"source"`
	Note   string `json:"note"`
}

type manifest struct {
	Fixtures []manifestEntry `json:"fixtures"`
}

// indent formats JSON the same way every time. protojson varies its spacing on purpose.
func indent(t *testing.T, raw []byte) []byte {
	t.Helper()
	var compact, out bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Indent(&out, compact.Bytes(), "", "  "); err != nil {
		t.Fatal(err)
	}
	out.WriteByte('\n')
	return out.Bytes()
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(fixtureDir, filepath.FromSlash(name)))
	if err != nil {
		t.Fatalf("%v; if it's missing, run ws golden", err)
	}
	return raw
}

func writeFixture(t *testing.T, name string, content []byte) {
	t.Helper()
	file := filepath.Join(fixtureDir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The fixtures hold exactly the examples. Messages are compared as messages, because
// protojson doesn't promise the same text from one version to the next.
func TestGoldenExamples(t *testing.T) {
	names := map[string]bool{"MANIFEST.json": true}
	var m manifest
	for _, ex := range examples() {
		if names[ex.path] {
			t.Fatalf("two examples are called %s", ex.path)
		}
		names[ex.path] = true
		m.Fixtures = append(m.Fixtures, manifestEntry{Path: ex.path, Source: "synthetic", Note: ex.note})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifestJSON := indent(t, raw)

	if *update {
		if err := os.RemoveAll(fixtureDir); err != nil {
			t.Fatal(err)
		}
		for _, ex := range examples() {
			raw, err := protojson.Marshal(ex.msg)
			if err != nil {
				t.Fatalf("%s: %v", ex.path, err)
			}
			writeFixture(t, ex.path, indent(t, raw))
		}
		writeFixture(t, "MANIFEST.json", manifestJSON)
	}

	for _, ex := range examples() {
		got := &envelopev1.Envelope{}
		if err := protojson.Unmarshal(readFixture(t, ex.path), got); err != nil {
			t.Errorf("%s: %v", ex.path, err)
			continue
		}
		if diff := cmp.Diff(ex.msg, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s doesn't match its example; run ws golden and read the diff (-example +fixture):\n%s", ex.path, diff)
		}
	}
	if got := readFixture(t, "MANIFEST.json"); !bytes.Equal(got, manifestJSON) {
		t.Errorf("MANIFEST.json doesn't match the examples; run ws golden and read the diff")
	}
	err = filepath.WalkDir(fixtureDir, func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(fixtureDir, file)
		if err != nil {
			return err
		}
		if !names[filepath.ToSlash(rel)] {
			t.Errorf("%s has no example; run ws golden", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func singleExample() example {
	target := &envelopev1.Target{Target: &envelopev1.Target_Single{Single: &envelopev1.SingleTarget{
		DeviceId: "storage", AddressSpaceId: "office", Ip: ip("192.0.2.73"), Port: 161, ApprovalGeneration: id(912),
	}}}
	g := &envelopev1.Group{MibObject: "hrStorageTable", Sequence: 1, ObservedAt: at(time.Second), Complete: true, LeftOut: 2, Cells: []*envelopev1.Cell{
		{Index: []uint32{1}, Column: "hrStorageType", Value: &envelopev1.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}},
		{Index: []uint32{1}, Column: "hrStorageDescr", Value: &envelopev1.Cell_Text{Text: "Volume 1"}},
		{Index: []uint32{1}, Column: "hrStorageAllocationUnits", Value: &envelopev1.Cell_Number{Number: 4096}},
		{Index: []uint32{1}, Column: "hrStorageSize", Value: &envelopev1.Cell_Number{Number: 10000000}},
		{Index: []uint32{1}, Column: "hrStorageUsed", Value: &envelopev1.Cell_Number{Number: 9100000}},
	}}
	return example{path: "snapshots/single.json", note: "one approved storage device reports a volume", msg: snapshot(911, &envelopev1.SnapshotChunk{
		Header: header(910, envelopev1.Method_METHOD_SINGLE, target), ChunkCount: 1,
		Rows: &envelopev1.SnapshotChunk_Single{Single: &envelopev1.SingleRows{Sequence: 1, Groups: []*envelopev1.Group{g}}},
	})}
}
