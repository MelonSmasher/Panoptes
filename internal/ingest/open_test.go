package ingest

import (
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/fixtures"
)

// example reads one of the contracts' examples.
func example(t testing.TB, name string) *envelopev1.Envelope {
	t.Helper()
	b, err := fixtures.Read("contracts/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var env envelopev1.Envelope
	if err := protojson.Unmarshal(b, &env); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return &env
}

// exampleNames lists the contracts' examples of observations.
func exampleNames(t testing.TB) []string {
	t.Helper()
	var names []string
	err := fs.WalkDir(fixtures.FS(), "contracts", func(path string, d fs.DirEntry, err error) error {
		name := strings.TrimPrefix(path, "contracts/")
		if err == nil && !d.IsDir() && name != "MANIFEST.json" && name != "area_message.json" {
			names = append(names, name)
		}
		return err
	})
	if err != nil || len(names) < 20 {
		t.Fatalf("found the examples %q, and the error %v", names, err)
	}
	return names
}

func encode(t testing.TB, env *envelopev1.Envelope) []byte {
	t.Helper()
	b, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func subjectOf(env *envelopev1.Envelope) string {
	p := env.GetProducer()
	return strings.Join([]string{"obs", p.GetOrgId(), p.GetSiteId(), p.GetProducerId(), kindToken(env.GetKind())}, ".")
}

var arrival = time.Date(2026, 1, 15, 10, 0, 5, 0, time.UTC)

func TestOpenTakesEveryExample(t *testing.T) {
	t.Parallel()
	for _, name := range exampleNames(t) {
		env := example(t, name)
		m, err := open(subjectOf(env), arrival, encode(t, env))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if m.org != "org-example" || m.site != "site-example" || m.eye != "eye-1" || !m.received.Equal(arrival) || m.id != env.GetMessageId() {
			t.Errorf("%s: opened as %+v", name, m)
		}
		set := []bool{m.snapshot != nil, m.passive != nil, m.gap != nil}
		if n := len(slices.DeleteFunc(set, func(b bool) bool { return !b })); n != 1 {
			t.Errorf("%s: %d payloads are set, want 1", name, n)
		}
	}
}

func TestOpenRefuses(t *testing.T) {
	t.Parallel()
	const sweep, arp = "snapshots/arp_sweep_chunk_0.json", "passive/arp_request.json"
	for _, c := range []struct {
		what, example string
		change        func(*envelopev1.Envelope)
		subject       string // "": the right one
		want          Reason
	}{
		{"another subject altogether", arp, nil, "hb.org-example.eye-1", ReasonWrongSubject},
		{"a wildcard as the eye", arp, nil, "obs.org-example.site-example.*.passive", ReasonWrongSubject},
		{"another organization's subject", arp, nil, "obs.other.site-example.eye-1.passive", ReasonWrongSubject},
		{"another site's subject", arp, nil, "obs.org-example.other.eye-1.passive", ReasonWrongSubject},
		{"another eye's subject", arp, nil, "obs.org-example.site-example.eye-2.passive", ReasonWrongSubject},
		{"another kind's subject", arp, nil, "obs.org-example.site-example.eye-1.snapshot", ReasonWrongSubject},
		{"a worker as the producer", arp, func(e *envelopev1.Envelope) {
			e.Producer.Type = envelopev1.ProducerType_PRODUCER_TYPE_WORKER
		}, "", ReasonWrongSubject},

		{"no schema version", arp, func(e *envelopev1.Envelope) { e.SchemaVersion = 0 }, "", ReasonMalformed},
		{"a newer schema version", arp, func(e *envelopev1.Envelope) { e.SchemaVersion = 2; e.Payload = nil }, "", ReasonUnknownVersion},
		{"a newer kind", arp, func(e *envelopev1.Envelope) { e.Kind, e.Payload = 49, nil }, "obs.org-example.site-example.eye-1.hologram", ReasonUnknownKind},
		{"a newer method", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.Method, e.GetSnapshot().Rows = 19, nil
		}, "", ReasonUnknownMethod},
		{"a newer protocol", arp, func(e *envelopev1.Envelope) { e.GetPassive().Protocol, e.GetPassive().Event = 99, nil }, "", ReasonUnknownProtocol},

		{"no kind", arp, func(e *envelopev1.Envelope) { e.Kind = 0 }, "obs.org-example.site-example.eye-1.passive", ReasonMalformed},
		{"no payload", arp, func(e *envelopev1.Envelope) { e.Payload = nil }, "", ReasonMalformed},
		{"the payload of another kind", arp, func(e *envelopev1.Envelope) {
			e.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{}}
		}, "", ReasonMalformed},
		{"a message from another area", arp, func(e *envelopev1.Envelope) {
			e.Kind, e.Payload = envelopev1.Kind_KIND_AREA_MESSAGE, &envelopev1.Envelope_AreaMessage{AreaMessage: &anypb.Any{}}
		}, "", ReasonMalformed},
		{"no message ID", arp, func(e *envelopev1.Envelope) { e.MessageId = "" }, "", ReasonMalformed},
		{"a message ID that's no key", arp, func(e *envelopev1.Envelope) { e.MessageId = strings.Repeat("x", 3000) }, "", ReasonMalformed},
		{"a message ID with something else in it", arp, func(e *envelopev1.Envelope) { e.MessageId = "01J \x00" }, "", ReasonMalformed},
		{"no creation time", arp, func(e *envelopev1.Envelope) { e.CreatedAt = nil }, "", ReasonMalformed},

		{"a chunk past the last one", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().ChunkIndex = 2 }, "", ReasonMalformed},
		{"a snapshot without an end", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().ChunkCount = 1 << 30 }, "", ReasonMalformed},
		{"no header", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header = nil }, "", ReasonMalformed},
		{"an ID that isn't one", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header.SnapshotId = "a b" }, "", ReasonMalformed},
		{"no method", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header.Method = 0 }, "", ReasonMalformed},
		{"another method's rows", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().Rows = &envelopev1.SnapshotChunk_IpSweep{IpSweep: &envelopev1.IpSweepRows{}}
		}, "", ReasonMalformed},
		{"no rows field", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Rows = nil }, "", ReasonMalformed},
		{"no start", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header.StartedAt = nil }, "", ReasonMalformed},
		{"a start at the epoch", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header.StartedAt = &timestamppb.Timestamp{} }, "", ReasonMalformed},
		{"an interface as a sweep's target", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.Target = &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: "vlan30", AddressSpaceId: proto.String("x")}}}
		}, "", ReasonMalformed},
		{"no target", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().Header.Target = nil }, "", ReasonMalformed},
		{"a range with host bits", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.Target.GetRange().Prefix = &envelopev1.IpPrefix{NetworkIp: []byte{192, 0, 2, 1}, Length: 24}
		}, "", ReasonMalformed},
		{"an ARP sweep with the facts of an IP sweep", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.IpSweepRun = &envelopev1.IpSweepRun{}
		}, "", ReasonMalformed},
		{"an IP sweep without them", "snapshots/ip_sweep.json", func(e *envelopev1.Envelope) { e.GetSnapshot().Header.IpSweepRun = nil }, "", ReasonMalformed},
		{"a reply without a time", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().GetArpSweep().Rows[0].RepliedAt = nil }, "", ReasonMalformed},
		{"a reply without an address", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().GetArpSweep().Rows[0].Ip = nil }, "", ReasonMalformed},
		{"a short MAC", sweep, func(e *envelopev1.Envelope) { e.GetSnapshot().GetArpSweep().Rows[0].Mac = []byte{1, 2, 3} }, "", ReasonMalformed},
		{"an IPv4 address in its IPv6 form", sweep, func(e *envelopev1.Envelope) {
			e.GetSnapshot().GetArpSweep().Rows[0].Ip = []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}
		}, "", ReasonMalformed},
		{"a lookup with an outcome but no names", "snapshots/reverse_dns.json", func(e *envelopev1.Envelope) {
			for _, r := range e.GetSnapshot().GetReverseDns().Rows {
				r.Names = nil
			}
		}, "", ReasonMalformed},

		{"engines on a device", "snapshots/engine_discovery.json", func(e *envelopev1.Envelope) {
			e.GetSnapshot().Header.Target = &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "x"}}}
		}, "", ReasonMalformed},
		{"an engine without an ID", "snapshots/engine_discovery.json", func(e *envelopev1.Envelope) { e.GetSnapshot().GetEngineDiscovery().Rows[0].Engine = nil }, "", ReasonMalformed},
		{"an engine that answered at no time", "snapshots/engine_discovery.json", func(e *envelopev1.Envelope) { e.GetSnapshot().GetEngineDiscovery().Rows[0].AnsweredAt = nil }, "", ReasonMalformed},

		{"an event without a time", arp, func(e *envelopev1.Envelope) { e.GetPassive().ObservedAt = nil }, "", ReasonMalformed},
		{"an event without an interface", arp, func(e *envelopev1.Envelope) { e.GetPassive().Interface = nil }, "", ReasonMalformed},
		{"an event without a sender", arp, func(e *envelopev1.Envelope) { e.GetPassive().Source = nil }, "", ReasonMalformed},
		{"another protocol's event", arp, func(e *envelopev1.Envelope) {
			e.GetPassive().Protocol = envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_DHCP
		}, "", ReasonMalformed},
		{"a list of addresses with a bad one", "passive/dhcp_ack_relayed.json", func(e *envelopev1.Envelope) {
			e.GetPassive().GetDhcp().DnsServerIps = [][]byte{{192, 0, 2, 1}, {1}}
		}, "", ReasonMalformed},
		{"a gap that ends first", "gap.json", func(e *envelopev1.Envelope) {
			e.GetGap().LostFrom, e.GetGap().LostTo = e.GetGap().LostTo, e.GetGap().LostFrom
		}, "", ReasonMalformed},
	} {
		env := example(t, c.example)
		if c.change != nil {
			c.change(env)
		}
		subject := c.subject
		if subject == "" {
			subject = subjectOf(env)
		}
		if _, err := open(subject, arrival, encode(t, env)); reasonOf(err) != c.want {
			t.Errorf("%s: got %v, want %s", c.what, err, c.want)
		}
	}
	if _, err := open("obs.o.s.e.passive", arrival, []byte("not protobuf")); reasonOf(err) != ReasonMalformed {
		t.Errorf("garbage: %v, want %s", err, ReasonMalformed)
	}
}

// A reader meets fields and numbers it doesn't know, and only gives up where it has to.
func TestOpenLetsUnknownDetailsPass(t *testing.T) {
	t.Parallel()
	env := example(t, "gap.json")
	env.GetGap().Reason = 77
	if _, err := open(subjectOf(env), arrival, encode(t, env)); err != nil {
		t.Errorf("a gap for an unknown reason: %v", err)
	}
	env = example(t, "snapshots/ip_sweep.json")
	env.GetSnapshot().GetIpSweep().Rows[0].Answer = 55
	if _, err := open(subjectOf(env), arrival, encode(t, env)); err != nil {
		t.Errorf("an unknown kind of answer: %v", err)
	}
}

func TestHold(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ ahead, want, by time.Duration }{
		{-48 * time.Hour, -48 * time.Hour, 0}, // evidence can be late
		{0, 0, 0},
		{clockTolerance, clockTolerance, 0},
		{clockTolerance + time.Second, clockTolerance, clockTolerance + time.Second},
		{24 * time.Hour, clockTolerance, 24 * time.Hour},
	} {
		got, by := hold(arrival.Add(c.ahead), arrival)
		if !got.Equal(arrival.Add(c.want)) || by != c.by {
			t.Errorf("a clock that's %v ahead: %v and %v, want %v and %v", c.ahead, got.Sub(arrival), by, c.want, c.by)
		}
	}
}

func FuzzOpen(f *testing.F) {
	for _, name := range []string{"gap.json", "snapshots/arp_sweep_chunk_0.json", "snapshots/snmp_lldp.json", "passive/mdns_response.json", "passive/dhcpv6_reply_relayed.json"} {
		env := example(f, name)
		f.Add(subjectOf(env), encode(f, env))
	}
	f.Fuzz(func(t *testing.T, subject string, data []byte) {
		m, err := open(subject, arrival, data)
		if (m == nil) == (err == nil) {
			t.Fatalf("open returned %v and %v", m, err)
		}
		if err != nil {
			if reasonOf(err) == "" {
				t.Fatalf("an error that isn't a rejection: %v", err)
			}
			return
		}
		// Whatever passes can be read without a panic.
		e := newEvidence(m.org, arrival, &network{eyes: map[string]eyeRow{}}, &Config{}, map[place]bool{})
		if m.passive != nil {
			e.addEvent(m, false)
			e.announced(nobody{})
		}
		if m.snapshot != nil {
			e.addRun(newRun(m.origin, 0, arrival, m.snapshot), false)
		}
	})
}

func TestSingleRequiresAnApprovalAndOneSequence(t *testing.T) {
	t.Parallel()
	chunk := example(t, "snapshots/single.json").GetSnapshot()
	chunk.GetSingle().Sequence++
	if checkChunk(chunk) == nil {
		t.Fatal("accepted a different sequence on a group")
	}
	chunk.GetSingle().Sequence--
	chunk.GetHeader().GetTarget().GetSingle().ApprovalGeneration = ""
	if checkChunk(chunk) == nil {
		t.Fatal("accepted a missing generation")
	}
}
