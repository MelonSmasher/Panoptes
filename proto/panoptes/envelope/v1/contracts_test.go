package envelope

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	"github.com/oklog/ulid/v2"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

const packageName = "panoptes.envelope.v1"

// armBase is what a oneof field's number adds to its enum value's number.
const armBase = 100

// A pairing is an enum and the oneof that has to agree with it. The enum isn't always in
// the same message as the oneof.
type pairing struct {
	message protoreflect.MessageDescriptor
	oneof   protoreflect.Name
	enum    protoreflect.EnumDescriptor
	// value reads the enum from a message of the oneof's type.
	value func(protoreflect.Message) protoreflect.EnumNumber
}

func pairings() []pairing {
	return []pairing{
		{
			message: (&envelopev1.Envelope{}).ProtoReflect().Descriptor(),
			oneof:   "payload",
			enum:    envelopev1.Kind(0).Descriptor(),
			value: func(m protoreflect.Message) protoreflect.EnumNumber {
				return m.Interface().(*envelopev1.Envelope).GetKind().Number()
			},
		},
		{
			message: (&envelopev1.SnapshotChunk{}).ProtoReflect().Descriptor(),
			oneof:   "rows",
			enum:    envelopev1.Method(0).Descriptor(),
			value: func(m protoreflect.Message) protoreflect.EnumNumber {
				return m.Interface().(*envelopev1.SnapshotChunk).GetHeader().GetMethod().Number()
			},
		},
		{
			message: (&envelopev1.PassiveEvent{}).ProtoReflect().Descriptor(),
			oneof:   "event",
			enum:    envelopev1.PassiveProtocol(0).Descriptor(),
			value: func(m protoreflect.Message) protoreflect.EnumNumber {
				return m.Interface().(*envelopev1.PassiveEvent).GetProtocol().Number()
			},
		},
	}
}

// opaqueBytes are the bytes fields that don't hold an IP or MAC address.
var opaqueBytes = map[protoreflect.FullName]bool{
	"panoptes.envelope.v1.EdpNeighborRow.device_id": true, // zeros and a MAC address, for all that's known
	packageName + ".LldpChassisId.value":            true,
	packageName + ".LldpPortId.value":               true,
	packageName + ".DhcpEvent.client_id":            true,
	packageName + ".Dhcpv6Event.client_duid":        true,
	packageName + ".Dhcpv6Event.server_duid":        true,
	packageName + ".MdnsTxtEntry.value":             true,
	packageName + ".SnmpEngine.id":                  true,
	packageName + ".WifiNameRow.ssid":               true,
}

// ---------------------------------------------------------------- the schema itself

// allMessages lists every message in the package, nested ones included.
func allMessages() []protoreflect.MessageDescriptor {
	var all []protoreflect.MessageDescriptor
	var add func(protoreflect.MessageDescriptors)
	add = func(ms protoreflect.MessageDescriptors) {
		for i := range ms.Len() {
			all = append(all, ms.Get(i))
			add(ms.Get(i).Messages())
		}
	}
	protoregistry.GlobalFiles.RangeFilesByPackage(packageName, func(f protoreflect.FileDescriptor) bool {
		add(f.Messages())
		return true
	})
	return all
}

// Every enum value has a oneof field with its name and 100 plus its number, and every
// oneof field has an enum value.
func TestOneofFieldsMatchTheirEnums(t *testing.T) {
	t.Parallel()
	for _, p := range pairings() {
		enumPrefix := strings.ToUpper(snake(string(p.enum.Name()))) + "_"
		fields := p.message.Oneofs().ByName(p.oneof).Fields()
		seen := map[protoreflect.EnumNumber]bool{}
		for i := range fields.Len() {
			f := fields.Get(i)
			n := protoreflect.EnumNumber(f.Number() - armBase)
			v := p.enum.Values().ByNumber(n)
			if v == nil {
				t.Errorf("%s has number %d, but %s has no value %d", f.FullName(), f.Number(), p.enum.Name(), n)
				continue
			}
			seen[n] = true
			if want := strings.ToLower(strings.TrimPrefix(string(v.Name()), enumPrefix)); string(f.Name()) != want {
				t.Errorf("%s should be called %s, after %s", f.FullName(), want, v.Name())
			}
		}
		for i := range p.enum.Values().Len() {
			if v := p.enum.Values().Get(i); v.Number() != 0 && !seen[v.Number()] {
				t.Errorf("%s has no field %d in %s.%s", v.Name(), v.Number()+armBase, p.message.Name(), p.oneof)
			}
		}
		// Ordinary fields stay out of the range the oneof uses.
		for i := range p.message.Fields().Len() {
			f := p.message.Fields().Get(i)
			if f.ContainingOneof() == nil || f.HasOptionalKeyword() {
				if f.Number() >= armBase {
					t.Errorf("%s has number %d; ordinary fields stay below %d", f.FullName(), f.Number(), armBase)
				}
			}
		}
	}
}

// snake turns an UpperCamelCase name into snake_case.
func snake(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && r >= 'A' && r <= 'Z' {
			b.WriteByte('_')
		}
		b.WriteRune(r)
	}
	return strings.ToLower(b.String())
}

// A bytes field either says in its name that it holds an address, or is listed as opaque.
func TestBytesFieldsSayWhatTheyHold(t *testing.T) {
	t.Parallel()
	found := map[protoreflect.FullName]bool{}
	for _, m := range allMessages() {
		for i := range m.Fields().Len() {
			f := m.Fields().Get(i)
			address := isIP(f) || isMAC(f)
			if f.Kind() != protoreflect.BytesKind {
				if address {
					t.Errorf("%s is named like an address, but is a %s", f.FullName(), f.Kind())
				}
				continue
			}
			found[f.FullName()] = true
			if address == opaqueBytes[f.FullName()] {
				t.Errorf("%s: name it ip, mac, *_ip or *_mac if it holds an address, or else list it in opaqueBytes", f.FullName())
			}
		}
	}
	for name := range opaqueBytes {
		if !found[name] {
			t.Errorf("opaqueBytes lists %s, which isn't a bytes field", name)
		}
	}
}

func isIP(f protoreflect.FieldDescriptor) bool { return holds(f, "ip") }

func isMAC(f protoreflect.FieldDescriptor) bool { return holds(f, "mac") }

// holds says whether f's name marks it as an address of this kind, or as a list of them.
func holds(f protoreflect.FieldDescriptor, kind string) bool {
	if f.IsList() {
		kind += "s"
	}
	return string(f.Name()) == kind || strings.HasSuffix(string(f.Name()), "_"+kind)
}

// ---------------------------------------------------------------- the examples

// visit calls fn for every set field of m, and of the messages of this package inside it.
func visit(m protoreflect.Message, fn func(protoreflect.Message, protoreflect.FieldDescriptor, protoreflect.Value)) {
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		fn(m, f, v)
		if f.Message() == nil || f.Message().ParentFile().Package() != packageName {
			return true
		}
		if f.IsList() {
			for i := range v.List().Len() {
				visit(v.List().Get(i).Message(), fn)
			}
			return true
		}
		visit(v.Message(), fn)
		return true
	})
}

// eachBytes calls fn for every value of a bytes field, whether or not it's a list.
func eachBytes(f protoreflect.FieldDescriptor, v protoreflect.Value, fn func([]byte)) {
	if f.Kind() != protoreflect.BytesKind {
		return
	}
	if f.IsList() {
		for i := range v.List().Len() {
			fn(v.List().Get(i).Bytes())
		}
		return
	}
	fn(v.Bytes())
}

// Every field of every message is set in at least one example, so a reader can see what
// each one looks like, and a new field can't arrive without one.
func TestEveryFieldHasAnExample(t *testing.T) {
	t.Parallel()
	used := map[protoreflect.FullName]bool{}
	for _, ex := range examples() {
		visit(ex.msg.ProtoReflect(), func(_ protoreflect.Message, f protoreflect.FieldDescriptor, _ protoreflect.Value) {
			used[f.FullName()] = true
		})
	}
	for _, m := range allMessages() {
		for i := range m.Fields().Len() {
			if name := m.Fields().Get(i).FullName(); !used[name] {
				t.Errorf("no example sets %s", name)
			}
		}
	}
}

func TestExamplesAreWellFormed(t *testing.T) {
	t.Parallel()
	for _, ex := range examples() {
		t.Run(ex.path, func(t *testing.T) {
			t.Parallel()
			checkEnvelope(t, ex.msg)
			for _, p := range pairings() {
				check := func(m protoreflect.Message) {
					f := m.WhichOneof(p.message.Oneofs().ByName(p.oneof))
					if f == nil {
						t.Fatalf("%s.%s is unset", p.message.Name(), p.oneof)
					}
					if got, want := int(f.Number()), int(p.value(m))+armBase; got != want {
						t.Errorf("%s doesn't agree with %s: field %d is set, and the enum calls for %d", f.Name(), p.enum.Name(), got, want)
					}
				}
				if p.message == ex.msg.ProtoReflect().Descriptor() {
					check(ex.msg.ProtoReflect())
				}
				visit(ex.msg.ProtoReflect(), func(_ protoreflect.Message, f protoreflect.FieldDescriptor, v protoreflect.Value) {
					if f.Message() == p.message {
						check(v.Message())
					}
				})
			}
			visit(ex.msg.ProtoReflect(), func(m protoreflect.Message, f protoreflect.FieldDescriptor, v protoreflect.Value) {
				checkField(t, m, f, v)
			})
		})
	}
}

// checkEnvelope checks what the comments promise about the envelope and its payload.
func checkEnvelope(t *testing.T, e *envelopev1.Envelope) {
	t.Helper()
	if e.GetSchemaVersion() != envelopev1.SchemaVersion_SCHEMA_VERSION_1 {
		t.Errorf("schema_version is %s", e.GetSchemaVersion())
	}
	if _, err := ulid.ParseStrict(e.GetMessageId()); err != nil {
		t.Errorf("message_id %q: %v", e.GetMessageId(), err)
	}
	if e.GetCreatedAt() == nil {
		t.Error("created_at is unset")
	}
	p := e.GetProducer()
	for _, token := range []string{p.GetOrgId(), p.GetProducerId()} {
		if token == "" || strings.ContainsAny(token, " .*>") {
			t.Errorf("%q can't be a subject token", token)
		}
	}
	if isEye := p.GetType() == envelopev1.ProducerType_PRODUCER_TYPE_EYE; isEye != (p.SiteId != nil) {
		t.Errorf("site_id is set: %t, for a %s", p.SiteId != nil, p.GetType())
	}

	switch e.GetPayload().(type) {
	case *envelopev1.Envelope_Snapshot:
		checkSnapshot(t, e.GetSnapshot())
	case *envelopev1.Envelope_Passive:
		checkPassive(t, e.GetPassive())
	case *envelopev1.Envelope_Gap:
		checkGap(t, e.GetGap())
	}
}

func checkSnapshot(t *testing.T, c *envelopev1.SnapshotChunk) {
	t.Helper()
	if c.GetChunkIndex() >= c.GetChunkCount() {
		t.Errorf("chunk %d of %d", c.GetChunkIndex(), c.GetChunkCount())
	}
	h := c.GetHeader()
	if _, err := ulid.ParseStrict(h.GetSnapshotId()); err != nil {
		t.Errorf("snapshot_id %q: %v", h.GetSnapshotId(), err)
	}
	if got, want := targetKind(h.GetTarget()), wantTargets(h.GetMethod()); !slices.Contains(want, got) {
		t.Errorf("the target is %q, and %s takes %q", got, h.GetMethod(), want)
	}
	for _, r := range c.GetReverseDns().GetRows() {
		if named := r.GetOutcome() == envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES; named != (len(r.GetNames()) > 0) {
			t.Errorf("a %s row has the names %q", r.GetOutcome(), r.GetNames())
		}
	}
	if h.GetStartedAt() == nil || h.GetCompletedAt() == nil || h.GetCompletedAt().AsTime().Before(h.GetStartedAt().AsTime()) {
		t.Errorf("the run went from %v to %v", h.GetStartedAt(), h.GetCompletedAt())
	}
	if isIPSweep := h.GetMethod() == envelopev1.Method_METHOD_IP_SWEEP; isIPSweep != (h.GetIpSweepRun() != nil) {
		t.Errorf("ip_sweep_run is set: %t, for %s", h.GetIpSweepRun() != nil, h.GetMethod())
	}
	if !h.GetComplete() && len(h.GetErrors()) == 0 {
		t.Error("the run is incomplete, but has no error to say why")
	}
}

func checkPassive(t *testing.T, e *envelopev1.PassiveEvent) {
	t.Helper()
	if e.GetInterface().GetName() == "" {
		t.Error("the interface is unset")
	}
	if e.GetObservedAt() == nil {
		t.Error("observed_at is unset")
	}
	if silence := e.GetMdns().GetUnanswered() != nil; silence != (e.GetSource() == nil) {
		t.Error("source is unset for exactly the events that aren't about a packet")
	}
	switch e.GetProtocol() {
	case envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_ARP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_CDP:
		if e.GetSource().GetIp() != nil {
			t.Errorf("%s has no IP header, but the source has an IP address", e.GetProtocol())
		}
	default:
		if e.GetSource() != nil && e.GetSource().GetIp() == nil {
			t.Errorf("%s has an IP header, but the source has no IP address", e.GetProtocol())
		}
	}
}

func checkGap(t *testing.T, g *envelopev1.GapMarker) {
	t.Helper()
	if g.GetLostFrom() == nil || g.GetLostTo() == nil || g.GetLostTo().AsTime().Before(g.GetLostFrom().AsTime()) {
		t.Errorf("the gap goes from %v to %v", g.GetLostFrom(), g.GetLostTo())
	}
	if len(g.GetLosses()) == 0 {
		t.Error("nothing was lost")
	}
	for _, l := range g.GetLosses() {
		if l.GetSource() == nil || l.GetMessages() == 0 {
			t.Errorf("a loss of %d messages from %v", l.GetMessages(), l.GetSource())
		}
	}
	for _, s := range g.GetBrokenSnapshotIds() {
		if _, err := ulid.ParseStrict(s); err != nil {
			t.Errorf("broken snapshot %q: %v", s, err)
		}
	}
}

func targetKind(target *envelopev1.Target) string {
	switch target.GetTarget().(type) {
	case *envelopev1.Target_Range:
		return "range"
	case *envelopev1.Target_Interface:
		return "interface"
	case *envelopev1.Target_Single:
		return "single"
	case *envelopev1.Target_Device:
		return "device"
	case *envelopev1.Target_Addresses:
		return "addresses"
	}
	return "unset"
}

// wantTargets are the kinds of target that the comments on Target give each method.
func wantTargets(m envelopev1.Method) []string {
	switch m {
	case envelopev1.Method_METHOD_SINGLE:
		return []string{"single"}
	case envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_IP_SWEEP:
		return []string{"range"}
	case envelopev1.Method_METHOD_ENGINE_DISCOVERY:
		return []string{"range", "addresses"}
	case envelopev1.Method_METHOD_IPV6_PROBE, envelopev1.Method_METHOD_NEIGHBOR_TABLE:
		return []string{"interface"}
	case envelopev1.Method_METHOD_REVERSE_DNS:
		return []string{"range", "interface"}
	}
	return []string{"device"}
}

// checkField checks one set field: enums are named values, and addresses have the right
// length and are made up.
func checkField(t *testing.T, m protoreflect.Message, f protoreflect.FieldDescriptor, v protoreflect.Value) {
	t.Helper()
	if f.Kind() == protoreflect.EnumKind {
		numbers := []protoreflect.EnumNumber{}
		if f.IsList() {
			for i := range v.List().Len() {
				numbers = append(numbers, v.List().Get(i).Enum())
			}
		} else {
			numbers = append(numbers, v.Enum())
		}
		for _, n := range numbers {
			if n == 0 || f.Enum().Values().ByNumber(n) == nil {
				t.Errorf("%s is %d", f.FullName(), n)
			}
		}
	}
	eachBytes(f, v, func(b []byte) {
		switch {
		case isIP(f):
			addr, ok := netip.AddrFromSlice(b)
			if !ok || addr.Is4In6() {
				t.Errorf("%s is %x, which isn't an address", f.FullName(), b)
			} else if !madeUpIP(addr) {
				t.Errorf("%s is %s, which isn't in a documentation range", f.FullName(), addr)
			}
		case isMAC(f):
			if len(b) != 6 {
				t.Errorf("%s is %x, which isn't a MAC address", f.FullName(), b)
			} else if !madeUpMAC(b) {
				t.Errorf("%s is %x, which doesn't have the 02:00:5e prefix", f.FullName(), b)
			}
		}
	})
	if f.Name() == "network_ip" {
		p := m.Interface().(*envelopev1.IpPrefix)
		addr, _ := netip.AddrFromSlice(p.GetNetworkIp())
		if want, err := addr.Prefix(int(p.GetLength())); err != nil || want.Addr() != addr {
			t.Errorf("%s/%d isn't a masked prefix", addr, p.GetLength())
		}
	}
}

// madeUpIP allows the documentation ranges, and addresses that identify nobody.
func madeUpIP(a netip.Addr) bool {
	for _, s := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(s).Contains(a) {
			return true
		}
	}
	return a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast()
}

// madeUpMAC allows the prefix the fixture bank uses, and the empty and group addresses.
func madeUpMAC(b []byte) bool {
	return bytes.HasPrefix(b, []byte{0x02, 0x00, 0x5e}) || bytes.Equal(b, make([]byte, 6)) || b[0]&1 == 1
}

func TestExamplesSurviveTheBinaryFormat(t *testing.T) {
	t.Parallel()
	for _, ex := range examples() {
		raw, err := proto.Marshal(ex.msg)
		if err != nil {
			t.Fatalf("%s: %v", ex.path, err)
		}
		got := &envelopev1.Envelope{}
		if err := proto.Unmarshal(raw, got); err != nil {
			t.Fatalf("%s: %v", ex.path, err)
		}
		if diff := cmp.Diff(ex.msg, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s changed (-sent +received):\n%s", ex.path, diff)
		}
	}
}

// inUse returns the (MAC, IP) pairs that an event shows in use, reading only the fields the
// comments point to. An address that a host merely asks for or checks isn't one.
func inUse(e *envelopev1.PassiveEvent) []string {
	var pairs []string
	add := func(macAddr, ipAddr []byte) {
		addr, ok := netip.AddrFromSlice(ipAddr)
		if ok && !addr.IsUnspecified() && macAddr != nil {
			pairs = append(pairs, net.HardwareAddr(macAddr).String()+" "+addr.String())
		}
	}
	switch ev := e.GetEvent().(type) {
	case *envelopev1.PassiveEvent_Arp:
		add(ev.Arp.GetSenderMac(), ev.Arp.GetSenderIp())
	case *envelopev1.PassiveEvent_Ndp:
		add(ev.Ndp.GetNeighborSolicitation().GetSourceLinkMac(), e.GetSource().GetIp())
		add(ev.Ndp.GetNeighborAdvertisement().GetTargetLinkMac(), ev.Ndp.GetNeighborAdvertisement().GetTargetIp())
	case *envelopev1.PassiveEvent_Dhcp:
		d := ev.Dhcp
		if d.GetType() != envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_RELEASE {
			add(d.GetClientMac(), d.GetClientIp())
		}
		if d.GetType() == envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK && !bytes.Equal(d.GetYourIp(), d.GetClientIp()) {
			add(d.GetClientMac(), d.GetYourIp())
		}
	case *envelopev1.PassiveEvent_Dhcpv6:
		renews := ev.Dhcpv6.GetType() == envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_RENEW ||
			ev.Dhcpv6.GetType() == envelopev1.Dhcpv6MessageType_DHCPV6_MESSAGE_TYPE_REBIND
		if renews && ev.Dhcpv6.RelayPeerIp == nil {
			for _, a := range ev.Dhcpv6.GetAddresses() {
				add(e.GetSource().GetMac(), a.GetIp())
			}
		}
	}
	return pairs
}

// Who holds an address is decided from these events, so each has to say enough to tell an
// address in use from one that's only wanted.
func TestEventsTellUseFromIntent(t *testing.T) {
	t.Parallel()
	want := map[string][]string{
		"passive/arp_request.json":                     {"02:00:5e:00:00:0a 192.0.2.10"},
		"passive/arp_announcement.json":                {"02:00:5e:00:00:0a 192.0.2.10"},
		"passive/arp_probe.json":                       nil,
		"passive/ndp_router_advertisement.json":        nil,
		"passive/ndp_neighbor_solicitation.json":       {"02:00:5e:00:00:0a 2001:db8:0:30::a"},
		"passive/ndp_duplicate_address_detection.json": nil,
		"passive/ndp_neighbor_advertisement.json":      {"02:00:5e:00:01:01 2001:db8:0:30::1"},
		"passive/dhcp_request.json":                    nil,
		"passive/dhcp_rebind.json":                     {"02:00:5e:00:00:0a 192.0.2.10"},
		"passive/dhcp_ack_relayed.json":                {"02:00:5e:00:00:0b 192.0.2.11"},
		"passive/dhcp_release.json":                    nil,
		"passive/dhcpv6_request.json":                  nil,
		"passive/dhcpv6_renew.json":                    {"02:00:5e:00:00:0a 2001:db8:0:30::10a"},
		"passive/dhcpv6_renew_relayed.json":            nil,
		"passive/dhcpv6_reply_relayed.json":            nil,
	}
	found := map[string]bool{}
	for _, ex := range examples() {
		switch ex.msg.GetPassive().GetEvent().(type) {
		case *envelopev1.PassiveEvent_Arp, *envelopev1.PassiveEvent_Ndp, *envelopev1.PassiveEvent_Dhcp, *envelopev1.PassiveEvent_Dhcpv6:
		default:
			continue
		}
		pairs, ok := want[ex.path]
		if !ok {
			t.Errorf("%s isn't in this test's table", ex.path)
			continue
		}
		found[ex.path] = true
		if got := inUse(ex.msg.GetPassive()); !slices.Equal(got, pairs) {
			t.Errorf("%s shows %q in use, want %q", ex.path, got, pairs)
		}
	}
	for path := range want {
		if !found[path] {
			t.Errorf("there's no example called %s", path)
		}
	}
}

// ---------------------------------------------------------------- the rules for readers

// A chunk from a newer eye: a method and a rows field that this version doesn't have.
func TestOlderReaderAndAnUnknownMethod(t *testing.T) {
	t.Parallel()
	const newMethod = 999
	h := header(1, envelopev1.Method(newMethod), eyeInterfaceTarget())
	raw, err := proto.Marshal(snapshot(1, &envelopev1.SnapshotChunk{Header: h, ChunkCount: 1}))
	if err != nil {
		t.Fatal(err)
	}
	e := &envelopev1.Envelope{}
	if err := proto.Unmarshal(raw, e); err != nil {
		t.Fatal(err)
	}
	// Splice in the rows field that only the newer eye knows about.
	newRows := protowire.AppendTag(nil, newMethod+armBase, protowire.BytesType)
	newRows = protowire.AppendBytes(newRows, []byte{0x0a, 0x00})
	inner, err := proto.Marshal(e.GetSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	received := &envelopev1.SnapshotChunk{}
	if err := proto.Unmarshal(append(inner, newRows...), received); err != nil {
		t.Fatalf("an unknown method must not stop a message from decoding: %v", err)
	}

	method := received.GetHeader().GetMethod()
	if method != newMethod {
		t.Errorf("method is %d, want the number the eye sent", method)
	}
	if method.Descriptor().Values().ByNumber(method.Number()) != nil {
		t.Errorf("method %d has a name; pick another number for this test", method)
	}
	if received.GetRows() != nil {
		t.Errorf("rows is %T, want unset", received.GetRows())
	}
	// The rest of the header still reads, so the reader can say what it skipped.
	if received.GetHeader().GetSnapshotId() != h.GetSnapshotId() || !received.GetHeader().GetComplete() {
		t.Errorf("the header didn't survive: %v", received.GetHeader())
	}
	// Decoding and re-encoding keeps the rows, so a stored message can be read later.
	again, err := proto.Marshal(received)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(again, newRows) {
		t.Error("re-encoding dropped the unknown rows")
	}
	// JSON doesn't, which is why the comments say to keep the bytes.
	asJSON, err := protojson.Marshal(received)
	if err != nil {
		t.Fatal(err)
	}
	back := &envelopev1.SnapshotChunk{}
	if err := protojson.Unmarshal(asJSON, back); err != nil {
		t.Fatal(err)
	}
	if len(back.ProtoReflect().GetUnknown()) != 0 || back.GetHeader().GetMethod() != newMethod {
		t.Errorf("protojson should keep the method's number and drop its rows; got %v", back)
	}
}

// An empty run and an unreadable one must never look alike.
func TestNoRowsIsNotUnsetRows(t *testing.T) {
	t.Parallel()
	c := &envelopev1.SnapshotChunk{
		Header:     header(1, envelopev1.Method_METHOD_ARP_SWEEP, attachedRange()),
		ChunkCount: 1,
		Rows:       &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{}},
	}
	for name, got := range bothFormats(t, c) {
		if got.(*envelopev1.SnapshotChunk).GetArpSweep() == nil {
			t.Errorf("%s: an empty rows message came back unset", name)
		}
	}
}

// bothFormats sends m through the binary format and through protojson.
func bothFormats(t *testing.T, m proto.Message) map[string]proto.Message {
	t.Helper()
	raw, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	fromBinary := m.ProtoReflect().New().Interface()
	if err := proto.Unmarshal(raw, fromBinary); err != nil {
		t.Fatal(err)
	}
	asJSON, err := protojson.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	fromJSON := m.ProtoReflect().New().Interface()
	if err := protojson.Unmarshal(asJSON, fromJSON); err != nil {
		t.Fatal(err)
	}
	return map[string]proto.Message{"binary": fromBinary, "protojson": fromJSON}
}

func TestNotReportedIsNotZero(t *testing.T) {
	t.Parallel()
	for name, got := range bothFormats(t, &envelopev1.IpSweepRow{TcpPort: proto.Uint32(0)}) {
		if r := got.(*envelopev1.IpSweepRow); r.TcpPort == nil || *r.TcpPort != 0 {
			t.Errorf("%s: a reported zero came back as %v", name, r.TcpPort)
		}
	}
	for name, got := range bothFormats(t, &envelopev1.IpSweepRow{}) {
		if r := got.(*envelopev1.IpSweepRow); r.TcpPort != nil {
			t.Errorf("%s: an unreported port came back as %d", name, *r.TcpPort)
		}
	}
	// DNS-SD gives a key with an empty value a different meaning from a key on its own.
	for name, got := range bothFormats(t, &envelopev1.MdnsTxt{Entries: []*envelopev1.MdnsTxtEntry{
		{Key: "empty", Value: []byte{}}, {Key: "alone"},
	}}) {
		entries := got.(*envelopev1.MdnsTxt).GetEntries()
		if entries[0].Value == nil || entries[1].Value != nil {
			t.Errorf("%s: the empty value came back as %v, and the missing one as %v", name, entries[0].Value, entries[1].Value)
		}
	}
	// The same goes for strings, and for times, where unset isn't 1970.
	for name, got := range bothFormats(t, &envelopev1.SnapshotError{Subject: proto.String("")}) {
		if got.(*envelopev1.SnapshotError).Subject == nil {
			t.Errorf("%s: a reported empty string came back unset", name)
		}
	}
	for name, got := range bothFormats(t, &envelopev1.ArpRefreshRow{RepliedAt: timestamppb.New(time.Unix(0, 0))}) {
		if got.(*envelopev1.ArpRefreshRow).RepliedAt == nil {
			t.Errorf("%s: the epoch came back unset", name)
		}
	}
}

// Merging the chunks in order gives the same rows as sending them in one.
func TestChunksMergeIntoTheWholeSnapshot(t *testing.T) {
	t.Parallel()
	whole := &envelopev1.ArpSweepRows{}
	for i := range byte(10) {
		whole.Rows = append(whole.Rows, &envelopev1.ArpSweepRow{
			Ip: []byte{192, 0, 2, 10 + i}, Mac: []byte{0x02, 0x00, 0x5e, 0, 0, i}, RepliedAt: at(0),
		})
	}
	merged := &envelopev1.ArpSweepRows{}
	for rows := range slices.Chunk(whole.GetRows(), 3) {
		proto.Merge(merged, &envelopev1.ArpSweepRows{Rows: rows})
	}
	if diff := cmp.Diff(whole, merged, protocmp.Transform()); diff != "" {
		t.Errorf("(-whole +merged):\n%s", diff)
	}
}

// Merging would repeat a list that every chunk carries, so a rows message only has lists
// of rows: messages, which the chunks divide between them.
func TestRowsMessagesOnlyListRows(t *testing.T) {
	t.Parallel()
	fields := (&envelopev1.SnapshotChunk{}).ProtoReflect().Descriptor().Oneofs().ByName("rows").Fields()
	for i := range fields.Len() {
		rows := fields.Get(i).Message()
		for j := range rows.Fields().Len() {
			f := rows.Fields().Get(j)
			if f.IsList() != (f.Kind() == protoreflect.MessageKind) {
				t.Errorf("%s: a rows message holds lists of rows and single scalars; anything else about the run goes in the header", f.FullName())
			}
		}
	}
}

// Text from the network has to be cleaned up before it goes into a string field: one bad
// byte would otherwise lose the whole message.
func TestInvalidTextFailsToEncode(t *testing.T) {
	t.Parallel()
	const broken = "caf\xe9"
	if _, err := proto.Marshal(&envelopev1.SnapshotError{Message: broken}); err == nil {
		t.Error("invalid UTF-8 encoded; the comments in envelope.proto say it can't")
	}
	if _, err := proto.Marshal(&envelopev1.SnapshotError{Message: strings.ToValidUTF8(broken, "\uFFFD")}); err != nil {
		t.Errorf("text cleaned up as the comments say doesn't encode: %v", err)
	}
}

// The DNS library that the parsers use writes names the way mdns.proto says, and the result
// is always safe in a string field.
func TestDNSNamesAreInPresentationFormat(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		label string
		want  string
	}{
		{"Front Desk", `Front\ Desk.local.`},
		{"Room 1.2", `Room\ 1\.2.local.`},
		{"Caf\u00e9", `Caf\195\169.local.`},
		{"bad\xff", `bad\255.local.`},
	} {
		wire := append([]byte{byte(len(tt.label))}, tt.label...)
		wire = append(wire, "\x05local\x00"...)
		got, _, err := dns.UnpackDomainName(wire, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got != tt.want {
			t.Errorf("%q is written as %s, want %s", tt.label, got, tt.want)
		}
		if _, err := proto.Marshal(&envelopev1.MdnsQuestion{Name: got}); err != nil {
			t.Errorf("%s: %v", got, err)
		}
	}
}
