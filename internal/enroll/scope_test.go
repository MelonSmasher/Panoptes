package enroll_test

import (
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
)

const (
	arpSweep      = envelopev1.Method_METHOD_ARP_SWEEP
	arpRefresh    = envelopev1.Method_METHOD_ARP_REFRESH
	ipSweep       = envelopev1.Method_METHOD_IP_SWEEP
	ipv6Probe     = envelopev1.Method_METHOD_IPV6_PROBE
	neighborTable = envelopev1.Method_METHOD_NEIGHBOR_TABLE
	reverseDNS    = envelopev1.Method_METHOD_REVERSE_DNS
	snmpSystem    = envelopev1.Method_METHOD_SNMP_SYSTEM
	snmpFDB       = envelopev1.Method_METHOD_SNMP_FDB
	engines       = envelopev1.Method_METHOD_ENGINE_DISCOVERY
)

func network(length uint32, ip ...byte) *envelopev1.IpPrefix {
	return &envelopev1.IpPrefix{NetworkIp: ip, Length: length}
}

func onRange(id, space string, prefix *envelopev1.IpPrefix) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: space, Prefix: prefix}}}
}

func onInterface(name, space string) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Interface{Interface: &envelopev1.EyeInterface{Name: name, AddressSpaceId: &space}}}
}

func onDevice(id string) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: id}}}
}

func TestAllows(t *testing.T) {
	t.Parallel()
	off := func(m envelopev1.Method) []*enrollv1.Schedule { return []*enrollv1.Schedule{{Method: m, Off: true}} }
	attached := func(iface string) *enrollv1.Range_Attached {
		return &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: iface}}
	}
	office, plant, far := network(24, 192, 0, 2, 0), network(24, 198, 51, 100, 0), network(24, 203, 0, 113, 0)
	scope := enroll.Scope(&enrollv1.EyeConfig{
		Ranges: []*enrollv1.Range{
			{RangeId: "office", AddressSpaceId: "home", Prefix: office, Reach: attached("vlan30"), Schedules: off(arpRefresh)},
			{RangeId: "plant", AddressSpaceId: "home", Prefix: plant, Reach: attached("vlan31")},
			{RangeId: "far", AddressSpaceId: "home", Prefix: far, Reach: &enrollv1.Range_Routed{Routed: &enrollv1.RoutedRange{AnchorIp: []byte{203, 0, 113, 1}}}},
		},
		Interfaces:            []*enrollv1.Interface{{Name: "vlan30", AddressSpaceId: "home", Schedules: off(ipv6Probe)}},
		InfrastructureDevices: []*enrollv1.InfrastructureDevice{{InfrastructureDeviceId: "core", Schedules: off(snmpFDB)}, {InfrastructureDeviceId: "stack", Schedules: off(envelopev1.Method_METHOD_SNMP_LLDP)}},
		EngineDiscoveries:     []*enrollv1.EngineDiscovery{{DiscoveryId: "gear", AddressSpaceId: "home", Prefix: office}},
	})
	for _, tt := range []struct {
		what    string
		target  *envelopev1.Target
		allowed []envelopev1.Method // and no others
	}{
		{"an attached range", onRange("office", "home", office), []envelopev1.Method{arpSweep, reverseDNS}},
		{"another one", onRange("plant", "home", plant), []envelopev1.Method{arpSweep, arpRefresh, reverseDNS}},
		{"a routed range", onRange("far", "home", far), []envelopev1.Method{ipSweep, reverseDNS}},
		{"a range that was larger then", onRange("office", "home", network(25, 192, 0, 2, 0)), nil},
		{"a range in another address space", onRange("office", "dmz", office), nil},
		{"a range that it didn't have", onRange("cellar", "home", office), nil},
		{"a network with switches", onRange("gear", "home", office), []envelopev1.Method{engines}},
		{"a network with switches that was larger then", onRange("gear", "home", network(23, 192, 0, 2, 0)), nil},
		{"a network with switches in another address space", onRange("gear", "dmz", office), nil},
		{"single addresses there", onAddresses("gear", "home"), []envelopev1.Method{engines}},
		{"single addresses in another network", onAddresses("office", "home"), nil},
		{"single addresses in another address space", onAddresses("gear", "dmz"), nil},
		{"an interface", onInterface("vlan30", "home"), []envelopev1.Method{neighborTable, reverseDNS}},
		{"an interface without an entry", onInterface("vlan31", "home"), []envelopev1.Method{ipv6Probe, neighborTable, reverseDNS}},
		{"an interface in another address space", onInterface("vlan30", "dmz"), nil},
		{"one without an entry in another address space", onInterface("vlan31", "dmz"), nil},
		{"an interface that nothing was on", onInterface("vlan99", "home"), nil},
		{"a switch", onDevice("core"), []envelopev1.Method{
			snmpSystem, envelopev1.Method_METHOD_SNMP_INTERFACES, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
			envelopev1.Method_METHOD_SNMP_LLDP, envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_ADDRESSES, envelopev1.Method_METHOD_SNMP_EDP,
		}},
		{"a switch without LLDP, and so without EDP", onDevice("stack"), []envelopev1.Method{
			snmpSystem, envelopev1.Method_METHOD_SNMP_INTERFACES, snmpFDB, envelopev1.Method_METHOD_SNMP_NEIGHBORS,
			envelopev1.Method_METHOD_SNMP_CDP, envelopev1.Method_METHOD_SNMP_ADDRESSES,
		}},
		{"a switch that it didn't read", onDevice("edge"), nil},
		{"nothing", &envelopev1.Target{}, nil},
	} {
		for number := range envelopev1.Method_name { // so a new method has to be looked at here
			method := envelopev1.Method(number)
			if got, want := enroll.Allows(scope, method, tt.target), slices.Contains(tt.allowed, method); got != want {
				t.Errorf("%s by %v: %v, want %v", tt.what, method, got, want)
			}
		}
	}
	if enroll.Allows(&enrollv1.EyeConfig{}, arpSweep, onRange("office", "home", office)) {
		t.Error("an empty config allows something")
	}
}

func onAddresses(network, space string) *envelopev1.Target {
	return &envelopev1.Target{Target: &envelopev1.Target_Addresses{Addresses: &envelopev1.AddressesTarget{DiscoveryId: network, LookId: "l", AddressSpaceId: space, AskedIps: [][]byte{{192, 0, 2, 1}}}}}
}

// Whatever is in a config, a scope has none of its secrets.
func TestScopeHasNoSecrets(t *testing.T) {
	t.Parallel()
	for last, want := range map[bool]int{false: 7, true: 4} { // three logins with two passphrases or a community each, one of them for a change, plus a VRF community
		config := &enrollv1.EyeConfig{}
		fill(config.ProtoReflect(), last, 0)
		text, err := proto.Marshal(config)
		if err != nil {
			t.Fatal(err)
		}
		if n := strings.Count(string(text), "secret"); n != want {
			t.Errorf("there are %d secrets in the config, want %d", n, want)
		}
		if text, err = proto.Marshal(enroll.Scope(config)); err != nil || len(text) == 0 || strings.Contains(string(text), "secret") {
			t.Errorf("there are secrets in the scope, or there's an error: %v", err)
		}
	}
}

// fill sets every field, and those that nobody may log to a secret. Of fields that exclude each other, it
// sets the first or the last.
func fill(m protoreflect.Message, last bool, depth int) {
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		value := func() protoreflect.Value {
			switch f.Kind() {
			case protoreflect.StringKind:
				if options, ok := f.Options().(*descriptorpb.FieldOptions); ok && options.GetDebugRedact() {
					return protoreflect.ValueOfString("secret")
				}
				return protoreflect.ValueOfString("x")
			case protoreflect.BytesKind:
				return protoreflect.ValueOfBytes([]byte{192, 0, 2, 1})
			}
			if f.IsList() {
				return m.NewField(f).List().NewElement()
			}
			return f.Default()
		}
		switch {
		case f.Kind() == protoreflect.MessageKind && f.IsList():
			if depth < 6 {
				fill(m.Mutable(f).List().AppendMutable().Message(), last, depth+1)
			}
		case f.Kind() == protoreflect.MessageKind:
			if o := f.ContainingOneof(); depth < 6 && (o == nil || last || m.WhichOneof(o) == nil) {
				fill(m.Mutable(f).Message(), last, depth+1)
			}
		case f.IsList():
			m.Mutable(f).List().Append(value())
		default:
			m.Set(f, value())
		}
	}
}

func TestSingleDeviceScope(t *testing.T) {
	a := &envelopev1.SingleTarget{DeviceId: "printer", AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 1}, Port: 161, ApprovalGeneration: "first"}
	scope := enroll.Scope(&enrollv1.EyeConfig{SingleDevices: []*enrollv1.SingleDevice{{Target: a, Credentials: &enrollv1.SnmpCredentials{}, OnlyMac: []byte{1}}}})
	target := &envelopev1.Target{Target: &envelopev1.Target_Single{Single: a}}
	if !enroll.Allows(scope, envelopev1.Method_METHOD_SINGLE, target) || enroll.Allows(scope, snmpSystem, target) {
		t.Fatal("the approved endpoint should only allow a single-device reading")
	}
	a.ApprovalGeneration = "next"
	if enroll.Allows(scope, envelopev1.Method_METHOD_SINGLE, target) {
		t.Error("a later approval used an old scope")
	}
}
