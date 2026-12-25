package lldpcdp

import (
	"bytes"
	"iter"
	"math/rand/v2"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=500000 go test -run TestProperty ./internal/parsers/lldpcdp
//	go test -fuzz FuzzLLDP -fuzztime 2m ./internal/parsers/lldpcdp
//
// A failure prints its seed.
func seeds(t *testing.T, rounds uint64) iter.Seq[uint64] {
	t.Helper()
	first := uint64(0)
	for name, value := range map[string]*uint64{"PANOPTES_SEED_OFFSET": &first, "PANOPTES_SEED_ROUNDS": &rounds} {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			*value = n
		}
	}
	return func(yield func(uint64) bool) {
		for i := range rounds {
			if !yield(first + i) {
				return
			}
		}
	}
}

type random struct{ *rand.Rand }

func newRandom(seed uint64) random { return random{rand.New(rand.NewPCG(seed, 0))} }

func (r random) maybe() bool { return r.IntN(2) == 0 }

func (r random) text(most int) string {
	b := make([]byte, r.IntN(most+1))
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyz-0123456789"[r.IntN(37)]
	}
	return string(b)
}

func (r random) address(isV4 bool) []byte {
	if isV4 {
		return []byte{192, 0, 2, byte(r.UintN(256))}
	}
	return join(addr("2001:db8::")[:14], u16(uint16(r.UintN(1<<16))))
}

func (r random) mac() []byte { return []byte{0x02, 0x00, 0x5e, byte(r.UintN(256)), 0, 1} }

// id is a random chassis or port ID of a kind from 1 to 7, with what follows the kind.
func (r random) id(macKind, networkKind byte) (kind byte, id []byte) {
	switch kind = byte(1 + r.IntN(7)); kind {
	case macKind:
		return kind, r.mac()
	case networkKind:
		if r.maybe() {
			return kind, append([]byte{1}, r.address(true)...)
		}
		return kind, append([]byte{2}, r.address(false)...)
	}
	return kind, []byte("x" + r.text(40))
}

// lldp is a random event with a message that says the same, without an end.
func (r random) lldp() (*envelopev1.LldpEvent, []byte) {
	chassisKind, chassisID := r.id(4, 5)
	portKind, portID := r.id(3, 4)
	s := &envelopev1.LldpSystem{
		ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype(chassisKind), Value: chassisID},
		PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype(portKind), Value: portID},
	}
	e := &envelopev1.LldpEvent{TtlSeconds: uint32(1 + r.UintN(1<<16-1)), System: s}
	first := join(tlv(1, []byte{chassisKind}, chassisID), tlv(2, []byte{portKind}, portID), tlv(3, u16(uint16(e.TtlSeconds))))

	var values [][]byte
	for kind, field := range []**string{4: &s.PortDescription, 5: &s.SystemName, 6: &s.SystemDescription} {
		if field != nil && r.maybe() {
			v := r.text(255)
			*field = &v
			values = append(values, tlv(byte(kind), []byte(v)))
		}
	}
	if r.maybe() {
		set := [2]uint16{uint16(r.UintN(1 << 16)), uint16(r.UintN(1 << 16))}
		s.Capabilities = &envelopev1.LldpCapabilities{}
		for i, list := range []*[]envelopev1.LldpCapability{&s.Capabilities.Supported, &s.Capabilities.Enabled} {
			for n := range 11 {
				if set[i]&(1<<n) != 0 {
					*list = append(*list, envelopev1.LldpCapability(n+1))
				}
			}
		}
		values = append(values, capabilities(set[0], set[1]))
	}
	for range r.IntN(4) {
		isV4 := r.maybe()
		a := &envelopev1.LldpManagementAddress{Ip: r.address(isV4)}
		number, numbering := r.Uint32(), byte(1+r.IntN(3))
		if numbering == 2 {
			a.IfIndex = &number
		}
		s.ManagementAddresses = append(s.ManagementAddresses, a)
		family := byte(2)
		if isV4 {
			family = 1
		}
		values = append(values, management(family, a.Ip, numbering, number))
	}
	for range r.IntN(3) { // some that aren't read, anywhere
		at := r.IntN(len(values) + 1)
		other := tlv(byte(9+r.IntN(119)), []byte(r.text(30)))
		values = append(values[:at:at], append([][]byte{other}, values[at:]...)...)
	}
	return e, join(first, join(values...))
}

// cdp is a random event with a message that says the same.
func (r random) cdp() (*envelopev1.CdpEvent, []byte) {
	s := &envelopev1.CdpSystem{DeviceId: r.text(60)}
	values := [][]byte{value(1, []byte(s.DeviceId))}
	for kind, field := range []**string{3: &s.PortId, 5: &s.Version, 6: &s.Platform} {
		if field != nil && r.maybe() {
			v := r.text(300)
			*field = &v
			values = append(values, value(uint16(kind), []byte(v)))
		}
	}
	if r.maybe() {
		set := r.Uint32()
		s.Capabilities = &envelopev1.CdpCapabilities{}
		for n := range 9 {
			if set&(1<<n) != 0 {
				s.Capabilities.Capabilities = append(s.Capabilities.Capabilities, envelopev1.CdpCapability(n+1))
			}
		}
		values = append(values, value(4, u32(set)))
	}
	if r.maybe() {
		vlan := uint32(r.UintN(4096))
		s.NativeVlanId = &vlan
		values = append(values, value(0x0a, u16(uint16(vlan))))
	}
	for _, list := range []struct {
		kind uint16
		ips  *[][]byte
	}{{2, &s.Ips}, {0x16, &s.ManagementIps}} {
		if r.maybe() {
			continue
		}
		var addresses [][]byte
		for range r.IntN(5) {
			switch r.IntN(3) {
			case 0:
				a := r.address(true)
				*list.ips = append(*list.ips, a)
				addresses = append(addresses, cdpAddress(protocolV4, a))
			case 1:
				a := r.address(false)
				*list.ips = append(*list.ips, a)
				addresses = append(addresses, cdpAddress(protocolV6, a))
			case 2:
				addresses = append(addresses, cdpAddress(protocolCLNP, []byte(r.text(20))))
			}
		}
		values = append(values, value(list.kind, cdpList(uint32(len(addresses)), addresses...)))
	}
	if r.maybe() {
		values = append(values, value(0x0b, []byte{1})) // one that isn't read
	}
	r.Shuffle(len(values), func(i, j int) { values[i], values[j] = values[j], values[i] })
	return &envelopev1.CdpEvent{TtlSeconds: 180, System: s}, cdpMessage(values...)
}

// Whatever a message says, the event says the same.
func TestPropertyLLDPRoundTrip(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		r := newRandom(seed)
		want, raw := r.lldp()
		if r.maybe() {
			raw = join(raw, end, make([]byte, r.IntN(40)))
		}
		got, problems, err := ParseLLDP(raw)
		if err != nil || problems != nil {
			t.Fatalf("seed %d: problems %q, %v", seed, problems, err)
		}
		if !proto.Equal(want, got) {
			t.Fatalf("seed %d (-sent +read):\n%s", seed, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
}

func TestPropertyCDPRoundTrip(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		want, raw := newRandom(seed).cdp()
		got, problems, err := ParseCDP(raw)
		if err != nil || problems != nil {
			t.Fatalf("seed %d: problems %q, %v", seed, problems, err)
		}
		if !proto.Equal(want, got) {
			t.Fatalf("seed %d (-sent +read):\n%s", seed, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
}

// A message that was cut short never says something the whole one didn't. Cut between two
// values, there's nothing to notice: neither protocol says how long a message is.
func TestPropertyCutShort(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		r := newRandom(seed)
		wholeLLDP, raw := r.lldp()
		if got, _, err := ParseLLDP(raw[:r.IntN(len(raw))]); err == nil {
			if got.TtlSeconds != wholeLLDP.TtlSeconds {
				t.Fatalf("seed %d: the time to live is %d, not %d", seed, got.TtlSeconds, wholeLLDP.TtlSeconds)
			}
			subset(t, seed, wholeLLDP.System.ProtoReflect(), got.System.ProtoReflect())
		}
		wholeCDP, raw := r.cdp()
		if got, _, err := ParseCDP(raw[:r.IntN(len(raw))]); err == nil {
			subset(t, seed, wholeCDP.System.ProtoReflect(), got.System.ProtoReflect())
		}
	}
}

// subset fails if part has a field that whole hasn't, or that isn't the same there. A list
// may be shorter.
func subset(t *testing.T, seed uint64, whole, part protoreflect.Message) {
	t.Helper()
	part.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if !whole.Has(f) {
			t.Fatalf("seed %d: %s is %v, and the whole message hasn't got it", seed, f.Name(), v)
		}
		want := whole.Get(f)
		if !f.IsList() {
			if !want.Equal(v) {
				t.Fatalf("seed %d: %s is %v, and in the whole message %v", seed, f.Name(), v, want)
			}
			return true
		}
		for i := range v.List().Len() {
			if i >= want.List().Len() || !want.List().Get(i).Equal(v.List().Get(i)) {
				t.Fatalf("seed %d: %s is %v, and in the whole message %v", seed, f.Name(), v, want)
			}
		}
		return true
	})
}

// checkContract checks what envelope.proto promises about every event.
func checkContract(t *testing.T, input []byte, event proto.Message, problems []string, again func([]byte) proto.Message) {
	t.Helper()
	raw, err := proto.Marshal(event)
	if err != nil {
		t.Fatalf("the event doesn't encode: %v", err)
	}
	if most := 200 + 20*len(input); len(raw) > most {
		t.Errorf("%d bytes became an event of %d", len(input), len(raw))
	}
	checkFields(t, event.ProtoReflect())
	if len(problems) > maxProblems {
		t.Errorf("%d problems", len(problems))
	}
	for _, p := range problems {
		if len(p) > 200 || strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r > '~' }) {
			t.Errorf("problem %q", p)
		}
	}
	// Nothing in the event may point into the capture buffer, which is about to be reused.
	before := proto.Clone(event)
	scratch := bytes.Clone(input)
	second := again(scratch)
	if !proto.Equal(before, second) {
		t.Errorf("a second reading differs:\n%s", cmp.Diff(before, second, protocmp.Transform()))
	}
	for i := range scratch {
		scratch[i] ^= 0xff
	}
	if !proto.Equal(before, second) {
		t.Errorf("the event changed with the buffer:\n%s", cmp.Diff(before, second, protocmp.Transform()))
	}
}

func checkFields(t *testing.T, m protoreflect.Message) {
	t.Helper()
	m.Range(func(f protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		values := []protoreflect.Value{v}
		if f.IsList() {
			values = nil
			for i := range v.List().Len() {
				values = append(values, v.List().Get(i))
			}
		}
		name := string(f.Name())
		for _, v := range values {
			switch f.Kind() {
			case protoreflect.MessageKind:
				checkFields(t, v.Message())
			case protoreflect.EnumKind:
				if v.Enum() == 0 || f.Enum().Values().ByNumber(v.Enum()) == nil {
					t.Errorf("%s is %d", f.FullName(), v.Enum())
				}
			case protoreflect.StringKind:
				if s := v.String(); !utf8.ValidString(s) || strings.Contains(s, "\x00") {
					t.Errorf("%s is %q", f.FullName(), s)
				}
			case protoreflect.BytesKind:
				switch b := v.Bytes(); {
				case strings.HasSuffix(name, "mac"):
					if len(b) != 6 {
						t.Errorf("%s is %x", f.FullName(), b)
					}
				case name == "ip" || strings.HasSuffix(name, "_ip") || strings.HasSuffix(name, "_ips"):
					if a, ok := netip.AddrFromSlice(b); !ok || a.Is4In6() {
						t.Errorf("%s is %x", f.FullName(), b)
					}
				}
			}
		}
		return true
	})
}

func FuzzLLDP(f *testing.F) {
	for _, x := range bankFixtures() {
		if x.lldp != nil {
			f.Add(x.frame[14:])
		}
	}
	for seed := range uint64(20) {
		_, raw := newRandom(seed).lldp()
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, problems, err := ParseLLDP(payload)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		checkContract(t, payload, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseLLDP(b)
			return e
		})
	})
}

func FuzzCDP(f *testing.F) {
	for _, x := range bankFixtures() {
		if x.cdp != nil {
			f.Add(x.frame[22:])
		}
	}
	for seed := range uint64(20) {
		_, raw := newRandom(seed).cdp()
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, problems, err := ParseCDP(payload)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		checkContract(t, payload, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseCDP(b)
			return e
		})
	})
}

func FuzzFrame(f *testing.F) {
	for _, x := range bankFixtures() {
		f.Add(x.frame)
	}
	f.Fuzz(func(t *testing.T, frame []byte) {
		event, problems, err := ParseFrame(frame)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		if event.GetEvent() == nil || event.GetProtocol() == 0 || len(event.GetSource().GetMac()) != 6 || event.GetSource().Ip != nil {
			t.Errorf("the event's source or protocol is wrong: %v", event)
		}
		checkContract(t, frame, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseFrame(b)
			return e
		})
	})
}
