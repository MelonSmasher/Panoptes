package netbios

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
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=500000 go test -run TestProperty ./internal/parsers/netbios
//	go test -fuzz FuzzPacket -fuzztime 2m ./internal/parsers/netbios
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

func (r random) name() (string, byte) {
	b := make([]byte, 1+r.IntN(15))
	for i := range b {
		b[i] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ-0123456789"[r.IntN(37)]
	}
	return string(b), byte(r.UintN(256))
}

func (r random) address() []byte { return []byte{192, 0, 2, byte(1 + r.UintN(254))} }

// packet is a random event with a packet that says the same.
func (r random) packet() (*envelopev1.NetbiosEvent, []byte) {
	kind := envelopev1.NetbiosMessageType(1 + r.IntN(6))
	e := &envelopev1.NetbiosEvent{Type: kind}
	name, suffix := r.name()
	written := wire(padded(name, suffix))
	again := toQuestion
	if r.maybe() { // in a scope
		written = join(written[:33], []byte("\x07example\x00"))
	}
	if r.maybe() {
		again = written
	}
	addresses := func(n int) []byte {
		var data []byte
		for range n {
			isGroup, a := r.maybe(), r.address()
			e.Names = append(e.Names, &envelopev1.NetbiosName{Name: name, Suffix: uint32(suffix), Group: &isGroup, Ip: a})
			data = join(data, groupFlag(isGroup), a)
		}
		return data
	}
	switch kind {
	case envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY:
		e.Names = []*envelopev1.NetbiosName{{Name: name, Suffix: uint32(suffix)}}
		return e, join(header(queryPacket, 1, 0, 0, 0), question(written, 0x20))
	case envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_QUERY_RESPONSE:
		return e, join(header(answerPacket, 0, 1, 0, 0), record(written, 0x20, addresses(1+r.IntN(5))))
	case envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_NODE_STATUS_RESPONSE:
		count := r.IntN(12)
		data := []byte{byte(count)}
		for range count {
			n, s := r.name()
			isGroup := r.maybe()
			e.Names = append(e.Names, &envelopev1.NetbiosName{Name: n, Suffix: uint32(s), Group: &isGroup})
			data = join(data, padded(n, s), groupFlag(isGroup))
		}
		e.UnitMac = join([]byte{0x02, 0x00, 0x5e}, r.address()[1:])
		return e, join(header(answerPacket, 0, 1, 0, 0), record(written, 0x21, data, e.UnitMac, make([]byte, 40)))
	}
	operations := map[envelopev1.NetbiosMessageType][2]uint16{
		envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REGISTRATION: {5, 15},
		envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_REFRESH:      {8, 9},
		envelopev1.NetbiosMessageType_NETBIOS_MESSAGE_TYPE_RELEASE:      {6, 6},
	}
	flags := operations[kind][r.IntN(2)]<<11 | uint16(r.UintN(128))<<4
	return e, join(header(flags, 1, 0, 0, 1), question(written, 0x20), record(again, 0x20, addresses(1)))
}

func groupFlag(isGroup bool) []byte {
	if isGroup {
		return u16(0x8000)
	}
	return u16(0)
}

// Whatever a packet says, the event says the same.
func TestPropertyRoundTrip(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		want, raw := newRandom(seed).packet()
		got, problems, err := Parse(raw)
		if err != nil || problems != nil {
			t.Fatalf("seed %d: problems %q, %v", seed, problems, err)
		}
		if !proto.Equal(want, got) {
			t.Fatalf("seed %d (-sent +read):\n%s", seed, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
}

// A packet that was cut short never says something the whole one didn't, and it's reported
// as malformed.
func TestPropertyCutShort(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		r := newRandom(seed)
		whole, raw := r.packet()
		got, problems, err := Parse(raw[:r.IntN(len(raw))])
		if err != nil {
			continue
		}
		if problems == nil {
			t.Fatalf("seed %d: cut short, and no problem", seed)
		}
		if got.GetType() != whole.GetType() || len(got.GetNames()) > len(whole.GetNames()) {
			t.Fatalf("seed %d: read %v from %v", seed, got, whole)
		}
		for i, n := range got.GetNames() {
			if !proto.Equal(n, whole.GetNames()[i]) {
				t.Fatalf("seed %d: read %v from %v", seed, got, whole)
			}
		}
		if got.UnitMac != nil && !bytes.Equal(got.GetUnitMac(), whole.GetUnitMac()) {
			t.Fatalf("seed %d: the MAC address is %x, not %x", seed, got.GetUnitMac(), whole.GetUnitMac())
		}
	}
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
	if len(problems) > 8 {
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

func FuzzPacket(f *testing.F) {
	for _, x := range bankFixtures() {
		f.Add(x.payload)
	}
	for seed := range uint64(30) {
		_, raw := newRandom(seed).packet()
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, problems, err := Parse(payload)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		checkContract(t, payload, event, problems, func(b []byte) proto.Message {
			e, _, _ := Parse(b)
			return e
		})
	})
}

func FuzzFrame(f *testing.F) {
	for _, x := range bankFixtures() {
		f.Add(x.packet.frame(f, x.payload))
	}
	f.Fuzz(func(t *testing.T, frame []byte) {
		event, problems, err := ParseFrame(frame)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		if event.GetNetbios() == nil || event.GetProtocol() == 0 || len(event.GetSource().GetMac()) != 6 || len(event.GetSource().GetIp()) != 4 {
			t.Errorf("part of the event is missing: %v", event)
		}
		checkContract(t, frame, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseFrame(b)
			return e
		})
	})
}
