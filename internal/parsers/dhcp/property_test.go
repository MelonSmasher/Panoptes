package dhcp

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
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/testing/protocmp"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The property tests run a fixed set of seeds by default, so that a train's result never
// depends on luck. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=500000 go test -run TestProperty ./internal/parsers/dhcp
//	go test -fuzz FuzzV4 -fuzztime 2m ./internal/parsers/dhcp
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

func (r random) bytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.UintN(256))
	}
	return b
}

func (r random) text(most int) string {
	b := make([]byte, 1+r.IntN(most))
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyz-0123456789"[r.IntN(37)]
	}
	return string(b)
}

// name is a domain name, and how DNS writes it.
func (r random) name() (string, []byte) {
	var labels []string
	var wire []byte
	for range 1 + r.IntN(3) {
		l := r.text(63)
		labels = append(labels, l)
		wire = append(append(wire, byte(len(l))), l...)
	}
	if r.maybe() {
		wire = append(wire, 0)
	}
	return strings.Join(labels, "."), wire
}

// v4 is a random event with a message that says the same. If whole is false, no option is
// split.
func (r random) v4(whole bool) (*envelopev1.DhcpEvent, []byte) {
	type option struct {
		code  byte
		value []byte
	}
	kind := 1 + r.UintN(8)
	e := &envelopev1.DhcpEvent{
		Type: envelopev1.DhcpMessageType(kind), TransactionId: xid, ClientMac: mac("02:00:5e:00:00:0a"),
	}
	m := message4{op: 1}
	if kind == 2 || kind == 5 || kind == 6 {
		m.op = 2
	}
	options := []option{{53, []byte{byte(kind)}}}
	add := func(code byte, value []byte) { options = append(options, option{code, value}) }
	address := func() []byte { return []byte{192, 0, 2, byte(1 + r.UintN(254))} }
	fixed := func(field *[]byte, in *string) {
		if r.maybe() {
			*field = address()
			a, _ := netip.AddrFromSlice(*field)
			*in = a.String()
		}
	}
	fixed(&e.ClientIp, &m.client)
	fixed(&e.YourIp, &m.your)
	fixed(&e.RelayIp, &m.relay)
	if r.maybe() {
		e.ServerIp = address()
		add(54, e.ServerIp)
	}
	if r.maybe() {
		e.RequestedIp = address()
		add(50, e.RequestedIp)
	}
	for _, o := range []struct {
		code  byte
		field **string
	}{{12, &e.Hostname}, {60, &e.VendorClass}, {15, &e.DomainName}} {
		if r.maybe() {
			s := r.text(40)
			*o.field = &s
			add(o.code, []byte(s))
		}
	}
	if r.maybe() {
		name, wire := r.name()
		e.Fqdn = &name
		if r.maybe() {
			add(81, join([]byte{4, 0, 0}, wire))
		} else {
			add(81, join([]byte{1, 0, 0}, []byte(name)))
		}
	}
	if r.maybe() {
		e.ClientId = r.bytes(1 + r.IntN(20))
		add(61, e.ClientId)
	}
	if r.maybe() {
		list := r.bytes(1 + r.IntN(20))
		for _, o := range list {
			e.ParameterRequestList = append(e.ParameterRequestList, uint32(o))
		}
		add(55, list)
	}
	if r.maybe() {
		n := r.Uint32()
		e.LeaseSeconds = &n
		add(51, u32(n))
	}
	for _, o := range []struct {
		code  byte
		field *[][]byte
	}{{3, &e.RouterIps}, {6, &e.DnsServerIps}} {
		if r.maybe() {
			for range 1 + r.IntN(4) {
				*o.field = append(*o.field, address())
			}
			add(o.code, join(*o.field...))
		}
	}
	if r.maybe() {
		add(224, r.bytes(r.IntN(30))) // one that isn't read
	}
	r.Shuffle(len(options), func(i, j int) { options[i], options[j] = options[j], options[i] })

	// Pack them into the three areas, in the order a reader joins them again.
	areas := [3][]byte{}
	room := [3]int{1 << 20, 127, 63}
	last := 0
	overload := r.UintN(4)
	place := func(code byte, value []byte) {
		if r.IntN(8) == 0 {
			areas[last] = append(areas[last], 0)
		}
		areas[last] = append(append(areas[last], code, byte(len(value))), value...)
	}
	for _, o := range options {
		pieces := [][]byte{o.value}
		if !whole && len(o.value) > 1 && r.IntN(4) == 0 {
			at := 1 + r.IntN(len(o.value)-1)
			pieces = [][]byte{o.value[:at], o.value[at:]}
		}
		for _, piece := range pieces {
			next := last + r.IntN(3-last)
			fits := len(areas[next])+len(piece)+3 <= room[next]
			if o.code != 53 && fits && (next == 0 || overload&uint(next) != 0) {
				last = next
			}
			if len(areas[last])+len(piece)+3 > room[last] {
				// No room left: start over with fewer options in the fixed part.
				return r.v4(whole)
			}
			place(o.code, piece)
		}
	}
	if overload != 0 {
		areas[0] = append(areas[0], 52, 1, byte(overload))
	}
	for i := range areas {
		areas[i] = append(areas[i], 255)
	}
	m.options, m.file, m.server = areas[0], areas[1], areas[2]
	return e, m.bytes()
}

// v6 is a random event with a message that says the same.
func (r random) v6() (*envelopev1.Dhcpv6Event, []byte) {
	kind := byte(1 + r.UintN(11))
	e := &envelopev1.Dhcpv6Event{Type: envelopev1.Dhcpv6MessageType(kind), TransactionId: 0x5e0001}
	address := func() []byte { return join(ip("2001:db8::")[:8], r.bytes(8)) }
	var options [][]byte
	add := func(code uint16, value ...[]byte) { options = append(options, opt6(code, value...)) }
	if r.maybe() {
		e.ClientDuid = r.bytes(3 + r.IntN(128))
		add(1, e.ClientDuid)
	}
	if r.maybe() {
		e.ServerDuid = r.bytes(3 + r.IntN(128))
		add(2, e.ServerDuid)
	}
	if r.maybe() {
		var list []byte
		for range 1 + r.IntN(9) {
			o := r.UintN(1 << 16)
			e.OptionRequestList = append(e.OptionRequestList, uint32(o))
			list = append(list, u16(uint16(o))...)
		}
		add(6, list)
	}
	if r.maybe() {
		for range 1 + r.IntN(3) {
			e.DnsServerIps = append(e.DnsServerIps, address())
		}
		add(23, join(e.DnsServerIps...))
	}
	if r.maybe() {
		name, wire := r.name()
		e.Fqdn = &name
		add(39, []byte{0}, wire)
	}
	if r.maybe() {
		add(8, u16(100)) // one that isn't read
	}
	r.Shuffle(len(options), func(i, j int) { options[i], options[j] = options[j], options[i] })
	// These can be there more than once, and their order is kept.
	for range r.IntN(3) {
		c := &envelopev1.Dhcpv6VendorClass{EnterpriseNumber: r.Uint32()}
		v := u32(c.EnterpriseNumber)
		for range r.IntN(3) {
			s := r.text(20)
			c.Classes = append(c.Classes, s)
			v = join(v, u16(uint16(len(s))), []byte(s))
		}
		e.VendorClasses = append(e.VendorClasses, c)
		add(16, v)
	}
	for range r.IntN(4) {
		var inner [][]byte
		switch which := r.IntN(3); which {
		case 0, 1:
			for range r.IntN(3) {
				a := &envelopev1.Dhcpv6Address{Ip: address(), PreferredLifetimeSeconds: r.Uint32(), ValidLifetimeSeconds: r.Uint32()}
				e.Addresses = append(e.Addresses, a)
				inner = append(inner, opt6(5, a.Ip, u32(a.PreferredLifetimeSeconds), u32(a.ValidLifetimeSeconds), opt6(13, u16(0))))
			}
			add([]uint16{3, 4}[which], r.bytes([]int{12, 4}[which]), join(inner...))
		case 2:
			for range r.IntN(3) {
				raw, length := address(), r.IntN(129)
				masked := bytes.Clone(raw)
				for bit := length; bit < 128; bit++ {
					masked[bit/8] &^= 0x80 >> (bit % 8)
				}
				p := &envelopev1.Dhcpv6Prefix{
					Prefix:                   &envelopev1.IpPrefix{NetworkIp: masked, Length: uint32(length)},
					PreferredLifetimeSeconds: r.Uint32(), ValidLifetimeSeconds: r.Uint32(),
				}
				e.Prefixes = append(e.Prefixes, p)
				inner = append(inner, opt6(26, u32(p.PreferredLifetimeSeconds), u32(p.ValidLifetimeSeconds), []byte{byte(length)}, raw))
			}
			add(25, r.bytes(12), join(inner...))
		}
	}
	msg := message6(kind, options...)
	for i := range r.IntN(4) {
		link, peer := address(), address()
		if i == 0 { // the innermost
			e.RelayLinkIp, e.RelayPeerIp = link, peer
		}
		msg = join([]byte{12 + byte(r.UintN(2)), byte(i)}, link, peer, opt6(18, r.bytes(4)), opt6(9, msg))
	}
	return e, msg
}

// Whatever a message says, the event says the same, however the options are ordered, split
// and spread out.
func TestPropertyV4RoundTrip(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		want, msg := newRandom(seed).v4(false)
		got, problems, err := ParseV4(msg)
		if err != nil || problems != nil {
			t.Fatalf("seed %d: problems %q, %v", seed, problems, err)
		}
		if !proto.Equal(want, got) {
			t.Fatalf("seed %d (-sent +read):\n%s", seed, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
}

func TestPropertyV6RoundTrip(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		want, msg := newRandom(seed).v6()
		got, problems, err := ParseV6(msg)
		if err != nil || problems != nil {
			t.Fatalf("seed %d: problems %q, %v", seed, problems, err)
		}
		if !proto.Equal(want, got) {
			t.Fatalf("seed %d (-sent +read):\n%s", seed, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
}

// A message that was cut short never says something the whole one didn't, and it's always
// reported as malformed.
func TestPropertyCutShort(t *testing.T) {
	t.Parallel()
	for seed := range seeds(t, 5000) {
		r := newRandom(seed)
		whole4, msg4 := r.v4(true)
		msg4 = msg4[:r.IntN(len(msg4))]
		if got, problems, err := ParseV4(msg4); err == nil {
			// A type that's only in the lost part would be an error, so there's an event
			// here with something missing.
			if problems == nil {
				t.Fatalf("seed %d: cut to %d bytes, and no problem", seed, len(msg4))
			}
			subset(t, seed, whole4.ProtoReflect(), got.ProtoReflect())
		}

		whole6, msg6 := r.v6()
		msg6 = msg6[:r.IntN(len(msg6))]
		got, _, err := ParseV6(msg6) // cut between two options, there's nothing to notice
		if err != nil {
			continue
		}
		if (whole6.RelayPeerIp == nil) != (got.RelayPeerIp == nil) {
			t.Fatalf("seed %d: cutting the message short changed whether it was relayed", seed)
		}
		subset(t, seed, whole6.ProtoReflect(), got.ProtoReflect())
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
	if p, ok := m.Interface().(*envelopev1.IpPrefix); ok {
		a, _ := netip.AddrFromSlice(p.GetNetworkIp())
		if masked, err := a.Prefix(int(p.GetLength())); err != nil || masked.Addr() != a {
			t.Errorf("%s isn't a masked prefix", prototext.Format(p))
		}
	}
}

func FuzzV4(f *testing.F) {
	for _, x := range bankFixtures() {
		if x.v4 != nil {
			f.Add(x.payload)
		}
	}
	for seed := range uint64(20) {
		_, msg := newRandom(seed).v4(false)
		f.Add(msg)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, problems, err := ParseV4(payload)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		checkContract(t, payload, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseV4(b)
			return e
		})
	})
}

func FuzzV6(f *testing.F) {
	for _, x := range bankFixtures() {
		if x.v6 != nil {
			f.Add(x.payload)
		}
	}
	for seed := range uint64(20) {
		_, msg := newRandom(seed).v6()
		f.Add(msg)
	}
	f.Fuzz(func(t *testing.T, payload []byte) {
		event, problems, err := ParseV6(payload)
		if err != nil {
			if event != nil || problems != nil {
				t.Errorf("an error, and also %v and %q", event, problems)
			}
			return
		}
		if (event.RelayLinkIp == nil) != (event.RelayPeerIp == nil) || (event.RelayPeerIp == nil) == (payload[0] == 12 || payload[0] == 13) {
			t.Errorf("message type %d came out with relay %x and %x", payload[0], event.RelayLinkIp, event.RelayPeerIp)
		}
		checkContract(t, payload, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseV6(b)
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
		if event.GetEvent() == nil || event.GetProtocol() == 0 || event.GetSource().GetMac() == nil || event.GetSource().GetIp() == nil {
			t.Errorf("part of the event is missing: %v", event)
		}
		checkContract(t, frame, event, problems, func(b []byte) proto.Message {
			e, _, _ := ParseFrame(b)
			return e
		})
	})
}
