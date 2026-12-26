package snmp

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"iter"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/melonsmasher/panoptes/internal/fixtures"
	"github.com/melonsmasher/panoptes/internal/snmp/snmptest"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// The property tests run a few fixed seeds by default: these take a third of a second each, and
// every train that changes this package waits for them. To explore others:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=50000 go test -run TestProperty ./internal/snmp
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

func randomFor(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, 1)) }

const testCommunity = "made-up-community"

func testUser() (User, snmptest.User) {
	return User{
		Name: "reader", Auth: AuthSHA256, AuthPassphrase: NewSecret("made-up auth passphrase"),
		Priv: PrivAES128, PrivPassphrase: NewSecret("made-up priv passphrase"),
	}, snmptest.User{
		Name: "reader", Auth: snmptest.SHA256, AuthPassphrase: "made-up auth passphrase",
		Priv: snmptest.AES128, PrivPassphrase: "made-up priv passphrase",
	}
}

// testDevice is a device for an agent that's reached in memory, over SNMPv2c.
func testDevice() Device {
	return Device{
		ID: "device-1", Address: netip.MustParseAddrPort("192.0.2.1:161"),
		Credentials: Credentials{Community: NewSecret(testCommunity)}, Profile: ProfileStandard,
	}
}

// overV3 switches a device to SNMPv3.
func overV3(d Device) Device {
	u, _ := testUser()
	d.Credentials = Credentials{User: &u}
	return d
}

// testAgent serves contexts over SNMPv2c and SNMPv3.
func testAgent(t testing.TB, contexts map[string]*snmptest.View) *snmptest.Agent {
	t.Helper()
	_, u := testUser()
	return snmptest.New(t, snmptest.Options{Community: testCommunity, Users: []snmptest.User{u}, Contexts: contexts})
}

// recorded loads the walks of one device in the fixture bank, by context.
func recorded(t testing.TB, device string) map[string]*snmptest.View {
	t.Helper()
	dir := path.Join("snmp-decoders", device)
	files, err := fs.ReadDir(fixtures.FS(), dir)
	if err != nil {
		t.Fatal(err)
	}
	views := map[string]*snmptest.View{}
	for _, f := range files {
		raw, err := fixtures.Read(path.Join(dir, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		view, err := snmptest.ParseWalk(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("%s/%s: %v", device, f.Name(), err)
		}
		context := strings.TrimSuffix(f.Name(), ".walk")
		if context == "default" {
			context = ""
		}
		views[context] = view
	}
	return views
}

func noGuard() error { return nil }

func dialAgent(a *snmptest.Agent) dialer {
	return func(Device) (net.Conn, error) { return a.Dial(), nil }
}

func open(t testing.TB, d Device, a *snmptest.Agent) *session {
	t.Helper()
	s, err := openSession(t.Context(), &d, newLimits(d.MaxRepetitions), noGuard, nil, 0, dialAgent(a))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s
}

// readOne does one run in the default context.
func readOne(t testing.TB, d Device, a *snmptest.Agent, m envelopev1.Method) *envelopev1.SnapshotChunk {
	t.Helper()
	chunk, _ := open(t, d, a).read(context.Background(), m, profiles[d.Profile], place{})
	return chunk
}

// text prints a snapshot in a form that's easy to check by eye, without what differs from run
// to run: a line for each row, and addresses the way people write them.
func text(chunk *envelopev1.SnapshotChunk) string {
	var b strings.Builder
	h := chunk.Header
	fmt.Fprint(&b, strings.ToLower(strings.TrimPrefix(h.Method.String(), "METHOD_")))
	if c := h.Target.GetDevice().Context; c != nil {
		fmt.Fprintf(&b, " in %s", message(c.ProtoReflect()))
	}
	if h.Complete {
		fmt.Fprintln(&b, ": complete")
	} else {
		fmt.Fprintln(&b, ": INCOMPLETE")
	}
	for _, e := range h.Errors {
		fmt.Fprintf(&b, "  ! %s\n", message(e.ProtoReflect()))
	}
	m := chunk.ProtoReflect()
	rows := m.Get(m.WhichOneof(m.Descriptor().Oneofs().ByName("rows"))).Message()
	fields := rows.Descriptor().Fields()
	for i := range fields.Len() {
		f := fields.Get(i)
		if !rows.Has(f) {
			continue
		}
		if !f.IsList() {
			fmt.Fprintf(&b, "  %s\n", field(f, rows.Get(f)))
			continue
		}
		fmt.Fprintf(&b, "  %s:\n", f.Name())
		list := rows.Get(f).List()
		for j := range list.Len() {
			fmt.Fprintf(&b, "    %s\n", message(list.Get(j).Message()))
		}
	}
	return b.String()
}

func message(m protoreflect.Message) string {
	var parts []string
	fields := m.Descriptor().Fields()
	for i := range fields.Len() {
		if f := fields.Get(i); m.Has(f) {
			parts = append(parts, field(f, m.Get(f)))
		}
	}
	return strings.Join(parts, " ")
}

func field(f protoreflect.FieldDescriptor, v protoreflect.Value) string {
	if f.Name() == "vlan_round" { // like the header times, it depends on when the walk started
		return "vlan_round=<time>"
	}
	if !f.IsList() {
		return fmt.Sprintf("%s=%s", f.Name(), single(f, v))
	}
	var parts []string
	for i := range v.List().Len() {
		parts = append(parts, single(f, v.List().Get(i)))
	}
	return fmt.Sprintf("%s=[%s]", f.Name(), strings.Join(parts, " "))
}

func single(f protoreflect.FieldDescriptor, v protoreflect.Value) string {
	switch f.Kind() {
	case protoreflect.MessageKind:
		return "{" + message(v.Message()) + "}"
	case protoreflect.EnumKind:
		value := f.Enum().Values().ByNumber(v.Enum())
		if value == nil {
			return fmt.Sprint(v.Enum())
		}
		var prefix strings.Builder
		for i, c := range string(f.Enum().Name()) {
			if i > 0 && unicode.IsUpper(c) {
				prefix.WriteByte('_')
			}
			prefix.WriteRune(unicode.ToUpper(c))
		}
		return strings.TrimPrefix(string(value.Name()), prefix.String()+"_")
	case protoreflect.StringKind:
		return strconv.Quote(v.String())
	case protoreflect.BytesKind:
		b := v.Bytes()
		switch name := string(f.Name()); {
		case strings.HasSuffix(name, "mac"):
			return net.HardwareAddr(b).String()
		case strings.HasSuffix(name, "ip"), strings.HasSuffix(name, "ips"):
			if a, ok := netip.AddrFromSlice(b); ok {
				return a.String()
			}
		}
		if bytes.IndexFunc(b, func(r rune) bool { return !unicode.IsPrint(r) }) < 0 {
			return strconv.Quote(string(b))
		}
		return fmt.Sprintf("%#x", b)
	}
	return v.String()
}

// errorsOf lists the errors of a snapshot as code:subject.
func errorsOf(chunk *envelopev1.SnapshotChunk) string {
	var all []string
	for _, e := range chunk.Header.Errors {
		all = append(all, strings.TrimPrefix(e.Code.String(), "SNAPSHOT_ERROR_CODE_")+":"+e.GetSubject())
	}
	return strings.Join(all, " ")
}

// soon gives a test that has gone wrong an end.
const soon = 10 * time.Minute
