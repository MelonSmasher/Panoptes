package snmptest

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/melonsmasher/panoptes/internal/snmp/oid"
)

const ifEntry = "1.3.6.1.2.1.2.2.1"

func smallView() *View {
	v := NewView().Set("1.3.6.1.2.1.1.1.0", Str("Example Switch OS 4.5")).Set("1.3.6.1.2.1.1.3.0", Ticks(123456))
	for i := 1; i <= 12; i++ {
		v.Row(ifEntry, fmt.Sprint(i), Columns{1: Int(int64(i)), 2: Str(fmt.Sprintf("port %d", i)), 5: Gauge(4294967295)})
	}
	return v
}

func client(at netip.AddrPort) *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{
		Target: at.Addr().String(), Port: at.Port(), Transport: "udp", Timeout: 5 * time.Second,
		Version: gosnmp.Version2c, Community: "example", MaxRepetitions: 5,
	}
}

func connect(t *testing.T, g *gosnmp.GoSNMP) *gosnmp.GoSNMP {
	t.Helper()
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.Close() })
	return g
}

// inMemory connects a client to an agent without a socket.
func inMemory(t *testing.T, a *Agent) *gosnmp.GoSNMP {
	t.Helper()
	g := client(netip.MustParseAddrPort("127.0.0.1:161"))
	if err := g.Connect(); err != nil {
		t.Fatal(err)
	}
	_ = g.Conn.Close()
	g.Conn = a.Dial()
	t.Cleanup(func() { _ = g.Close() })
	return g
}

func names(pdus []gosnmp.SnmpPDU) []string {
	var out []string
	for _, p := range pdus {
		out = append(out, strings.TrimPrefix(p.Name, "."))
	}
	return out
}

func TestV2c(t *testing.T) {
	t.Parallel()
	a := New(t, Options{Community: "example", Contexts: map[string]*View{
		"": smallView(), "vlan-30": NewView().Set("1.3.6.1.2.1.1.1.0", Str("in VLAN 30")),
	}})
	g := connect(t, client(a.Serve(t)))

	got, err := g.Get([]string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.9.0"})
	if err != nil {
		t.Fatal(err)
	}
	if s := string(got.Variables[0].Value.([]byte)); s != "Example Switch OS 4.5" {
		t.Errorf("sysDescr is %q", s)
	}
	if kind := got.Variables[1].Type; kind != gosnmp.NoSuchObject {
		t.Errorf("a missing value has type %v", kind)
	}

	for name, walk := range map[string]func(string) ([]gosnmp.SnmpPDU, error){"bulk": g.BulkWalkAll, "next": g.WalkAll} {
		rows, err := walk(ifEntry + ".2")
		if err != nil {
			t.Fatal(err)
		}
		var want []string
		for i := 1; i <= 12; i++ {
			want = append(want, fmt.Sprintf("%s.2.%d", ifEntry, i))
		}
		if !slices.Equal(names(rows), want) {
			t.Errorf("%s: walked %v", name, names(rows))
		}
	}
	rows, err := g.BulkWalkAll(ifEntry + ".5")
	if err != nil || len(rows) != 12 || gosnmp.ToBigInt(rows[11].Value).Uint64() != 4294967295 {
		t.Errorf("the last column: %v, %v", rows, err)
	}

	g.Community = "example@30"
	if got, err = g.Get([]string{"1.3.6.1.2.1.1.1.0"}); err != nil {
		t.Fatal(err)
	}
	if s := string(got.Variables[0].Value.([]byte)); s != "in VLAN 30" {
		t.Errorf("in VLAN 30, sysDescr is %q", s)
	}
	requests := a.Requests()
	if last := requests[len(requests)-1]; last.Context != "vlan-30" || last.PDU != Get || last.Version != 2 {
		t.Errorf("the agent saw %+v", last)
	}
}

func TestServeAt(t *testing.T) {
	t.Parallel()
	a := New(t, Options{Community: "example", Contexts: map[string]*View{"": smallView()}})
	want := netip.MustParseAddr("127.0.0.2")
	at := a.ServeAt(t, netip.AddrPortFrom(want, 0))
	if at.Addr() != want || at.Port() == 0 {
		t.Errorf("it answers at %v, want any port of %v", at, want)
	}
	got, err := connect(t, client(at)).Get([]string{"1.3.6.1.2.1.1.1.0"})
	if err != nil || len(got.Variables) != 1 {
		t.Errorf("the answer is %v, %v", got, err)
	}
}

func TestSetViews(t *testing.T) {
	t.Parallel()
	const name = "1.3.6.1.2.1.1.5.0"
	view := func(text string) map[string]*View { return map[string]*View{"": NewView().Set(name, Str(text))} }
	a := New(t, Options{Community: "example", Contexts: view("before")})
	g := connect(t, client(a.Serve(t)))
	for _, want := range []string{"before", "after"} {
		got, err := g.Get([]string{name})
		if err != nil || len(got.Variables) != 1 || string(got.Variables[0].Value.([]byte)) != want {
			t.Errorf("it says %v, %v, want %s", got, err, want)
		}
		a.SetViews(view("after"))
	}
}

// The agent notices what doesn't only read, also what it doesn't answer.
func TestKinds(t *testing.T) {
	t.Parallel()
	a := NewAgent(Options{Community: "example", Contexts: map[string]*View{"": smallView()}}) // New would fail this test
	g := connect(t, client(a.Serve(t)))
	if _, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"}); err != nil {
		t.Fatal(err)
	}
	pdu := gosnmp.SnmpPDU{Name: "1.3.6.1.2.1.1.5.0", Type: gosnmp.OctetString, Value: "changed"}
	if got, err := g.Set([]gosnmp.SnmpPDU{pdu}); err != nil || got.Error != notWritable {
		t.Errorf("a SET gets %+v, %v", got, err)
	}
	if _, err := g.SendTrap(gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{pdu}}); err != nil {
		t.Fatal(err)
	}
	const trap = PDU(0xa7)
	for late := time.Now().Add(5 * time.Second); a.Kinds()[trap] == 0 && time.Now().Before(late); time.Sleep(time.Millisecond) {
	}
	if got := a.Kinds(); got[Get] != 1 || got[Set] != 1 || got[trap] != 1 || len(got) != 3 {
		t.Errorf("it had %v", got)
	}
}

func TestV2cIgnoresStrangers(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := New(t, Options{Community: "example", Contexts: map[string]*View{"": smallView()}})
		for _, community := range []string{"other", "example@31", ""} {
			g := inMemory(t, a)
			g.Community = community
			start := time.Now()
			_, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"})
			if !errors.Is(err, gosnmp.ErrMaxRetriesExceeded) || time.Since(start) != 5*time.Second {
				t.Errorf("community %q: %v after %v", community, err, time.Since(start))
			}
		}
		if n := len(a.Requests()); n != 0 {
			t.Errorf("the agent took %d requests", n)
		}
	})
}

var authProtocols = map[string]gosnmp.SnmpV3AuthProtocol{
	MD5: gosnmp.MD5, SHA1: gosnmp.SHA, SHA224: gosnmp.SHA224, SHA256: gosnmp.SHA256, SHA384: gosnmp.SHA384, SHA512: gosnmp.SHA512,
}

var privProtocols = map[string]gosnmp.SnmpV3PrivProtocol{
	"": gosnmp.NoPriv, DES: gosnmp.DES, AES128: gosnmp.AES, AES192: gosnmp.AES192, AES256: gosnmp.AES256,
	AES192C: gosnmp.AES192C, AES256C: gosnmp.AES256C,
}

func v3(g *gosnmp.GoSNMP, u User) *gosnmp.GoSNMP {
	g.Version, g.SecurityModel, g.MsgFlags = gosnmp.Version3, gosnmp.UserSecurityModel, gosnmp.AuthPriv
	if u.Priv == "" {
		g.MsgFlags = gosnmp.AuthNoPriv
	}
	g.SecurityParameters = &gosnmp.UsmSecurityParameters{
		UserName: u.Name, AuthenticationProtocol: authProtocols[u.Auth], AuthenticationPassphrase: u.AuthPassphrase,
		PrivacyProtocol: privProtocols[u.Priv], PrivacyPassphrase: u.PrivPassphrase,
	}
	return g
}

// The library and the agent were written apart from each other, so that they agree on every
// protocol says that both follow the standards.
func TestV3Protocols(t *testing.T) {
	t.Parallel()
	for auth := range authProtocols {
		for priv := range privProtocols {
			t.Run(auth+"+"+priv, func(t *testing.T) {
				t.Parallel()
				u := User{"reader", auth, "a made-up passphrase", priv, "another made-up one"}
				a := New(t, Options{Users: []User{u}, Contexts: map[string]*View{
					"": smallView(), "guest": NewView().Set("1.3.6.1.2.1.1.1.0", Str("in guest")),
				}})
				g := connect(t, v3(client(a.Serve(t)), u))
				rows, err := g.BulkWalkAll(ifEntry + ".2")
				if err != nil || len(rows) != 12 {
					t.Fatalf("walked %v, %v", names(rows), err)
				}
				g.ContextName = "guest"
				got, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"})
				if err != nil {
					t.Fatal(err)
				}
				if s := string(got.Variables[0].Value.([]byte)); s != "in guest" {
					t.Errorf("in the other context, sysDescr is %q", s)
				}
				for _, r := range a.Requests() {
					if r.Version != 3 || r.User != "reader" || r.Encrypted != (priv != "") {
						t.Fatalf("the agent saw %+v", r)
					}
				}
			})
		}
	}
}

func TestV3Refusals(t *testing.T) {
	t.Parallel()
	right := User{"reader", SHA256, "a made-up passphrase", AES128, "another made-up one"}
	for name, test := range map[string]struct {
		user    User
		context string
	}{
		"unknown user":      {user: User{"writer", SHA256, right.AuthPassphrase, AES128, right.PrivPassphrase}},
		"wrong passphrase":  {user: User{"reader", SHA256, "not the passphrase", AES128, right.PrivPassphrase}},
		"wrong privacy key": {user: User{"reader", SHA256, right.AuthPassphrase, AES128, "not the passphrase"}},
		"not encrypted":     {user: User{"reader", SHA256, right.AuthPassphrase, "", ""}},
		"unknown context":   {user: right, context: "vlan-9"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				a := New(t, Options{Users: []User{right}, Contexts: map[string]*View{"": smallView()}})
				g := v3(inMemory(t, a), test.user)
				g.ContextName = test.context
				if got, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"}); err == nil {
					t.Errorf("got %+v", got.Variables)
				}
				if n := len(a.Requests()); n != 0 {
					t.Errorf("the agent took %d requests", n)
				}
			})
		})
	}
}

// There are three ways to turn down a context, and each says something else.
func TestRefusedContexts(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		u := User{"reader", SHA256, "a made-up passphrase", AES128, "another made-up one"}
		a := New(t, Options{Users: []User{u}, Unavailable: []string{"vlan-8"}, Contexts: map[string]*View{"": smallView(), "vlan-7": smallView()}})
		a.SetFaults(InContext("vlan-7", Unauthorized()))
		g := v3(inMemory(t, a), u)
		ask := func(context string) (*gosnmp.SnmpPacket, error) {
			g.ContextName = context
			return g.Get([]string{"1.3.6.1.2.1.1.1.0"})
		}
		if got, err := ask("vlan-7"); err != nil || got.Error != gosnmp.AuthorizationError {
			t.Errorf("without access, it answers %+v, %v", got, err)
		}
		for context, counter := range map[string]string{"vlan-8": reportUnavailable, "vlan-9": reportUnknownContext} {
			if got, err := ask(context); err == nil || got == nil || len(got.Variables) != 1 || got.Variables[0].Name != "."+counter {
				t.Errorf("%s: %+v, %v", context, got, err)
			}
		}
		if _, err := ask(""); err != nil {
			t.Errorf("the default context: %v", err)
		}
		var contexts []string
		for _, r := range a.Refused() {
			contexts = append(contexts, r.Context)
		}
		slices.Sort(contexts)
		if !slices.Equal(contexts, []string{"vlan-8", "vlan-9"}) || len(a.Requests()) != 2 {
			t.Errorf("it refused %v, and took %d requests", contexts, len(a.Requests()))
		}
	})
}

func TestReboot(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		u := User{"reader", SHA1, "a made-up passphrase", AES128, "another made-up one"}
		a := New(t, Options{Users: []User{u}, Contexts: map[string]*View{"": smallView()}})
		g := v3(inMemory(t, a), u)
		for range 2 {
			if _, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"}); err != nil {
				t.Fatal(err)
			}
			a.Reboot() // the client finds out from a report, and asks again
		}
	})
}

func TestFaults(t *testing.T) {
	t.Parallel()
	column := ifEntry + ".2"
	for name, test := range map[string]struct {
		faults []Fault
		change func(*View)
		rows   int
		fails  bool
	}{
		"none":           {rows: 12},
		"silence":        {faults: []Fault{Silence()}, fails: true},
		"silent after 2": {faults: []Fault{SilentAfter(2)}, rows: 10, fails: true},
		"silent under":   {faults: []Fault{SilentUnder(ifEntry + ".2.8")}, rows: 5, fails: true},
		// The library takes an error for the end of the table.
		"error under":     {faults: []Fault{ErrorUnder(ifEntry+".2.8", GenErr)}, rows: 5},
		"silent over 4":   {faults: []Fault{SilentOver(4)}, fails: true},
		"silent over 5":   {faults: []Fault{SilentOver(5)}, rows: 12},
		"too big over 4":  {faults: []Fault{TooBigOver(4)}},
		"one at a time":   {faults: []Fault{AtMost(1)}, rows: 12},
		"garbled":         {faults: []Fault{Garbled()}, fails: true},
		"slow":            {faults: []Fault{Slow(4 * time.Second)}, rows: 12},
		"too slow":        {faults: []Fault{Slow(6 * time.Second)}, fails: true},
		"another context": {faults: []Fault{InContext("vlan-1", Silence())}, rows: 12},
		"circle":          {change: func(v *View) { v.Jump(column+".9", column+".3") }, rows: 9, fails: true},
		"cut short":       {change: func(v *View) { v.Jump(column+".9", ifEntry+".5.1") }, rows: 9},
		"a row less":      {change: func(v *View) { v.DeleteRow(ifEntry, "3") }, rows: 11},
		"no such column":  {change: func(v *View) { v.Delete(column) }},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				v := smallView()
				if test.change != nil {
					test.change(v)
				}
				a := New(t, Options{Community: "example", Contexts: map[string]*View{"": v}})
				a.SetFaults(test.faults...)
				rows, err := inMemory(t, a).BulkWalkAll(column)
				if len(rows) != test.rows || (err != nil) != test.fails {
					t.Errorf("walked %d rows, %v", len(rows), err)
				}
			})
		})
	}
}

// A GET has as many answers as questions, whatever a device does to a GETBULK.
func TestAtMostLeavesGets(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := New(t, Options{Community: "example", Contexts: map[string]*View{"": smallView()}})
		a.SetFaults(AtMost(1))
		got, err := inMemory(t, a).Get([]string{"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"})
		if err != nil || len(got.Variables) != 2 {
			t.Errorf("got %+v, %v", got, err)
		}
	})
}

func TestLossy(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		a := New(t, Options{Community: "example", Contexts: map[string]*View{"": smallView()}})
		a.SetFaults(Lossy(3))
		g := inMemory(t, a)
		var failed []int
		for i := 1; i <= 9; i++ {
			if _, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"}); err != nil {
				failed = append(failed, i)
			}
		}
		if !slices.Equal(failed, []int{3, 6, 9}) {
			t.Errorf("requests %v had no answer", failed)
		}
	})
}

func TestMessageSize(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		v := NewView().Set("1.3.6.1.2.1.1.1.0", Str(strings.Repeat("long ", 200)))
		for i := range 200 {
			v.Row(ifEntry, fmt.Sprint(i+1), Columns{2: Str("a port with a longer name")})
		}
		a := New(t, Options{Community: "example", Contexts: map[string]*View{"": v}, MaxMessage: 500})
		g := inMemory(t, a)
		got, err := g.Get([]string{"1.3.6.1.2.1.1.1.0"})
		if err != nil || got.Error != gosnmp.TooBig {
			t.Errorf("%+v, %v", got, err)
		}
		got, err = g.GetBulk([]string{ifEntry + ".2"}, 0, 100)
		if err != nil || len(got.Variables) < 5 || len(got.Variables) > 15 {
			t.Errorf("%d values fit into 500 bytes, %v", len(got.Variables), err)
		}
	})
}

func TestParseWalk(t *testing.T) {
	t.Parallel()
	v, err := ParseWalk(strings.NewReader(`# a comment
.1.3.6.1.2.1.1.1.0 = STRING: "Example \"Switch\"
second line = also text"
.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.32473.1.1
.1.3.6.1.2.1.1.3.0 = Timeticks: (123456) 0:20:34.56
.1.3.6.1.2.1.1.5.0 = ""
.1.3.6.1.2.1.2.2.1.4.1 = INTEGER: -1
.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 02 00 5E 00
02 01
.1.3.6.1.2.1.4.20.1.1.192.0.2.1 = IpAddress: 192.0.2.1
.1.3.6.1.2.1.2.2.1.5.1 = Gauge32: 4294967295
.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 18446744073709551615
.1.3.6.1.2.1.31.1.1.1.6.1 = No more variables left in this MIB View (It is past the end of the MIB tree)
`))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]Value{
		"1.3.6.1.2.1.1.1.0":              Str("Example \"Switch\"\nsecond line = also text"),
		"1.3.6.1.2.1.1.2.0":              OID("1.3.6.1.4.1.32473.1.1"),
		"1.3.6.1.2.1.1.3.0":              Ticks(123456),
		"1.3.6.1.2.1.1.5.0":              Str(""),
		"1.3.6.1.2.1.2.2.1.4.1":          Int(-1),
		"1.3.6.1.2.1.2.2.1.6.1":          MAC("02:00:5e:00:02:01"),
		"1.3.6.1.2.1.4.20.1.1.192.0.2.1": IP("192.0.2.1"),
		"1.3.6.1.2.1.2.2.1.5.1":          Gauge(4294967295),
		"1.3.6.1.2.1.31.1.1.1.6.1":       {Counter64, []byte{0, 255, 255, 255, 255, 255, 255, 255, 255}},
	} {
		if got := v.get(oid.MustParse(name)).Value; got.Type != want.Type || !slices.Equal(got.Raw, want.Raw) {
			t.Errorf("%s is %#x, want %#x", name, got, want)
		}
	}
	for _, bad := range []string{
		"text", ".1.3.6 = Nonsense: 1", ".1.3.6 = INTEGER: x", ".1.x = INTEGER: 1", ".1.3.6 = 5",
		".1.3.6 = INTEGER: 1\n.1.3.6 = INTEGER: 2", ".1.3.6 = Hex-STRING: 0g", ".1.3.6 = IpAddress: 1.2.3", ".1.3.6 = OID: x",
	} {
		if _, err := ParseWalk(strings.NewReader(bad)); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestNumbers(t *testing.T) {
	t.Parallel()
	for n, want := range map[int64][]byte{
		0: {0}, 127: {127}, 128: {0, 128}, 256: {1, 0}, -1: {255}, -128: {128}, -129: {255, 127}, 1 << 31: {0, 128, 0, 0, 0},
	} {
		got := signed(n)
		if !slices.Equal(got, want) {
			t.Errorf("%d is encoded as %v", n, got)
		}
		if back := newReader(tlvInt(n)).int(); back != n {
			t.Errorf("%d comes back as %d", n, back)
		}
	}
}

func TestUnsignedNumbers(t *testing.T) {
	t.Parallel()
	for n, want := range map[uint64][]byte{0: {0}, 127: {127}, 128: {0, 128}, 1 << 31: {0, 128, 0, 0, 0}, 1<<64 - 1: {0, 255, 255, 255, 255, 255, 255, 255, 255}} {
		if got := unsigned(n); !slices.Equal(got, want) {
			t.Errorf("%d is encoded as %v", n, got)
		}
	}
}

func TestObjectIdentifiers(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"1.3.6.1.2.1", "1.0.8802.1.1.2.1.4", "1.2.840.10006.300.43", "2.100.3", "1.3.127.128.16383.16384.4294967295"} {
		o := oid.MustParse(s)
		if back, err := decodeOID(encodeOID(o)); err != nil || back.String() != s {
			t.Errorf("%s comes back as %v, %v", s, back, err)
		}
	}
}

// What strangers send must not break the agent, or a test would fail for the wrong reason.
func FuzzHandle(f *testing.F) {
	u := User{"reader", SHA256, "a made-up passphrase", AES128, "another made-up one"}
	pdu := encodePDU(GetBulk, 7, 0, 10, []Var{{oid.MustParse(ifEntry), Value{Type: Null}}})
	f.Add(tlv(tagSequence, tlvInt(1), tlv(byte(OctetString), []byte("example")), pdu))
	opts := Options{Community: "example", Users: []User{u}, Contexts: map[string]*View{"": smallView()}}
	a := NewAgent(opts)
	users := a.users // which take a while to make
	m := v3Message{id: 1, user: "reader"}
	f.Add(a.wrapV3(m, a.boots, 3600, users["reader"], flagAuth|flagPriv, "", pdu))
	f.Add(a.wrapV3(m, a.boots, 3600, nil, 0, "", pdu))
	f.Fuzz(func(t *testing.T, msg []byte) {
		a := NewAgent(Options{Community: opts.Community, Contexts: opts.Contexts})
		a.users = users
		a.handle(msg)
		if o, err := decodeOID(msg); err == nil {
			if back, err2 := decodeOID(encodeOID(o)); err2 != nil || back.String() != o.String() {
				t.Fatalf("OID round-trip failed: %v -> %v (%v)", o, back, err2)
			}
		}
	})
}
