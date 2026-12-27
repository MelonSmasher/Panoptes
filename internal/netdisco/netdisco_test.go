package netdisco

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api"
)

var update = flag.Bool("update", false, "write the golden files again")

func testdata(t testing.TB, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// archive puts files into a tar archive: names and contents by turns.
func archive(t testing.TB, files ...string) []byte {
	t.Helper()
	var out bytes.Buffer
	w := tar.NewWriter(&out)
	for i := 0; i < len(files); i += 2 {
		if err := w.WriteHeader(&tar.Header{Name: files[i], Mode: 0o600, Size: int64(len(files[i+1]))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, files[i+1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// adder adds everything that has credentials, unless it's there. An eye called East reaches all but
// 192.0.2.30.
type adder struct {
	got   []api.ImportedSwitch
	there map[netip.Addr]string
	stamp []byte
	// doubts, holders and unseen are what Panoptes knows about addresses.
	doubts    map[string]string
	holders   map[string]string
	unseen    []string
	confirmed bool
}

func (a *adder) Run(_ context.Context, list []api.ImportedSwitch, fallback string, confirm func([]api.ImportResult, []byte) bool) ([]api.ImportResult, error) {
	a.got = list
	results := make([]api.ImportResult, len(list))
	for i, sw := range list {
		r := &results[i]
		r.Name, r.Eye = sw.Name, "East"
		switch name, ok := a.there[sw.Address]; {
		case ok:
			r.State, r.Name = api.ImportPresent, name
		case sw.Problem != "":
			r.Why = sw.Problem
		case sw.Access == nil:
			return nil, errors.New("there's neither a problem nor a credential")
		case sw.Address.String() == "192.0.2.30" && fallback == "":
			r.Why = "no eye reaches it"
		default:
			r.State = api.ImportAdded
			r.Doubt, r.Holder, r.Unseen = a.doubts[sw.Address.String()], a.holders[sw.Address.String()], slices.Contains(a.unseen, sw.Address.String())
		}
	}
	if a.confirmed = confirm(results, a.stamp); a.confirmed {
		for i, r := range results {
			if r.State == api.ImportAdded {
				a.there[list[i].Address] = r.Name
			}
		}
	}
	return results, nil
}

func newAdder() *adder {
	return &adder{there: map[netip.Addr]string{netip.MustParseAddr("198.51.100.6"): "Second floor"}}
}

func planFor(t testing.TB, c *config, devices []*device) *plan {
	t.Helper()
	p, err := newPlan(t.Context(), c, devices)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t testing.TB, a *adder, o Options, in []byte) (bool, string) {
	t.Helper()
	var out bytes.Buffer
	ok, err := Import(t.Context(), bytes.NewReader(in), &out, o, a)
	if err != nil {
		return false, err.Error()
	}
	return ok, out.String()
}

func TestImport(t *testing.T) {
	t.Parallel()
	in := archive(t, "home/deployment.yml", testdata(t, "deployment.yml"), "netdisco-devices.csv", testdata(t, "netdisco-devices.csv"))
	a := newAdder()
	ok, preview := run(t, a, Options{}, in)
	if !ok || a.confirmed {
		t.Error("a preview fails, or changes something")
	}
	golden := filepath.Join("testdata", "preview.golden")
	if *update {
		if err := os.WriteFile(golden, []byte(preview), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if diff := cmp.Diff(testdata(t, "preview.golden"), preview); diff != "" {
		t.Errorf("the preview (-want +got):\n%s", diff)
	}

	user := func(name, auth, authPass, priv, privPass string) *apiv1.SnmpAccess_User {
		return &apiv1.SnmpAccess_User{Name: name, AuthProtocol: auth, AuthPassphrase: authPass, PrivProtocol: priv, PrivPassphrase: privPass}
	}
	core, labs := user("reader", "sha1", "SECRET-auth-core", "aes128", "SECRET-priv-core"), user("lab-reader", "md5", "SECRET-auth-labs", "none", "")
	for _, sw := range a.got {
		want := map[string]any{
			"192.0.2.1": core, "192.0.2.2": "SECRET-lone", "192.0.2.30": "SECRET-lone", "192.0.2.205": "SECRET-old",
			"198.51.100.5": labs, "198.51.100.6": labs, "2001:db8:1::1": labs,
		}[sw.Address.String()]
		switch want := want.(type) {
		case nil:
			if sw.Access != nil || sw.Problem == "" {
				t.Errorf("%s has credentials, or nothing says why not", sw.Address)
			}
		case string:
			if got := sw.Access.GetCommunity().GetCommunity(); got != want {
				t.Errorf("%s is read with %q, want %q", sw.Address, got, want)
			}
		case *apiv1.SnmpAccess_User:
			if got := sw.Access.GetUser(); got.String() != want.String() {
				t.Errorf("%s is read with %v, want %v", sw.Address, got, want)
			}
		}
		if want := map[string]uint32{"198.51.100.5": 1161}[sw.Address.String()]; sw.Port != want {
			t.Errorf("%s is read at port %d, want %d", sw.Address, sw.Port, want)
		}
	}

	_, code, _ := strings.Cut(strings.TrimSpace(preview), "--apply ")
	if ok, out := run(t, a, Options{Apply: "ABCDEFGH"}, in); ok || a.confirmed || !strings.Contains(out, "for another preview") || !strings.Contains(out, code) {
		t.Errorf("with a wrong code: %v\n%s", ok, out)
	}
	if ok, out := run(t, a, Options{Apply: code, Eye: "East"}, in); ok || a.confirmed || !strings.Contains(out, "for another preview") {
		t.Errorf("with a code from before --eye: %v\n%s", ok, out)
	}
	if ok, out := run(t, a, Options{Apply: " " + strings.ToLower(code)}, in); !ok || !a.confirmed || !strings.Contains(out, "Added these 5 devices") {
		t.Errorf("with the code: %v\n%s", ok, out)
	}
	if ok, out := run(t, a, Options{Apply: code}, in); !ok || a.confirmed || !strings.Contains(out, "nothing to add") {
		t.Errorf("once more: %v\n%s", ok, out)
	}
}

func TestChoice(t *testing.T) {
	t.Parallel()
	// The configuration, the end of the device's line after its address, and what's to be used.
	for name, tt := range map[string]struct{ config, device, want string }{
		"the only one there is":              {`community: only`, ",,", "only"},
		"a list of one":                      {`community: [only]`, ",,", "only"},
		"two could be it":                    {`community: [a, b]`, ",,", "#1, #2; put its number, such as 1, into the column number"},
		"a number":                           {`community: [a, b]`, ",,,2", "b"},
		"a number as it's shown":             {`community: [a, b]`, ",,,#2", "b"},
		"a number that isn't there":          {`community: [a, b]`, ",,,3", "has no credential with the number"},
		"something else for a number":        {`community: [a, b]`, ",,,b", "has no credential with the number"},
		"a number that isn't, and a tag":     {`community: [a, b]`, ",,a,3", "has no credential with the number"},
		"a number, and an old tag":           {`community: [a, b]`, ",,gone,2", "b"},
		"a number that another has as a tag": {`device_auth: [{tag: '#2', community: a}, {tag: '2', community: b}, {tag: '1', community: c}]`, ",,#2,2", "b"},
		"a tag like a number":                {`device_auth: [{tag: '#2', community: a}, {tag: '#1', community: b}]`, ",,#2", "a"},
		"an old tag like a number":           {`community: [a, b]`, ",,#2", "doesn't have the credential that's in the list"},
		"an old tag, and a rule against it":  {`device_auth: [{tag: t, community: a, only: 192.0.2.9}]`, ",,#1", "doesn't have the credential that's in the list"},
		"the same twice":                     {`community: [a, a]`, ",,", "a"},
		"by the version":                     {`{community: a, device_auth: [{tag: v3, user: u, auth: {pass: p}}]}`, "3,,", "u"},
		"the other version":                  {`{community: a, device_auth: [{tag: v3, user: u, auth: {pass: p}}]}`, "2,,", "a"},
		"the version is forced":              {`{community: a, device_auth: [{tag: v3, user: u, auth: {pass: p}}], snmpforce_v3: 192.0.2.0/24}`, "2,,", "u"},
		"SNMPv1 is forced":                   {`{community: a, snmpforce_v1: [192.0.2.1]}`, "2,,", "SNMPv1"},
		"two with a tag":                     {`device_auth: [{tag: t, community: a}, {tag: t, community: b}]`, ",,t", "several credentials with the name that's in the list, and these could be it: #1, #2"},
		"two with a tag, one for it":         {`device_auth: [{tag: t, community: a, only: 192.0.2.9}, {tag: t, community: second}]`, ",,t", "second"},
		"two with a tag, one perhaps":        {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}, {tag: t, community: b}]`, ",,t", "#1, #2"},
		"two with a tag, but the same":       {`device_auth: [{tag: t, community: a}, {tag: t, community: a, only: 192.0.2.1}]`, ",,t", "a"},
		"its list has changed since":         {`device_auth: [{tag: t, community: a, only: 192.0.2.9}, {tag: x, community: b}]`, ",,t", "isn't for this device any more"},
		"a community at the top":             {`community: [first, second]`, ",,second", "second"},
		"a community at the top for writing": {`{community: [a], community_rw: [b]}`, ",,b", "doesn't have the credential"},
		"the older setting":                  {`snmp_auth: [{community: a}]`, ",,", "a"},
		"both settings":                      {`{snmp_auth: [{community: a}], device_auth: [{community: b}]}`, ",,", "both device_auth and snmp_auth"},
		"a pattern may be about it":          {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}]`, ",,", "can't tell whether #1 is for it"},
		"a pattern may exclude it":           {`device_auth: [{tag: t, community: a, no: 'vendor:cisco'}]`, ",,", "can't tell whether #1 is for it"},
		"a number for others":                {`device_auth: [{tag: t, community: a, only: 192.0.2.9}, {tag: u, community: b}]`, ",,,1", "it takes #1, and by the rules in the configuration, that one isn't for it; if it is, change the rule"},
		"a number that's kept away":          {`device_auth: [{tag: t, community: a, no: 192.0.2.0/24}]`, ",,,#1", "that one isn't for it"},
		"a number, and a rule for it":        {`device_auth: [{tag: t, community: a, only: 192.0.2.0/24}, {tag: u, community: b}]`, ",,,1", "a"},
		"a pattern, and a number":            {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}]`, ",,,1", "a"},
		"a pattern, and what it was":         {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}]`, ",,t", "a"},
		"the same one, once for sure":        {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}, {tag: u, community: a}]`, ",,", "a"},
		"the version may be forced":          {`{community: a, device_auth: [{tag: v3, user: u, auth: {pass: p}}], snmpforce_v3: 'vendor:cisco'}`, "2,,", "#1, #2"},
		"another version may come first":     {`{community: a, device_auth: [{tag: v3, user: u, auth: {pass: p}}], snmpforce_v3: 'vendor:cisco', snmpforce_v2: 192.0.2.1}`, ",,", "#1, #2"},
		"the port may be another":            {`{community: a, snmp_remoteport: {1161: 'vendor:cisco'}}`, ",,", "at another port"},
		"two ports":                          {`{community: a, snmp_remoteport: {1161: 192.0.2.1, 1162: 192.0.2.0/24}}`, ",,", "at another port"},
		"a name that DNS would know":         {`device_auth: [{tag: t, community: a, only: switch.example.net}]`, ",,", "can't tell whether #1 is for it"},
		"a pattern or another":               {`device_auth: [{tag: t, community: a, only: 'vendor:cisco'}, {tag: u, community: b}]`, ",,", "#1, #2"},
		"not for it":                         {`device_auth: [{tag: t, community: a, no: 192.0.2.1}]`, ",,", "has no credential for it"},
		"left alone":                         {`{community: a, discover_only: ['198.51.100.0/24']}`, ",,", "leave it alone"},
		"left alone, all but":                {`{community: a, devices_no: ['!198.51.100.0/24']}`, ",,", "leave it alone"},
		"a community like a number":          {`community: 0123`, ",,", "0123"},
		"a community like a word of YAML":    {`community: yes`, ",,", "yes"},
		"an empty one":                       {`community: ''`, ",,", "its credential is #1, and it isn't written"},
		"none":                               {`community: ~`, ",,", "has no credential for it"},
		"an alias":                           {`{x: &x secret, community: *x}`, ",,", "secret"},
		"a merge, which NetDisco ignores":    {"x: &x {community: a}\ndevice_auth: [{<<: *x, tag: t}]", ",,", "has no credential for it"},
		"Perl":                               {`community: !!perl/code 'sub { system "reboot" }'`, ",,", "isn't written in a way"},
		"an unknown protocol":                {`device_auth: [{tag: t, user: u, auth: {pass: p, proto: ROT13}}]`, ",,", "doesn't know its protocol for authentication"},
		"an unknown encryption":              {`device_auth: [{tag: t, user: u, auth: {pass: p}, priv: {pass: q, proto: 3DES}}]`, ",,", "doesn't know its protocol for encryption"},
		"the last of two keys":               {"community: a\ncommunity: b", ",,", "b"},
	} {
		c, err := parseConfig([]byte(tt.config))
		if err != nil {
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("%s: %v, want %s", name, err, tt.want)
			}
			continue
		}
		devices, err := parseDevices([]byte("ip,snmp_ver,name,credential,number\n192.0.2.1," + tt.device))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sw := planFor(t, c, devices).switches[0]
		got := sw.Problem + sw.Access.GetCommunity().GetCommunity() + sw.Access.GetUser().GetName()
		if chosen := !strings.Contains(tt.want, " ") && tt.want != "SNMPv1"; chosen != (sw.Access != nil) || chosen && got != tt.want || !strings.Contains(got, tt.want) {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

// A configuration can have so many rules that they aren't all looked at. What isn't certain then is
// for somebody to decide, and nothing is added because it wasn't looked at.
func TestTooManyRules(t *testing.T) {
	t.Parallel()
	c, err := parseConfig([]byte(`{discover_no: [198.51.100.1, 198.51.100.2], device_auth: [{tag: t, community: a, only: 192.0.2.0/24}, {tag: u, community: b, only: 198.51.100.0/24}]}`))
	if err != nil {
		t.Fatal(err)
	}
	devices, err := parseDevices([]byte("ip,name,credential,number\n192.0.2.1,a,,\n192.0.2.2,b,,\n192.0.2.3,c,t,\n192.0.2.4,d,,1\n192.0.2.5,e,#1,\n"))
	if err != nil {
		t.Fatal(err)
	}
	c.steps = 6 // enough for the first one
	p := planFor(t, c, devices)
	for i, want := range []string{"", "too many rules", "too many rules", "", "too many rules"} {
		if sw := p.switches[i]; (sw.Access != nil) != (want == "") || !strings.Contains(sw.Problem, want) || want == "" && sw.Problem != "" {
			t.Errorf("%s: %q, want %q", sw.Name, sw.Problem, want)
		}
	}
}

// planOf is the plan for the text of the two files.
func planOf(t testing.TB, configuration, list string) *plan {
	t.Helper()
	c, err := parseConfig([]byte(configuration))
	if err != nil {
		t.Fatal(err)
	}
	devices, err := parseDevices([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	return planFor(t, c, devices)
}

// What somebody agrees to is what's done: the code is for the credentials and for what else becomes of a
// switch, too, although the preview can't show all of that.
func TestTheCodeIsForEverything(t *testing.T) {
	t.Parallel()
	in := archive(t, "a.yml", "community: SECRET-1", "a.csv", "ip,name\n192.0.2.1,core\n")
	codeOf := func(a *adder) string {
		_, out := run(t, a, Options{}, in)
		_, code, _ := strings.Cut(strings.TrimSpace(out), "--apply ")
		return code
	}
	a := newAdder()
	a.stamp = []byte("one")
	first := codeOf(a)
	if len(first) != 26 || codeOf(a) != first { // 128 bits, five in a letter
		t.Fatalf("the code is %q", first)
	}
	b := newAdder()
	b.stamp = []byte("two")
	if codeOf(b) == first {
		t.Error("something else would be done, and the code is the same")
	}
	if ok, out := run(t, b, Options{Apply: first}, in); ok || b.confirmed || !strings.Contains(out, "for another preview") {
		t.Errorf("with the code for something else: %v\n%s", ok, out)
	}
	c := newAdder()
	c.stamp, c.doubts = a.stamp, map[string]string{"192.0.2.1": "it looks like a printer"}
	if codeOf(c) == first {
		t.Error("there's a new doubt, and the code is the same")
	}
	// But an eye that sees somebody for the first time is no reason to ask again.
	c.doubts, c.unseen = nil, []string{"192.0.2.1"}
	if codeOf(c) != first {
		t.Error("the code depends on where eyes have seen somebody")
	}
	// Nor is a device that gives itself another name, or it could keep this from ever happening.
	c.doubts, c.holders = map[string]string{"192.0.2.1": "it looks like a printer"}, map[string]string{"192.0.2.1": "one"}
	doubted := codeOf(c)
	c.holders["192.0.2.1"] = "another"
	if codeOf(c) != doubted {
		t.Error("the code depends on what a device calls itself")
	}
}

func TestLookAtTheseFirst(t *testing.T) {
	t.Parallel()
	list := "ip,name,number\n"
	for i := range 7 {
		list += fmt.Sprintf("192.0.2.%d,sw-%d,%s\n", i+1, i+1, map[int]string{0: "3", 3: "2"}[i])
	}
	rules := "device_auth: [{tag: t, community: a, no: [192.0.2.4, 192.0.2.7]}, {tag: u, community: b, only: [192.0.2.4, 192.0.2.7]}, {tag: v, community: c, only: 'op:and', no: 'vendor:cisco'}]"
	rules += "\nsnmp_remoteport: {1161: 192.0.2.3, 161: 192.0.2.6}"
	in := archive(t, "a.yml", strings.Replace(rules, "tag: v, community: c, only: 'op:and'", "tag: v, community: c, only: ['op:and', 192.0.2.1]", 1), "a.csv", list)
	a := newAdder()
	kind := "what's there looks like another kind of device: printer"
	a.doubts, a.holders = map[string]string{"192.0.2.7": kind, "192.0.2.6": "it's in none of the ranges"}, map[string]string{"192.0.2.7": "lobby\x1b[2J" + strings.Repeat("y", 100)}
	a.unseen = []string{"192.0.2.5", "192.0.2.7"}
	_, out := run(t, a, Options{}, in)
	want := `To add: 7. Look at these first: 4. Whoever is there could learn the credential
  sw-6  192.0.2.6  read by East  with #1  it's in none of the ranges
  sw-7  192.0.2.7  read by East  with #2  ` + kind + `; Panoptes has never seen anybody there; it's called "lobby[2J` + strings.Repeat("y", 52) + `"
  sw-5  192.0.2.5  read by East  with #1  Panoptes has never seen anybody there
  sw-1  192.0.2.1  read by East  with #3  the list says which credential it takes, and this can't check the configuration's rule about that

The others to add: 3
  sw-2  192.0.2.2            read by East  with #1
  sw-3  192.0.2.3 port 1161  read by East  with #1
  sw-4  192.0.2.4            read by East  with #2
`
	if !strings.Contains(out, want) {
		t.Errorf("want\n%s\nin\n%s", want, out)
	}

	// On a new installation nobody has been seen yet, so that says nothing about one of them.
	a.doubts, a.unseen = nil, []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.5"}
	if _, out = run(t, a, Options{}, in); !strings.Contains(out, "Look at these first: 1.") || !strings.Contains(out, "never seen anybody at 4 of these addresses") {
		t.Errorf("if most were never seen:\n%s", out)
	}
	// And with rules that this can't check, most need a number.
	a = newAdder()
	a.doubts = map[string]string{"192.0.2.3": kind}
	list = "ip,name,number\n192.0.2.1,a,1\n192.0.2.2,b,1\n192.0.2.3,c,1\n"
	_, out = run(t, a, Options{}, archive(t, "a.yml", "device_auth: [{tag: t, community: a, only: 'vendor:cisco'}]", "a.csv", list))
	if !strings.Contains(out, "Look at these first: 1.") || !strings.Contains(out, "with #1  "+kind+"\n") || !strings.Contains(out, "For 3 of these, the list says") {
		t.Errorf("if the rules can't be checked for most:\n%s", out)
	}
}

// Whoever makes the list can't have the rules left out by making it long.
func TestALongListAndTheRules(t *testing.T) {
	t.Parallel()
	var configuration, list strings.Builder
	configuration.WriteString("devices_no: 203.0.113.67\ndevice_auth:\n- {tag: mine, user: u, auth: {pass: SECRET}, only: 10.0.0.0/8}\n")
	for i := range 60 {
		fmt.Fprintf(&configuration, "- {tag: c%d, community: c%d, only: [", i, i)
		for n := range 100 {
			fmt.Fprintf(&configuration, "172.16.%d.%d,", i, n)
		}
		configuration.WriteString("]}\n")
	}
	list.WriteString("ip,name,number\n")
	for i := range maxDevices - 3 {
		fmt.Fprintf(&list, "192.0.%d.%d,,\n", i>>8, i&255)
	}
	list.WriteString("203.0.113.66,a,1\n203.0.113.67,b,1\n10.0.0.1,c,1\n")
	p := planOf(t, configuration.String(), list.String())
	last := p.switches[len(p.switches)-3:]
	if p.switches[maxDevices-4].Problem != tooMany {
		t.Fatalf("the rules haven't run out: %s", p.switches[maxDevices-4].Problem)
	}
	if last[0].Access != nil || !strings.Contains(last[0].Problem, "that one isn't for it") {
		t.Errorf("against only: %q", last[0].Problem)
	}
	if last[1].Access != nil || !strings.Contains(last[1].Problem, "leave it alone") {
		t.Errorf("against devices_no: %q", last[1].Problem)
	}
	if last[2].Access.GetUser().GetName() != "u" {
		t.Errorf("as the rules say: %q", last[2].Problem)
	}

	// If a device's own steps aren't enough, its credential isn't certain.
	c, err := parseConfig([]byte("device_auth: [{tag: t, community: a, only: [10.0.0.1, 10.0.0.2, 192.0.2.1]}]"))
	if err != nil {
		t.Fatal(err)
	}
	c.own = 3
	one := &device{address: netip.MustParseAddr("192.0.2.1"), number: "1"}
	if sw := planFor(t, c, []*device{one}).switches[0]; sw.Access != nil || !strings.Contains(sw.Problem, "too many rules to tell whether") {
		t.Errorf("with too many rules for one: %q", sw.Problem)
	}
}

// The most that there can be, and nothing that anybody has to wait for.
func TestLargeLists(t *testing.T) {
	// Run this timed test separately from the other tests in this package.
	var configuration, list strings.Builder
	configuration.WriteString("community: [")
	for i := range maxCredentials {
		fmt.Fprintf(&configuration, "string-%d,", i)
	}
	configuration.WriteString("]")
	list.WriteString("ip,name,credential\n")
	for i := range maxDevices {
		fmt.Fprintf(&list, "10.%d.%d.%d,sw-%d,%s\n", i>>16, i>>8&255, i&255, i, map[bool]string{true: fmt.Sprintf("string-%d", i%maxCredentials)}[i%2 == 0])
	}
	start := time.Now()
	p := planOf(t, configuration.String(), list.String())
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("it takes %v", took)
	}
	if got := p.switches[2].Access.GetCommunity().GetCommunity(); got != "string-2" || !strings.Contains(p.switches[1].Problem, "these could be it") {
		t.Errorf("%q, %q", got, p.switches[1].Problem)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := newPlan(ctx, p.config, []*device{{address: netip.MustParseAddr("192.0.2.1")}}); err == nil || !strings.Contains(err.Error(), "took too long") {
		t.Errorf("when there's no time left: %v", err)
	}
}

func TestProtocols(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"auth: {pass: a}": "md5 none", "auth: {pass: a}, priv: {pass: b}": "md5 des", "auth: {pass: a, proto: sha}, priv: {pass: b, proto: aes}": "sha1 aes128",
		"auth: {pass: a, proto: SHA-256}, priv: {pass: b, proto: AES-256}":  "sha256 aes256",
		"auth: {pass: a, proto: SHA512}, priv: {pass: b, proto: AES-192-C}": "sha512 aes192-cisco",
		"auth: {pass: a, proto: SHA}, priv: {proto: AES}":                   "sha1 none",
	} {
		c, err := parseConfig([]byte("device_auth: [{tag: t, user: u, " + in + "}]"))
		if err != nil || len(c.credentials) != 1 || c.credentials[0].problem != "" {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if u := c.credentials[0].access.GetUser(); u.GetAuthProtocol()+" "+u.GetPrivProtocol() != want {
			t.Errorf("%s: %s %s, want %s", in, u.GetAuthProtocol(), u.GetPrivProtocol(), want)
		}
	}
}

func TestACL(t *testing.T) {
	t.Parallel()
	c, err := parseConfig([]byte(`
host_groups:
  office: [192.0.2.0/25, '2001:db8::/64']
  circle: ['group:circle', 'group:office']
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		list, address string
		want          verdict
	}{
		{`192.0.2.1`, "192.0.2.1", yes},
		{`192.0.2.1`, "192.0.2.2", no},
		{`[]`, "192.0.2.1", no},
		{`['198.51.100.1', '192.0.2.0/24']`, "192.0.2.2", yes},
		{`['192.0.2.77/24']`, "192.0.2.2", yes},
		{`'!192.0.2.0/24'`, "192.0.2.2", no},
		{`'!192.0.2.0/24'`, "198.51.100.1", yes},
		{`'!192.0.2.0/24'`, "2001:db8::1", no},
		{`192.0.2.10-20`, "192.0.2.10", yes},
		{`192.0.2.10-20`, "192.0.2.20", yes},
		{`192.0.2.10-20`, "192.0.2.21", no},
		{`192.0.2.10-20`, "192.0.3.15", no},
		{`'!192.0.2.10-20'`, "192.0.2.21", yes},
		{`'2001:db8::a-1f'`, "2001:db8::10", yes},
		{`'2001:db8::a-1f'`, "2001:db8::20", no},
		{`'group:__ANY__'`, "2001:db8::20", yes},
		{`'!group:__ANY__'`, "2001:db8::20", no},
		{`'group:office'`, "192.0.2.100", yes},
		{`'group:office'`, "192.0.2.200", no},
		{`'group:circle'`, "192.0.2.100", yes},
		{`'group:circle'`, "192.0.2.200", maybe},
		{`'!192.0.2.10-20'`, "192.0.2.15", maybe}, // NetDisco has it match, and its documentation doesn't
		{`['op:and', '!2001:db8::/32']`, "192.0.2.1", maybe},
		{`['op:and']`, "192.0.2.1", yes},
		{`['', '192.0.2.1']`, "192.0.2.2", maybe},
		{`[~, '192.0.2.1']`, "192.0.2.2", no},
		{`'group:nobody'`, "192.0.2.200", no},
		{`'group:__IGNORE_INTERFACES__'`, "192.0.2.200", maybe},
		{`['op:and', 'group:office', '!192.0.2.1']`, "192.0.2.2", yes},
		{`['op:and', 'group:office', '!192.0.2.1']`, "192.0.2.1", no},
		{`['op:and', 'group:office', 'vendor:cisco']`, "192.0.2.1", maybe},
		{`['op:and', 'group:office', 'vendor:cisco']`, "192.0.2.200", no},
		{`['vendor:cisco', 'group:office']`, "192.0.2.1", yes},
		{`['vendor:cisco', 'group:office']`, "192.0.2.200", maybe},
		{`switch.example.net`, "192.0.2.200", maybe},
		{`'!switch.example.net'`, "192.0.2.200", maybe},
		{`!!perl/regexp (?^:^sw)`, "192.0.2.200", maybe},
		{`'* * * * *'`, "192.0.2.200", maybe},
		{`192.0.2.300-1`, "192.0.2.200", maybe},
		{`'192.0.2.20-10'`, "192.0.2.15", no},
	} {
		parsed, err := parseConfig([]byte("discover_no: " + tt.list))
		if err != nil {
			t.Fatalf("%s: %v", tt.list, err)
		}
		steps := maxSteps
		m := &matcher{address: netip.MustParseAddr(tt.address), groups: c.groups, known: map[string]verdict{}, steps: &steps}
		if got := m.matches(parsed.settings["discover_no"]); got != tt.want {
			t.Errorf("%s and %s: %d, want %d", tt.list, tt.address, got, tt.want)
		}
	}
}

func TestDevices(t *testing.T) {
	t.Parallel()
	// A spreadsheet has saved it.
	got, err := parseDevices([]byte("\ufeffIP;Name;DNS;Layers;is_pseudo\r\n" +
		"192.0.2.1/32;core\t\x1b[31m1;;110;FALSE\r\n;;;;\r\n" +
		"::ffff:192.0.2.2;;;100;FALSE\r\n192.0.2.3;" + strings.Repeat("ü", 200) + ";;1000;FALSE\r\n192.0.2.4;" + strings.Repeat("Ü", 200) + "\r\n192.0.2.5;zero;;00000000\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"2 192.0.2.1 core [31m1 ", "4 192.0.2.2 192.0.2.2 ",
		"5 192.0.2.3 " + strings.Repeat("ü", 88) + " (192.0.2.3) NetDisco doesn't see a switch or a router in it", "6 192.0.2.4 " + strings.Repeat("Ü", 88) + " (192.0.2.4) ",
		"7 192.0.2.5 zero ",
	}
	var lines []string
	for _, d := range got {
		lines = append(lines, fmt.Sprintf("%d %s %s %s", d.line, d.address, d.name, d.problem))
	}
	if diff := cmp.Diff(want, lines); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}

	for in, says := range map[string]string{
		"":                                    "is empty",
		"192.0.2.1,core":                      `no column "ip"`,
		"ip,dns\n192.0.2.1,core":              `no column "name"`,
		"ip,name\nSECRET,core":                "line 2",
		"ip,name\n192.0.2.1,a\n192.0.2.1,b":   "lines 2 and 3",
		"ip,name\n192.0.2.1,\"SECRET\nand on": "isn't CSV",
		"ip,name\n" + strings.Repeat("x,\n", maxDevices+1): "line 2",
		"ip,name" + strings.Repeat(",", maxCells):          "far too many columns",
		"ip;name\n" + strings.Repeat(";", maxCells):        "far too many columns",
	} {
		if _, err := parseDevices([]byte(in)); err == nil || !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%.40q: %v, want something with %s", in, err, says)
		}
	}
	var many strings.Builder
	many.WriteString("ip,name\n")
	for i := range maxDevices + 1 {
		fmt.Fprintf(&many, "10.0.%d.%d,\n", i/256, i%256)
	}
	if _, err := parseDevices([]byte(many.String())); err == nil || !strings.Contains(err.Error(), "more than 10000") {
		t.Errorf("with too many devices: %v", err)
	}
}

// Two names that look the same mustn't be two.
func TestNamesThatLookTheSame(t *testing.T) {
	t.Parallel()
	for name, blank := range map[string]string{
		"a zero-width space": "\u200b", "a Hangul filler": "\u3164", "a half of one": "\uffa0", "a blank in Braille": "\u2800", "a variation": "\ufe0f", "another variation": "\U000e0101",
		"a joiner": "\u034f", "a direction": "\u202e", "a tag": "\U000e0041", "a Khmer vowel": "\u17b4",
	} {
		got, err := parseDevices([]byte("ip,name\n192.0.2.1,core\n192.0.2.2,co" + blank + "re" + blank + "\n192.0.2.3," + blank + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got[1].name != "core (192.0.2.2)" || got[2].name != "192.0.2.3" {
			t.Errorf("with %s: %+q, %+q", name, got[1].name, got[2].name)
		}
	}
}

func TestFiles(t *testing.T) {
	t.Parallel()
	const yml, csv = "community: a", "ip,name\n192.0.2.1,core\n"
	good := archive(t, "./deployment.yml", yml, "./", "", "._deployment.yml", "junk", "README", "junk", "x/devices.CSV", csv)
	if config, devices, err := readFiles(bytes.NewReader(good)); err != nil || string(config) != yml || string(devices) != csv {
		t.Errorf("%q, %q, %v", config, devices, err)
	}
	var many []string
	for range maxFiles + 1 {
		many = append(many, "x", "")
	}
	for name, tt := range map[string]struct {
		in   []byte
		says string
	}{
		"nothing":         {nil, "nothing to read"},
		"no archive":      {[]byte(strings.Repeat("community: SECRET\n", 100)), "isn't a tar archive"},
		"half an archive": {good[:len(good)/3], "tar archive"},
		"one file":        {archive(t, "deployment.yml", yml), "is missing"},
		"two of a kind":   {archive(t, "a.yml", yml, "b.yaml", yml), "two .yaml files"},
		"too large":       {archive(t, "a.yml", strings.Repeat("x", maxConfigSize+1)), "larger than 1 MiB"},
		"too much":        {archive(t, "a", strings.Repeat("x", maxArchiveSize)), "too much"},
		"too many":        {archive(t, many...), "too much"},
	} {
		if _, _, err := readFiles(bytes.NewReader(tt.in)); err == nil || !strings.Contains(err.Error(), tt.says) || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: %v, want something with %q", name, err, tt.says)
		}
	}
}

func TestHostileConfig(t *testing.T) {
	// Run this timed test separately from the other tests in this package.
	var laughs, groups strings.Builder
	laughs.WriteString("a0: &a0 [x,x,x,x,x,x,x,x,x,x]\n")
	groups.WriteString("community: a\ndiscover_no: 'group:g0'\nhost_groups:\n")
	for i := range 9 {
		fmt.Fprintf(&laughs, "a%d: &a%d [%s*a%d]\n", i+1, i+1, strings.Repeat(fmt.Sprintf("*a%d,", i), 9), i)
	}
	for i := range 60 {
		fmt.Fprintf(&groups, "  g%d: ['group:g%d', 'group:g%d']\n", i, i+1, i+1)
	}
	manyStanzas := "x: &x {user: u, auth: {pass: SECRET}, only: &o [" + strings.Repeat("192.0.2.1,", 1000) + "]}\ndevice_auth: [" + strings.Repeat("*x,", 900) + "]"
	for name, tt := range map[string]struct{ in, says string }{
		"a billion laughs":           {laughs.String() + "community: *a9\ndiscover_no: *a9", ""},
		"an alias of itself":         {"device_auth: &x [*x]\ncommunity: SECRET", ""},
		"a mapping of itself":        {"device_auth: [&x {only: *x, community: SECRET, auth: *x}]", ""},
		"groups of groups":           {groups.String(), ""},
		"the same stanza many times": {manyStanzas, "too large"},
		"many credentials":           {"community: [" + strings.Repeat("a,", 1001) + "]", "more than 1000"},
		"an unknown alias":           {"community: *SECRET", "isn't readable as YAML"},
		"a broken string":            {"community: 'SECRET\nx: y", "isn't readable as YAML"},
		"deep lists":                 {"community: " + strings.Repeat("[", 500_000), "isn't readable as YAML"},
		"deep mappings":              {"community: " + strings.Repeat("{a: ", 200_000), "isn't readable as YAML"},
		"many anchors":               {strings.Repeat("- &a SECRET\n", 80_000), "no settings"},
		"many comments":              {strings.Repeat("#\n", 500_000) + "a: b", ""},
		"many documents":             {strings.Repeat("---\na: b\n", 1000), "more than one"},
		"a list":                     {"[a, b]", "no settings"},
		"text":                       {"SECRET", "no settings"},
		"nothing":                    {"", "no settings"},
		"zeros":                      {strings.Repeat("\x00", 1000), "isn't readable as YAML"},
	} {
		start := time.Now()
		c, err := parseConfig([]byte(tt.in))
		if err == nil {
			devices, _ := parseDevices([]byte("ip,name\n192.0.2.1,a\n192.0.2.2,b"))
			planFor(t, c, devices)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("%s takes %v", name, took)
		}
		switch {
		case tt.says == "" && err != nil, tt.says != "" && (err == nil || !strings.Contains(err.Error(), tt.says)):
			t.Errorf("%s: %v, want %q", name, err, tt.says)
		case err != nil && strings.Contains(err.Error(), "SECRET"):
			t.Errorf("%s: the error has a secret in it", name)
		}
	}
}

// number reads a setting of the test run.
func number(t *testing.T, name string, usual uint64) uint64 {
	t.Helper()
	text := os.Getenv(name)
	if text == "" {
		return usual
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// Whatever becomes of the two files, no secret of theirs shows up in what people see. To look for
// more:
//
//	PANOPTES_SEED_OFFSET=1000000 PANOPTES_SEED_ROUNDS=100000 go test -run TestPropertyNoSecrets ./internal/netdisco
func TestPropertyNoSecrets(t *testing.T) {
	t.Parallel()
	first, rounds := number(t, "PANOPTES_SEED_OFFSET", 0), number(t, "PANOPTES_SEED_ROUNDS", 2000)
	configs, list := testdata(t, "deployment.yml"), testdata(t, "netdisco-devices.csv")
	pieces := []string{"\n", "  ", ": ", "- ", "'", `"`, "*", "&a ", "[", "]", "{", "}", "tag", "user", "community", "!!perl/regexp ", "|", ">", "#", ",", ";", "\t", "\x00", "\xff", "---\n"}
	for seed := first; seed < first+rounds; seed++ {
		rng := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // for tests
		damage := func(s string) string {
			for range rng.IntN(6) {
				at := rng.IntN(len(s))
				to := min(len(s), at+rng.IntN(12))
				if rng.IntN(20) == 0 {
					to = min(len(s), at+rng.IntN(len(s)))
				}
				s = s[:at] + pieces[rng.IntN(len(pieces))] + s[to:]
			}
			return s
		}
		damaged := damage(configs)
		_, out := run(t, newAdder(), Options{}, archive(t, "a.yml", damaged, "a.csv", list))
		if c, err := parseConfig([]byte(damaged)); err == nil {
			for secret := range c.secrets {
				if strings.HasPrefix(secret, "SECRET") && strings.Contains(out, secret) {
					t.Fatalf("seed %d: %q is in this:\n%s", seed, secret, out)
				}
			}
		} else if strings.Contains(out, "SECRET") {
			t.Fatalf("seed %d: there's a secret in this:\n%s", seed, out)
		}
		run(t, newAdder(), Options{}, archive(t, "a.yml", configs, "a.csv", damage(list)))
		in := archive(t, "a.yml", configs, "a.csv", list)
		for range rng.IntN(5) {
			in[rng.IntN(len(in))] = byte(rng.IntN(256)) //nolint:gosec // it fits
		}
		run(t, newAdder(), Options{}, in)
	}
}

func FuzzConfig(f *testing.F) {
	f.Add(testdata(f, "deployment.yml"))
	f.Add("community: &a [*a]")
	devices, err := parseDevices([]byte(testdata(f, "netdisco-devices.csv")))
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > maxConfigSize {
			return
		}
		c, err := parseConfig([]byte(in))
		c2, err2 := parseConfig([]byte(in))
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic parseConfig: %v vs %v", err, err2)
		}
		if err == nil {
			p1, p2 := planFor(t, c, devices), planFor(t, c2, devices)
			if len(p1.switches) != len(p2.switches) {
				t.Fatal("nondeterministic plan")
			}
			for _, sw := range p1.switches {
				if (sw.Access == nil) == (sw.Problem == "") {
					t.Errorf("%s has neither credentials nor a reason, or both", sw.Address)
				}
			}
		}
	})
}

func FuzzDevices(f *testing.F) {
	f.Add(testdata(f, "netdisco-devices.csv"))
	f.Add("ip;name\n192.0.2.1;a")
	f.Fuzz(func(t *testing.T, in string) {
		if len(in) > maxDevicesSize {
			return
		}
		list, err := parseDevices([]byte(in))
		list2, err2 := parseDevices([]byte(in))
		if (err == nil) != (err2 == nil) || len(list) != len(list2) {
			t.Fatalf("nondeterministic parseDevices: (%d,%v) vs (%d,%v)", len(list), err, len(list2), err2)
		}
		if err != nil {
			return
		}
		for _, d := range list {
			if !d.address.IsValid() || d.name == "" || len([]rune(d.name)) > maxName || clean(d.name, maxName) != d.name {
				t.Errorf("line %d is %v, called %q", d.line, d.address, d.name)
			}
		}
	})
}

func FuzzReadFiles(f *testing.F) {
	var valid bytes.Buffer
	w := tar.NewWriter(&valid)
	for name, body := range map[string]string{
		"deployment.yml":       testdata(f, "deployment.yml"),
		"netdisco-devices.csv": testdata(f, "netdisco-devices.csv"),
	} {
		_ = w.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: int64(len(body)), Mode: 0o644})
		_, _ = w.Write([]byte(body))
	}
	_ = w.Close()
	f.Add(valid.Bytes())
	f.Add(valid.Bytes()[:len(valid.Bytes())/2])
	f.Add([]byte("not a tar"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > maxArchiveSize {
			return
		}
		c1, d1, err1 := readFiles(bytes.NewReader(raw))
		c2, d2, err2 := readFiles(bytes.NewReader(raw))
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic readFiles: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if !bytes.Equal(c1, c2) || !bytes.Equal(d1, d2) {
			t.Fatal("nondeterministic readFiles output")
		}
		if len(c1) > maxConfigSize || len(d1) > maxDevicesSize {
			t.Fatalf("readFiles exceeded limits: config=%d devices=%d", len(c1), len(d1))
		}
		// Round-trip: tar both files back and verify readFiles returns identical bytes.
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "deployment.yml", Size: int64(len(c1)), Mode: 0o644})
		_, _ = tw.Write(c1)
		_ = tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: "devices.csv", Size: int64(len(d1)), Mode: 0o644})
		_, _ = tw.Write(d1)
		_ = tw.Close()
		rc, rd, err := readFiles(bytes.NewReader(buf.Bytes()))
		if err != nil || !bytes.Equal(rc, c1) || !bytes.Equal(rd, d1) {
			t.Fatalf("round-trip failed: err=%v", err)
		}
	})
}
