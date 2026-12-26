package classify

import (
	"bytes"
	"cmp"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"go.yaml.in/yaml/v3"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// Every rule fits its examples, and not the ones that it mustn't fit.
func TestRules(t *testing.T) {
	t.Parallel()
	for _, r := range Default().Rules() {
		t.Run(r.ID, func(t *testing.T) {
			t.Parallel()
			for i, x := range r.Yes {
				because, _, ok := r.matches(newMatcher(x.Evidence(), Default().keys))
				if !ok {
					t.Errorf("example %d doesn't fit", i+1)
				} else if len(because) == 0 {
					t.Errorf("example %d fits for no reason", i+1)
				}
			}
			for i, x := range r.No {
				if because, _, ok := r.matches(newMatcher(x.Evidence(), Default().keys)); ok {
					t.Errorf("counterexample %d fits: %s", i+1, because)
				}
			}
		})
	}
}

func devices(t *testing.T, set string) []Example {
	t.Helper()
	files, err := filepath.Glob("testdata/" + set + "/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatalf("no devices: %v", err)
	}
	var all []Example
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var list []Example
		dec := yaml.NewDecoder(bytes.NewReader(raw))
		dec.KnownFields(true)
		if err := dec.Decode(&list); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, x := range list {
			if types[x.Type] == "" {
				t.Fatalf("%s: %s: there's no type %q", f, x.What, x.Type)
			}
		}
		all = append(all, list...)
	}
	return all
}

// How the rules do on devices that their author knows. testdata/README.md has better numbers. These are in testdata/<set>.txt, and the test fails if they get
// worse than what's promised here.
func TestGoldenMeasure(t *testing.T) {
	t.Parallel()
	measure(t, "measure", 200, 25)
}

// The same with devices that were written after the rules, from other products.
func TestGoldenMeasureOthers(t *testing.T) {
	t.Parallel()
	measure(t, "others", 60, 20)
}

// And with a third set, from after the last change to the rules.
func TestGoldenMeasureLast(t *testing.T) {
	t.Parallel()
	measure(t, "last", 40, 15)
}

func measure(t *testing.T, set string, atLeast, ofTypes int) {
	t.Helper()
	type tally struct{ devices, right, wrong int }
	per := map[string]*tally{}
	var total tally
	var wrong []string
	for _, x := range devices(t, set) {
		d := Default().Classify(x.Evidence())
		if per[x.Type] == nil {
			per[x.Type] = &tally{}
		}
		for _, n := range []*tally{&total, per[x.Type]} {
			n.devices++
			switch d.Type {
			case x.Type:
				n.right++
			case Unknown:
			default:
				n.wrong++
			}
		}
		if d.Type != x.Type && d.Type != Unknown {
			wrong = append(wrong, fmt.Sprintf("  %s, %s: %s, because of %s (%.2f)", x.Type, x.What, d.Type, d.Rule, d.Confidence))
		}
	}
	var b strings.Builder
	percent := func(n, of int) float64 { return 100 * float64(n) / float64(max(of, 1)) }
	fmt.Fprintf(&b, "%d devices of %d types\n", total.devices, len(per))
	fmt.Fprintf(&b, "right:     %3d  %.1f%%\n", total.right, percent(total.right, total.devices))
	unknown := total.devices - total.right - total.wrong
	fmt.Fprintf(&b, "unknown:   %3d  %.1f%%\n", unknown, percent(unknown, total.devices))
	fmt.Fprintf(&b, "wrong:     %3d  %.1f%%\n", total.wrong, percent(total.wrong, total.devices))
	precision := percent(total.right, total.right+total.wrong)
	fmt.Fprintf(&b, "precision: %.1f%% of those that got a type\n\n", precision)
	fmt.Fprintf(&b, "%-18s %7s %5s %7s %5s\n", "type", "devices", "right", "unknown", "wrong")
	for _, k := range slices.SortedFunc(maps.Keys(per), func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) }) {
		n := per[k]
		fmt.Fprintf(&b, "%-18s %7d %5d %7d %5d\n", k, n.devices, n.right, n.devices-n.right-n.wrong, n.wrong)
	}
	fmt.Fprintf(&b, "\nwrong:\n%s\n", strings.Join(wrong, "\n"))
	if total.devices < atLeast || len(per) < ofTypes {
		t.Errorf("only %d devices of %d types", total.devices, len(per))
	}
	if precision < 85 {
		t.Errorf("the precision is only %.1f%%", precision)
	}
	file := "testdata/" + set + ".txt"
	if *update {
		if err := os.WriteFile(file, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Errorf("the measurement changed. Was:\n%s\nis:\n%s", want, b.String())
	}
}

func TestWeighing(t *testing.T) {
	t.Parallel()
	const rules = `
- {id: a, type: printer, strength: likely, why: x, if: {vendor: one}, yes: [{vendor: one}]}
- {id: b, type: printer, strength: likely, why: x, if: {vendor: two}, yes: [{vendor: two}]}
- {id: c, type: printer, strength: likely, why: x, if: {name: one}, yes: [{given: one}]}
- {id: d, type: webcam, strength: likely, why: x, if: {name: two}, yes: [{given: two}]}
- {id: e, type: switch, strength: hint, why: x, if: {name: three}, yes: [{given: three}]}
- {id: f, type: router, strength: likely, over: [printer], why: x, if: {name: four}, yes: [{given: four}]}
- {id: g, type: general purpose, strength: certain, why: x, if: {name: five}, yes: [{given: five}]}
- {id: h, type: router, strength: likely, yields: true, why: x, if: {name: six}, yes: [{given: six}]}
`
	s, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(rules)}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		vendor, given string
		want          string
		confidence    float64
		rule          string
	}{
		"nothing":                           {"", "", Unknown, 0, ""},
		"one rule":                          {"one", "", "printer", 0.7, "a"},
		"two that look at the same thing":   {"one two", "", "printer", 0.7, "a"},
		"two that look at different things": {"one", "one", "printer", 0.91, "a"},
		"as much for another type":          {"one", "two", Unknown, 0.41, ""},
		"a little for another type":         {"one", "three", "printer", 0.6, "a"},
		"only a hint":                       {"", "three", Unknown, 0.35, ""},
		"a rule that knows better":          {"one", "four", "router", 0.7, "f"},
		"something more specific":           {"one", "five", "printer", 0.7, "a"},
		"a computer with a hint of more":    {"", "five three", "general purpose", 0.92, "g"},
		"one that yields, alone":            {"", "six", "router", 0.7, "h"},
		"one that yields, to another type":  {"one", "six", "printer", 0.7, "a"},
		"one that yields, to a computer":    {"", "five six", "router", 0.7, "h"},
		"one that yields, to a hint":        {"", "three six", "router", 0.6, "h"},
		"one that yields, with its own":     {"", "four six", "router", 0.7, "f"},
		"one that yields, to nothing sure":  {"one", "two six", Unknown, 0.29, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := s.Classify(Evidence{Vendors: []string{tc.vendor}, Given: tc.given})
			if d.Type != tc.want || d.Confidence != tc.confidence || d.Rule != tc.rule {
				t.Errorf("got %q (%.2f) by %q, reasons %v", d.Type, d.Confidence, d.Rule, d.Reasons)
			}
		})
	}
}

// Macs say over AirPlay which model they are. Servers announce a Mac's model too, for Time Machine or a nice icon, as
// _device-info._tcp. That never counts, whether or not there's such a Mac.
func TestMacsAndPretenders(t *testing.T) {
	t.Parallel()
	for model, mac := range map[string]bool{
		"MacBookAir10,1": true, "MacBookPro18,3": true, "Macmini9,1": true, "iMac21,1": true, "iMacPro1,1": true, "MacPro7,1": true, "Mac13,1": true, "Mac16,10": true,
		"MacSamba": false, "TimeCapsule": false, "TimeCapsule8,119": false, "Xserve": false, "Xserve3,1": false, "RackMac": false, "RackMac3,1": false,
	} {
		announce := func(service string) MDNS {
			return MDNS{Service: service, Name: "Attic", Text: map[string]string{"model": model}}
		}
		printer := MDNS{Service: "_ipp._tcp", Name: "Attic"}
		info := announce("_device-info._tcp")
		if d := Default().Classify(Evidence{MDNS: []MDNS{info}}); len(d.Reasons) > 0 {
			t.Errorf("%s says something: %v", model, d.Reasons)
		}
		if d := Default().Classify(Evidence{MDNS: []MDNS{info, printer}}); d.Type != "printer" {
			t.Errorf("a printer that calls itself %s is %q", model, d.Type)
		}
		d := Default().Classify(Evidence{MDNS: []MDNS{announce("_airplay._tcp"), printer}})
		if got := d.Type == General; got != mac {
			t.Errorf("%s over AirPlay is %q", model, d.Type)
		}
	}
}

// Apple TVs, HomePods, iPads and iPhones have the same port open.
func TestAppleDevicesApart(t *testing.T) {
	t.Parallel()
	const asks = "1,121,3,6,15,108,114,119,162,252"
	sync := Service{Port: 62078}
	air := Service{Port: 7000, Protocol: "http", Server: "AirTunes/1.2.3"}
	announced := func(name string) []MDNS { return []MDNS{{Service: "_companion-link._tcp", Name: name}} }
	for name, tc := range map[string]struct {
		e    Evidence
		want string
	}{
		"takes AirPlay":                     {Evidence{Vendors: []string{"Apple"}, Services: []Service{sync, air}}, "media device"},
		"takes AirPlay, with a new list":    {Evidence{Vendors: []string{"Apple"}, Services: []Service{sync, air}, DHCP: []DHCP{{Options: asks}}}, "media device"},
		"called iPad":                       {Evidence{Vendors: []string{"Apple"}, Services: []Service{sync}, MDNS: announced("Kim’s iPad")}, "PDA"},
		"called iPad, with its own MAC":     {Evidence{Randomized: true, Services: []Service{sync}, MDNS: announced("iPad"), DHCP: []DHCP{{Options: asks}}}, "PDA"},
		"called iPhone":                     {Evidence{Randomized: true, Names: []string{"iPhone"}, DHCP: []DHCP{{Options: asks}}}, "phone"},
		"called Watch":                      {Evidence{Randomized: true, Names: []string{"Watch"}, DHCP: []DHCP{{Options: asks}}}, Unknown},
		"takes AirPlay without the port":    {Evidence{Services: []Service{air}}, Unknown},
		"only says over AirPlay what it is": {Evidence{MDNS: []MDNS{{Service: "_airplay._tcp", Text: map[string]string{"model": "AppleTV3,2"}}}}, "media device"},
	} {
		if got := Default().Classify(tc.e); got.Type != tc.want {
			t.Errorf("%s: got %q (%v), want %q", name, got.Type, got.Reasons, tc.want)
		}
	}
	if d := Default().Classify(Evidence{MDNS: []MDNS{{Service: "_airplay._tcp", Text: map[string]string{"model": "AppleTV3,2"}}}}); d.Confidence >= 0.9 {
		t.Errorf("software that takes AirPlay says that too, and it's sure: %.2f", d.Confidence)
	}
}

func TestLoadRefuses(t *testing.T) {
	t.Parallel()
	for name, rule := range map[string]string{
		"no such type":       `{id: a, type: toaster, strength: hint, why: x, if: {vendor: x}, yes: [{vendor: x}]}`,
		"no such strength":   `{id: a, type: printer, strength: very, why: x, if: {vendor: x}, yes: [{vendor: x}]}`,
		"no condition":       `{id: a, type: printer, strength: hint, why: x, yes: [{vendor: x}]}`,
		"no reason":          `{id: a, type: printer, strength: hint, if: {vendor: x}, yes: [{vendor: x}]}`,
		"no example":         `{id: a, type: printer, strength: hint, why: x, if: {vendor: x}}`,
		"a typo":             `{id: a, type: printer, strength: hint, why: x, if: {vendr: x}, yes: [{vendor: x}]}`,
		"a bad ID":           `{id: A b, type: printer, strength: hint, why: x, if: {vendor: x}, yes: [{vendor: x}]}`,
		"overrules itself":   `{id: a, type: printer, over: printer, strength: hint, why: x, if: {vendor: x}, yes: [{vendor: x}]}`,
		"fits everything":    `{id: a, type: printer, strength: hint, why: x, if: {vendor: "*"}, yes: [{vendor: x}]}`,
		"no such port":       `{id: a, type: printer, strength: hint, why: x, if: {ports: 70000}, yes: [{vendor: x}]}`,
		"an upper-case key":  `{id: a, type: printer, strength: hint, why: x, if: {mdns: {text: {Md: x}}}, yes: [{vendor: x}]}`,
		"an empty exception": `{id: a, type: printer, strength: hint, why: x, if: {vendor: x}, unless: {}, yes: [{vendor: x}]}`,
	} {
		if _, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte("- " + rule)}}, "r"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestPatterns(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern, text string
		want          bool
	}{
		{"switch", "24-port Smart Switch, 6.3", true}, {"switch", "Switchvox", false}, {"AppleTV*", "AppleTV11,1", true},
		{"printers/", "printers/Office", true}, {"NPI*", "npi1a2b", true}, {"NPI*", "xnpi1", false}, {"a.c", "abc", false}, {"FRITZ!Box", "FRITZ!Box 7590", true},
	} {
		if got := compile(tc.pattern).MatchString(tc.text); got != tc.want {
			t.Errorf("%q in %q: %v", tc.pattern, tc.text, got)
		}
	}
}

func TestAsksFor(t *testing.T) {
	t.Parallel()
	if s := Default(); !s.AsksFor("model") || !s.AsksFor("rp") || s.AsksFor("Model") || s.AsksFor("serial") {
		t.Error("it doesn't know which TXT keys the rules look at")
	}
}

// Whatever a device says, the answer comes, is well formed, and is the same every time.
func FuzzClassify(f *testing.F) {
	f.Add("Example Corp", "tower", "MSFT 5.0", "_ipp._tcp", "rp", "printers/x", "urn:x:device:Printer:1", "title", 80)
	f.Add("\xff\x00", strings.Repeat("a", 5000), "android-dhcp-", "_hap._tcp", "ci", "17", "", "iLO", 623)
	f.Fuzz(func(t *testing.T, vendor, name, class, service, key, value, upnp, title string, port int) {
		e := Evidence{
			Vendors: []string{vendor}, Names: []string{name}, Given: title, DHCP: []DHCP{{Class: class, Options: value}},
			MDNS: []MDNS{{Service: service, Name: name, Text: map[string]string{key: value}}}, UPnP: []UPnP{{Type: upnp, Server: vendor}},
			Services:  []Service{{Port: port, UDP: port%2 == 0, Title: title, Text: value, Server: vendor, Cert: name}},
			Neighbors: []Neighbor{{Name: name, Description: title, Capabilities: []string{key}}}, SNMP: SNMP{Description: value, ObjectID: class},
		}
		d := Default().Classify(e)
		if d.Type != Unknown && (types[d.Type] == "" || d.Rule == "" || d.Confidence < enough) || d.Confidence < 0 || d.Confidence > 1 {
			t.Fatalf("a bad decision: %+v", d)
		}
		for _, r := range d.Reasons {
			for _, b := range r.Because {
				if len(b) > 1000 {
					t.Fatalf("a reason of %d bytes", len(b))
				}
			}
		}
		if again := Default().Classify(e); again.Type != d.Type || again.Confidence != d.Confidence || again.Rule != d.Rule {
			t.Fatalf("%+v and then %+v", d, again)
		}
	})
}

// A device that says as much as it can doesn't hold up the others.
func TestHugeEvidence(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("LaserJe ", 10_000)
	var e Evidence
	for range 5000 {
		e.Services = append(e.Services, Service{Port: 1, Title: long, Text: long, Server: long})
		e.MDNS = append(e.MDNS, MDNS{Service: long, Name: long, Text: map[string]string{"model": long}})
	}
	if d := Default().Classify(e); d.Type != Unknown {
		t.Errorf("it's a %s", d.Type)
	}
}

// However much is on a device's ports, what it says about itself still counts, and always the same.
func TestManyLongBanners(t *testing.T) {
	t.Parallel()
	for want, says := range map[string]func(*Evidence){
		"VoIP phone": func(e *Evidence) {
			e.Neighbors = []Neighbor{{Name: "desk", Description: "Example", Capabilities: []string{"telephone"}}}
		},
		"WAP": func(e *Evidence) {
			e.Neighbors = []Neighbor{{Name: "hall", Capabilities: []string{"wlan_access_point"}}}
		},
		"phone": func(e *Evidence) {
			e.MDNS = []MDNS{{Service: "_companion-link._tcp", Name: "x", Text: map[string]string{"rpmd": "iPhone14,5"}}}
		},
		"game console": func(e *Evidence) { e.DHCP = []DHCP{{Class: "PS5"}} },
		"PBX":          func(e *Evidence) { e.Services[199].Title = "FreePBX Administration" },
		Unknown:        func(*Evidence) {},
	} {
		e := Evidence{Services: make([]Service, 200)}
		for i := range e.Services {
			e.Services[i] = Service{Port: 1000 + i, Text: strings.Repeat("0123456789abcdef", 100)}
		}
		says(&e)
		for i := range 100 {
			if d := Default().Classify(e); d.Type != want {
				t.Fatalf("look %d at a device that's %q: %q", i+1, want, d.Type)
			}
		}
	}
}

// There can be too much of the texts over mDNS too. Then it's always the same ones that are left out.
func TestTooManyTexts(t *testing.T) {
	t.Parallel()
	var e Evidence
	keys := slices.Sorted(maps.Keys(Default().keys))
	for i := range 200 {
		text := map[string]string{}
		for k, key := range keys {
			text[key] = strings.Repeat("x", 100+(i*131+k*277)%900)
		}
		e.MDNS = append(e.MDNS, MDNS{Service: "_x._tcp", Text: text})
	}
	once := newMatcher(e, Default().keys)
	texts := 0
	for _, m := range once.MDNS {
		texts += len(m.Text)
	}
	if all := 200 * len(keys); texts == 0 || texts == all {
		t.Fatalf("%d of %d texts are read, so this doesn't test anything", texts, all)
	}
	for range 100 {
		if !reflect.DeepEqual(newMatcher(e, Default().keys), once) {
			t.Fatal("the same evidence was cut in two ways")
		}
	}
}

func BenchmarkClassify(b *testing.B) {
	e := Evidence{Vendors: []string{"Example"}, Services: []Service{{Port: 80, Title: "Welcome"}, {Port: 22, Product: "OpenSSH"}}}
	for b.Loop() {
		Default().Classify(e)
	}
}

// Hostile evidence crafted with near-matches across every field stays bounded relative to plain evidence of the same
// capped size running beside it, both for Classify and for repeated MakerMatcher checks. Comparing interleaved runs
// catches backtracking or cap regressions without flaking on a busy machine.
func TestHostileEvidenceTimeBound(t *testing.T) {
	t.Parallel()
	rules := Default() // warm up once before timing
	near := strings.Repeat("Juniper Networks, Inc. Cisco IOS Software Linux FreeBSD USW- RouterOS ExtremeXOS (", 14)[:maxText]
	boring := strings.Repeat("example plain text ", 60)[:maxText]
	build := func(n int, text string, snmpDesc string) Evidence {
		e := Evidence{
			SNMP: SNMP{
				Name:        text,
				Description: snmpDesc,
				ObjectID:    "1.3.6.1.4.1.41112.1.2.3",
			},
		}
		for i := range n {
			e.Vendors = append(e.Vendors, text)
			e.Names = append(e.Names, text)
			e.DHCP = append(e.DHCP, DHCP{Class: "dhcpcd-" + text, Options: "1,121,3,6,15,108,114,119,162,252"})
			e.MDNS = append(e.MDNS, MDNS{
				Service: "_ipp._tcp",
				Name:    text,
				Text:    map[string]string{"rp": "ipp/print", "usb_mfg": text, "usb_mdl": text, "model": "MacBook" + text, "rpmd": "iPhone" + text},
			})
			e.UPnP = append(e.UPnP, UPnP{Type: "urn:schemas-upnp-org:device:MediaRenderer:1", Server: "Linux/" + text, Manufacturer: text, Model: text})
			e.Services = append(e.Services, Service{Port: 1000 + i, Protocol: "http", Title: text, Server: text, Cert: text, Text: text})
			e.Neighbors = append(e.Neighbors, Neighbor{Name: text, Description: text, Capabilities: []string{"bridge", "router"}})
			e.Answers = append(e.Answers, Answer{Maker: text, Model: text, Firmware: text})
			e.Units = append(e.Units, Unit{Model: text, Software: text})
		}
		return e
	}
	hostile := build(500, near, "Juniper Networks, Inc. "+strings.Repeat("a ", 480)+", kernel JUNOS "+strings.Repeat("1.", 20))
	plain := build(maxItems, boring, boring)

	measure := func(what string, limit float64, baseFn, hostileFn func()) {
		t.Helper()
		const rounds = 5
		baseTimes := make([]time.Duration, rounds)
		hostileTimes := make([]time.Duration, rounds)
		for i := range rounds {
			s := time.Now()
			baseFn()
			baseTimes[i] = time.Since(s)
			s = time.Now()
			hostileFn()
			hostileTimes[i] = time.Since(s)
		}
		slices.Sort(baseTimes)
		slices.Sort(hostileTimes)
		// Best hostile round against median baseline round: immune to transient scheduler stalls while
		// still catching superlinear matching or broken evidence caps in every round.
		if base, fast := baseTimes[rounds/2], hostileTimes[0]; base > 0 && float64(fast) > limit*float64(base) {
			t.Errorf("%s: hostile took %s (best of %d), baseline took %s (median) — ratio %.1fx > %.1fx",
				what, fast, rounds, base, float64(fast)/float64(base), limit)
		}
	}

	measure("Classify on hostile evidence", 8,
		func() { _ = rules.Classify(plain) },
		func() { _ = rules.Classify(hostile) },
	)

	mmPlain := NewMakerMatcher(plain, Decision{Type: "switch"})
	mmHostile := NewMakerMatcher(hostile, Decision{Type: "switch"})
	check := func(mm *MakerMatcher) {
		for range 200 {
			if _, ok := mm.ProbablyMadeBy("Ubiquiti Inc", "Ubiquiti"); !ok {
				t.Fatal("expected Ubiquiti object ID to match")
			}
			if _, ok := mm.ProbablyMadeBy("Arista Networks", "Arista"); ok {
				t.Fatal("unexpected Arista match")
			}
		}
	}
	measure("MakerMatcher on hostile evidence", 8,
		func() { check(mmPlain) },
		func() { check(mmHostile) },
	)
}

// Network gear of one maker, polled, with names that people gave it. What each device says about itself and
// has makes the difference, and not that it answers. All of them tell their neighbor that they bridge.
func TestPolledGear(t *testing.T) {
	t.Parallel()
	const under, linux, fastpath = "1.3.6.1.4.1.41112", "1.3.6.1.4.1.8072.3.2.10", "1.3.6.1.4.1.4413"
	neighbor := []Neighbor{{Name: "Example", Capabilities: []string{"bridge"}}}
	for name, tc := range map[string]struct {
		e    Evidence
		want string
	}{
		"access point":                          {Evidence{SNMP: SNMP{"Attic", "U6-Example 1.2.3", under}, Radios: true, Neighbors: neighbor}, "WAP"},
		"access point, before its interfaces":   {Evidence{SNMP: SNMP{"Attic", "U7+ 1.2.3", under}, Neighbors: neighbor}, "WAP"},
		"access point of somebody else":         {Evidence{SNMP: SNMP{"Attic", "Example 1.2.3", "1.3.6.1.4.1.32473.1"}, Radios: true, Neighbors: neighbor}, "WAP"},
		"access point that says what's plugged": {Evidence{SNMP: SNMP{"Attic", "Example 1.2.3", ""}, Radios: true, Forwards: true}, "WAP"},
		"switch":                                {Evidence{SNMP: SNMP{"Rack", "USW-Example-8, 1.2.3, Linux 3.9.8", fastpath}, Forwards: true, Ports: true, Neighbors: neighbor}, "switch"},
		"switch that doesn't tell":              {Evidence{SNMP: SNMP{"Desk", "Linux Desk 4.14.9 mips", linux}, Ports: true, Neighbors: neighbor}, "switch"},
		"gateway":                               {Evidence{SNMP: SNMP{"Door", "Ubiquiti UniFi UDM 1.2.3 Linux 4.19", linux}, Routes: true, Neighbors: neighbor}, "broadband router"},
		"gateway that says what's plugged":      {Evidence{SNMP: SNMP{"Door", "Ubiquiti UniFi UDM 1.2.3 Linux 4.19", linux}, Routes: true, Forwards: true, Ports: true}, "broadband router"},
		"gateway of somebody else":              {Evidence{SNMP: SNMP{"Door", "Example 1.2.3", ""}, Routes: true}, "router"},
		"computer":                              {Evidence{SNMP: SNMP{"U6", "Linux U6 6.1.0", linux}}, General},
		"something that only answers":           {Evidence{SNMP: SNMP{"Thing", "Example 1.2.3", ""}}, Unknown},
	} {
		if got := Default().Classify(tc.e); got.Type != tc.want {
			t.Errorf("%s: got %q (%v), want %q", name, got.Type, got.Reasons, tc.want)
		}
	}
}
