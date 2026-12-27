package classify

import (
	"bytes"
	"encoding/binary"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/melonsmasher/panoptes/internal/oui"
)

// plain returns who has the block of a locally administered address, without the bit that says so.
func plain(mac [6]byte) oui.Vendor {
	mac[0] &^= 0x02
	return oui.Embedded().Lookup(mac)
}

// Every company that a rule names is one that a device can have, as ingest stores it: in the registry, and shortened.
// Otherwise the rule never fits.
func TestRulesNameRegisteredVendors(t *testing.T) {
	t.Parallel()
	stored := map[string]bool{}
	for _, name := range registry(t) {
		stored[oui.Clean(name)] = true
	}
	names := slices.Sorted(maps.Keys(stored))
	for _, r := range Default().Rules() {
		for _, c := range []*Condition{&r.If, r.Unless} {
			if c == nil {
				continue
			}
			for _, v := range c.Vendor {
				if !slices.ContainsFunc(names, v.fits) {
					t.Errorf("rule %s names %q, and no device ever has that vendor", r.ID, v.written)
				}
			}
		}
	}
}

func TestVendorNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		written, registered string
		want                bool
	}{
		{"Dell Inc", "Dell Inc.", true},
		{"Dell Inc", "Dell EMC", false}, {"Dell Inc", "Dell'Orto S.P.A.", false},
		{"Siemens AG", "Siemens AG Austria", true}, {"FLUKE", "FLUKE CORPORATION", true},
		{"Sonos, Inc", "Sonos, Inc.", true}, {"Yamaha Corporation", "YAMAHA CORPORATION", true}, {"Yamaha Corporation", "YAMAHA MOTOR CO.,LTD", false},
		{"Canon", "CANON INC.", true}, {"Canon", "Canon Example Systems", true}, {"Canon", "Canonical Example", false},
		{"Example Mobile*", "EXAMPLE MOBILECOMM CORP.,LTD", true},
	} {
		var v vendors
		if err := yaml.Unmarshal([]byte(strconv.Quote(tc.written)), &v); err != nil {
			t.Fatal(err)
		}
		if got := v.fit(oui.Clean(tc.registered)); got != tc.want {
			t.Errorf("%q fits %q: %t", tc.written, tc.registered, got)
		}
	}
	if (vendors{}).fit("") || (vendors{{words: compile("x"), written: "Inc"}}).fit("") {
		t.Error("something fits no name")
	}
}

// ours returns a locally administered address in a block of a company's.
func ours(t *testing.T, maker string) (oui.Vendor, [6]byte) {
	t.Helper()
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 50_000_000 {
		if mac := madeUp(rnd); plain(mac).Registered == maker {
			return plain(mac), mac
		}
	}
	t.Fatalf("%s has no block", maker)
	return oui.Vendor{}, [6]byte{}
}

// madeUp returns an address as phones make them up: 46 random bits.
func madeUp(rnd *rand.Rand) (mac [6]byte) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], rnd.Uint64())
	copy(mac[:], b[:])
	mac[0] = mac[0]&^0x01 | 0x02
	return mac
}

// registry returns who has which block, by its first digits.
func registry(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile("../oui/registry.txt")
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{}
	for line := range strings.Lines(string(raw)) {
		if digits, name, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "\t"); ok && line[0] != '#' {
			all[digits] = name
		}
	}
	return all
}

// Every company in the list is in the registry, and only once in the list.
func TestMakersAreRegistered(t *testing.T) {
	t.Parallel()
	names := slices.Compact(slices.Sorted(maps.Values(registry(t))))
	for i, m := range makers() {
		for _, p := range m.Registered {
			if !slices.ContainsFunc(names, p.MatchString) {
				t.Errorf("nobody has registered anything as %q", p)
			}
		}
		for _, n := range names {
			if m.Registered.fit(n) && GearMaker(n) != m.Name {
				t.Errorf("registered name %q returned maker %q, want %q", n, GearMaker(n), m.Name)
			}
			if m.Registered.fit(n) && makerOf(n) != &makers()[i] {
				t.Errorf("%q is in the list twice", n)
			}
		}
	}
	for _, n := range []string{"Apple, Inc.", "Samsung Electronics Co.,Ltd", "Huawei Device Co., Ltd.", "Intel Corporate", "Raspberry Pi Trading Ltd", "", "Private"} {
		if MakesNetworkGear(n) || GearMaker(n) != "" {
			t.Errorf("%q makes network gear", n)
		}
	}
	for _, bad := range []string{"- {registered: Example}", "- {says: Example}", "- {registered: Example, says: Example, color: red}", "- {registered: Example, says: '*'}", "- {registered: Example, says: Example, enterprise: many}"} {
		if _, err := loadMakers([]byte(bad)); err == nil {
			t.Errorf("%s is a maker", bad)
		}
	}
}

func TestProbablyMadeBy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		what, registered string
		e                Evidence
		want             string // "": nobody knows
	}{
		{"nothing but the address", "Ubiquiti Inc", Evidence{}, ""},
		{"another address of theirs", "Ubiquiti Inc", Evidence{Vendors: []string{"Ubiquiti"}}, `vendor "Ubiquiti"`},
		{"another address of somebody else's", "Ubiquiti Inc", Evidence{Vendors: []string{"Netgear"}}, ""},
		{"UPnP", "Ubiquiti Inc", Evidence{UPnP: []UPnP{{Type: "x"}, {Manufacturer: "Ubiquiti Networks"}}}, `upnp.manufacturer "Ubiquiti Networks"`},
		{"UPnP of somebody else's", "Ubiquiti Inc", Evidence{UPnP: []UPnP{{Manufacturer: "NETGEAR"}}}, ""},
		{"UPnP's model", "NETGEAR", Evidence{UPnP: []UPnP{{Model: "Nighthawk X4"}}}, `upnp.model "Nighthawk X4"`},
		{"LLDP", "Cisco Systems, Inc", Evidence{Neighbors: []Neighbor{{Description: "Cisco IOS Software"}}}, `lldp.description "Cisco IOS Software"`},
		{"an object ID", "Ubiquiti Inc", Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.41112"}}, `snmp.object_id "1.3.6.1.4.1.41112"`},
		{"an object ID that begins alike", "Cisco Systems, Inc", Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.99.1"}}, ""},
		{"an object ID of nobody's", "Cisco Systems, Inc", Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.2.9"}}, ""},
		{"Net-SNMP, with a description", "Ubiquiti Inc", Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.8072.3.2.10", Description: "UniFi Example"}}, `snmp.description "UniFi Example"`},
		{"a forwarded web page", "Ubiquiti Inc", Evidence{Services: []Service{{Port: 443, Title: "UniFi OS", Behind: true}}}, ""},
		{"a web page", "Ubiquiti Inc", Evidence{Services: []Service{{Port: 443, Title: "UniFi OS"}}}, `title "UniFi OS"`},
		{"a certificate", "Fortinet, Inc.", Evidence{Services: []Service{{Port: 443, Cert: "CN=x,O=Fortinet"}}}, `cert "CN=x,O=Fortinet"`},
		{"a gateway over UPnP", "Ubiquiti Inc", Evidence{UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}}, `upnp.type "urn:schemas-upnp-org:device:InternetGatewayDevice:1"`},
		{"something that says it routes, as computers with containers do", "Ubiquiti Inc", Evidence{Neighbors: []Neighbor{{Capabilities: []string{"bridge", "router"}}}}, ""},
		{"one that routes", "Ubiquiti Inc", Evidence{Routes: true}, "routes"},
		{"an eye's default gateway", "Ubiquiti Inc", Evidence{Gateway: true, Randomized: true}, "gateway"},
		{"a phone that an eye goes through", "Ubiquiti Inc", Evidence{Gateway: true, Randomized: true, DHCP: []DHCP{{Class: "android-dhcp-14"}}}, ""},
		{"a computer that an eye goes through", "Ubiquiti Inc", Evidence{Gateway: true, Services: []Service{{Port: 22, OS: "Debian"}}}, ""},
		{"a company that makes no network gear", "Apple, Inc.", Evidence{Vendors: []string{"Apple"}, Routes: true, UPnP: []UPnP{{Manufacturer: "Apple"}}}, ""},
		{"a phone that says so", "Ubiquiti Inc", Evidence{Randomized: true, DHCP: []DHCP{{Class: "android-dhcp-14"}}, UPnP: []UPnP{{Manufacturer: "Ubiquiti"}}}, ""},
		{"a computer that routes", "Ubiquiti Inc", Evidence{Routes: true, SNMP: SNMP{ObjectID: "1.3.6.1.4.1.8072.3.2.10"}}, ""},
		{"a computer that's a gateway over UPnP", "Ubiquiti Inc", Evidence{UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}, Services: []Service{{Port: 22, OS: "Debian"}}}, ""},
		{"a tablet that shares its connection", "Ubiquiti Inc", Evidence{Names: []string{"iPad"}, UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}}, ""},
		{"a maker of phones, of an unknown device", "HUAWEI TECHNOLOGIES CO.,LTD", Evidence{UPnP: []UPnP{{Manufacturer: "Huawei"}}}, ""},
		{"a maker of phones, of a gateway", "HUAWEI TECHNOLOGIES CO.,LTD", Evidence{UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1", Manufacturer: "Huawei"}}}, `upnp.manufacturer "Huawei"`},
	} {
		got, ok := ProbablyMadeBy(tc.registered, oui.Clean(tc.registered), tc.e, Default().Classify(tc.e))
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("%s: %q, %t; want %q", tc.what, got, ok, tc.want)
		}
	}
	if got, ok := ProbablyMadeBy("Ubiquiti Inc", "Ubiquiti", Evidence{Neighbors: []Neighbor{{Description: "UniFi " + strings.Repeat("é", maxText)}}}, Decision{}); !ok || len(got) > 2*maxShown {
		t.Errorf("a long text gives %d bytes", len(got))
	}
}

// madeGear returns the names for which MakesNetworkGear is true. Asking it for millions of addresses takes too long.
func madeGear(t *testing.T) map[string]bool {
	t.Helper()
	made := map[string]bool{}
	for _, name := range registry(t) {
		if _, ok := made[name]; !ok {
			made[name] = MakesNetworkGear(name)
		}
	}
	return made
}

// How often the block of a made-up address belongs to a company in the list by chance. That's what the second sign is
// for. It's worked out from the registry, and then tried with random addresses.
func TestRandomMACsByChance(t *testing.T) {
	t.Parallel()
	share := 0.0
	for digits, name := range registry(t) {
		if first, err := strconv.ParseUint(digits[:2], 16, 8); err == nil && first&0x03 == 0 && MakesNetworkGear(name) {
			share += math.Pow(2, float64(48-4*len(digits))) / math.Pow(2, 46) // of the 48 bits, two aren't random
		}
	}
	const tries = 1_000_000
	rnd := rand.New(rand.NewPCG(3, 5))
	made := madeGear(t)
	hits := 0
	for range tries {
		if made[plain(madeUp(rnd)).Registered] {
			hits++
		}
	}
	got := float64(hits) / tries
	t.Logf("by the registry, 1 in %.0f; of %d random addresses, %d: 1 in %.0f", 1/share, tries, hits, 1/got)
	if share < 1.0/2000 || share > 1.0/500 || got < share*0.9 || got > share*1.1 {
		t.Errorf("by the registry it's %g, and with random addresses %g", share, got)
	}
}

// phones are what telephones, tablets and laptops with a made-up address show of themselves. The last ones go further
// than any that's known: they're named after network gear, or share their connection.
var phones = map[string]Evidence{
	"nothing at all":   {},
	"Android":          {DHCP: []DHCP{{Class: "android-dhcp-15", Options: "1,3,6,15,26,28,51,58,59,43,114,108"}}, Names: []string{"Pixel-9"}},
	"iPhone":           {DHCP: []DHCP{{Options: "1,121,3,6,15,108,114,119,252"}}, Names: []string{"iPhone"}, MDNS: []MDNS{{Service: "_companion-link._tcp", Name: "x", Text: map[string]string{"rpmd": "iPhone16,1"}}}, Services: []Service{{Port: 62078}}},
	"iPad":             {DHCP: []DHCP{{Options: "1,121,3,6,15,119,252"}}, Names: []string{"iPad"}},
	"Windows laptop":   {DHCP: []DHCP{{Class: "MSFT 5.0"}}, Names: []string{"LAPTOP-ABC1234"}, Services: []Service{{Port: 135}, {Port: 445}, {Port: 3389, Protocol: "rdp"}}},
	"Mac":              {DHCP: []DHCP{{Options: "1,121,3,6,15,108,114,119,252,95,44,46"}}, Names: []string{"MacBook-Air"}},
	"Linux laptop":     {DHCP: []DHCP{{Options: "1,2,6,12,15,26,28,121,3,33,40,41,42,119,249,252,17"}}, Services: []Service{{Port: 22, Product: "OpenSSH", OS: "Ubuntu"}}},
	"plays media":      {DHCP: []DHCP{{Class: "android-dhcp-14"}}, UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:MediaRenderer:1", Manufacturer: "Xiaomi", Model: "Redmi Note"}}},
	"Huawei, silent":   {UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:MediaServer:1", Manufacturer: "Huawei"}}},
	"called router":    {DHCP: []DHCP{{Class: "android-dhcp-14"}}, Names: []string{"router", "UniFi", "cisco-ap"}},
	"shares its link":  {DHCP: []DHCP{{Class: "android-dhcp-14"}}, Services: []Service{{Port: 53}, {Port: 67, UDP: true}}, Routes: true},
	"an eye's hotspot": {DHCP: []DHCP{{Class: "android-dhcp-14"}}, Gateway: true},
	"a hotspot app":    {DHCP: []DHCP{{Class: "android-dhcp-14"}}, UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1", Manufacturer: "Ubiquiti"}}},
}

// No phone gets a maker by chance: each kind is tried with a million random addresses.
func TestPhonesNeverGetAMaker(t *testing.T) {
	t.Parallel()
	made := madeGear(t)
	for what, e := range phones {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			e.Randomized = true
			d := Default().Classify(e)
			rnd := rand.New(rand.NewPCG(7, uint64(len(what))))
			close := 0
			for range 1_000_000 {
				v := plain(madeUp(rnd))
				if !made[v.Registered] {
					continue
				}
				close++
				if because, ok := ProbablyMadeBy(v.Registered, v.Name, e, d); ok {
					t.Fatalf("it's probably made by %s, because of %s", v.Name, because)
				}
			}
			if close == 0 {
				t.Error("no address was even close, so this shows nothing")
			}
		})
	}
	// And the same addresses do get one at a gateway, so the test isn't blind.
	v, mac := ours(t, "Ubiquiti Inc")
	if _, ok := ProbablyMadeBy(v.Registered, v.Name, Evidence{UPnP: []UPnP{{Manufacturer: "Ubiquiti Networks"}}}, Decision{}); !ok {
		t.Errorf("a gateway with the address %x isn't Ubiquiti's", mac)
	}
}

// Every company in the table has a block of addresses. Otherwise its line does nothing, or has a typo.
func TestCompaniesAreRegistered(t *testing.T) {
	t.Parallel()
	c, err := loadCompanies(companyFile)
	if err != nil {
		t.Fatal(err)
	}
	stored := map[string]bool{}
	for _, name := range registry(t) {
		stored[strings.ToLower(oui.Clean(name))] = true
	}
	names := slices.Collect(maps.Keys(stored))
	for _, r := range c.registered {
		start, all := strings.CutSuffix(strings.ToLower(r), "*")
		if !all && !stored[strings.ToLower(oui.Clean(r))] || all && !slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, start) }) {
			t.Errorf("nobody has registered an address as %q", r)
		}
	}
	for registered, want := range map[string]company{
		"Lenovo Mobile Communication Technology": {"Lenovo", "docks", ""}, "Bosch Rexroth (Changzhou)": {"Bosch Rexroth", "own", "specialized"},
		"Robert Bosch GmbH AnP": {"Bosch", "own", "specialized"}, "Dell'Orto": {}, "Square D": {}, "Sharp": {"Sharp", "cards", ""}, "Vestel Elektronik": {"Vestel", "parts", "media device"},
		"Nokia Solutions and Networks": {"Nokia", "own", ""}, "Tclone": {}, "": {},
		"Tokyo Electric": {"Toshiba", "own", "printer"}, "Tokyo Electron Device": {}, "S2 Security": {"LenelS2", "own", "security-misc"}, "Paradox Engineering": {},
		"RISCO": {"RISCO", "own", "security-misc"}, "ATEN International": {"ATEN", "docks", ""}, "KMC Controls": {"KMC Controls", "parts", "specialized"}, "Ultratec": {"Ultratec", "own", "VoIP phone"},
		"ZBD Displays": {"Displaydata", "own", "specialized"}, "SECO": {"SECO", "parts", ""}, "SECO-LARM USA": {"SECO-LARM", "own", "security-misc"}, "Mercury Security": {"Mercury Security", "parts", "security-misc"}, "CLARIION": {"EMC", "own", "storage-misc"},
		"Lava Computer Mfg": {"LAVA Computer", "docks", ""}, "Invensys Controls UK": {"Invensys", "parts", "specialized"}, "Shenzhen Xinguodu Technology": {"NEXGO", "own", "specialized"},
	} {
		if got := c.of(registered); got != want {
			t.Errorf("%q is %+v, want %+v", registered, got, want)
		}
	}
	for registered, want := range map[string]string{
		"Murata Manufacturing": "Murata", "FN-LINK Technology": "Fn-Link", "Hon Hai Precision": "Foxconn", "Espressif Systems (Singapore)": "Espressif", "Intel": "Intel", // builds for others
		"TP-Link Systems":    "TP-Link", // its cards are in anybody's computer
		"Brother Industries": "", "Dell": "", "VMware": "", "Tokyo Electron Device": "", "": "",
		"AWIND": "AWIND", "Shenzhen MTC": "MTC",
	} {
		if got := PartBy(registered); got != want {
			t.Errorf("a part by %q is by %q, want %q", registered, got, want)
		}
		if want != "" && want != "TP-Link" && c.of(registered).name != "" {
			t.Errorf("%q is taken for the maker", registered)
		}
	}
	for _, bad := range []string{"- {of: x, own: {A: }, others: {B: A}}", "- {of: x, is: toaster, own: {A: }}", "- {of: x, own: {A: One, B: ONE}}", "- {of: x, mine: {A: }}"} {
		if _, err := loadCompanies([]byte(bad)); err == nil {
			t.Errorf("%s is loaded", bad)
		}
	}
}

// Nobody updates OpenSSH on an access point by itself. On a computer they do, whatever it's there for.
func TestFirmwareOf(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		typ, maker string
		probably   bool
		system     string
		want       Comes
	}{
		"a printer of a company that sold computers":         {"printer", "Toshiba", false, "", WithFirmware},
		"a computer of the same company":                     {"general purpose", "Toshiba", false, "", NoFirmware},
		"a camera of nobody's":                               {"webcam", "", false, "", WithFirmware},
		"a camera that's a Raspberry Pi":                     {"webcam", "Raspberry Pi", false, "", NoFirmware},
		"a camera with Debian":                               {"webcam", "", false, "debian", NoFirmware},
		"a camera with some Linux":                           {"webcam", "", false, "linux", WithFirmware},
		"an access point with OpenWrt":                       {"WAP", "Extreme Networks", false, "openwrt", NoFirmware},
		"by its maker, whatever it is":                       {"", "Extreme Networks", false, "exos", WithFirmware},
		"by its maker, which is probable":                    {"", "Extreme Networks", true, "", WithFirmware},
		"a computer, if the maker is only probable":          {"general purpose", "Extreme Networks", true, "", NoFirmware},
		"what looks like a computer, and the maker is known": {"general purpose", "Extreme Networks", false, "", WithFirmware},
		"an access point, whoever has probably made it":      {"WAP", "Dell", true, "", WithFirmware},
		"a router that's a computer":                         {"router", "Dell", false, "", NoFirmware},
		"a router of a network company":                      {"router", "Extreme Networks", true, "", WithFirmware},
		"a firewall of nobody's":                             {"firewall", "", false, "", NoFirmware},
		"storage":                                            {"storage-misc", "", false, "", MaybeWithFirmware},
		"storage of a company that makes only that":          {"storage-misc", "Synology", false, "dsm", MaybeWithFirmware},
		"storage that's a server":                            {"storage-misc", "Dell", false, "ubuntu", NoFirmware},
		"nothing is known":                                   {"", "", false, "", NoFirmware},
	} {
		if got := FirmwareOf(tt.typ, tt.maker, tt.probably, tt.system); got != tt.want {
			t.Errorf("%s: %d, want %d", name, got, tt.want)
		}
	}
	for _, typ := range withFirmware {
		if known, ok := ParseType(typ); !ok || known != typ {
			t.Errorf("there's no type %q", typ)
		}
	}
	for _, key := range withPackages {
		if SystemName(key) == "" {
			t.Errorf("there's no system %q", key)
		}
	}
}

// On a computer, a distribution's software is on it because somebody has installed that. On a switch, it's the maker's.
func TestMakesAppliances(t *testing.T) {
	t.Parallel()
	for maker, want := range map[string]bool{
		"Extreme Networks": true, "Axis": true, "Infortrend": true, "Raritan": true, "Rauland": true, "Polycom": true, "Hikvision": true, "Synology": true, "QNAP": true, "Fortinet": true, "Canon": true, "Meraki": true,
		"Dell": false, "HP": false, "HPE": false, "Hewlett Packard Enterprise": false, "Lenovo": false, "Fujitsu": false, "Supermicro": false, "Apple": false, "Samsung": false, "OnLogic": false, "Wyse": false,
		"Cisco": false, "Huawei": false, "Advantech": false, "Toshiba": false, // some of what they sell is a computer
		"Raspberry Pi": false, "VMware": false, "Intel": false, "Example": false, "": false,
	} {
		if got := MakesAppliances(maker); got != want {
			t.Errorf("%q makes appliances: %t, want %t", maker, got, want)
		}
	}
	for _, name := range servers {
		if knownCompanies().called(name) != name {
			t.Errorf("nobody is called %q", name)
		}
	}
	for _, group := range computers {
		if !bytes.Contains(companyFile, []byte("- of: "+group+"\n")) {
			t.Errorf("there's no group %q", group)
		}
	}
}
