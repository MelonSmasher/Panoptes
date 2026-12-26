package classify

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// told is how facts are written in these tests: "Ubiquiti, USW-Example-8, 1.2.3, unifi on linux 3.9.8". What isn't
// certain has a question mark, and several values are in brackets.
func told(d Decision) string {
	var out []string
	for _, name := range []string{Maker, Model, Firmware, OS} {
		f := d.Fact(name)
		if f == nil {
			out = append(out, "-")
			continue
		}
		s := f.Value
		if len(f.Several) > 0 {
			s = "[" + strings.Join(f.Several, " ") + "]"
		}
		if f.Probably {
			s += "?"
		}
		if f.Version != "" {
			s += " " + f.Version
		}
		if f.On != "" {
			s = strings.TrimSpace(s + " on " + f.On + " " + f.OnVersion)
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestFactsOfPolledDevices(t *testing.T) {
	t.Parallel()
	const linux = "1.3.6.1.4.1.8072.3.2.10"
	unit := func(model, software string) Unit { return Unit{Model: model, Software: software} }
	for name, tc := range map[string]struct {
		snmp  SNMP
		units []Unit
		want  string
	}{
		"nothing":                                  {SNMP{}, nil, "-, -, -, -"},
		"switch that another company sold":         {SNMP{Description: "Juniper Networks, Inc. DELL J-EX4200-24T internet router, kernel JUNOS 9.8R7.6 #0: 2020-01-05 10:00:00 UTC builder@example"}, nil, "Dell, J-EX4200-24T?, 9.8R7.6, junos 9.8R7.6"},
		"Dell switch with comma after firmware":    {SNMP{Description: "Juniper Networks, Inc. DELL J-EX4200-24T internet router, kernel JUNOS 9.8R7.6, Build date: 2011"}, nil, "Dell, J-EX4200-24T?, 9.8R7.6, junos 9.8R7.6"},
		"Juniper without model before internet":    {SNMP{Description: "Juniper Networks, Inc. internet router, kernel JUNOS 98.7R6-S5.4, Build date: 2021"}, nil, "Juniper, -, 98.7R6-S5.4, junos 98.7R6-S5.4"},
		"Linux host named junos-backup":            {SNMP{Description: "Linux junos-backup 6.1.0-18-amd64 #1 SMP x86_64", ObjectID: linux}, nil, "-, -, -, linux 6.1.0-18-amd64"},
		"Linux host named routeros":                {SNMP{Description: "Linux routeros 6.1.0-18-amd64 #1 SMP x86_64", ObjectID: linux}, nil, "-, -, -, linux 6.1.0-18-amd64"}, //nolint:misspell // its name
		"router's system on a computer":            {SNMP{Description: "RouterOS x86"}, nil, "-, -, -, routeros"},                                                             //nolint:misspell // its name
		"RouterOS x86 with MikroTik number":        {SNMP{Description: "RouterOS x86", ObjectID: "1.3.6.1.4.1.14988.1"}, nil, "-, -, -, routeros"},                            //nolint:misspell // its name
		"RouterOS x86 with version":                {SNMP{Description: "RouterOS x86 7.24.2 (stable)"}, nil, "-, -, -, routeros 7.24.2"},                                      //nolint:misspell // its name
		"RouterOS CHR with version":                {SNMP{Description: "RouterOS CHR 7.24.2"}, nil, "-, -, -, routeros 7.24.2"},                                               //nolint:misspell // its name
		"RouterOS CHR with MikroTik number":        {SNMP{Description: "RouterOS CHR", ObjectID: "1.3.6.1.4.1.14988.1"}, nil, "-, -, -, routeros"},                            //nolint:misspell // its name
		"not a UniFi access point":                 {SNMP{Description: "E700 1.2.3", ObjectID: "1.3.6.1.4.1.32473.1"}, nil, "-, -, -, -"},
		"Ubiquiti UISP under enterprise number":    {SNMP{Description: "UISP-R 1.2.3", ObjectID: "1.3.6.1.4.1.41112"}, nil, "Ubiquiti?, -, -, -"},
		"Ubiquiti U-model under enterprise number": {SNMP{Description: "U-Example-Pro 1.2.3", ObjectID: "1.3.6.1.4.1.41112"}, nil, "Ubiquiti, U-Example-Pro?, 1.2.3, -"},
		"Linux host with digits and no hash":       {SNMP{Description: "Linux node01 5.15.0 x86_64", ObjectID: linux}, nil, "-, -, -, linux 5.15.0"},
		"FreeBSD host with digits":                 {SNMP{Description: "FreeBSD fw01 13.2-RELEASE amd64"}, nil, "-, -, -, freebsd 13.2"},
		// Its maker's name for it in the ENTITY-MIB isn't the one on the box.
		"UniFi switch":                    {SNMP{Description: "USW-Example-8-PoE, 1.2.3.4, Linux 3.9.8", ObjectID: "1.3.6.1.4.1.4413"}, []Unit{unit("UBNT-EX8", "1.2.3.4")}, "Ubiquiti, USW-Example-8-PoE?, 1.2.3.4, unifi 1.2.3.4 on linux 3.9.8"},
		"Extreme switch":                  {SNMP{Description: "ExtremeXOS (X000-24t) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020", ObjectID: "1.3.6.1.4.1.1916.2.9999"}, []Unit{{"X000-24t", "", "800999-00-01"}}, "Extreme Networks, X000-24t, 30.9.8.7, exos 30.9.8.7"},
		"Extreme switch, not yet read":    {SNMP{Description: "ExtremeXOS (X000-24p) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, nil, "Extreme Networks, X000-24p?, 30.9.8.7, exos 30.9.8.7-patch1-2"},
		"Extreme with uplinks":            {SNMP{Description: "ExtremeXOS (X000-24x-1q-2c) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, nil, "Extreme Networks, X000-24x-1q-2c?, 30.9.8.7, exos 30.9.8.7"},
		"Extreme, Switch Engine":          {SNMP{Description: "ExtremeXOS (0000-16P-4XE-SwitchEngine) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, nil, "Extreme Networks, 0000-16P-4XE?, 30.9.8.7, exos 30.9.8.7"},
		"Extreme, by its new name":        {SNMP{Description: "Extreme Networks Switch Engine (0000-24P-8XE) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, nil, "Extreme Networks, 0000-24P-8XE?, 30.9.8.7, exos 30.9.8.7"},
		"Extreme stack, not yet read":     {SNMP{Description: "ExtremeXOS (Stack) version 30.9.8.7 30.9.8.7-patch1-2 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, nil, "Extreme Networks, -, 30.9.8.7, exos 30.9.8.7-patch1-2"},
		"Extreme stack":                   {SNMP{Description: "ExtremeXOS (Stack) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020"}, []Unit{{"0000-48P-4X", "", "800999-00-01"}, {"0000-48P-4X", "", "800999-00-02"}}, "Extreme Networks, 0000-48P-4X, 30.9.8.7, exos 30.9.8.7"},
		"UniFi access point":              {SNMP{Description: "U7+ 1.2.3.4", ObjectID: "1.3.6.1.4.1.41112"}, nil, "Ubiquiti, U7+?, 1.2.3.4, unifi 1.2.3.4"},
		"UniFi gateway":                   {SNMP{Description: "Ubiquiti UniFi UDM-Example 1.2.3 Linux 4.19.0 al000", ObjectID: linux}, nil, "Ubiquiti, UDM-Example?, 1.2.3, unifi 1.2.3 on linux 4.19.0"},
		"old switch that only says Linux": {SNMP{Description: "Linux floor-2 4.14.9 #0 SMP Sun Jan 5 10:00:00 2020 mips", ObjectID: linux}, nil, "-, -, -, linux 4.14.9"},
		"computer that's called like one": {SNMP{Name: "U6", Description: "Linux U6 6.1.0-18-amd64 #1 SMP x86_64", ObjectID: linux}, nil, "-, -, -, linux 6.1.0-18-amd64"},
		"Cisco switch":                    {SNMP{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)", ObjectID: "1.3.6.1.4.1.9.1.1208"}, []Unit{unit("WS-C2960X-48FPS-L", "15.9(8)E7")}, "Cisco, WS-C2960X-48FPS-L, 15.9(8)E7, cisco-ios 15.9(8)E7"},
		"stack of two of the same":        {SNMP{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)"}, []Unit{unit("WS-C2960X-48FPS-L", "15.9(8)E7"), unit("WS-C2960X-48FPS-L", "15.9(8)E7")}, "Cisco, WS-C2960X-48FPS-L, 15.9(8)E7, cisco-ios 15.9(8)E7"},
		"stack during an upgrade":         {SNMP{Description: "Juniper Networks, Inc. ex3400-48p Ethernet Switch, kernel JUNOS 98.7R6-S5.4, Build date: 2021"}, []Unit{unit("EX3400-48P", "98.7R6-S5.4"), unit("EX3400-24T", "18.4R2"), unit("EX3400-48P", "")}, "Juniper, [EX3400-24T EX3400-48P], [18.4R2 98.7R6-S5.4], junos"},
		"somebody else's switch":          {SNMP{Description: "Example 24-port Smart Switch, 6.3", ObjectID: "1.3.6.1.4.1.32473.1"}, nil, "-, -, -, -"},
		"one that has its chip's number":  {SNMP{Description: "Example 24-port Smart Switch", ObjectID: "1.3.6.1.4.1.4413.1"}, nil, "-, -, -, -"},
		"ENTITY-MIB under a chip maker":   {SNMP{Description: "Example 24-port Smart Switch", ObjectID: "1.3.6.1.4.1.4413.1"}, []Unit{unit("BRD-24", "1.2.3")}, "-, BRD-24?, 1.2.3, -"},
		"one of a known maker":            {SNMP{Description: "Example 24-port Smart Switch", ObjectID: "1.3.6.1.4.1.11863.5.1"}, []Unit{unit("EX-24", "")}, "TP-Link?, EX-24, -, -"},
		"firewall on FreeBSD":             {SNMP{Description: "pfSense fw.example.org 2.4.5-RELEASE FreeBSD 11.3-STABLE amd64"}, nil, "-, -, 2.4.5-RELEASE, pfsense 2.4.5 on freebsd 11.3-STABLE"},
		"stack of its maker's":            {SNMP{Description: "Ruckus Wireless, Inc. Stacking System ICX0000-48-POE, IronWare Version 09.8.76aT543 Compiled on Jan 05 2020"}, nil, "Ruckus, -, 09.8.76aT543, ironware 09.8.76a"},
		"model that isn't tried":          {SNMP{Description: "Meraki MS000-8P Cloud Managed PoE Switch"}, nil, "Meraki, MS000-8P?, -, -"},
		"one that says it elsewhere too":  {SNMP{Description: "Meraki MS000-8P Cloud Managed PoE Switch"}, []Unit{unit("MS000-8P-HW", "")}, "Meraki, MS000-8P-HW, -, -"},
		"Arista switch":                   {SNMP{Description: "Arista Networks EOS version 4.98.7F running on an Arista Networks DCS-7050TX-64"}, nil, "Arista, DCS-7050TX-64?, 4.98.7F, eos 4.98.7F"},
		"Arista switch with ENTITY-MIB":   {SNMP{Description: "Arista Networks EOS version 4.98.7F running on an Arista Networks DCS-7050TX-64", ObjectID: "1.3.6.1.4.1.30065.1.3011.7050"}, []Unit{unit("DCS-7050TX-64", "")}, "Arista, DCS-7050TX-64, 4.98.7F, eos 4.98.7F"},
		"Palo Alto's firewall":            {SNMP{Description: "Palo Alto Networks PA-000 series firewall", ObjectID: "1.3.6.1.4.1.25461.2.3.99"}, []Unit{unit("PA-000", "98.7.6-h5")}, "Palo Alto Networks, PA-000, 98.7.6-h5, pan-os 98.7.6-h5"},
		"UPS with APC's second card":      {SNMP{Description: "APC Web/SNMP Management Card (MB:v9.8.0 PF:v9.8.7 PN:apc_hw05_aos_987.bin AF1:v9.8.6 AN1:apc_hw05_sumx_986.bin MN:AP0000 HR:08 SN: 0A0000A00000 MD:01/05/2020) (Embedded PowerNet SNMP Agent SW v2.2 compatible)", ObjectID: "1.3.6.1.4.1.318.1.3.27"}, nil, "APC, AP0000?, 9.8.7, apc-card-2 9.8.7"},
		"UPS with APC's third card":       {SNMP{Description: "APC Web/SNMP Management Card (MB:v9.8.0 PF:v9.8.7.6 PN:apc_hw21_aos_9.8.7.6.bin AF1:v9.8.7.5 AN1:apc_hw21_su_9.8.7.5.bin MN:AP0001 HR:03 SN: 0A0000A00001 MD:01/05/2020)", ObjectID: "1.3.6.1.4.1.318.1.3.27"}, nil, "APC, AP0001?, 9.8.7.6, apc-card-3 9.8.7.6"},
		"UPS with APC's first card":       {SNMP{Description: "APC Web/SNMP Management Card (MB:v9.8.0 PF:v9.8.7.a PN:apc_hw02_aos_987.bin AF1:v9.8.6 AN1:apc_hw02_sumx_986.bin MN:AP0002 HR:A10 SN: 0A0000A00002 MD:01/05/2020)"}, nil, "APC, AP0002?, 9.8.7.a, -"},
		"APC's card, and nothing else":    {SNMP{Description: "APC Web/SNMP Management Card", ObjectID: "1.3.6.1.4.1.318.1.3.27"}, nil, "-, -, -, -"},
		"NetBotz":                         {SNMP{Description: "Schneider Electric NetBotz 999 9.8.7.65"}, nil, "APC, NetBotz 999?, 9.8.7.65, -"},
		"known by its number":             {SNMP{Description: "attic", ObjectID: "1.3.6.1.4.1.14988.1"}, nil, "MikroTik, -, -, routeros"}, //nolint:misspell // its name
		"no version where one should be":  {SNMP{Description: "U6 something else"}, nil, "-, -, -, -"},
		"NetApp's storage":                {SNMP{Description: "NetApp Release 9.87.6P54: Sun Jan 05 10:00:00 UTC 2020", ObjectID: "1.3.6.1.4.1.789.2.5"}, nil, "NetApp, -, 9.87.6P54, ontap 9.87.6P54"},
		"NetApp's older system":           {SNMP{Description: "NetApp Release 8.9.8P7 7-Mode: Sun Jan 5 10:00:00 PST 2020", ObjectID: "1.3.6.1.4.1.789.2.5"}, nil, "NetApp, -, 8.9.8P7, -"},
		"Isilon with its host's name":     {SNMP{Description: "Isilon OneFS vault-1 v9.8.7.6 Isilon OneFS v9.8.7.6 B_9_8_7_654(RELEASE) amd64"}, nil, "Dell, -, 9.8.7.6, onefs 9.8.7.6"},
		"Isilon with its cluster's":       {SNMP{Description: "VAULT-1-1 1234567890 Isilon OneFS v9.8.7.6"}, nil, "Dell, -, 9.8.7.6, onefs 9.8.7.6"},
		"Data Domain":                     {SNMP{Description: "Data Domain OS 9.8.7.6-543210"}, nil, "Dell, -, 9.8.7.6-543210, dd-os 9.8.7.6"},
		"FlashArray":                      {SNMP{Description: "Pure Storage ExampleB, Purity//FA 9.8.7"}, nil, "Pure Storage, -, 9.8.7, purity-fa 9.8.7"},
		"TrueNAS SCALE":                   {SNMP{Description: "TrueNAS-SCALE-98.76.5.4. Hardware: x86_64 Example CPU @ 3.60GHz. Software: Linux 6.98.76-production+truenas (revision #1 SMP PREEMPT_DYNAMIC Sun Jan  5 10:00:00 UTC 2020)", ObjectID: linux}, nil, "-, -, 98.76.5.4, truenas-scale 98.76.5.4 on linux 6.98.76-production+truenas"},
		"TrueNAS, which was SCALE":        {SNMP{Description: "TrueNAS-98.76.5. Hardware: x86_64 Example CPU @ 3.20GHz. Software: Linux 6.98.76-production+truenas (revision #1 SMP PREEMPT_DYNAMIC Sun Jan  5 10:00:00 UTC 2020)", ObjectID: linux}, nil, "-, -, 98.76.5, truenas-scale 98.76.5 on linux 6.98.76-production+truenas"},
		"TrueNAS CORE":                    {SNMP{Description: "TrueNAS-13.98-U7.6 (0123abcdef). Hardware: amd64 Example CPU @ 2.13GHz running at 2133 MHz. Software: FreeBSD 13.98-RELEASE-p7 (revision 199506)"}, nil, "-, -, 13.98-U7.6, truenas 13.98-U7.6 on freebsd 13.98-p7"},
		"FreeNAS":                         {SNMP{Description: "FreeNAS-11.98-U7.6 (0123abcdef). Hardware: amd64 Example CPU @ 3.10GHz running at 3095. Software: FreeBSD 11.98-RELEASE-p7 (revision 199506)"}, nil, "-, -, 11.98-U7.6, truenas 11.98-U7.6 on freebsd 11.98-p7"},
		"SonicWall":                       {SNMP{Description: "SonicWALL TZ 999 wireless-N (SonicOS Enhanced 9.8.7.6-54n)", ObjectID: "1.3.6.1.4.1.8741.1"}, nil, "SonicWall, TZ 999 wireless-N?, 9.8.7.6-54n, sonicos 9.8.7.6-54n"},
		"SonicWall, its bracket left out": {SNMP{Description: "SonicWALL NSA 9999 (SonicOS Enhanced 9.8.7.65-43o"}, nil, "SonicWall, NSA 9999?, 9.8.7.65-43o, sonicos 9.8.7.65-43o"},
		// Its builds aren't those that SonicWall's notices speak of, so only the numbers before them are its version.
		"SonicWall, version 7":        {SNMP{Description: "SonicWALL TZ 998 (SonicOS 9.8.7-R6543)"}, nil, "SonicWall, TZ 998?, 9.8.7-R6543, sonicos 9.8.7"},
		"SonicWall for remote access": {SNMP{Description: "Dell SonicWALL SRA 9999 ( 9.8.7.6-54sv)"}, nil, "SonicWall, SRA 9999?, 9.8.7.6-54sv, -"},
		"IP Office":                   {SNMP{Description: "IP 500 V2 98.7.6.5 build 432", ObjectID: "1.3.6.1.4.1.6889.1.2.1.10.1"}, nil, "Avaya, IP 500 V2?, 98.7.6.5, -"},
		"IP Office on a server":       {SNMP{Description: "S-Edition Expansion (V2) 98.7.6.5 build 432", ObjectID: "1.3.6.1.4.1.6889.1.2.1.10.6"}, nil, "Avaya, -, 98.7.6.5, -"},
		"Netgear switch":              {SNMP{Description: "NETGEAR M9999-24G4XF 24x1G Copper 4x10G SFP+ Managed Switch, 98.7.6.54, 1.0.0.98", ObjectID: "1.3.6.1.4.1.4526.100.1"}, nil, "NETGEAR, M9999-24G4XF?, 98.7.6.54, -"},
		"Netgear switch, older":       {SNMP{Description: "GS999Tv9 ProSafe 24-port Gigabit Ethernet Smart Switch, 9.8.7.65, B1.0.0.9", ObjectID: "1.3.6.1.4.1.4526.100.4"}, nil, "NETGEAR, GS999Tv9?, 9.8.7.65, -"},
		"system for conferences":      {SNMP{Description: "Cisco Codec SoftW: TC9.8.7.0a1b2c3 MCU: Cisco TelePresence SX99 Date: 2020-01-05 S/N: A0A0A0A0A0A BootSW: Board: 999999-9 [E0]"}, nil, "Cisco, TelePresence SX99?, TC9.8.7.0a1b2c3, -"},
		"Aruba access point":          {SNMP{Description: "AOS-8 (MODEL: 999), Version 9.87.6.5-9.87.6.5 LSR", ObjectID: "1.3.6.1.4.1.14823.1.2.99"}, nil, "Aruba, 999?, 9.87.6.5-9.87.6.5, arubaos 9.87.6.5"},
		"Aruba access point, newer":   {SNMP{Description: "AOS-10 (MODEL: 998), Version 98.7.6.5-98.7.6.5 SSR", ObjectID: "1.3.6.1.4.1.14823.1.2.98"}, nil, "Aruba, 998?, 98.7.6.5-98.7.6.5, arubaos 98.7.6.5"},
	} {
		tc.snmp.Name = "Rack"
		if got := told(Default().Classify(Evidence{SNMP: tc.snmp, Units: tc.units})); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

func TestSystemsAreWeighed(t *testing.T) {
	t.Parallel()
	var rules strings.Builder
	for i, r := range []struct{ key, strength, by string }{
		{"linux", "certain", "snmp"}, {"unifi", "certain", "snmp"}, {"windows", "certain", "snmp"},
		{"debian", "likely", "vendor"}, {"ubuntu", "likely", "name"}, {"proxmox", "likely", "name"}, {"windows", "likely", "vendor"}, {"alpine", "hint", "name"},
	} {
		cond := map[string]string{"snmp": "snmp: {description: %s}", "vendor": "vendor: %s", "name": "name: %s"}[r.by]
		word := fmt.Sprintf("%s-%s", r.key, r.strength)
		fmt.Fprintf(&rules, "- {id: r%d, strength: %s, why: x, says: {os: %s}, if: {%s}, yes: [{given: x}]}\n", i, r.strength, r.key, fmt.Sprintf(cond, word))
	}
	s, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(rules.String())}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	for says, want := range map[string]string{
		"":                                        "-",
		"linux-certain":                           "linux",
		"linux-certain unifi-certain":             "unifi",
		"debian-likely":                           "debian?",
		"debian-likely proxmox-likely":            "proxmox? on debian",
		"debian-likely ubuntu-likely":             "linux", // it's one or the other, and Linux in any case
		"alpine-hint":                             "-",
		"linux-certain alpine-hint":               "linux",
		"windows-certain alpine-hint":             "windows",
		"windows-certain debian-likely":           "windows?",
		"windows-certain linux-certain":           "[linux windows]",
		"windows-likely linux-certain":            "linux?",
		"windows-likely debian-likely":            "-",
		"linux-certain debian-likely":             "debian?",
		"debian-likely ubuntu-likely alpine-hint": "linux",
	} {
		d := s.Classify(Evidence{Vendors: []string{says}, Given: says, SNMP: SNMP{Description: says}})
		got := "-"
		if f := d.Fact(OS); f != nil {
			got = strings.TrimPrefix(told(d), "-, -, -, ")
		}
		if got != want {
			t.Errorf("%q: got %s, want %s", says, got, want)
		}
	}
}

func TestPartsOfTexts(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ pattern, text, want string }{
		{"{model:USW-*}, {firmware:*}, Linux", "USW-Example-24-PoE, 1.2.3, Linux 3.9.8", "map[firmware:1.2.3 model:USW-Example-24-PoE]"},
		{"{model:USW-*}, {firmware:*}, Linux", "xUSW-Example-24-PoE, 1.2.3, Linux 3.9.8", "map[]"},
		{"Version {firmware:*},", "Software, Version 15.9(8)E7, RELEASE", "map[firmware:15.9(8)E7]"},
		{"Version {firmware:*},", "Software, Version unknown, RELEASE", "map[]"},
		{"RouterOS {model:*}", "RouterOS CRS326-24G-2S+ \r\nand more", "map[model:CRS326-24G-2S+]"},
		{"A {_:*} {model:*} B {_:*} C", "A one two B three C", "map[model:two]"},
		{"plain*", "plainly", "map[]"},
	} {
		p, err := parsePattern(tc.pattern)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(patterns{p}.parts(tc.text)); got != tc.want {
			t.Errorf("%q in %q: %s, want %s", tc.pattern, tc.text, got, tc.want)
		}
	}
	for _, bad := range []string{"{model}", "{model:x", "x}", "{what:*} x", "{model:*} {model:*}", "{Model:*}", "{model:{model:*}}"} {
		if _, err := parsePattern(bad); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

// If a device says two different things in the same way, nobody knows which one is right.
func TestPartsThatDiffer(t *testing.T) {
	t.Parallel()
	const rule = `[{id: a, strength: certain, why: x, says: {model: $model, os: linux}, if: {upnp: {model: "Box {model:*}"}}, yes: [{upnp: [{model: Box 1}]}]}]`
	s, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(rule)}}, "r")
	if err != nil {
		t.Fatal(err)
	}
	for want, models := range map[string][]string{"1": {"Box 1", "Box 1", "Bag 2"}, "": {"Box 1", "Box 2"}} {
		var e Evidence
		for _, m := range models {
			e.UPnP = append(e.UPnP, UPnP{Model: m})
		}
		d := s.Classify(e)
		got := ""
		if f := d.Fact(Model); f != nil {
			got = f.Value
		}
		if got != want || d.Fact(OS) == nil {
			t.Errorf("%q: got %q and %v", models, got, d.Facts)
		}
	}
}

func TestLoadRefusesToSay(t *testing.T) {
	t.Parallel()
	for name, rule := range map[string]string{
		"both":                    `type: printer, says: {os: linux}, if: {vendor: x}`,
		"neither":                 `if: {vendor: x}`,
		"nothing":                 `says: {}, if: {vendor: x}`,
		"no such system":          `says: {os: beos}, if: {vendor: x}`,
		"no such part":            `says: {model: $model}, if: {vendor: x}`,
		"a part for nothing":      `says: {os: linux}, if: {snmp: {description: "x {model:*}"}}`,
		"a part, with a type":     `type: printer, if: {snmp: {description: "x {model:*}"}}`,
		"a version of nothing":    `says: {version: $version}, if: {snmp: {description: "x {version:*}"}}`,
		"untried without a model": `says: {os: linux}, untried: true, if: {vendor: x}`,
		"over":                    `says: {os: linux}, over: [printer], if: {vendor: x}`,
		"one part isn't there":    `says: {firmware: $major.$minor}, if: {snmp: {description: "x {major:*}"}}`,
		"one part for nothing":    `says: {firmware: $major}, if: {snmp: {description: "x {major:*}.{minor:*}"}}`,
		"a part without a name":   `says: {firmware: "$major.$"}, if: {snmp: {description: "x {major:*}"}}`,
		"a part in what's not":    `says: {os: linux}, if: {vendor: x}, unless: {snmp: {description: "x {model:*}"}}`,
	} {
		raw := "- {id: a, strength: certain, why: x, " + rule + ", yes: [{vendor: x}]}"
		if _, err := Load(fstest.MapFS{"r/a.yaml": {Data: []byte(raw)}}, "r"); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// Every system leads to a family, without going in circles, and has a name of its own.
func TestSystems(t *testing.T) {
	t.Parallel()
	names := map[string]string{}
	for _, k := range Systems() {
		if !ruleID.MatchString(k) || SystemName(k) == "" {
			t.Errorf("%q: %q", k, SystemName(k))
		}
		if other := names[SystemName(k)]; other != "" {
			t.Errorf("%s and %s are both called %s", k, other, SystemName(k))
		}
		names[SystemName(k)] = k
		up := k
		for range 10 {
			up = systems[up].in
		}
		if up != "" {
			t.Errorf("%s has no end above it", k)
		}
		if above := systems[k].in; above != "" && systems[above].name == "" {
			t.Errorf("%s is below %s, which isn't there", k, above)
		}
	}
	if !IsProductLine("unifi") || IsProductLine("linux") {
		t.Error("UniFi is a product line, and Linux isn't")
	}
	if got := SystemsAbove("proxmox"); !slices.Equal(got, []string{"debian", "linux"}) {
		t.Errorf("above proxmox: %v", got)
	}
}

func TestMakersByNumber(t *testing.T) {
	t.Parallel()
	for oid, want := range map[string]string{
		"1.3.6.1.4.1.41112": "Ubiquiti", "1.3.6.1.4.1.9.1.1208": "Cisco", "1.3.6.1.4.1.4413": "", "1.3.6.1.4.1.8072.3.2.10": "", "1.3.6.1.4.1.411120": "", "": "",
		"1.3.6.1.4.1.11.2.3.7.11": "HP", "1.3.6.1.4.1.14823.1.1.1": "Aruba", "1.3.6.1.4.1.47196.4.1.1.1": "Aruba",
		"1.3.6.1.4.1.6486.800.1": "Alcatel-Lucent Enterprise", "1.3.6.1.4.1.800.3.1": "Alcatel-Lucent Enterprise",
		"1.3.6.1.4.1.6527.1.3": "Nokia", "1.3.6.1.4.1.7483.1.1": "Nokia",
	} {
		if got := MakerByNumber(oid); got != want {
			t.Errorf("%s: %q, want %q", oid, got, want)
		}
	}
	for name, want := range map[string]bool{"Ubiquiti": true, "Juniper Networks": false, "HUAWEI TECHNOLOGIES": true, "Example": false} {
		if got := MakesMuchElse(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Whose hardware address it is says who made it, for companies that only have them on their own things. What the device
// says of itself knows better.
func TestWhoHasTheAddressMadeIt(t *testing.T) {
	t.Parallel()
	ssh := []Service{{Port: 22, Protocol: "ssh", OS: "Debian"}}
	challenge := []Service{{Port: 445, Protocol: "smb", OS: "Windows", Text: "Product_Version: 10.0.22631"}}
	for name, tc := range map[string]struct {
		e                 Evidence
		maker, model, typ string // with a ~ for "probably"
	}{
		"a board with a system":                    {Evidence{Vendors: []string{"Raspberry Pi Foundation"}, Services: ssh}, "Raspberry Pi", "Raspberry Pi", General},
		"a board that may have none":               {Evidence{Vendors: []string{"Raspberry Pi"}}, "~Raspberry Pi", "~Raspberry Pi", ""},
		"a board in another company's product":     {Evidence{Vendors: []string{"Raspberry Pi"}, Services: ssh, UPnP: []UPnP{{Type: "upnp:rootdevice", Manufacturer: "Example Audio", Model: "Example One"}}}, "~Example Audio", "~Example One", General},
		"a chip that anybody can buy":              {Evidence{Vendors: []string{"Espressif"}}, "", "", "specialized"},
		"a maker of Wi-Fi and of much else":        {Evidence{Vendors: []string{"Google"}}, "Google", "", ""},
		"nothing else says who made it":            {Evidence{Vendors: []string{"Nest Labs"}}, "Nest", "", "specialized"},
		"the same company with a guess and a fact": {Evidence{Vendors: []string{"Apple"}, DHCP: []DHCP{{Options: "1,121,3,6,15,119,252"}}}, "Apple", "", ""},
		"Apple's network card in a PC":             {Evidence{Vendors: []string{"Apple"}, Services: challenge, DHCP: []DHCP{{Class: "MSFT 5.0"}}}, "", "", General},
		"Apple's network card on Linux":            {Evidence{Vendors: []string{"Apple"}, Services: ssh}, "~Apple", "", General},
		"Apple's network card on ChromeOS":         {Evidence{Vendors: []string{"Apple"}, DHCP: []DHCP{{Class: "Chrome OS"}}}, "~Apple", "", General},
		"Framework's network card on Linux":        {Evidence{Vendors: []string{"Framework Computer"}, Services: ssh}, "~Framework", "", General},
		"Dell's dock at a Mac":                     {Evidence{Vendors: []string{"Dell"}, MDNS: []MDNS{{Service: "_airplay._tcp", Text: map[string]string{"model": "Mac14,2"}}}}, "Apple", "Mac14,2", General},
		"a computer on Dell's dock":                {Evidence{Vendors: []string{"Dell"}, Services: challenge}, "~Dell", "", General},
		"a computer of Dell's that names itself":   {Evidence{Vendors: []string{"Dell"}, Services: challenge, UPnP: []UPnP{{Type: "upnp:rootdevice", Manufacturer: "Dell", Model: "Example"}}}, "Dell", "~Example", General},
		"the longer name of two":                   {Evidence{Vendors: []string{"Hewlett Packard Enterprise"}}, "~HPE", "", ""},
		"Seagate Cloud Systems OEM array":          {Evidence{Vendors: []string{"Seagate Cloud Systems"}}, "~Seagate", "", "storage-misc"},
		"Seagate own NAS":                          {Evidence{Vendors: []string{"Seagate Technology"}}, "Seagate", "", "storage-misc"},
		"Corsair dock on a PC":                     {Evidence{Vendors: []string{"Corsair Memory"}, Services: challenge}, "~Corsair", "", General},
		"holding company of Denon and Marantz":     {Evidence{Vendors: []string{"D&M Holdings"}}, "~D&M", "", "media device"},
		"holding company behind Anker and Eufy":    {Evidence{Vendors: []string{"Fantasia Trading"}}, "~Anker", "", ""},
		"holding company of Bosch and Siemens":     {Evidence{Vendors: []string{"BSH Hausgeräte"}}, "~BSH", "", "specialized"},
		"Siemens legacy telephone or building":     {Evidence{Vendors: []string{"Siemens Home & Office Comm. Devices"}}, "~Siemens", "", "specialized"},
		"a card for any computer":                  {Evidence{Vendors: []string{"NETGEAR"}, Services: challenge}, "", "", General},
		"a card in a home-built firewall":          {Evidence{Vendors: []string{"TP-Link Systems"}, Services: []Service{{Port: 443, Title: "pfSense - Login"}}}, "", "", "firewall"},
		"a board running Unraid":                   {Evidence{Vendors: []string{"ASUSTek COMPUTER"}, Services: []Service{{Port: 443, Title: "Unraid"}}}, "", "", "storage-misc"},
		"a board running openmediavault":           {Evidence{Vendors: []string{"ASUSTek COMPUTER"}, Services: []Service{{Port: 443, Title: "openmediavault"}}}, "", "", "storage-misc"},
		"a board running TrueNAS CORE":             {Evidence{Vendors: []string{"ASUSTek COMPUTER"}, Services: []Service{{Port: 443, Title: "TrueNAS CORE"}}}, "", "", "storage-misc"},
		"a board in a home-built NAS":              {Evidence{Vendors: []string{"ASUSTek COMPUTER"}, Services: []Service{{Port: 443, Title: "TrueNAS SCALE"}}}, "", "", "storage-misc"},
		"a camera of who sells cards too":          {Evidence{Vendors: []string{"D-Link"}, MDNS: []MDNS{{Service: "_onvif._tcp"}}}, "~D-Link", "", "webcam"},
		"a camera of who sells cards, naming it":   {Evidence{Vendors: []string{"D-Link"}, MDNS: []MDNS{{Service: "_onvif._tcp"}}, UPnP: []UPnP{{Type: "upnp:rootdevice", Manufacturer: "D-Link", Model: "Example"}}}, "D-Link", "~Example", "webcam"},
		"a switch of who sells cards, by number":   {Evidence{Vendors: []string{"TP-Link Systems"}, SNMP: SNMP{ObjectID: "1.3.6.1.4.1.11863.5.1"}}, "TP-Link", "", ""},
		"a television that can be another's":       {Evidence{Vendors: []string{"TCL King Electrical Appliances"}}, "~TCL", "", "media device"},
		"a 3D printer with an ordinary chip":       {Evidence{Vendors: []string{"Espressif"}, Services: []Service{{Port: 8883, Protocol: "ssl", Cert: "CN=0123", Issuer: "CN=BBL CA,O=BBL Technologies Co.\\, Ltd,C=CN"}}}, "Bambu Lab", "", "3D printer"},
		"a printer that says who made it":          {Evidence{Vendors: []string{"Espressif"}, MDNS: []MDNS{{Service: "_ipp._tcp", Text: map[string]string{"rp": "ipp/print", "usb_mfg": "EPSON", "usb_mdl": "ET-2850 Series"}}}}, "Epson", "ET-2850 Series", "printer"},
		"what people call who it says":             {Evidence{MDNS: []MDNS{{Service: "_ipp._tcp", Text: map[string]string{"rp": "ipp/print", "usb_mfg": "Hewlett-Packard", "usb_mdl": "HP LaserJet M402n"}}}}, "HP", "LaserJet M402n", "printer"},
		"a router sharing a USB printer":           {Evidence{MDNS: []MDNS{{Service: "_pdl-datastream._tcp", Text: map[string]string{"usb_mfg": "Brother", "usb_mdl": "HL-L2350DW series"}}}}, "~Brother", "~HL-L2350DW series", "printer"},
		"a brand with others of its owner":         {Evidence{Vendors: []string{"Xiaomi Communications"}, UPnP: []UPnP{{Type: "upnp:rootdevice", Manufacturer: "Xiaomi", Model: "Example"}}}, "~Xiaomi", "~Example", ""},
		"a brand whose company has another name":   {Evidence{Vendors: []string{"Shenzhen Intellirocks Tech"}}, "Govee", "", "specialized"},
		"the company behind the name on it":        {Evidence{Vendors: []string{"Philips Lighting"}, Services: []Service{{Port: 1900, UDP: true, Protocol: "upnp", Text: "SERVER: Hue/1.0 UPnP/1.0 IpBridge/1.65.0"}}, UPnP: []UPnP{{Type: "upnp:rootdevice", Manufacturer: "Signify", Model: "Philips hue bridge 2015"}}}, "Philips", "Hue Bridge", "specialized"},
		"it says who made it when it's asked":      {Evidence{Vendors: []string{"Espressif"}, Answers: []Answer{{Maker: "Shelly", Model: "SPSW-004PE16EU", Firmware: "0.6.7"}}}, "Shelly", "SPSW-004PE16EU", "specialized"},
		"its answer before the network card's":     {Evidence{Vendors: []string{"HP"}, Answers: []Answer{{Maker: "Roku", Model: "Roku 3"}}}, "Roku", "3", ""},
		"a proxy in front of something":            {Evidence{Vendors: []string{"HP"}, Services: challenge, Answers: []Answer{{Maker: "Ubiquiti", Model: "UDM", Proxied: true}}}, "~HP", "", General},
		"a proxy, and nobody else says":            {Evidence{Answers: []Answer{{Maker: "Ubiquiti", Model: "UDM", Proxied: true}}}, "~Ubiquiti", "~UDM", ""},
		"a proxy that's built in":                  {Evidence{Vendors: []string{"Ubiquiti"}, Answers: []Answer{{Maker: "Ubiquiti", Model: "UDM", Proxied: true}}}, "Ubiquiti", "~UDM", ""},
		"two network cards of two makers":          {Evidence{Vendors: []string{"Apple", "Ubiquiti"}}, "", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			got := map[string]string{}
			for _, f := range d.Facts {
				got[f.Fact] = f.Value
				if f.Probably {
					got[f.Fact] = "~" + f.Value
				}
			}
			if got[Maker] != tc.maker || got[Model] != tc.model || d.Type != tc.typ {
				t.Errorf("made by %q, model %q, type %q; it should be %q, %q, %q", got[Maker], got[Model], d.Type, tc.maker, tc.model, tc.typ)
			}
		})
	}
}

// What a device calls its maker is that brand, and not another one of the same owner.
func TestMakerCalled(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"Xiaomi": "Xiaomi", "ARRIS": "Arris", "CommScope": "CommScope", "Belkin International": "Belkin", "Alcatel-Lucent Enterprise": "Alcatel-Lucent Enterprise", "Alcatel-Lucent": "Alcatel-Lucent",
		"Hewlett Packard Enterprise": "HPE", "Hewlett-Packard": "HP", "Aruba, a Hewlett Packard Enterprise Company": "Aruba", "Nortel": "Nortel",
		"Ubiquiti Networks, Inc.": "Ubiquiti", "Routerboard.com": "MikroTik", "ASUSTeK Computer Inc.": "ASUS", "ASUSTeK": "ASUS", "Example": "Example",
	} {
		if got := makerCalled(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// Somebody corrects who made it. The model goes only if the same rule said both.
func TestModelStaysWithoutARule(t *testing.T) {
	t.Parallel()
	e := Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.259.10.1.1"}, Units: []Unit{{Model: "EX-24"}}, Chosen: map[string]string{Maker: "Accton"}}
	got := map[string]string{}
	for _, f := range Default().Classify(e).Facts {
		got[f.Fact] = f.Value
	}
	if got[Maker] != "Accton" || got[Model] != "EX-24" {
		t.Errorf("it's %v", got)
	}
}

func TestFamilies(t *testing.T) {
	t.Parallel()
	for key, want := range map[string]bool{"linux": true, "debian": true, "apple": true, "macos": false, "unifi": false, "windows": false, "": false, "nothing": false} {
		if got := IsFamily(key); got != want {
			t.Errorf("%q is a family: %t", key, got)
		}
	}
}

func TestTightenedTypeRules(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		e       Evidence
		want    string
		certain bool
	}{
		"Obihai IP phone is no VoIP adapter": {Evidence{DHCP: []DHCP{{Class: "OBIHAI OBi1032"}}}, Unknown, false},
		"Panasonic printer is no VoIP phone": {Evidence{DHCP: []DHCP{{Class: "Panasonic KX-P1124"}}}, Unknown, false},
		"Synology router page is no NAS":     {Evidence{Services: []Service{{Port: 80, Title: "Synology Router SRM"}}}, Unknown, false},
		"Synology enterprise OID is likely":  {Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.6574.1"}}, "storage-misc", false},
		"firewall page alone is likely":      {Evidence{Services: []Service{{Port: 443, Title: "pfSense - Login"}}}, "firewall", false},
	} {
		d := Default().Classify(tc.e)
		if d.Type != tc.want || (d.Confidence >= Certainly) != tc.certain {
			t.Errorf("%s: got %q (%.2f), want %q (certain=%t)", name, d.Type, d.Confidence, tc.want, tc.certain)
		}
	}
}

func TestParseChoice(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		fact, said, want string
		ok               bool
	}{
		{Maker, " hewlett-packard ", "HP", true}, {Maker, "ubiquiti", "Ubiquiti", true}, {Maker, "Dell Inc.", "Dell", true}, {Maker, "aruba", "Aruba", true},
		// Whoever writes the name of a company means that one, and none that belongs to it or that it belongs to.
		{Maker, "Xiaomi", "Xiaomi", true}, {Maker, "Arris", "Arris", true}, {Maker, "CommScope", "CommScope", true}, {Maker, "Belkin", "Belkin", true},
		{Maker, "Alcatel-Lucent Enterprise", "Alcatel-Lucent Enterprise", true}, {Maker, "Alcatel-Lucent", "Alcatel-Lucent", true}, {Maker, "Hewlett Packard Enterprise", "HPE", true},
		{Maker, "Signify", "Signify", true}, {Maker, "Nortel", "Nortel", true}, {Maker, "Siemens Gigaset", "Siemens Gigaset", true}, {Maker, "Cisco-Linksys", "Cisco-Linksys", true},
		{Maker, "Somebody Else", "Somebody Else", true}, {Model, "EX 5", "EX 5", true}, {Model, "", "", false},
		{OS, "macos", "macos", true}, {OS, "macOS", "macOS", false}, {Firmware, "1", "", false}, {Model, "a\u202eb", "", false}, {Model, strings.Repeat("x", 65), "", false},
	} {
		if got, ok := ParseChoice(tc.fact, tc.said); got != tc.want || ok != tc.ok {
			t.Errorf("%s %q is %q, %t", tc.fact, tc.said, got, ok)
		}
	}
}

func TestAppleAdapterWithAirPlay(t *testing.T) {
	t.Parallel()
	d := Default().Classify(Evidence{Vendors: []string{"Apple"}, MDNS: []MDNS{{Service: "_airplay._tcp", Text: map[string]string{"model": "AppleTV11,1"}}}})
	if f := d.Fact(Maker); f == nil || f.Value != "Apple" || !f.Probably {
		t.Errorf("an AirPlay receiver on an Apple adapter: %s", told(d))
	}
}

func TestFitsDropsDirectionalControls(t *testing.T) {
	t.Parallel()
	if got := fits("Acme\u202eCorp \u2066A1\u2069"); got != "AcmeCorp A1" {
		t.Errorf("got %q", got)
	}
}

func TestChoiceDoesNotConfirmRelease(t *testing.T) {
	m := matcher{Evidence{Chosen: map[string]string{OS: "windows"}}}
	got := chosen(m, OS, &Fact{Fact: OS, Value: "windows", Probably: true, Version: "10 22H2"})
	if got.Version != "" {
		t.Fatalf("confirmed a guessed release: %v", got)
	}
}

func TestONVIFCameraFacts(t *testing.T) {
	t.Parallel()
	ans := []Answer{{Rule: "onvif-camera", Maker: "Axis Communications", Model: "M3065-V", Firmware: "10.12.114"}}
	for name, tc := range map[string]struct {
		e        Evidence
		want     string
		wantType string
	}{
		"direct ONVIF camera": {
			Evidence{MDNS: []MDNS{{Service: "_onvif._tcp"}}, Answers: ans},
			"Axis, M3065-V, 10.12.114, -", "webcam",
		},
		"direct ONVIF answer without other clues": {
			Evidence{Answers: ans},
			"Axis, M3065-V, 10.12.114, -", "",
		},
		"proxied ONVIF answer": {
			Evidence{Answers: []Answer{{Maker: "Axis Communications", Model: "M3065-V", Firmware: "10.12.114", Proxied: true}}},
			"Axis?, M3065-V?, 10.12.114?, -", "",
		},
		"gateway forwarding camera without own identity": {
			Evidence{Gateway: true, Answers: ans},
			"Axis?, M3065-V?, 10.12.114?, -", "router",
		},
		"gateway with own SNMP identity keeps itself": {
			Evidence{
				Gateway: true,
				SNMP:    SNMP{Description: "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.9(8)E7, RELEASE SOFTWARE (fc2)", ObjectID: "1.3.6.1.4.1.9.1.1208"},
				Units:   []Unit{{Model: "WS-C2960X-48FPS-L", Software: "15.9(8)E7"}},
				Answers: ans,
			},
			"Cisco, WS-C2960X-48FPS-L, 15.9(8)E7, cisco-ios 15.9(8)E7", "switch",
		},
		"firewall forwarding camera stays firewall and at most probably": {
			Evidence{
				Services: []Service{{Port: 443, Title: "pfSense - Login"}},
				SNMP:     SNMP{Description: "pfSense fw.example.org 2.4.5-RELEASE FreeBSD 11.3-STABLE amd64"},
				Answers:  ans,
			},
			"Axis?, M3065-V?, 2.4.5-RELEASE, pfsense 2.4.5 on freebsd 11.3-STABLE", "firewall",
		},
		"Linux server running ONVIF bridge without own maker": {
			Evidence{
				Services: []Service{{Port: 22, Protocol: "ssh", OS: "Debian"}},
				Answers:  ans,
			},
			"Axis?, M3065-V?, 10.12.114?, debian?", General,
		},
		"Windows server with own maker keeps itself": {
			Evidence{
				Vendors:  []string{"HP"},
				Services: []Service{{Port: 445, Protocol: "smb", OS: "Windows", Text: "Product_Version: 10.0.22631"}},
				Answers:  ans,
			},
			"HP?, -, -, -", General,
		},
		"Synology NAS running ONVIF bridge keeps itself": {
			Evidence{
				Vendors:  []string{"Synology"},
				Services: []Service{{Port: 5000, Title: "files - Synology DiskStation"}},
				Answers:  ans,
			},
			"Synology, -, -, dsm?", "storage-misc",
		},
		"storage box without own maker stays storage and at most probably": {
			Evidence{
				Services: []Service{{Port: 443, Title: "TrueNAS SCALE"}},
				Answers:  ans,
			},
			"Axis?, M3065-V?, 10.12.114?, truenas-scale?", "storage-misc",
		},
		"UniFi gateway keeps its own certain answer": {
			Evidence{
				Gateway: true,
				Answers: []Answer{{Rule: "unifi-console", Maker: "Ubiquiti", Model: "UDM Pro"}},
			},
			"Ubiquiti, UDM Pro, -, -", "router",
		},
		"UniFi gateway with both its own answer and ONVIF behind it keeps its own certain answer": {
			Evidence{
				Gateway: true,
				Answers: []Answer{
					{Rule: "unifi-console", Maker: "Ubiquiti", Model: "UDM Pro"},
					{Rule: "onvif-camera", Maker: "Axis Communications", Model: "M3065-V", Firmware: "10.12.114"},
				},
			},
			"Ubiquiti, UDM Pro, -, -", "router",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			if got := told(d); got != tc.want || d.Type != tc.wantType {
				t.Errorf("got (%q, type=%q), want (%q, type=%q)", got, d.Type, tc.want, tc.wantType)
			}
		})
	}
}
