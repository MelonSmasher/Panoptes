package classify

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What a device has to come out as: its type, and then who made it, its model, its firmware and its system. A type that
// isn't certain has a question mark too.
func whole(d Decision) string {
	t := d.Type
	if t == "" {
		t = "-"
	} else if d.Confidence < Certainly {
		t += "?"
	}
	return t + ": " + told(d)
}

const (
	windowsAsks = "1,3,6,15,31,33,43,44,46,47,119,121,249,252"
	appleAsks   = "1,121,3,6,15,108,114,119,162,252"
	linuxAsks   = "1,2,6,12,15,26,28,121,3,33,40,41,42,119,249,252,17"
)

// The cases that the design was judged by, with devices that are made up.
func TestCases(t *testing.T) {
	t.Parallel()
	ssh := func(os string) Service { return Service{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: os} }
	page := func(port int, title, os string) Service {
		return Service{Port: port, Protocol: "http", Title: title, OS: os}
	}
	smb := Service{Port: 445, Protocol: "smb", Product: "Microsoft Windows SMB", OS: "Windows 10.0.22631"}
	asks := func(class, options string) []DHCP { return []DHCP{{Class: class, Options: options}} }
	airplay := func(model string) MDNS {
		return MDNS{Service: "_airplay._tcp", Name: "x", Text: map[string]string{"model": model}}
	}
	for name, tc := range map[string]struct {
		e    Evidence
		want string
	}{
		"1. a Mac with a Windows machine in it that has the same address": {
			Evidence{Services: []Service{smb}, MDNS: []MDNS{airplay("Mac14,2")}},
			"general purpose: -, -, -, [macos windows]",
		},
		"2. a Linux server with containers": {
			Evidence{Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Debian", Text: "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u99"}, page(80, "", "Alpine Linux"), page(8080, "", "Ubuntu")}},
			"general purpose?: -, -, -, linux?",
		},
		"2. the same without SSH": {
			Evidence{DHCP: asks("", linuxAsks), Services: []Service{page(80, "", "Alpine Linux"), page(8080, "", "Ubuntu")}},
			"general purpose?: -, -, -, linux?",
		},
		"3. a router that passes port 22 on": {
			Evidence{UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:InternetGatewayDevice:1"}}, Services: []Service{ssh("Debian")}},
			"broadband router?: -, -, -, -",
		},
		"3. one that only an eye knows as its gateway": {
			Evidence{Gateway: true, Services: []Service{ssh("Debian")}},
			"router?: -, -, -, -",
		},
		"4. a UniFi switch": {
			Evidence{SNMP: SNMP{Description: "USW-Example-8, 1.2.3, Linux 3.9.8"}, Services: []Service{{Port: 22, Product: "Dropbear sshd"}}},
			"switch: Ubiquiti, USW-Example-8?, 1.2.3, unifi 1.2.3 on linux 3.9.8",
		},
		"5. a television with Android": {
			Evidence{DHCP: asks("android-dhcp-12", "1,3,6"), MDNS: []MDNS{{Service: "_googlecast._tcp"}, {Service: "_androidtvremote2._tcp"}}},
			"media device?: -, -, -, android 12",
		},
		"6. an iPad with nothing but Apple's clues": {
			Evidence{Randomized: true, DHCP: asks("", appleAsks), Services: []Service{{Port: 62078}}},
			"phone?: Apple, -, -, ios-or-ipados?",
		},
		"7. somebody's computer that's called iPhone": {
			Evidence{Names: []string{"iPhone"}, Services: []Service{{Port: 22, Product: "Dropbear sshd"}}},
			"phone?: -, -, -, linux?",
		},
		"8. the same name without a clue from its SSH server": {
			Evidence{Names: []string{"iPhone"}, Services: []Service{{Port: 22}}},
			"phone?: -, -, -, -",
		},
		"9. a switch of an unknown maker": {
			Evidence{SNMP: SNMP{Description: "Example 24-port Smart Switch", ObjectID: "1.3.6.1.4.1.32473.1"}},
			"switch?: -, -, -, -",
		},
		"10. a NAS that calls itself a Mac": {
			Evidence{Vendors: []string{"Synology"}, MDNS: []MDNS{{Service: "_adisk._tcp"}, {Service: "_device-info._tcp", Text: map[string]string{"model": "MacSamba"}}}, Services: []Service{page(5000, "files - Synology DiskStation", "")}},
			"storage-misc: Synology, -, -, dsm?",
		},
		"11. a Windows computer with Linux in it": {
			Evidence{DHCP: asks("MSFT 5.0", windowsAsks), Services: []Service{smb, ssh("Ubuntu"), page(80, "", "Debian")}},
			"general purpose: -, -, -, windows 11 23H2",
		},
		"12. Proxmox": {
			Evidence{Services: []Service{ssh("Debian"), page(8006, "pve - Proxmox Virtual Environment", "")}},
			"general purpose?: -, -, -, proxmox? on debian",
		},
		"13. an Xbox": {
			Evidence{Names: []string{"Xbox-SystemOS"}, DHCP: asks("MSFT 5.0", windowsAsks)},
			"game console?: -, -, -, -",
		},
		"14. a stack of different switches": {
			Evidence{SNMP: SNMP{Description: "Juniper Networks, Inc. ex3400-48p Ethernet Switch, kernel JUNOS 98.7R6-S5.4, Build date: 2021"}, Units: []Unit{{Model: "EX3400-48P"}, {Model: "EX3400-24T"}, {Model: "EX4300-48T"}}},
			"switch?: Juniper, [EX3400-24T EX3400-48P EX4300-48T], 98.7R6-S5.4, junos 98.7R6-S5.4",
		},
		"15. a plug with a card of Espressif's": {
			Evidence{Vendors: []string{"Espressif"}},
			"specialized?: -, -, -, -",
		},
		"16. a television that takes AirPlay": {
			Evidence{MDNS: []MDNS{airplay("QE55Example")}, UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:MediaRenderer:1", Manufacturer: "Samsung Electronics", Model: "QE55Example"}}},
			"media device: Samsung?, QE55Example?, -, -",
		},
		"17. a dock that a Mac and a Windows laptop share": {
			Evidence{DHCP: []DHCP{{Options: "1,121,3,6,15,108,114,119,252,95,44,46"}, {Class: "MSFT 5.0", Options: windowsAsks}}, MDNS: []MDNS{airplay("Mac14,2")}},
			"general purpose: -, -, -, [macos windows]",
		},
		"a build that's a server's too": {
			Evidence{Services: []Service{{Port: 445, OS: "Windows 10.0.26100"}}},
			"general purpose?: -, -, -, windows 11 24H2, 11 25H2, 11 26H2 or Server 2025",
		},
		"a Mac that offers to log in": {
			Evidence{Randomized: true, MDNS: []MDNS{{Service: "_companion-link._tcp"}, {Service: "_ssh._tcp"}}},
			"general purpose?: Apple?, -, -, macos?",
		},
		"an Apple TV that nobody hears": {
			Evidence{Vendors: []string{"Apple"}, Services: []Service{{Port: 62078}, {Port: 7000, Server: "AirTunes/1.2.3"}}},
			"media device?: Apple, -, -, tvos?",
		},
	} {
		if got := whole(Default().Classify(tc.e)); got != tc.want {
			t.Errorf("%s:\n got %s\nwant %s", name, got, tc.want)
		}
	}
}

// 8. A laptop gets another system. At first it says two things, and after a week only the new one, though nothing new has
// come. Somebody has to look again then, so the answer says when.
func TestCaseReinstalled(t *testing.T) {
	t.Parallel()
	day := 24 * time.Hour
	then := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	windows := []DHCP{{Class: "MSFT 5.0", Options: windowsAsks, Origin: Origin{"old", then}}}
	smb := []Service{{Port: 445, OS: "Windows 10.0.19045", Origin: Origin{"smb", then}}}
	linux := func(at time.Time) Evidence {
		return Evidence{DHCP: append([]DHCP{{Class: "dhcpcd-9.4.1:Linux-6.1.0:x86_64:x", Origin: Origin{"new", at}}}, windows...), Services: smb}
	}
	fromSwitch := Evidence{
		Neighbors: []Neighbor{{Description: "Linux host01 6.1.0 #1 SMP x86_64", Origin: Origin{At: then}}},
		Services:  []Service{{Port: 445, OS: "Windows 10.0.20348", Origin: Origin{"smb", then.Add(day)}}},
	}
	for name, tc := range map[string]struct {
		e     Evidence
		after time.Duration
		want  string
		again time.Duration
	}{
		"old LLDP":               {fromSwitch, 6 * day, "[linux windows]", 7 * day},
		"LLDP after a week":      {fromSwitch, 7 * day, "windows Server 2022", 0},
		"before":                 {Evidence{DHCP: windows, Services: smb}, day, "windows 10 22H2", 0},
		"long before":            {Evidence{DHCP: windows, Services: smb}, 60 * day, "windows 10 22H2", 0},
		"the next day":           {linux(then.Add(day)), day, "[linux windows]", 7 * day},
		"on the sixth":           {linux(then.Add(day)), 6 * day, "[linux windows]", 7 * day},
		"after a week":           {linux(then.Add(day)), 7 * day, "linux 6.1.0", 0},
		"and it goes back later": {Evidence{DHCP: []DHCP{{Class: "dhcpcd-9.4.1:Linux-6.1.0:x86_64:x", Origin: Origin{"new", then.Add(-9 * day)}}, windows[0]}, Services: smb}, day, "windows 10 22H2", 0},
	} {
		tc.e.Now = then.Add(tc.after)
		d := Default().Classify(tc.e)
		if got := strings.TrimPrefix(told(d), "-, -, -, "); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
		var again time.Time
		if tc.again > 0 {
			again = then.Add(tc.again)
		}
		if !d.Again.Equal(again) {
			t.Errorf("%s: looked at again on %v, want %v", name, d.Again, again)
		}
	}

	// A hint is too little to push out what was certain, however new it is.
	e := Evidence{Services: append([]Service{{Port: 80, OS: "Ubuntu", Origin: Origin{"hint", then.Add(20 * day)}}}, smb...), Now: then.Add(21 * day)}
	if got := told(Default().Classify(e)); got != "-, -, -, windows 10 22H2" {
		t.Errorf("after a hint: %s", got)
	}
}

// A fact names the clue that says the most for it, so that its page can show how old that is.
func TestClues(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	d := Default().Classify(Evidence{
		DHCP:     []DHCP{{Class: "MSFT 5.0", Options: "1", Origin: Origin{"first", at}}, {Class: "MSFT 5.0", Options: "2", Origin: Origin{"second", at.Add(time.Hour)}}},
		Services: []Service{{Port: 22, OS: "Windows", Origin: Origin{"ssh", at}}},
	})
	if f := d.Fact(OS); f == nil || f.Clue != "second" {
		t.Errorf("got %+v", f)
	}
	d = Default().Classify(Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.41112", Description: "U7+ 1.2.3"}, PolledAt: at})
	if f := d.Fact(Model); f == nil || f.Clue != ClueSNMP {
		t.Errorf("got %+v", f)
	}
}

func TestWindowsBuilds(t *testing.T) {
	t.Parallel()
	releases := map[int]string{
		6002:  "Vista or Server 2008",
		6003:  "Server 2008",
		7601:  "7 or Server 2008 R2",
		9200:  "8 or Server 2012",
		9600:  "8.1 or Server 2012 R2",
		10240: "10",
		10586: "10 1511",
		14393: "10 1607 or Server 2016",
		15063: "10 1703",
		16299: "10 1709 or Server 1709",
		17134: "10 1803 or Server 1803",
		17763: "10 1809 or Server 2019",
		18362: "10 1903 or Server 1903",
		18363: "10 1909 or Server 1909",
		19041: "10 2004 or Server 2004",
		19042: "10 20H2 or Server 20H2",
		19043: "10 21H1",
		19044: "10 21H2",
		19045: "10 22H2",
		20348: "Server 2022",
		22000: "11 21H2",
		22621: "11 22H2",
		22631: "11 23H2",
		25398: "Server 23H2",
		26100: "11 24H2 or Server 2025",
		26200: "11 25H2",
		26300: "11 26H2",
		28000: "11 26H1",
	}
	if len(releases) != len(windowsBuilds) {
		t.Errorf("checked %d releases for %d builds", len(releases), len(windowsBuilds))
	}
	for build, want := range releases {
		if got := windowsRelease(strconv.Itoa(build)); got != want {
			t.Errorf("build %d: got %q, want %q", build, got, want)
		}
	}
}

func ownSystem(e Evidence) *Fact {
	d := Default().Classify(e)
	return d.Fact(OS)
}

// Several builds are a client's and a server's. Only Windows itself can say which one it is, and it does over SNMP.
func TestWhichWindowsItIs(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		build          int
		objectID, want string
	}{
		{6002, windowsServer, "Server 2008"}, {6003, "", "Server 2008"},
		{7601, windowsServer, "Server 2008 R2"},
		{9200, windowsServer, "Server 2012"},
		{9600, windowsServer, "Server 2012 R2"},
		{14393, windowsDC, "Server 2016"},
		{17763, windowsServer, "Server 2019"}, {17763, windowsWorkstation, "10 1809"}, {17763, "", "10 1809 or Server 2019"},
		{17763, "1.3.6.1.4.1.311.1.1.3.1.4", "10 1809 or Server 2019"}, {17763, "1.3.6.1.4.1.311.1.1.3.1.22", "10 1809 or Server 2019"},
		{20348, windowsServer, "Server 2022"}, {20348, windowsWorkstation, "Server 2022"},
		{26100, windowsServer, "Server 2025"}, {26100, windowsWorkstation, "11 24H2"},
	} {
		says := fmt.Sprintf("Hardware: Intel64 Family 6 Model 1 Stepping 1 AT/AT COMPATIBLE - Software: Windows Version 6.3 (Build %d Multiprocessor Free)", tt.build)
		e := Evidence{SNMP: SNMP{ObjectID: tt.objectID, Description: says}, PolledAt: at, Now: at.Add(2 * time.Hour)}
		if f := ownSystem(e); f == nil || f.Value != "windows" || f.Version != tt.want || f.Probably {
			t.Errorf("build %d with %q is %+v, want %q", tt.build, tt.objectID, f, tt.want)
		}
		// The same build in the challenge of a login doesn't make it any less clear.
		e.Services = []Service{{Port: 445, Protocol: "smb", OS: fmt.Sprintf("Windows 10.0.%d", tt.build), Origin: Origin{At: at.Add(time.Hour)}}}
		if f := ownSystem(e); f == nil || f.Version != tt.want {
			t.Errorf("build %d with %q, and over SMB, is %+v, want %q", tt.build, tt.objectID, f, tt.want)
		}
	}
	// Somebody has installed something else since it was last asked. What it was then says nothing about that.
	e := Evidence{
		SNMP: SNMP{ObjectID: windowsServer, Description: "Hardware: Intel64 - Software: Windows Version 6.3 (Build 14393 Multiprocessor Free)"}, PolledAt: at, Now: at.Add(2 * time.Hour),
		Services: []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0.17763", Origin: Origin{At: at.Add(time.Hour)}}},
	}
	if f := ownSystem(e); f == nil || f.Version != "10 1809 or Server 2019" {
		t.Errorf("another release since then: %+v", f)
	}
}

// A computer that has signed in to the network with its own account runs what the directory says, unless the device itself knows better.
func TestWindowsBySignIn(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	before, after := at.Add(-time.Hour), at.Add(time.Hour)
	eleven := &Directory{System: "Windows 11 Enterprise", Build: 26100, SignedInAt: at}
	smb := func(build string, at time.Time) []Service {
		return []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0." + build, Origin: Origin{At: at}}}
	}
	dhcp := func(class, options string, at time.Time) []DHCP {
		return []DHCP{{Class: class, Options: options, Origin: Origin{At: at}}}
	}
	for name, tt := range map[string]struct {
		e    Evidence
		want string // with a + in front if it's from the directory, and a ? behind if it's only probable
	}{
		"nothing else is known":            {Evidence{Directory: eleven}, "+windows 11 24H2 Enterprise"},
		"probably Windows":                 {Evidence{Directory: eleven, DHCP: dhcp("MSFT 5.0", "", after)}, "+windows 11 24H2 Enterprise"},
		"it says the same build":           {Evidence{Directory: eleven, Services: smb("26100", after)}, "+windows 11 24H2 Enterprise"},
		"it says all but the edition":      {Evidence{Directory: &Directory{System: "Windows 11 Pro", Build: 22631, SignedInAt: at}, Services: smb("22631", before)}, "+windows 11 23H2 Pro"},
		"it says all of it":                {Evidence{Directory: &Directory{System: "Windows 11", Build: 22631, SignedInAt: at}, Services: smb("22631", before)}, "windows 11 23H2"},
		"it says two, and it's a server":   {Evidence{Directory: &Directory{System: "Windows Server 2016 Standard", Build: 14393, SignedInAt: at}, Services: smb("14393", before)}, "+windows Server 2016 Standard"},
		"it says the one before R2":        {Evidence{Directory: &Directory{System: "Windows Server 2012 R2 Standard", Build: 9600, SignedInAt: at}, Services: smb("9200", before)}, "windows 8 or Server 2012"},
		"it says another build":            {Evidence{Directory: eleven, Services: smb("26200", before)}, "windows 11 25H2"},
		"a server":                         {Evidence{Directory: &Directory{System: "Windows Server 2016 Standard", Build: 14393, SignedInAt: at}}, "+windows Server 2016 Standard"},
		"one release has the build":        {Evidence{Directory: &Directory{System: "Windows 10 Pro", Build: 22631, SignedInAt: at}}, "+windows 11 23H2 Pro"},
		"a build that nobody knows":        {Evidence{Directory: &Directory{System: "Windows 11 Pro", Build: 99999, SignedInAt: at}}, ""},
		"no server has the build":          {Evidence{Directory: &Directory{System: "Windows Server 2022 Standard", Build: 22631, SignedInAt: at}}, ""},
		"it certainly runs something else": {Evidence{Directory: eleven, SNMP: SNMP{Description: "Alpine Linux 3.19 x86_64"}, PolledAt: before}, "linux"},
		"a login names something else":     {Evidence{Directory: eleven, Services: []Service{{Port: 22, Protocol: "ssh", OS: "Ubuntu", Text: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.99", Origin: Origin{At: before}}}}, "+windows 11 24H2 Enterprise"},
		"the directory alone":              {Evidence{Directory: &Directory{System: "Windows 11 Enterprise", Build: 26100}}, ""},
	} {
		tt.e.Now = after
		got := ""
		if f := ownSystem(tt.e); f != nil {
			got = strings.TrimSpace(f.Value + " " + f.Version)
			if f.Clue == ClueDirectory {
				got = "+" + got
			}
			if f.Probably {
				got += "?"
			}
			if (f.Clue == ClueDirectory) != (f.Rule == BySignIn) {
				t.Errorf("%s: the rule is %q", name, f.Rule)
			}
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	// Something else that's only probable counts if it's newer, and then what goes along with it does, too.
	linux := func(at time.Time) Evidence {
		return Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.8072.3.2.10", Description: "Attic"}, PolledAt: at, Now: after}
	}
	two := func(at time.Time) Evidence {
		return Evidence{DHCP: append(dhcp("MSFT 5.0", windowsAsks, before), dhcp("dhcpcd-9.4.1:Linux-6.1.0:x86_64:x", "", at)...), Now: after}
	}
	if f := ownSystem(linux(after)); f == nil || !f.Probably || f.Value != "linux" {
		t.Fatalf("that isn't a probable other system: %+v", f)
	}
	if f := ownSystem(two(after)); f == nil || len(f.Several) != 2 {
		t.Fatalf("these aren't two systems: %+v", f)
	}
	for name, of := range map[string]func(time.Time) Evidence{"probably Linux": linux, "Windows or Linux": two} {
		newer, older := of(after), of(before)
		newer.Directory, older.Directory = eleven, eleven
		if f := ownSystem(newer); f == nil || f.Value == "windows" {
			t.Errorf("%s, and newer: %+v", name, f)
		}
		if f := ownSystem(older); f == nil || f.Value != "windows" || f.Version != "11 24H2 Enterprise" || f.Probably || !slices.ContainsFunc(f.Reasons, func(r FactReason) bool { return r.Says == "linux" && r.Overruled }) {
			t.Errorf("%s, and older: %+v", name, f)
		}
	}
}

// Active Directory has the words for it, but only about the build that the device has.
func TestWindowsInADirectory(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, tt := range []struct {
		build    int
		system   string
		objectID string
		want     string // with a + in front if it's from the directory
	}{
		{14393, "Windows Server 2016 Standard", "", "+Server 2016 Standard"},
		{14393, "Windows Server 2016 Standard Evaluation", "", "+Server 2016 Standard Evaluation"},
		{6002, "Windows Server® 2008 Standard without Hyper-V®", "", "+Server 2008 Standard without Hyper-V"},
		{9600, "Windows Server 2012 R2 Datacenter", "", "+Server 2012 R2 Datacenter"},
		{9200, "Windows Server 2012 R2 Datacenter", "", "+Server 2012"}, // that isn't this build, and it's a server
		{17763, "Windows Server", "", "+Server 2019"},
		{20348, "Windows Server 2022 Datacenter Azure Edition", "", "+Server 2022 Datacenter Azure Edition"},
		{26100, "Windows Server 2025 " + strings.Repeat("x", 60), "", "+Server 2025"},
		{26100, "Windows 11 Enterprise", "", "+11 24H2 Enterprise"}, {26100, "Windows 10 Pro", "", "+11 24H2 Pro"}, // many still say 10
		{26100, "Windows 11 Enterprise LTSC", "", "+11 24H2 Enterprise LTSC"}, {26100, "Windows® 11  IoT Enterprise LTSC", "", "+11 24H2 IoT Enterprise LTSC"}, {17763, "Windows 10 Enterprise LTSC", "", "+10 1809 Enterprise LTSC"},
		{26100, "Windows 11 Pro for Workstations", "", "+11 24H2 Pro for Workstations"}, {7601, "Windows 7 Professional", "", "+7 Professional"}, {9600, "Windows 8.1 Pro", "", "+8.1 Pro"},
		{26100, "Windows 11 Pro or 10 22H2", "", "+11 24H2"}, {26100, "Windows 11 Kitchen", "", "+11 24H2"}, {26100, "Windows 11", "", "+11 24H2"}, // a computer writes that itself
		{10240, "Windows 10 Enterprise 2015 LTSB", "", "+10 Enterprise 2015 LTSB"},
		{22631, "Windows 11 Pro", "", "+11 23H2 Pro"}, {22631, "Windows Server 2022 Standard", "", "11 23H2"}, {20348, "Windows 11 Pro", "", "Server 2022"},
		{14393, "Hyper-V Server", "", "10 1607 or Server 2016"}, {14393, "", "", "10 1607 or Server 2016"},
		{14393, "Windows Server 2016 Standard", windowsServer, "+Server 2016 Standard"}, {14393, "Windows Server 2016 Standard", windowsWorkstation, "10 1607"},
	} {
		e := Evidence{
			Services: []Service{{Port: 445, Protocol: "smb", OS: fmt.Sprintf("Windows 10.0.%d", tt.build), Origin: Origin{Clue: "smb", At: at}}},
			Now:      at, Directory: &Directory{System: tt.system, Build: tt.build},
		}
		if tt.objectID != "" {
			e.SNMP, e.PolledAt = SNMP{ObjectID: tt.objectID, Description: fmt.Sprintf("Hardware: Intel64 - Software: Windows Version 6.3 (Build %d Multiprocessor Free)", tt.build)}, at
		}
		f := ownSystem(e)
		if f == nil || f.Value != "windows" || f.Probably {
			t.Fatalf("%q is %+v", tt.system, f)
		}
		got := f.Version
		if f.Clue == ClueDirectory {
			got = "+" + got
		}
		because := slices.ContainsFunc(f.Reasons, func(r FactReason) bool { return r.Rule == ByDirectory })
		if got != tt.want || because != (f.Clue == ClueDirectory) || because != (f.Rule == ByDirectory) {
			t.Errorf("build %d and %q: %s, %+v; want %s", tt.build, tt.system, got, f, tt.want)
		}
	}
	// The device says the build that its own is on top of, and the directory has the right one.
	for _, tt := range []struct {
		says, build int
		system      string
		want        string
	}{
		{26100, 26200, "Windows 11 Enterprise", "+11 25H2 Enterprise"}, {26100, 26300, "Windows 11 Pro", "+11 26H2 Pro"}, {26100, 26100, "Windows 11 Pro", "+11 24H2 Pro"},
		{26100, 26100, "Windows Server 2025 Standard", "+Server 2025 Standard"}, {22621, 22631, "Windows 11 Pro", "+11 23H2 Pro"}, {22621, 22621, "Windows 11 Pro", "+11 22H2 Pro"},
		{19041, 19045, "Windows 10 Pro", "+10 22H2 Pro"}, {10240, 19045, "Windows 10 Pro", "10"},
		{26100, 28000, "Windows 11 Pro", "11 24H2, 11 25H2, 11 26H2 or Server 2025"}, {22621, 26200, "Windows 11 Pro", "11 22H2 or 11 23H2"}, {26100, 22631, "Windows 11 Pro", "11 24H2, 11 25H2, 11 26H2 or Server 2025"},
	} {
		f := ownSystem(Evidence{
			Services: []Service{{Port: 445, Protocol: "smb", OS: fmt.Sprintf("Windows 10.0.%d", tt.says), Origin: Origin{Clue: "smb", At: at}}},
			Now:      at, Directory: &Directory{System: tt.system, Build: tt.build},
		})
		if f == nil || f.Value != "windows" || f.Probably {
			t.Fatalf("%d and %d is %+v", tt.says, tt.build, f)
		}
		got := f.Version
		if f.Clue == ClueDirectory && f.Rule == ByDirectory {
			got = "+" + got
		}
		if got != tt.want {
			t.Errorf("it says %d, and the directory %d: %s, want %s", tt.says, tt.build, got, tt.want)
		}
	}
	// Over SNMP it says its own build, and that counts whichever of the two is newer.
	for _, smb := range []time.Time{at.Add(-time.Hour), at, at.Add(time.Hour)} {
		f := ownSystem(Evidence{
			SNMP: SNMP{ObjectID: windowsWorkstation, Description: "Hardware: Intel64 - Software: Windows Version 6.3 (Build 26200 Multiprocessor Free)"}, PolledAt: at, Now: at.Add(2 * time.Hour),
			Services: []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0.26100", Origin: Origin{Clue: "smb", At: smb}}},
		})
		if f == nil || f.Version != "11 25H2" {
			t.Errorf("over SNMP and SMB at %s: %+v", smb, f)
		}
	}
	// The directory lags behind, or it's only probably Windows.
	for name, e := range map[string]Evidence{
		"another build": {Services: []Service{{Port: 445, Protocol: "smb", OS: "Windows 10.0.17763"}}, Directory: &Directory{System: "Windows Server 2016 Standard", Build: 14393}},
		"no build":      {DHCP: []DHCP{{Class: "MSFT 5.0"}}, Directory: &Directory{System: "Windows Server 2016 Standard", Build: 14393}},
	} {
		if f := ownSystem(e); f == nil || strings.Contains(f.Version, "Standard") || f.Clue == ClueDirectory {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestWindowsReleases(t *testing.T) {
	t.Parallel()
	for v, want := range map[string]string{
		"10.0.22631": "11 23H2", "10.0.26100": "11 24H2 or Server 2025", "10.0.20348": "Server 2022", "17763": "10 1809 or Server 2019", "10.0.99999": "", "": "", "10": "", "10.0.x": "",
	} {
		if got := windowsRelease(v); got != want {
			t.Errorf("%s: %q, want %q", v, got, want)
		}
	}
	// What it says before a login can be the build that its own is on top of.
	for v, want := range map[string]string{
		"10.0.26100": "11 24H2, 11 25H2, 11 26H2 or Server 2025", "10.0.22621": "11 22H2 or 11 23H2", "10.0.17763": "10 1809 or Server 2019", "10.0.20348": "Server 2022", "10.0.99999": "", "": "",
		"10.0.19041": "10 2004, 10 20H2, 10 21H1, 10 21H2, 10 22H2, Server 2004 or Server 20H2", "10.0.18362": "10 1903, 10 1909, Server 1903 or Server 1909",
	} {
		if got := releaseByChallenge(v); got != want {
			t.Errorf("before a login, %s: %q, want %q", v, got, want)
		}
	}
	for _, tt := range []struct {
		says, build int
		want        bool
	}{{26100, 26100, true}, {26100, 26200, true}, {26100, 26300, true}, {26100, 28000, false}, {26200, 26100, false}, {22621, 22631, true}, {22621, 26100, false}, {99999, 99999, true}} {
		if got := CanHaveBuild(tt.says, tt.build); got != tt.want {
			t.Errorf("one that says %d has %d: %t", tt.says, tt.build, got)
		}
	}
	if OneVersion("11 24H2, 11 25H2, 11 26H2 or Server 2025") != "" || OneVersion("11 24H2 or Server 2025") != "" || OneVersion("11 23H2") != "11 23H2" {
		t.Error("only one version is one version")
	}
}
