package classify

import (
	"slices"
	"strings"
	"testing"
)

// What devices in a large organization showed, in the form in which they did, with made-up names and addresses.
func TestSeenInTheField(t *testing.T) {
	t.Parallel()
	ssh := Service{Port: 22, Protocol: "ssh", Product: "OpenSSH"}
	agent := Service{Port: 10050}
	netbios := func(lines ...string) Service {
		return Service{Port: 137, UDP: true, Protocol: "netbios", Text: "NetBIOS\n" + strings.Join(lines, "\n")}
	}
	windows := netbios("DESK-7 <20>", "EXAMPLE <00> (group)", "DESK-7 <00>", "MAC: 00:00:5e:00:53:01")
	engine := func(text string) Service {
		return Service{Port: 161, UDP: true, Protocol: "snmp", Text: "SNMPv3\nengine ID: 800000000300005e005301\nenterprise: " + text}
	}
	bridge := []Neighbor{{Capabilities: []string{"bridge"}}}
	phone := []Neighbor{{Capabilities: []string{"router", "telephone"}}}
	for name, tc := range map[string]struct {
		e                 Evidence
		typ, maker, model string // with a ~ for "probably"
	}{
		"a virtual machine that shows nothing":       {Evidence{Vendors: []string{"VMware"}}, General, "", ""},
		"a virtual machine with SSH":                 {Evidence{Vendors: []string{"Proxmox Server Solutions"}, Services: []Service{ssh}}, General, "", ""},
		"a virtual firewall":                         {Evidence{Vendors: []string{"VMware"}, Services: []Service{ssh, {Port: 443, Title: "Login | OPNsense"}}}, "firewall", "", ""},
		"a container with a made-up address":         {Evidence{Randomized: true, Services: []Service{ssh, agent}}, General, "", ""},
		"a made-up address with SSH alone":           {Evidence{Randomized: true, Services: []Service{ssh}}, Unknown, "", ""},
		"a PC that only gives its names":             {Evidence{Vendors: []string{"Universal Global Scientific Industrial"}, Services: []Service{windows}}, General, "", ""},
		"a printer that gives its names":             {Evidence{Vendors: []string{"Ricoh"}, Services: []Service{windows}}, "printer", "Ricoh", ""},
		"a printer of who makes PCs too":             {Evidence{Vendors: []string{"Hewlett Packard"}, Services: []Service{windows}}, Unknown, "~HP", ""},
		"Samba on something":                         {Evidence{Services: []Service{netbios("FILES <00>", "FILES <20>", "EXAMPLE <00> (group)")}}, Unknown, "", ""},
		"a Mac that gives its name":                  {Evidence{Vendors: []string{"Apple"}, Services: []Service{netbios("DESK-7 <00>")}}, General, "~Apple", ""},
		"a switch of who makes servers":              {Evidence{Vendors: []string{"Fujitsu Technology Solutions"}, Neighbors: []Neighbor{{Description: "PSWITCH 9999X", Capabilities: []string{"bridge"}}}}, "switch", "Fujitsu", ""},
		"a switch of anybody else":                   {Evidence{Neighbors: bridge}, "switch", "", ""},
		"a gateway for telephones":                   {Evidence{Vendors: []string{"Adtran"}, Neighbors: phone}, "telecom-misc", "Adtran", ""},
		"a telephone of who makes gateways":          {Evidence{Vendors: []string{"Adtran"}, Neighbors: phone, MED: []MED{{Class: 3}}}, "VoIP phone", "Adtran", ""},
		"a telephone with its line in short":         {Evidence{Vendors: []string{"Polycom"}, Neighbors: []Neighbor{{Capabilities: []string{"bridge", "telephone"}}}, MED: []MED{{Class: 3, Maker: "Polycom", Model: "SoundPointIP-SPIP_999"}}}, "VoIP phone", "Polycom", "SoundPoint IP 999"},
		"a door controller":                          {Evidence{Vendors: []string{"DSX Access Systems"}}, "security-misc", "DSX", ""},
		"boards in the door controllers of others":   {Evidence{Vendors: []string{"Mercury Security"}}, "security-misc", "~Mercury Security", ""},
		"storage under its old name":                 {Evidence{Vendors: []string{"CLARIION"}}, "storage-misc", "EMC", ""},
		"a receiver for presentations":               {Evidence{Vendors: []string{"AWIND"}}, "media device", "", ""},
		"a projector that a room controls":           {Evidence{Vendors: []string{"Sony"}, Services: []Service{{Port: 41794}}}, "media device", "Sony", ""},
		"a switch that isn't polled":                 {Evidence{Services: []Service{ssh, engine("1916 (Extreme Networks)")}}, Unknown, "~Extreme Networks", ""},
		"the engine that anybody can build in":       {Evidence{Services: []Service{engine("8072 (net-snmp)")}}, Unknown, "", ""},
		"a gateway, whose port can be another's":     {Evidence{Gateway: true, Services: []Service{engine("1916 (Extreme Networks)")}}, "router", "", ""},
		"two engines of two makers":                  {Evidence{Services: []Service{engine("1916 (Extreme Networks)"), engine("41112 (Ubiquiti)")}}, Unknown, "", ""},
		"a controller of large printers, on a board": {Evidence{Vendors: []string{"Tyan Computer"}, Services: []Service{{Port: 21, Protocol: "ftp", Text: "220 EFI FTP Print server ready."}}}, "print server", "~EFI", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			value := func(fact string) string {
				f := d.Fact(fact)
				switch {
				case f == nil:
					return ""
				case f.Probably:
					return "~" + f.Value
				}
				return f.Value
			}
			if d.Type != tc.typ || value(Maker) != tc.maker || value(Model) != tc.model {
				t.Errorf("%q, made by %q, model %q; it should be %q, %q, %q", d.Type, value(Maker), value(Model), tc.typ, tc.maker, tc.model)
			}
		})
	}
}

func TestModelCalled(t *testing.T) {
	t.Parallel()
	for said, want := range map[string]string{
		"SoundPointIP-SPIP_999": "SoundPoint IP 999", "SoundStationIP-SSIP_9999": "SoundStation IP 9999", "VVX-VVX_999": "VVX 999",
		"PolycomVVX-VVX_999": "VVX 999", "EX 411": "EX 411", "SPIP_999": "SPIP_999", "SoundPointIP-SPIP_": "SoundPointIP-SPIP_", "": "",
	} {
		if got := modelCalled(said); got != want {
			t.Errorf("%q is called %q, want %q", said, got, want)
		}
	}
	// What a person writes stays.
	if v, ok := ParseChoice(Model, "SoundPointIP-SPIP_999"); !ok || v != "SoundPointIP-SPIP_999" {
		t.Errorf("a person's word became %q", v)
	}
}

// Two rules that only look at who has the address mustn't say different things of one company. They'd cancel each other
// out, and its devices would have no type at all.
func TestCompaniesAreOneThing(t *testing.T) {
	t.Parallel()
	for _, name := range knownCompanies().registered {
		name = strings.TrimSuffix(name, "*")
		var is []string
		for _, r := range Default().Classify(Evidence{Vendors: []string{name}}).Reasons {
			if r.Strength >= enough && r.Type != General && !r.Overruled && !slices.Contains(is, r.Type) {
				is = append(is, r.Type)
			}
		}
		// This one does make both, cameras and alarm panels. So nobody can tell by its name, and unknown is right.
		if len(is) > 1 && name != "Bosch Security Systems" {
			t.Errorf("what %s makes is %s", name, strings.Join(is, " and "))
		}
	}
}

// The description that LLDP has for everybody often has the exact firmware, for devices that say it nowhere else without a login.
func TestWhatDevicesTellTheirSwitch(t *testing.T) {
	t.Parallel()
	says := func(description string, capabilities ...string) []Neighbor {
		return []Neighbor{{Description: description, Capabilities: capabilities}}
	}
	const phone = "Polycom;SoundPointIP-SPIP_999;2345-99999-001,1;SIP/9.8.7.6543/05-Jan-28 10:00;UP/9.8.7.0654/05-Jan-28 10:00;"
	med := []MED{{Class: 3, Maker: "Polycom", Model: "SoundPointIP-SPIP_999", Serial: "00005e005301", Firmware: "SIP/9.8.7.6543/05-Jan-28 10:00"}}
	for name, tc := range map[string]struct {
		e    Evidence
		want string // type, maker, model and firmware, with a ~ for "probably"
	}{
		"a telephone":                      {Evidence{Vendors: []string{"Polycom"}, Neighbors: says(phone, "bridge", "telephone"), MED: med}, "VoIP phone, Polycom, SoundPoint IP 999, 9.8.7.6543"},
		"one without LLDP-MED":             {Evidence{Neighbors: says(phone, "telephone")}, "VoIP phone, Polycom, ~SoundPoint IP 999, 9.8.7.6543"},
		"one that's setting itself up":     {Evidence{Neighbors: says("Polycom;SoundPointIP-SPIP_999;2345-99999-001,1;UP/9.8.7.0654/05-Jan-28 10:00;", "telephone")}, "VoIP phone, Polycom, ~SoundPoint IP 999, "},
		"one that's polled as well":        {Evidence{Neighbors: says(phone, "telephone"), SNMP: SNMP{Description: "Example"}}, "VoIP phone, Polycom, ~SoundPoint IP 999, "},
		"a gateway for telephones":         {Evidence{Vendors: []string{"Adtran"}, Neighbors: says("Total Access 999 (2nd Gen), Version: R99.8.7.E, Date: Wed Jan 05 10:00:00 2028", "telephone")}, "telecom-misc, Adtran, ~Total Access 999 (2nd Gen), R99.8.7.E"},
		"a router with telephone ports":    {Evidence{Vendors: []string{"Adtran"}, Neighbors: says("NetVanta 9999, Version: R99.8.7.HA.E, Date: Fri Jan 05 10:00:00 CST 2028", "router", "telephone")}, "router, Adtran, ~NetVanta 9999, R99.8.7.HA.E"},
		"a server's controller":            {Evidence{Vendors: []string{"Dell"}, Neighbors: says("Integrated Dell Remote Access Controller 9.8.7.6", "station_only")}, "remote management, Dell, , 9.8.7.6"},
		"a camera":                         {Evidence{Vendors: []string{"Axis Communications"}, Neighbors: says("AXIS X9999-LV Dome Camera 99.8.765", "station_only")}, "webcam, Axis, ~X9999-LV, 99.8.765"},
		"storage with a bought company's":  {Evidence{Vendors: []string{"CLARIION"}, Neighbors: says("Dell EMC PowerStore")}, "storage-misc, Dell, PowerStore, "},
		"a server with virtual machines":   {Evidence{Vendors: []string{"Broadcom"}, Neighbors: says("Debian GNU/Linux 99 (example) Linux 9.8.7-6-pve #1 SMP PREEMPT_DYNAMIC PMX 9.8.7-6 (2028-01-05T10:00Z) x86_64", "bridge")}, "general purpose, , , "},
		"a switch that's built on a Linux": {Evidence{Neighbors: says("SONiC Software Version: 9.8.7 - HwSku: Example-48 - Distribution: Debian 99.8 - Kernel: 9.8.7", "bridge")}, "switch, , , "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			got := []string{d.Type}
			for _, fact := range []string{Maker, Model, Firmware} {
				v := ""
				if f := d.Fact(fact); f != nil {
					if v = f.Value; f.Probably {
						v = "~" + v
					}
				}
				got = append(got, v)
			}
			if s := strings.Join(got, ", "); s != tc.want {
				t.Errorf("got %s\nwant %s", s, tc.want)
			}
		})
	}
}
