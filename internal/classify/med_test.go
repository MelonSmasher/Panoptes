package classify

import (
	"strings"
	"testing"
)

// What a device tells its switch over LLDP-MED counts like the rest of what it says, but never above what it says when it's polled,
// or what a person says.
func TestFactsOverLLDPMED(t *testing.T) {
	t.Parallel()
	for _, r := range Default().Rules() {
		if r.Says != nil && (r.If.MED != nil) != strings.HasPrefix(r.ID, ToldOverMED) {
			t.Errorf("the switch's page goes by the ID of %s to know whether it's about LLDP-MED", r.ID)
		}
	}
	phone := MED{Class: 3, Maker: "Example Phones Inc.", Model: "EX 411", Firmware: "5.9.7", Serial: "02005E005301", Asset: "IT-0042"}
	dock := MED{Class: 1, Maker: "Dell Inc.", Model: "WD19TB", Firmware: "1.0.4", Serial: "D-1"}
	exos := SNMP{Description: "ExtremeXOS (X000-24t) version 30.9.8.7 30.9.8.7 by release-manager on Sun Jan 5 10:00:00 EST 2020", ObjectID: "1.3.6.1.4.1.1916.2.9999"}
	for name, tc := range map[string]struct {
		e           Evidence
		want        string
		typ, serial string
	}{
		"nothing":                               {Evidence{MED: []MED{{}}}, "-, -, -, -", Unknown, ""},
		"a telephone":                           {Evidence{MED: []MED{phone}}, "Example Phones, EX 411, 5.9.7, -", "VoIP phone", phone.Serial},
		"another registered":                    {Evidence{MED: []MED{phone}, Vendors: []string{"Polycom"}}, "Polycom, EX 411, 5.9.7, -", "VoIP phone", phone.Serial},
		"a name that others of its things have": {Evidence{MED: []MED{{Maker: "Yealink Network Technology Co., Ltd."}}, Vendors: []string{"Yealink"}}, "Yealink, -, -, -", "VoIP phone", ""},
		"only a class that says little":         {Evidence{MED: []MED{{Class: 1}}}, "-, -, -, -", Unknown, ""},
		"only a serial number":                  {Evidence{MED: []MED{{Serial: "1"}}}, "-, -, -, -", Unknown, "1"},
		"a switch that's polled": {
			Evidence{MED: []MED{{Class: 4, Maker: "Example", Model: "EX 1", Firmware: "9.9", Serial: "1"}}, SNMP: exos},
			"Extreme Networks, X000-24t?, 30.9.8.7, exos 30.9.8.7", "switch", "",
		},
		"one that only has units": {
			Evidence{MED: []MED{{Model: "EX 1", Firmware: "9.9"}}, SNMP: SNMP{ObjectID: "1.3.6.1.4.1.4413"}, Units: []Unit{{Model: "BOARD-1", Software: "1.1"}}},
			"-, BOARD-1?, 1.1, -", Unknown, "",
		},
		"what a person says":                {Evidence{MED: []MED{phone}, Chosen: map[string]string{Maker: "Somebody", Model: "Other"}}, "Somebody, Other, -, -", "VoIP phone", ""},
		"a person says another model":       {Evidence{MED: []MED{phone}, Chosen: map[string]string{Model: "EX 500"}}, "-, EX 500, -, -", "VoIP phone", ""},
		"a person writes it in another way": {Evidence{MED: []MED{phone}, Chosen: map[string]string{Model: "Example Phones EX-411"}}, "Example Phones, Example Phones EX-411, 5.9.7, -", "VoIP phone", phone.Serial},
		"a laptop with Windows on a dock":   {Evidence{MED: []MED{dock}, DHCP: []DHCP{{Class: "MSFT 5.0"}}}, "-, -, -, windows?", General, ""},
		// This rule gives neither a model nor a system.
		"one that only names its maker": {
			Evidence{MED: []MED{{Model: "WD19TB", Serial: "D-1"}}, MDNS: []MDNS{{Service: "_shelly._tcp", Name: "x"}}},
			"Shelly, -, -, -", "specialized", "",
		},
		"a person says that it runs Windows": {Evidence{MED: []MED{dock}, Chosen: map[string]string{OS: "windows"}}, "-, -, -, windows", Unknown, ""},
		"a strong rule with another maker": {
			Evidence{MED: []MED{dock}, MDNS: []MDNS{{Service: "_meshcop._udp", Name: "x", Text: map[string]string{"vn": "Example Home", "mn": "Example Hub"}}}},
			"Example Home?, Example Hub?, -, -", "specialized", "",
		},
		"a person who agrees": {Evidence{MED: []MED{phone}, Chosen: map[string]string{Maker: "Example Phones"}}, "Example Phones, EX 411, 5.9.7, -", "VoIP phone", phone.Serial},
		"only a number of a company": {
			Evidence{MED: []MED{phone}, SNMP: SNMP{ObjectID: "1.3.6.1.4.1.41112"}}, "Ubiquiti?, -, -, -", Unknown, "",
		},
		// The dock has its own maker, and the MacBook has the dock's address.
		"a MacBook on a dock": {
			Evidence{MED: []MED{dock}, Vendors: []string{"Dell"}, MDNS: []MDNS{{Service: "_airplay._tcp", Name: "Desk", Text: map[string]string{"model": "MacBookPro18,3"}}}},
			"Apple, MacBookPro18,3, -, macos", General, "",
		},
		"one whose dock doesn't say who made it": {
			Evidence{MED: []MED{{Model: "WD19TB", Serial: "D-1"}}, MDNS: []MDNS{{Service: "_companion-link._tcp", Name: "Desk", Text: map[string]string{"rpmd": "MacBookPro18,3"}}}},
			"Apple, MacBookPro18,3, -, macos", General, "",
		},
		// These rules come before and after the one for LLDP-MED, and are as certain.
		"another certain word for the same maker": {
			Evidence{MED: []MED{{Maker: "Brother", Model: "EX 1", Serial: "B-1"}}, MDNS: []MDNS{{Service: "_ipp._tcp", Name: "Hall", Text: map[string]string{"rp": "ipp/print", "usb_mfg": "Brother", "usb_mdl": "HL-L2350DW series"}}}},
			"Brother, HL-L2350DW series, -, -", "printer", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			if got := told(d); got != tc.want {
				t.Errorf("got %s, want %s", got, tc.want)
			}
			serial := ""
			if f := d.Fact(Serial); f != nil {
				serial = f.Value
			}
			if d.Type != tc.typ || serial != tc.serial {
				t.Errorf("it's %q with serial number %q, want %q with %q", d.Type, serial, tc.typ, tc.serial)
			}
		})
	}
	if d := Default().Classify(Evidence{MED: []MED{phone}}); d.Fact(Asset) == nil || d.Fact(Asset).Value != "IT-0042" {
		t.Errorf("its owner calls it %+v", d.Fact(Asset))
	}
	d := Default().Classify(Evidence{MED: []MED{dock}, MDNS: []MDNS{{Service: "_airplay._tcp", Name: "Desk", Text: map[string]string{"model": "MacBookPro18,3"}}}})
	if r := d.Fact(Model).Reasons; len(r) != 2 || r[0].Overruled || !r[1].Overruled || !strings.HasPrefix(r[1].Because[0], "med.model") {
		t.Errorf("the reasons are %+v", r)
	}
}
