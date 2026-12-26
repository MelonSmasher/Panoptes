package classify

import "testing"

const hiveAP = "CN=HiveAP,OU=Example,O=Aerohive,ST=California,C=US"

func TestPhoneAndAccessPointSystems(t *testing.T) {
	t.Parallel()
	t.Run("model families", checkPhoneFamilies)
	const desk = "Polycom;SoundPointIP-SPIP_999;Example;"
	const release = "SIP/4.0.98.7654/05-Jan-28 10:00;"
	const updater = "UP/4.0.91.1234/05-Jan-28 10:00;"
	phone := func(s string) Evidence {
		return Evidence{Neighbors: []Neighbor{{Description: s, Capabilities: []string{"telephone"}}}}
	}
	page := Service{Port: 443, Protocol: "http", Cert: hiveAP, App: "hiveos", Version: "99.8r7a"}
	cert := Service{Port: 443, Protocol: "http", Cert: hiveAP}
	withoutCert := page
	withoutCert.Cert = ""
	two := page
	two.Port, two.Version = 8443, "99.8r6"
	older := phone(desk + release)
	older.SNMP = SNMP{ObjectID: "1.3.6.1.4.1.32473"}
	conflict := phone(desk + release)
	conflict.Neighbors = append(conflict.Neighbors, Neighbor{Description: desk + "SIP/4.0.95.1234/05-Jan-28 10:00;"})
	for name, tc := range map[string]struct {
		e               Evidence
		system, version string
	}{
		"desk phone gives the release before the updater": {phone(desk + release + updater), "polycom-uc", "4.0.98.7654"},
		"conference phone":                      {phone("Polycom;SoundStationIP-SSIP_9999;Example;SIP/3.3.9.8765/05-Jan-28 10:00;"), "polycom-uc", "3.3.9.8765"},
		"video phone":                           {phone("Polycom;VVX-VVX_999;Example;SIP/6.4.9.8765/05-Jan-28 10:00;"), "polycom-uc", "6.4.9.8765"},
		"before the rename":                     {phone(desk + "SIP/3.2.9.8765/05-Jan-28 10:00;"), "", ""},
		"updater alone":                         {phone(desk + updater), "", ""},
		"different software":                    {phone("Polycom;CX999;Example;" + release), "", ""},
		"no model":                              {phone("Polycom;Example;Example;" + release), "", ""},
		"polled phone ignores neighbor version": {older, "polycom-uc", ""},
		"two neighbors disagree on release":     {conflict, "polycom-uc", ""},
		"certificate alone":                     {Evidence{Services: []Service{cert}}, "hiveos", ""},
		"certificate and page":                  {Evidence{Services: []Service{page}}, "hiveos", "99.8r7a"},
		"page on a different service":           {Evidence{Services: []Service{cert, withoutCert}}, "hiveos", ""},
		"two pages disagree":                    {Evidence{Services: []Service{page, two}}, "hiveos", ""},
		"page alone":                            {Evidence{Services: []Service{withoutCert}}, "", ""},
		"other organization":                    {Evidence{Services: []Service{{Port: 443, Protocol: "http", Cert: "CN=HiveAP,OU=Example,O=Aerohive Labs,C=US"}}}, "", ""},
		"other company with the same words":     {Evidence{Services: []Service{{Port: 443, Protocol: "http", Cert: "CN=Example,OU=HiveAP,O=Aerohive,C=US"}}}, "", ""},
		"only a maker and SSH":                  {Evidence{Vendors: []string{"Extreme Networks"}, Services: []Service{{Port: 22, Protocol: "ssh"}}}, "", ""},
		"access point polled":                   {Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.26928.1.999", Description: "AP999C, HiveOS 99.8r7a build-123456"}}, "hiveos", "99.8r7a"},
		"new name":                              {Evidence{SNMP: SNMP{ObjectID: "1.3.6.1.4.1.26928.1.999", Description: "AP999C, IQ Engine 99.8r7 build-abcdef0"}}, "hiveos", "99.8r7"},
		"board alone":                           {Evidence{Vendors: []string{"Raspberry Pi"}}, "", ""},
		"board names its distribution":          {Evidence{Vendors: []string{"Raspberry Pi"}, Services: []Service{{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Raspbian", Text: "SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u99"}}}, "raspbian", "12"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := Default().Classify(tc.e)
			f := d.Fact(OS)
			if tc.system == "" {
				if f != nil {
					t.Errorf("unexpected system %s", told(d))
				}
				return
			}
			if f == nil || f.Value != tc.system || f.Version != tc.version {
				t.Errorf("got %s, want %s %q", told(d), tc.system, tc.version)
			}
			if tc.system == "raspbian" {
				return
			}
			fw := d.Fact(Firmware)
			if f != nil && f.Probably || tc.version == "" && fw != nil || tc.version != "" && (fw == nil || fw.Value != tc.version) {
				t.Errorf("firmware should agree with the system release, got %s", told(d))
			}
		})
	}
}

func checkPhoneFamilies(t *testing.T) {
	t.Helper()
	for description, want := range map[string]string{
		"Yealink SIP-T53W 99.98.0.7":    "linux",
		"Yealink SIP-T58A 99.98.0.7":    "android",
		"Grandstream GXV3350 99.98.0.7": "android",
		"Cisco Video Phone 8875,V9":     "cisco-phoneos",
		"Cisco Desk Phone 9871":         "cisco-phoneos",
		"Cisco IP Phone 8845":           "",
		"Grandstream GXP2170":           "",
		"Yealink SIP-T53W2":             "",
	} {
		d := Default().Classify(Evidence{Neighbors: []Neighbor{{Description: description, Capabilities: []string{"telephone"}}}})
		f := d.Fact(OS)
		if want == "" && f != nil || want != "" && (f == nil || f.Value != want || !f.Probably || f.Version != "") {
			t.Errorf("%s gave %s, want %q without a version", description, told(d), want)
		}
	}
}
