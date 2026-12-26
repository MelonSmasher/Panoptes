package classify

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestSystemSignals(t *testing.T) {
	t.Parallel()
	set := Default()

	check := func(name string, e Evidence, wantOS string, wantProb bool, wantMaker string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			d := set.Classify(e)
			f := d.Fact(OS)
			if wantOS == "" {
				if f != nil {
					t.Fatalf("got os=%s (probably=%t, rule=%s), want none", f.Value, f.Probably, f.Rule)
				}
			} else {
				if f == nil {
					t.Fatalf("got no os, want %s (probably=%t)", wantOS, wantProb)
				}
				if f.Value != wantOS || f.Probably != wantProb {
					t.Fatalf("got os=%s probably=%t (rule=%s), want os=%s probably=%t", f.Value, f.Probably, f.Rule, wantOS, wantProb)
				}
			}
			switch m := d.Fact(Maker); wantMaker {
			case "":
			case "-":
				if m != nil {
					t.Fatalf("got maker=%s, want none", m.Value)
				}
			default:
				if m == nil || m.Value != wantMaker {
					t.Fatalf("got maker=%v, want %s", m, wantMaker)
				}
			}
		})
	}

	// The second Hue Bridge has OpenWrt. What the first and the Pro have isn't documented, and software can pretend to be one.
	ssdp := Service{Port: 1900, UDP: true, Protocol: "upnp", Text: "SERVER: Hue/1.0 UPnP/1.0 IpBridge/1.98.0"}
	check("hue bridge v2 by answer", Evidence{
		Vendors: []string{"Signify"}, Answers: []Answer{{Maker: "Signify", Model: "BSB002"}}, Services: []Service{ssdp},
	}, "openwrt", false, "Philips")
	check("hue bridge v2 by an answer of its nginx", Evidence{
		Vendors: []string{"Signify"}, Answers: []Answer{{Maker: "Signify", Model: "BSB002", Proxied: true}}, Services: []Service{ssdp},
	}, "openwrt", false, "Philips")
	check("nginx in front of a hue bridge gets no OS", Evidence{
		Vendors: []string{"Intel"}, Answers: []Answer{{Maker: "Signify", Model: "BSB002", Proxied: true}},
	}, "", false, "")
	check("hue bridge v1 by answer gets no OS", Evidence{
		Vendors: []string{"Signify"}, Answers: []Answer{{Maker: "Signify", Model: "BSB001"}},
	}, "", false, "")
	check("hue bridge pro by answer gets no OS", Evidence{
		Vendors: []string{"Signify"}, Answers: []Answer{{Maker: "Signify", Model: "BSB003"}}, Services: []Service{ssdp},
	}, "", false, "")
	check("software that pretends to be a hue bridge gets no OS", Evidence{
		Vendors: []string{"Intel"}, Answers: []Answer{{Maker: "Signify", Model: "BSB002"}}, Services: []Service{ssdp},
	}, "", false, "")
	check("hue bridge without an answer gets no OS, because it can be any of them", Evidence{
		Vendors: []string{"Philips Lighting"}, Services: []Service{ssdp, {Port: 80, Protocol: "http", Product: "nginx", Server: "nginx"}},
	}, "", false, "Philips")

	// Documented product OS rules.
	check("axis camera by mdns", Evidence{
		MDNS: []MDNS{{Service: "_axis-video._tcp", Name: "Gate"}},
	}, "linux", true, "Axis")
	check("sonos by upnp", Evidence{
		UPnP: []UPnP{{Type: "urn:schemas-upnp-org:device:ZonePlayer:1"}},
	}, "linux", true, "Sonos")
	check("roku by mdns", Evidence{
		MDNS: []MDNS{{Service: "_roku-rcp._tcp", Name: "Den"}},
	}, "linux", true, "-")
	check("roku by upnp", Evidence{
		UPnP: []UPnP{{Type: "roku:ecp"}},
	}, "linux", true, "-")
	check("fire tv by mdns", Evidence{
		MDNS: []MDNS{{Service: "_amzn-wplay._tcp", Name: "Den"}},
	}, "linux", true, "Amazon")
	check("chromecast ultra by mdns", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "Chromecast Ultra"}}},
	}, "linux", true, "Google")
	check("chromecast with google tv does not match linux cast rule", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "Chromecast with Google TV"}}},
	}, "", false, "")
	check("nest hub does not match linux cast rule", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Kitchen", Text: map[string]string{"md": "Google Nest Hub"}}},
	}, "", false, "")
	check("chromecast built-in does not match linux cast rule", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "Chromecast built-in"}}},
	}, "", false, "")
	check("chromecast audio leading a cast group", Evidence{MDNS: []MDNS{
		{Service: "_googlecast._tcp", Text: map[string]string{"md": "Chromecast Audio"}},
		{Service: "_googlecast._tcp", Text: map[string]string{"md": "Google Cast Group"}},
	}}, "linux", true, "Google")
	check("chromecast group does not match linux cast rule", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "Chromecast Group"}}},
	}, "", false, "")
	check("nvidia shield by mdns", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "SHIELD Android TV"}}},
	}, "android", true, "NVIDIA")
	check("unrelated shield name does not match nvidia shield rule", Evidence{
		MDNS: []MDNS{{Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "SHIELD Speaker"}}},
	}, "", false, "")
	check("lg webos by upnp", Evidence{
		UPnP: []UPnP{{Type: "urn:lge-com:service:webos-second-screen:1"}},
	}, "linux", true, "-")
	check("chromecast that also has the remote control of android tv", Evidence{
		MDNS: []MDNS{{Service: "_androidtvremote2._tcp"}, {Service: "_googlecast._tcp", Name: "Den", Text: map[string]string{"md": "Chromecast"}}},
	}, "android", false, "Google")
	// OUI-only PlayStation MUST NOT get an OS.
	check("playstation OUI only gets no OS", Evidence{
		Vendors: []string{"Sony Interactive Entertainment"},
	}, "", false, "Sony")

	// Scan fields: Dropbear yields to specific OS, non-22 hints alone do not settle.
	check("dropbear on port 22 gives probably linux", Evidence{
		Services: []Service{{Port: 22, Protocol: "ssh", Product: "Dropbear sshd", Text: "SSH-2.0-dropbear_2020.99"}},
	}, "linux", true, "")
	check("dropbear yields to unifi snmp", Evidence{
		SNMP:     SNMP{Description: "USW-Example-8, 1.2.3, Linux 3.9.8"},
		Services: []Service{{Port: 22, Protocol: "ssh", Product: "Dropbear sshd", Text: "SSH-2.0-dropbear_2020.99"}},
	}, "unifi", false, "Ubiquiti")
	check("httpapi alone is a hint and stays below threshold", Evidence{
		Services: []Service{{Port: 5357, Protocol: "http", Server: "Microsoft-HTTPAPI/2.0"}},
	}, "", false, "")
	check("snmpv3 synology alone is a hint and stays below threshold", Evidence{
		Services: []Service{{Port: 161, UDP: true, Protocol: "snmp", Text: "SNMPv3\nengine ID: 800019ae0300005e005301\nenterprise: 6574 (Synology)"}},
	}, "", false, "")

	// DHCPv6 enterprise 311 -> Windows; unrelated enterprise -> nothing.
	check("windows by dhcpv6 enterprise 311", Evidence{
		DHCPv6: []DHCPv6{{Enterprise: "311", Class: "MSFT 5.0", Options: "24,23,17,39"}},
	}, "windows", true, "")
	check("non-microsoft dhcpv6 enterprise gets no OS", Evidence{
		DHCPv6: []DHCPv6{{Enterprise: "3561", Class: "dslforum.org", Options: "23,24"}},
	}, "", false, "")
}

// Somebody who offers any number of algorithms doesn't crowd out what's on another port.
func TestAlgorithmsComeLast(t *testing.T) {
	t.Parallel()
	// Fill the budget exactly. A string that doesn't fit is skipped, leaving room for the title.
	var many []string
	for left := maxTotal - len("ssh"); left > 0; left -= maxText {
		many = append(many, strings.Repeat("x", min(left, maxText)))
	}
	d := Default().Classify(Evidence{Services: []Service{
		{Port: 22, Protocol: "ssh", Kex: many, Ciphers: many},
		{Port: 8006, Protocol: "http", Title: "pve - Proxmox Virtual Environment"},
	}})
	if f := d.Fact(OS); f == nil || f.Value != "proxmox" {
		t.Errorf("the system is %+v, want proxmox", f)
	}
}

func TestSSHAndSMBScanFieldMatchers(t *testing.T) {
	t.Parallel()
	const custom = `
- id: ssh-algo-match
  strength: likely
  yields: true
  why: Verifies SSH algorithm and HASSH fields can be matched by rules.
  if:
    service: {port: 22, hassh: "0123456789abcdef0123456789abcdef", key_type: "ssh-ed25519", kex: "curve25519-sha256", host_keys: "ssh-ed25519", ciphers: "chacha20-poly1305@openssh.com", macs: "hmac-sha2-256-etm@openssh.com"}
  says: {os: linux}
  yes:
    - services: [{port: 22, protocol: ssh, hassh: "0123456789abcdef0123456789abcdef", key_type: "ssh-ed25519", kex: ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], host_keys: ["ssh-ed25519"], ciphers: ["chacha20-poly1305@openssh.com"], macs: ["hmac-sha2-256-etm@openssh.com"]}]
  no:
    - services: [{port: 22, protocol: ssh, hassh: "fedcba9876543210fedcba9876543210", key_type: "ssh-ed25519", kex: ["curve25519-sha256"]}]
- id: smb-dialect-match
  strength: hint
  yields: true
  why: Verifies SMB dialect and signing fields can be matched by rules.
  if:
    service: {port: 445, smb_version: "3.0.2", smb_signing: "required"}
  says: {os: windows}
  yes:
    - services: [{port: 445, protocol: smb, smb_versions: ["3.0.2"], smb_signing: "required"}]
  no:
    - services: [{port: 445, protocol: smb, smb_versions: ["3.0.2"], smb_signing: "optional"}]
`
	set, err := Load(fstest.MapFS{"rules/custom.yaml": &fstest.MapFile{Data: []byte(custom)}}, "rules")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for _, r := range set.Rules() {
		for _, x := range r.Yes {
			if _, _, ok := r.matches(newMatcher(x.Evidence(), set.keys)); !ok {
				t.Errorf("%s did not match yes example", r.ID)
			}
		}
		for _, x := range r.No {
			if _, _, ok := r.matches(newMatcher(x.Evidence(), set.keys)); ok {
				t.Errorf("%s matched no example", r.ID)
			}
		}
	}
}
