package match

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestStateOfSSH(t *testing.T) {
	t.Parallel()
	const chacha, etm = "chacha20-poly1305@openssh.com", "hmac-sha2-256-etm@openssh.com"
	list := func(names ...string) []string { return names }
	for name, tt := range map[string]struct {
		kex, ciphers, macs []string
		want               SSHState
	}{
		"nobody has seen it":            {nil, nil, nil, SSHState{}},
		"ChaCha20":                      {list("curve25519-sha256"), list("aes128-ctr", chacha), list("hmac-sha2-256"), SSHState{Terrapin: Open}},
		"CBC, and the MAC afterwards":   {nil, list("aes128-ctr", "aes256-cbc"), list("hmac-sha1", etm), SSHState{Terrapin: Open}},
		"an old name for CBC":           {nil, list("rijndael-cbc@lysator.liu.se"), list(etm), SSHState{Terrapin: Open}},
		"CBC, and the MAC before":       {nil, list("aes256-cbc", "aes128-ctr"), list("hmac-sha1"), SSHState{Terrapin: Closed}},
		"CTR, and the MAC afterwards":   {nil, list("aes128-ctr"), list(etm), SSHState{}},
		"CTR, and the MAC before":       {nil, list("aes128-ctr"), list("hmac-sha2-256"), SSHState{Terrapin: Closed}},
		"only GCM":                      {nil, list("aes128-gcm@openssh.com"), list(etm), SSHState{Terrapin: Closed}},
		"all of it, and it's prevented": {list("curve25519-sha256", "kex-strict-s-v00@openssh.com"), list(chacha, "aes256-cbc"), list(etm), SSHState{Terrapin: Closed}},
		"only a client prevents it":     {list("kex-strict-c-v00@openssh.com"), list(chacha), nil, SSHState{Terrapin: Open}},
		"keys by GSSAPI":                {list("gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g=="), list("aes128-ctr"), nil, SSHState{GSSAPI: true, Terrapin: Closed}},
	} {
		if got := StateOfSSH(tt.kex, tt.ciphers, tt.macs); got != tt.want {
			t.Errorf("%s: %+v, want %+v", name, got, tt.want)
		}
	}
}

// What a CVE's own text says counts, where the NVD's range is about every OpenSSH.
func TestByHand(t *testing.T) {
	t.Parallel()
	const mac, qnx, gssapi, other = "CVE-2026-106588", "CVE-2026-106589", "CVE-2026-106555", "CVE-2024-0001"
	for name, tt := range map[string]struct {
		os        string
		appliance bool
		ssh       SSHState
		id, want  string
	}{
		"only on macOS, and Apple has made it":       {"", false, SSHState{}, mac, "likely [] "},
		"only on macOS, and Apple's has Debian":      {"Debian", false, SSHState{}, mac, "none"},
		"only on macOS, and nobody knows":            {"", false, SSHState{}, mac, "possible [system] unconfirmed"},
		"only on macOS, and it's Windows":            {"Windows", false, SSHState{}, mac, "none"},
		"only on macOS, and it's some Linux":         {"Linux", false, SSHState{}, mac, "none"},
		"only on macOS, and it's a switch":           {"", true, SSHState{}, mac, "none"},
		"only on QNX, and nobody knows":              {"", false, SSHState{}, qnx, "possible [system] unconfirmed"},
		"only on QNX, and Windows can't do it, too":  {"Windows", false, SSHState{}, qnx, "possible [packaged] "},
		"only on QNX, and Apple has made it":         {"", false, SSHState{}, qnx, "possible [system] unconfirmed"},
		"only on QNX, and it's Debian":               {"Debian", false, SSHState{}, qnx, "none"},
		"only on QNX, which a switch may have":       {"", true, SSHState{}, qnx, "possible [system] unconfirmed"},
		"only with GSSAPI":                           {"", false, SSHState{}, gssapi, "possible [gssapi] "},
		"only with GSSAPI, and it offers that":       {"", false, SSHState{GSSAPI: true}, gssapi, "likely [] "},
		"only with GSSAPI, and from a distribution":  {"Debian", false, SSHState{}, gssapi, "possible [packaged gssapi] "},
		"Terrapin, and it's open":                    {"", false, SSHState{Terrapin: Open}, terrapin, "likely [] "},
		"Terrapin, and it isn't":                     {"", false, SSHState{Terrapin: Closed}, terrapin, "none"},
		"Terrapin, and nobody knows":                 {"", false, SSHState{}, terrapin, "possible [ciphers] "},
		"Terrapin, open, and from a distribution":    {"Debian", false, SSHState{Terrapin: Open}, terrapin, "possible [packaged] "},
		"another CVE, whatever the server has shown": {"", false, SSHState{Terrapin: Closed}, other, "likely [] "},
		"another CVE, on a switch":                   {"", true, SSHState{}, other, "likely [] "},
	} {
		on := ""
		if strings.Contains(name, "Apple") {
			on = SystemBy("Apple")
		}
		s := Device([]Service{{CPEs: names("openbsd:openssh:8.1"), OS: tt.os, SSH: tt.ssh, On: on}}, tt.appliance)[0]
		c := vulnerable("openbsd:openssh:*")
		c.EndExcluding = "99"
		m, ok := s.Evaluate(one(c))
		if !ok {
			t.Fatalf("%s: no match at all", name)
		}
		got := "none"
		if m, ok = s.Speaking(m, Words{ID: tt.id}); ok {
			got = fmt.Sprint(m.Confidence, " ", m.Caveats, " ", m.Platform)
			if len(m.Caveats) > 0 && m.WithoutRepair() {
				t.Errorf("%s: it counts as one without a repair", name)
			}
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}

// Many only matter once somebody has set something that's off by default, or need something that older versions haven't got.
func TestWhatItNeeds(t *testing.T) {
	t.Parallel()
	const ssh, cups = "openbsd:openssh:", "openprinting:cups:"
	for name, tt := range map[string]struct {
		software, id, os string
		want             string
	}{
		"a setting that's off":                   {ssh + "10.0", "CVE-2026-73283", "", "possible [setting]"},
		"from a distribution":                    {ssh + "9.2p1", "CVE-2026-73283", "Debian", "possible [packaged setting]"},
		"from before there was that setting":     {ssh + "6.6", "CVE-2026-73283", "", "none"},
		"from the first version that has it":     {ssh + "7.4p1", "CVE-2026-59999", "", "possible [setting]"},
		"from the one before that":               {ssh + "7.3", "CVE-2026-59999", "", "none"},
		"nothing but the server":                 {ssh + "10.0", "CVE-2026-60001", "", "likely []"},
		"compression, which servers offer":       {ssh + "10.0", "CVE-2026-106585", "", "likely []"},
		"compression, which clients choose":      {ssh + "10.0", "CVE-2026-106582", "", "likely []"},
		"X11, which distributions turn on":       {ssh + "5.1p1", "CVE-2016-3115", "", "likely []"},
		"LC_*, which distributions let in":       {ssh + "5.1p1", "CVE-2014-2532", "", "likely []"},
		"CUPS before temporary printers":         {cups + "1.5", "CVE-2026-39316", "", "none"},
		"CUPS with them":                         {cups + "2.2.4", "CVE-2026-39316", "", "likely []"},
		"CUPS with them, and not with passwords": {cups + "2.2.4", "CVE-2026-39314", "", "none"},
		"CUPS before faxes":                      {cups + "2.4.2", "CVE-2026-55467", "", "none"},
		"CUPS with faxes":                        {cups + "2.4.7", "CVE-2026-55467", "", "likely []"},
		"CUPS, with more in its log":             {cups + "1.5", "CVE-2023-32324", "", "possible [setting]"},
		"CUPS with D-Bus, as it's built":         {cups + "1.5", "CVE-2017-18248", "", "likely []"},
		"CUPS and its pages":                     {cups + "1.5", "CVE-2015-1159", "", "likely []"},
	} {
		c := vulnerable(tt.software[:strings.LastIndex(tt.software, ":")] + ":*")
		c.EndExcluding = "99"
		s := Device([]Service{{CPEs: names(tt.software), OS: tt.os}}, true)[0] // so that no version looks like a distribution's
		m, ok := s.Evaluate(one(c))
		if !ok {
			t.Fatalf("%s: no match at all", name)
		}
		got := "none"
		if m, ok = s.Speaking(m, Words{ID: tt.id}); ok {
			got = fmt.Sprint(m.Confidence, " ", m.Caveats)
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
	if slices.Contains(Whether, Setting) {
		t.Error("nobody would hear of it if attackers use one that needs a setting")
	}
}

func TestListsByHand(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{terrapin: true}
	for id, first := range since {
		if !slices.Contains(needSetting, id) && !strings.HasPrefix(first, "2.") {
			t.Errorf("%s came with %s, and nothing says what it needs", id, first)
		}
	}
	for id, on := range onlyOn {
		if seen[id] = true; len(OnlyOn(id)) == 0 || len(on) == 0 {
			t.Errorf("%s matters on no system", id)
		}
	}
	for _, id := range slices.Concat(needGSSAPI, needHTTP2, needSetting) {
		if seen[id] {
			t.Errorf("%s is in there twice", id)
		}
		seen[id] = true
	}
	// The first crashes a server without GSSAPI, too, the next two are about all ways to log in, and the others need nothing but a server.
	for _, id := range []string{"CVE-2006-5051", "CVE-2018-15473", "CVE-2024-6387", "CVE-2026-60001", "CVE-2026-106585", "CVE-2015-1158", "CVE-2025-58436"} {
		if seen[id] {
			t.Errorf("%s matters without that, too", id)
		}
	}
	if OnlyOn("CVE-2018-15473") != nil {
		t.Error("a CVE of every system only matters on some")
	}
}

// Whoever has made a switch has built what's on it. That its OpenSSH has a version that Red Hat has, too, doesn't make it Red Hat's.
func TestAppliance(t *testing.T) {
	t.Parallel()
	ssh := func(version, os string) Service { return Service{CPEs: names("openbsd:openssh:" + version), OS: os} }
	web := Service{CPEs: names("f5:nginx:1.20.0")}
	c := vulnerable("openbsd:openssh:*")
	c.EndExcluding = "99"
	proxy := vulnerable("f5:nginx:*")
	proxy.EndExcluding = "99"
	for name, tt := range map[string]struct {
		services            []Service
		computer, appliance string
	}{
		"a version that Red Hat has":        {[]Service{ssh("8.0", "")}, "possible [packaged]", "likely []"},
		"the way that Debian writes it":     {[]Service{ssh("9.6p1", "")}, "possible [packaged]", "likely []"},
		"a version of nobody's":             {[]Service{ssh("8.1", "")}, "likely []", "likely []"},
		"it says itself that it's Debian's": {[]Service{ssh("9.2p1", "Debian")}, "possible [packaged]", "possible [packaged]"},
		"next to SSH like Red Hat's":        {[]Service{web, ssh("8.0", "")}, "possible [packaged]", "likely []"},
		"next to SSH that says it's Debian": {[]Service{web, ssh("9.2p1", "Debian")}, "possible [packaged]", "possible [packaged]"},
		"next to SSH like Debian's":         {[]Service{web, ssh("9.2p1", "")}, "possible [packaged]", "likely []"},
	} {
		for _, appliance := range []bool{false, true} {
			s := Device(tt.services, appliance)[0].At(time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC))
			m, ok := s.Evaluate(one(c))
			if !ok {
				m, _ = s.Evaluate(one(proxy))
			}
			want := map[bool]string{false: tt.computer, true: tt.appliance}[appliance]
			if got := fmt.Sprint(m.Confidence, " ", m.Caveats); got != want {
				t.Errorf("%s, on an appliance %t: %s, want %s", name, appliance, got, want)
			}
		}
	}
}

// Whoever updates a Mac or a Windows server wants to be rid of what only matters there. Everybody else can't have it, whatever they install.
func TestRepairOnItsSystem(t *testing.T) {
	t.Parallel()
	last, before := vulnerable("openbsd:openssh:*"), vulnerable("openbsd:openssh:*")
	last.EndIncluding, before.EndExcluding = "10.6", "10.6"
	for name, tt := range map[string]struct {
		os, maker, only string
		later           bool
	}{
		"a Mac":                      {"", "Apple", "CVE-2026-106588", true},
		"Windows":                    {"Windows", "", "CVE-2026-106589", true},
		"nobody knows":               {"", "", "CVE-2026-106588", false},
		"Windows can't have a Mac's": {"Windows", "", "CVE-2026-106588", false},
		"Debian":                     {"Debian", "", "CVE-2026-106589", false},
	} {
		r := RepairOf(Service{CPEs: names("openbsd:openssh:9.8"), OS: tt.os, On: SystemBy(tt.maker)}, []Record{{CVE: tt.only, NVD: one(last)}, {CVE: "CVE-2024-0001", NVD: one(before)}})
		if r.Version != "10.6" || r.Later != tt.later {
			t.Errorf("%s: %+v", name, r)
		}
	}
}
