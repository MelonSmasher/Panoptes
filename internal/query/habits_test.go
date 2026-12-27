package query

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// What people type who know Shodan, or another search, and what it means here.
var habits = map[string]string{
	"port:22 AND NOT product:openssh":  "port:22 -product:openssh",
	"NOT port:443":                     "-port:443",
	"port:22 OR NOT (vendor:acme)":     "port:22 OR -vendor:acme",
	`NOT "default password"`:           `-"default password"`,
	"title:“Staff Login”":              `http.title:"Staff Login"`,
	"title:'Staff Login' port:80":      `http.title:"Staff Login" port:80`,
	"'default password'":               `"default password"`,
	"name:o'brien tag:'a b',c":         `name:o'brien tag:"a b",c`,
	"has_screenshot:1 has_ssl:yes":     "has_screenshot:true has_ssl:true",
	"has_tls:no":                       "has_ssl:false",
	"port:1-1024":                      "port:>=1,<=1024",
	"-vlan:10-20":                      "-vlan:>=10,<=20",
	"ip:192.0.2.0/24":                  "net:192.0.2.0/24",
	"ip:192.0.2.1,198.51.100.0/24":     "net:192.0.2.1/32,198.51.100.0/24",
	"net:192.0.2.0/255.255.255.0":      "net:192.0.2.0/24",
	"192.0.2.10-31":                    "net:192.0.2.10/31,192.0.2.12/30,192.0.2.16/28",
	"-192.0.2.0-192.0.2.127":           "-net:192.0.2.0/25",
	"0.0.0.0-255.255.255.255":          "net:0.0.0.0/0",
	"192.0.2.*":                        "net:192.0.2.0/24",
	"net:10.*.*.*":                     "net:10.0.0.0/8",
	"0:0:5e:0:53:1":                    "mac:00:00:5e:00:53:01",
	"mac:00:00:5e:00:53:1":             "mac:00:00:5e:00:53:01",
	"mac:00005e00531":                  "mac:00005e00531",
	"hostname:*.example.com":           "hostname:example.com",
	"host:nas subnet:192.0.2.0/24":     "hostname:nas net:192.0.2.0/24",
	"host:192.0.2.10,2001:db8::1":      "ip:192.0.2.10,2001:db8::1",
	"-host:192.0.2.0/24,192.0.2.1":     "-net:192.0.2.0/24,192.0.2.1/32",
	"host:.192.0.2.1,*.192.0.2.2.":     "ip:192.0.2.1,192.0.2.2",
	"service:rdp module:SSH":           "protocol:rdp protocol:ssh",
	"cve:2021-44228":                   "vuln:CVE-2021-44228 vuln.suppressed:false",
	"version:1.18":                     "version:1.18",
	"version:1.18.*,1.20.":             "version:1.18,1.20",
	"version:4.96~rc":                  "version:4.96~rc",
	"title:‘Staff Login’ ’tis o’brien": `http.title:"Staff Login" tis o’brien`,
	"'-ssh 'port:22":                   "-ssh port:22",
	"a 'OR '192.0.2.10":                "a OR ip:192.0.2.10",
	`version:"1.18"`:                   `version:"1.18"`,
	"ssl.version:TLS1.0":               "ssl.version:tlsv1",
	`ssl.version:"TLS 1.2"`:            "ssl.version:tlsv1.2",
	"smb.version:SMBv1":                "smb.version:1",
	`os:"Mac OS X"`:                    "os:macos",
	"ssl.cert.fingerprint:DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09": "ssl.cert.fingerprint:da39a3ee5e6b4b0d3255bfef95601890afd80709",
	"ssl.cert.serial:03:A1:0F": "ssl.cert.serial:237839",
	"ssl.cert.serial:0X03A10F": "ssl.cert.serial:237839",

	// These look like some of the above, and aren't.
	"desk-12 192.0.2.10-lab 192.0.2.10-5": "desk-12 192.0.2.10-lab 192.0.2.10-5",
	`"192.0.2.10-31"`:                     `"192.0.2.10-31"`,
	`"NOT" -NOT`:                          `"NOT" -NOT`,
}

// What a mistake or a word that isn't understood gets for an answer.
var habitHints = map[string]string{
	"port:22 || port:3389":   "write OR",
	"!telnet":                "a minus",
	"!port:443":              "-port:22",
	"port:!22":               "-port:22",
	"port:ssh":               "protocol:ssh",
	"has_ssh:true":           "protocol:ssh",
	"cvss:>=9":               "vuln.cvss:",
	"ssl.cert.issuer:Root":   "ssl.cert.issuer.cn:",
	"http.favicon:123":       "http.favicon.hash:",
	"http.server:nginx":      "product:nginx",
	"status:200":             "http.status:200",
	"category:ics":           "device.type:",
	"vuln:true":              "has_vuln:true",
	"vuln:critical":          "vuln.severity:critical",
	`os:"Windows 10"`:        "did you mean Windows?",
	"product:x version:<8.0": "with commas",
	"hostname:nas*":          "name:",
	"port:22 NOT":            "in quotes",
	"port:22,80-90":          "OR port:80-90",
	"-port:22,80-90":         "list: -port:80-90",
	"-'-ssh":                 "in quotes",
}

// A minus in these is no attempt to exclude something.
var noHints = []string{"first_seen:<-7d", "first_seen:-7d", "uptime:>-1", "port:>-5"}

func TestShodanHabits(t *testing.T) {
	t.Parallel()
	for text, want := range habits {
		q := Parse(text, Options{Phase: lastPhase})
		if q.Err() != nil || len(q.Warnings) > 0 || q.Normalized != want {
			t.Errorf("%s is %q, want %q; %v %v", text, q.Normalized, want, q.Errors, q.Warnings)
		}
		if again := Parse(q.Normalized, Options{Phase: lastPhase}); again.Normalized != q.Normalized {
			t.Errorf("%s: %s becomes %s", text, q.Normalized, again.Normalized)
		}
	}
	for text, want := range habitHints {
		q := Parse(text, Options{Phase: lastPhase})
		if issues := append(q.Errors, q.Warnings...); len(issues) != 1 || !strings.Contains(issues[0].Hint, want) {
			t.Errorf("%s: got %v, want one hint with %q", text, issues, want)
		}
	}
}

func TestMinusInAValue(t *testing.T) {
	t.Parallel()
	for _, text := range noHints {
		if q := Parse(text, Options{Phase: lastPhase}); len(q.Errors) != 1 || q.Errors[0].Hint != "" {
			t.Errorf("%s: %v, want one mistake without a hint", text, q.Errors)
		}
	}
}

// Whatever somebody types is written out so that it reads back as the same. That's what's saved, and what an alert goes by.
func TestPropertyTypedReadsBack(t *testing.T) {
	t.Parallel()
	pieces := []string{"'", "‘", "’", "“", `"`, " ", " ", " ", "-", "NOT ", "OR ", "(", ")", ",", ".", ".*", "*.", "~rc", "1.18", "a", "ssh", "192.0.2.1", "192.0.2.1-9", "version:", "name:", "tag:", "port:", "22", "80-90", "host:", "title:", "smb.version:"}
	good := 0
	property(t, 20_000, func(t *testing.T, r *rand.Rand) {
		var b strings.Builder
		for range 1 + r.IntN(9) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		if readsBack(t, b.String(), lastPhase, 0) {
			good++
		}
	})
	if good < 1000 {
		t.Errorf("only %d of them were any good", good)
	}
}

// Each version without quotes is a pattern of its own, and the index only takes so many conditions.
func TestManyVersionsAreCounted(t *testing.T) {
	t.Parallel()
	list := func(quote string) string {
		var all []string
		for i := range 40 {
			all = append(all, fmt.Sprintf("%s1.%d%s", quote, i, quote))
		}
		var ports []string
		for i := range 30 {
			ports = append(ports, fmt.Sprintf("port:%d", i+1))
		}
		return "version:" + strings.Join(all, ",") + " (" + strings.Join(ports, " OR ") + ")"
	}
	if q := Parse(list(""), Options{Phase: lastPhase}); len(q.Errors) != 1 || q.Errors[0].Code != CodeTooComplex {
		t.Errorf("1200 patterns: %v", q.Errors)
	}
	if q := Parse(list(`"`), Options{Phase: lastPhase}); q.Err() != nil {
		t.Errorf("30 lists: %v", q.Err())
	}
}

// Nothing has one of these, and the search says why. Excluding one is no mistake.
func TestOldTLSIsNotLookedFor(t *testing.T) {
	t.Parallel()
	for text, warnings := range map[string]int{"ssl.version:SSLv3": 1, "ssl.cipher.version:sslv2": 1, "-ssl.version:sslv3": 0, "ssl.version:tlsv1.1": 0} {
		if q := Parse(text, Options{Phase: lastPhase}); q.Err() != nil || len(q.Warnings) != warnings {
			t.Errorf("%s: %v %v", text, q.Errors, q.Warnings)
		}
	}
}

// The pages run what's stored as if it had been typed. So it has to be read as an alert reads it, or a number on the home page and the
// alert for the same search go different ways.
func TestStoredReadsAsTyped(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"NOT ssh":                                           "not ssh",
		"port:22 (NOT OR x)":                                "port:22 (not OR x)",
		"192.0.2.10-31 192.0.2.* -192.0.2.10-31":            `"192.0.2.10-31" "192.0.2.*" -"192.0.2.10-31"`,
		"'default password'":                                "default password'",
		"'-ssh -'nas '192.0.2.10":                           `"-ssh" -nas "192.0.2.10"`,
		"title:'Staff Login'":                               `http.title:"'Staff" Login'`,
		"title:“Staff Login”":                               `http.title:"“Staff" Login`,
		"name:'a b' note:x":                                 "name:a b' note:x",
		"mac:00:00:5e:00:53:1":                              "mac:00005e00531",
		"x OR -(NOT OR 'a)":                                 "x OR (-(not) -(a))",
		"-(port:22 NOT)":                                    "-(port:22 not)",
		"service.text:NOT o'brien boss' -NOT":               "service.text:NOT o'brien boss' -NOT",
		`"NOT" "'a" tag:"'x y"`:                             `"NOT" "'a" tag:"'x y"`,
		"port:22 -product:nginx vuln:CVE-2014-0160 a,b <x>": "port:22 -product:nginx vuln:CVE-2014-0160 a,b <x>",
	} {
		got := Update(text, 3)
		if got != want {
			t.Errorf("%s becomes %s, want %s", text, got, want)
		}
		stored, typed := ParseStored(got, lastPhase), Parse(got, Options{Phase: lastPhase})
		if stored.Err() != nil || typed.Err() != nil || !slices.EqualFunc(stored.Alternatives, typed.Alternatives, sameAlternative) {
			t.Errorf("%s, as %s, is %s for an alert and %s on a page; %v %v", text, got, stored.Normalized, typed.Normalized, stored.Err(), typed.Err())
		}
		// Whoever has typed this since then means it.
		if again := Update(text, Meaning); again != text {
			t.Errorf("%s, typed today, becomes %s", text, again)
		}
	}
	// These are the reader's.
	for text, want := range map[string]string{
		// Two values become the same.
		"name:“a,a": "name:a", "name:'a,a b'": "name:a b'", "name:'NOT,not": "name:not", `name:"<a",'<a`: `name:"<a"`,
		// Only one of them needs quotes.
		"-(nas OR 192.0.2.10-31)":      `(-(nas) -("192.0.2.10-31"))`,
		"-(name:nas OR 192.0.2.10-31)": `(-name:nas -("192.0.2.10-31"))`,
		"-(port:22 nas 192.0.2.10-31)": `-(port:22 nas "192.0.2.10-31")`,
		"name:nas,'<foo":               `name:nas,"<foo"`,
		"name:nas,“foo”":               "name:nas,foo",
		// Quotes go at the end, too.
		"“nas”": "nas", "-“nas”": "-nas", "a“b": `"a“b"`,
		"'OR x": `"OR" x`, "'cafe": "cafe", "-(tag:'a OR port:22)": `(-tag:"'a" -(port:22))`,
		// There's no room for more parentheses.
		strings.Repeat("(", MaxDepth-1) + "-(NOT OR a)" + strings.Repeat(")", MaxDepth-1): strings.Repeat("(", MaxDepth-1) + "-(NOT OR a)" + strings.Repeat(")", MaxDepth-1),
	} {
		got := Update(text, 3)
		if got != want {
			t.Errorf("%s becomes %s, want %s", text, got, want)
		}
		if q := ParseStored(got, lastPhase); q.Err() != nil {
			t.Errorf("%s, as %s: %v", text, got, q.Err())
		}
	}
	// These have never found anything, and can't be written so that they don't. They stay as they are.
	for _, text := range []string{"vuln:log4shell", "ssl.version:TLS1.2", "hostname:192.0.2.1"} {
		if got := Update(text, 3); got != text {
			t.Errorf("%s becomes %s", text, got)
		}
	}
}

func sameAlternative(a, b Alternative) bool { return outline(a) == outline(b) }

// Whatever was stored, the pages read it as an alert does afterwards.
func TestPropertyStoredReadsAsTyped(t *testing.T) {
	t.Parallel()
	pieces := []string{"'", "‘", "’", "“", " ", " ", " ", "-", "NOT ", "OR ", "(", ")", ",", "ssh", "a", "192.0.2.1", "192.0.2.1-9", "192.0.2.*", "name:", "tag:", "port:22", "title:", "note:", "version:", "1.18", "”", "NOT,", "cafe", "“nas”"}
	good := 0
	property(t, 20_000, func(t *testing.T, r *rand.Rand) {
		var b strings.Builder
		for range 1 + r.IntN(9) {
			b.WriteString(pieces[r.IntN(len(pieces))])
		}
		before := ParseStored(b.String(), lastPhase)
		if before.Err() != nil {
			return
		}
		good++
		now := Update(before.Normalized, 3)
		stored, typed := ParseStored(now, lastPhase), Parse(now, Options{Phase: lastPhase})
		if stored.Err() != nil || typed.Err() != nil || !slices.EqualFunc(stored.Alternatives, typed.Alternatives, sameAlternative) {
			t.Errorf("%s, as %s, is %s for an alert and %s on a page; %v %v", before.Normalized, now, stored.Normalized, typed.Normalized, stored.Err(), typed.Err())
		}
	})
	if good < 1000 {
		t.Errorf("only %d of them were any good", good)
	}
}

// What was stored before these came goes on finding the same.
func TestHabitsLeaveStoredQueriesAlone(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"version:1.18,1.20 -app.version:2":     `version:"1.18","1.20" -app.version:"2"`,
		"NOT ssh 192.0.2.10-31 vuln:log4shell": `not ssh "192.0.2.10-31" vuln:log4shell`,
		"hostname:*.example.com,nas":           `hostname:"*.example.com",nas`,
		"'default password' ssl.version:TLS1":  "default password' ssl.version:TLS1",
	} {
		got := Update(text, 3)
		if got != want || Update(got, Meaning) != got {
			t.Errorf("%s becomes %s, want %s", text, got, want)
		}
		if q := ParseStored(got, lastPhase); q.Err() != nil || !strings.HasPrefix(q.Normalized, want) {
			t.Errorf("%s is read as %s, %v", got, q.Normalized, q.Err())
		}
	}
	// It was the first eleven digits, which any sixteen addresses begin with.
	if q := ParseStored("mac:00:00:5e:00:53:1", lastPhase); q.Normalized != "mac:00005e00531" {
		t.Errorf("a part of a hardware address is %s now, %v", q.Normalized, q.Err())
	}
	if got, want := Default().Lookup("version").With("1.18"), `version:"1.18"`; got != want {
		t.Errorf("a click on a version looks for %s, want %s", got, want)
	}
}

// A version can be excluded from what a shorter one finds.
func TestVersionsBeginWithOthers(t *testing.T) {
	t.Parallel()
	for text, warnings := range map[string]int{
		"version:1.18 -version:1.18.0": 0, "version:1.18.0 -version:1.18": 1, `version:1.18 -version:"1.18"`: 0,
		`version:"1.18" -version:1.18`: 1, "version:1.180 -version:1.18": 0,
	} {
		if q := Parse(text, Options{Phase: lastPhase}); q.Err() != nil || len(q.Warnings) != warnings {
			t.Errorf("%s: %v %v, want %d warnings", text, q.Errors, q.Warnings, warnings)
		}
	}
}

func TestFacetsHelp(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{"port vendor": "port:10,vendor:5", "vuln.verified": "vuln.confidence", "cvss": "vuln.cvss"} {
		if _, issues := ParseFacets(text, 5, Options{Phase: lastPhase}); len(issues) != 1 || !strings.Contains(issues[0].Hint, want) {
			t.Errorf("%s: %v, want a hint with %q", text, issues, want)
		}
	}
}
