package query

import (
	"strings"
	"testing"
)

func TestApartRefusals(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]Code{
		"-(tag:a port:22)":                  CodeNegatedGroup, // about the device, and about a service
		"-(tag:a site:b)":                   CodeNegatedGroup,
		"-(port:22 port:23)":                CodeNegatedGroup, // no service is both
		"-(vlan:3 port:22)":                 CodeNegatedGroup,
		"-(ssh telnet)":                     CodeNegatedGroup,
		"-(-port:22)":                       CodeNegatedGroup,
		"-(-port:22 -port:23)":              CodeNegatedGroup,
		"-(port:22 -(port:23))":             CodeNegatedGroup,
		"-(vuln.suppressed:true product:x)": CodeNegatedGroup,
		"-()":                               CodeSyntax,
		"-(port:22":                         CodeSyntax,
		"-(port:x)":                         CodeBadValue,
	} {
		q := Parse(text, Options{Phase: 7})
		if len(q.Errors) != 1 || q.Errors[0].Code != want {
			t.Errorf("%s: %v, want one %s", text, q.Errors, want)
		}
	}
	if q := Parse(strings.Repeat("(", MaxDepth-1)+"-(port:22)"+strings.Repeat(")", MaxDepth-1), Options{}); q.Err() != nil {
		t.Error("as deep as it may be:", q.Err())
	}
}

func TestToNarrow(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"":                                         "",
		"port:80 tag:a -site:b":                    "port:80 tag:a -site:b",
		"-product:nginx":                           "-(product:nginx)",
		"tag:a  -port:22,23 site:b":                "tag:a  -(port:22,23) site:b", // the rest stays as it was typed
		"-port:22 -product:nginx":                  "-(port:22) -(product:nginx)",
		"-(port:22) -product:nginx":                "-(port:22) -(product:nginx)",
		"-port:24 -(port:22 OR port:23)":           "-(port:24) -(port:22 OR port:23)",
		"port:80 -product:nginx":                   "port:80 -product:nginx", // that's about what's on 80
		"-(port:22) port:80 -product:a":            "-(port:22) port:80 -product:a",
		"-vuln.kev:true":                           "-(vuln.kev:true)",
		"-vuln:CVE-2014-0001 vuln.suppressed:true": "-(vuln:CVE-2014-0001) vuln.suppressed:true",
		"-vlan:3 port:22":                          "-(vlan:3) port:22",
		"-nginx":                                   "-(nginx)",
		"-nginx -port:22":                          "-(service.text:nginx) -(port:22)",
		// A bare word can be the device's name or something the service says.
		"openssh -port:22":    "openssh -port:22",
		"-nginx port:80":      "-nginx port:80",
		"-192.0.2.1":          "-(ip:192.0.2.1)",
		"-port:22 OR port:80": "-(port:22) OR port:80",
		// Next to one alternative it's about the service, and next to the other about the device.
		"-product:nginx port:80 OR tag:a": "(-product:nginx port:80) OR (-(product:nginx) tag:a)",
		"port:x":                          "port:x",
	} {
		q := Parse(text, Options{Phase: 7})
		got := q.ToNarrow()
		if got != want {
			t.Errorf("%q is narrowed as %q, want %q", text, got, want)
		}
		if q.Err() != nil {
			continue
		}
		again := Parse(got, Options{Phase: 7})
		if again.ToNarrow() != got {
			t.Errorf("%q is written another way the second time: %q", got, again.ToNarrow())
		}
		stored := ParseStored(again.Normalized, 7)
		if err := stored.Err(); err != nil || stored.Normalized != again.Normalized {
			t.Errorf("%q stored as %q: %v, read back as %q", got, again.Normalized, err, stored.Normalized)
		}
	}
}

// Whoever types a word leaves out the sites with that name as well. Once it's only about services, that has to be said.
func TestToNarrowLeavesOutSites(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"-staging -port:22":              "-(service.text:staging) -(http.host:staging) -(port:22)",
		"-wiki.example.com -port:22":     "-(service.text:wiki.example.com) -(http.host:wiki.example.com) -(port:22)",
		"-staging":                       "-(staging)",
		"-staging port:443":              "-staging port:443",
		"staging -port:22":               "staging -port:22",
		`-"front desk" -port:22`:         `-(service.text:"front desk") -(port:22)`, // no site has such a name
		"-service.text:staging -port:22": "-(service.text:staging) -(port:22)",
		// Next to one alternative it's about the service, and next to the other about the device.
		"-staging (port:443 OR -port:22)": "(-staging port:443) OR (-(service.text:staging) -(http.host:staging) -(port:22))",
	} {
		q := Parse(text, Options{Phase: 7, Sites: true})
		got := q.ToNarrow()
		if got != want || q.Err() != nil {
			t.Errorf("%q is narrowed as %q, want %q, %v", text, got, want, q.Err())
		}
		if again := Parse(got, Options{Phase: 7, Sites: true}); again.Err() != nil || again.ToNarrow() != got {
			t.Errorf("%q is written another way the second time: %q, %v", got, again.ToNarrow(), again.Err())
		}
		if stored := Parse(text, Options{Phase: 7}).ToNarrow(); stored != text && strings.Contains(stored, "http.host") {
			t.Errorf("%q, which nobody has typed, has %q", text, stored)
		}
	}
	// If there's no room for both, it's as before.
	long := "-" + strings.Repeat("a", MaxLength-60) + " -port:22"
	if got := Parse(long, Options{Phase: 7, Sites: true}).ToNarrow(); strings.Contains(got, "http.host") || Parse(got, Options{Phase: 7}).Err() != nil {
		t.Errorf("a long one is written with %d characters", len(got))
	}
}
