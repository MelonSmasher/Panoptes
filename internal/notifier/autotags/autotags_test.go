package autotags

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/query"
)

func parse(t *testing.T, text string) *query.Query {
	t.Helper()
	q := query.Parse(text, query.Options{Phase: indexer.Phase})
	if err := q.Err(); err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return q
}

func TestByTags(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{
		"port:502": false, "vendor:siemens OR port:502 -site:lab": false, "": false, "name:plc service.text:plc note:plc": false,
		// It's only about the service that has the port.
		"port:502 -industrial": false,
		"industrial":           true, "-industrial": true, "industrial port:502": true, "vendor:siemens -industrial": true,
		"tag:industrial": true, "port:502 -tag:x": true, "port:502 OR (port:102 all:plc)": true, "-all:plc": true,
	} {
		if by, got := ByTags(parse(t, text)); got != want {
			t.Errorf("%q: %v, %v", text, got, by)
		}
	}
}

func TestLeavesOut(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, tag string
		want      bool
	}{
		{"port:23 -tag:approved", "approved", true},
		{"port:23 -tag:Approved", "aPPROVED", true},
		{"port:23 -tag:x,approved", "approved", true},
		{"port:80 OR (port:23 -tag:approved)", "approved", true},
		{"port:23 -all:approved", "approved", true},
		{"port:23 -all:approved", "is approved", true},
		{`port:23 -all:"approved twice"`, "approved", false},
		{"port:23 -tag:approved", "approve", false},
		{"port:23 tag:approved", "approved", false},
		{"port:23 -vendor:approved", "approved", false},
		{"port:23 -approved", "approved", false}, // that's only about what the service says
		{"-approved", "approved", false},         // that's only about what people say
	} {
		if got := LeavesOut(parse(t, c.text), c.tag); got != c.want {
			t.Errorf("%q leaves out %q: %v", c.text, c.tag, got)
		}
	}
}

func TestWithin(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][4]bool{ // for a key with nothing, with vulnerabilities, with notes, with both
		"port:502":                             {true, true, true, true},
		"service.text:plc OR vendor:x":         {true, true, true, true},
		"port:502 has_vuln:true":               {false, true, false, true},
		"port:22 OR vuln:CVE-2999-0001":        {false, true, false, true},
		"port:22 -vuln.kev:true":               {false, true, false, true},
		"note:spare":                           {false, false, true, true},
		"-note:spare vuln.severity:critical":   {false, false, false, true},
		"port:80 has_screenshot:true":          {},
		"port:80 OR -screenshot.ocr_text:shop": {},
	} {
		for i, vulns := range []bool{false, true} {
			for j, notes := range []bool{false, true} {
				q := parse(t, text)
				needsVulns, needsNotes, every := ShutOut(q)
				if shut := every || needsVulns && !vulns || needsNotes && !notes; shut == want[i+2*j] {
					t.Errorf("%q shuts out a key (vulnerabilities %v, notes %v): %v", text, vulns, notes, shut)
				}
				if got := Within(q, query.ForKey(vulns, notes)); got != want[i+2*j] {
					t.Errorf("%q and a key (vulnerabilities %v, notes %v): %v", text, vulns, notes, got)
				}
			}
		}
	}
}

func TestReserved(t *testing.T) {
	t.Parallel()
	for tag, want := range map[string]bool{"database": true, "Self-Signed": true, "cert-expired": true, "cert-expiring": true, "databases": false} {
		if Reserved(tag) != want {
			t.Errorf("%s: %v", tag, !want)
		}
	}
}
