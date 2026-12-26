package query

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestMeaning states what the rules should make of a query. The golden files cover far more
// queries, but they only record what the code did.
func TestMeaning(t *testing.T) {
	t.Parallel()
	const phase = 7
	for text, want := range map[string][]string{
		// All the terms on a group describe one object, wherever they are.
		"product:x -port:22":     {"service[product:x -port:22]"},
		"-port:22 product:x":     {"service[-port:22 product:x]"},
		"switch:core-1 vlan:30":  {"location[switch:core-1 vlan:30]"},
		"port:22 vlan:3 port:80": {"service[port:22] location[vlan:3] service[port:80]"},

		// A second value for a single-valued field opens another object, and what follows
		// is about that one.
		"port:22 port:3389":                             {"service[port:22] service[port:3389]"},
		"port:22 port:3389 product:x -service.os:linux": {"service[port:22] service[port:3389 product:x -service.os:linux]"},

		// Text, arrays and comparisons stay with the current object.
		"http.title:a http.title:b":           {"service[http.title:a http.title:b]"},
		"ssl.version:tlsv1 ssl.version:sslv3": {"service[ssl.version:tlsv1 ssl.version:sslv3]"},
		"port:>1024 port:<6000":               {"service[port:>1024,<6000]"},

		// Excluding a value that the object can't have anyway is about all of them.
		"port:3389 -port:22":    {"service[port:3389] no service[port:22]"},
		"-port:22 port:3389":    {"service[port:3389] no service[port:22]"},
		"port:22,2222 -port:22": {"service[port:22,2222 -port:22]"},

		// With nothing positive about the group, each exclusion stands on its own.
		"-port:22 -product:openssh": {"no service[port:22] no service[product:openssh]"},
		"-port:22,23":               {"no service[port:22,23]"},

		// In parentheses, it's about the whole device, whatever else the query says.
		"-(product:nginx)":                       {"no service[product:nginx]"},
		"-(product:nginx) port:80":               {"service[port:80] no service[product:nginx]"},
		"port:80 -(product:nginx)":               {"service[port:80] no service[product:nginx]"},
		"port:80 -(product:nginx) protocol:http": {"service[port:80 protocol:http] no service[product:nginx]"},
		"port:80 -product:nginx":                 {"service[port:80 -product:nginx]"},
		"-(port:22,23) port:22":                  {"service[port:22] no service[port:22,23]"},
		"-(vuln.kev:true) port:22":               {"service[port:22] no service[vulnerability[vuln.kev:true vuln.suppressed:false*]]"},
		"-(tag:a) port:80":                       {"device[-tag:a] service[port:80]"},
		"-(vlan:3) switch:core-1":                {"location[switch:core-1] no location[vlan:3]"},
		// Nothing may be all that's in there. One thing can be each of it.
		"-(product:nginx port:443) port:80":      {"service[port:80] no service[product:nginx port:443]"},
		"-(port:443 -product:nginx)":             {"no service[port:443 -product:nginx]"},
		"-(-product:nginx port:443)":             {"no service[port:443 -product:nginx]"},
		"-(product:nginx vuln.kev:true) port:80": {"service[port:80] no service[product:nginx vulnerability[vuln.kev:true vuln.suppressed:false*]]"},
		"-(port:80 OR product:nginx) port:443":   {"service[port:443] no service[port:80] no service[product:nginx]"},
		"-(product:nginx (port:80 OR port:443))": {"no service[product:nginx port:80] no service[product:nginx port:443]"},
		// A word is what the device is called, and what its services say. Next to a filter, it's what that service says.
		"-(ssh)":         {"device[-(ssh)]"},
		"-(ssh) port:80": {"device[-(ssh)] service[port:80]"},
		"-ssh port:80":   {"service[-ssh port:80]"},
		"-(port:80 ssh)": {"no service[port:80 ssh]"},
		"nas -(port:22)": {"device[nas] no service[port:22]"},

		// OR binds tighter than a space, and multiplies out.
		"port:443 product:nginx OR product:apache": {
			"service[port:443 product:nginx]", "service[port:443 product:apache]"},
		"port:23 tag:a OR -port:22": {"device[tag:a] service[port:23]", "service[port:23] no service[port:22]"},

		// A bare word is about the device: it's called so, or one of its services says it. Any number of them.
		"ssh":                      {"device[ssh]"},
		"-ssh":                     {"device[-ssh]"},
		"kitchen ssh vendor:acme":  {"device[kitchen ssh vendor:acme]"},
		"a b c d e f g h -i -j":    {"device[a b c d e f g h -i -j]"},
		"kitchen net:192.0.2.0/24": {"device[kitchen] binding[net:192.0.2.0/24]"},

		// Next to a filter on services, it's called so, or it's that service that says it.
		"nas port:22":            {"device[nas] service[port:22]", "service[nas port:22]"},
		"port:22 nas":            {"device[nas] service[port:22]", "service[port:22 nas]"},
		"nas -port:22":           {"device[nas] no service[port:22]", "service[nas -port:22]"},
		"nas vuln:CVE-2014-0001": {"device[nas] service[vulnerability[vuln:CVE-2014-0001 vuln.suppressed:false*]]", "service[nas vulnerability[vuln:CVE-2014-0001 vuln.suppressed:false*]]"},
		"nas ssh port:22":        {"device[nas ssh] service[port:22]", "device[ssh] service[nas port:22]", "device[nas] service[ssh port:22]", "service[nas ssh port:22]"},
		"nas service.text:ssh":   {"device[nas] service[service.text:ssh]", "service[nas service.text:ssh]"},
		// Excluded, it's only about that service.
		"port:22 -ssh": {"service[port:22 -ssh]"},
		// Each alternative counts on its own.
		"nas OR port:22":         {"device[nas]", "service[port:22]"},
		"nas (tag:a OR port:22)": {"device[nas tag:a]", "device[nas] service[port:22]", "service[nas port:22]"},

		// Vulnerabilities are inside services, and suppressed ones don't count.
		"port:443 vuln:CVE-2014-0001 vuln:CVE-2014-0002": {
			"service[port:443 vulnerability[vuln:CVE-2014-0001 vuln.suppressed:false*] vulnerability[vuln:CVE-2014-0002 vuln.suppressed:false*]]"},
		"-vuln:CVE-2014-0001":                      {"no service[vulnerability[vuln:CVE-2014-0001 vuln.suppressed:false*]]"},
		"port:443 -vuln:CVE-2014-0001":             {"service[port:443 no vulnerability[vuln:CVE-2014-0001 vuln.suppressed:false*]]"},
		"-vuln:CVE-2014-0001 vuln.suppressed:true": {"no service[vulnerability[vuln:CVE-2014-0001 vuln.suppressed:true]]"},
	} {
		q := Parse(text, Options{Phase: phase})
		if err := q.Err(); err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		var got []string
		for _, a := range q.Alternatives {
			got = append(got, outline(a))
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", text, diff)
		}
	}
}

// TestDefaultWindow states which alternatives are limited to recently seen devices.
func TestDefaultWindow(t *testing.T) {
	t.Parallel()
	const mac = "00:00:5e:00:53:01"
	for text, want := range map[string]string{
		"":              "last_seen:<30d",
		"vendor:acme":   "vendor:acme last_seen:<30d",
		"status:stale":  "status:stale",
		"-status:stale": "-status:stale",
		"last_seen:>7d": "last_seen:>7d",

		// Asking for an address, or any of a list, isn't limited.
		"192.0.2.1":            "ip:192.0.2.1",
		mac:                    "mac:" + mac,
		"192.0.2.1,192.0.2.2":  "ip:192.0.2.1,192.0.2.2",
		"ip:192.0.2.1 port:22": "ip:192.0.2.1 port:22",
		"-tag:a mac:" + mac:    "-tag:a mac:" + mac,
		"ip:192.0.2.1 -ip:::1": "ip:192.0.2.1 -ip:::1",
		"ip:192.0.2.1 ip:::1":  "ip:192.0.2.1 ip:::1",

		// A range is, and so is excluding an address.
		"net:192.0.2.1/32":        "net:192.0.2.1/32 last_seen:<30d",
		"192.0.2.1,2001:db8::/32": "net:192.0.2.1/32,2001:db8::/32 last_seen:<30d",
		"-192.0.2.1":              "-ip:192.0.2.1 last_seen:<30d",
		"-mac:" + mac:             "-mac:" + mac + " last_seen:<30d",

		// Each alternative counts on its own.
		"192.0.2.1 OR tag:a":              "ip:192.0.2.1 OR (tag:a last_seen:<30d)",
		"tag:a OR 192.0.2.1":              "ip:192.0.2.1 OR (tag:a last_seen:<30d)",
		"192.0.2.1 OR status:stale":       "ip:192.0.2.1 OR status:stale",
		"(ip:::1 OR tag:a) port:22":       "(ip:::1 port:22) OR (tag:a port:22 last_seen:<30d)",
		"(ip:::1 OR -ip:192.0.2.1) tag:a": "(ip:::1 tag:a) OR (-ip:192.0.2.1 tag:a last_seen:<30d)",
	} {
		q := Parse(text, Options{WindowDays: 30})
		if err := q.Err(); err != nil || q.Normalized != want {
			t.Errorf("%q was normalized to %q, %v, want %q", text, q.Normalized, err, want)
			continue
		}
		// Neither the limit nor its absence depends on the settings the second time.
		for _, days := range []int{0, 7, 30} {
			if again := Parse(want, Options{WindowDays: days}); again.Normalized != want {
				t.Errorf("%q with a window of %d days became %q", want, days, again.Normalized)
			}
		}
	}
}

// TestOrderIndependence checks that when a query has no more than one object per group, the
// order of its terms makes no difference.
func TestOrderIndependence(t *testing.T) {
	t.Parallel()
	for _, terms := range [][]string{
		{"port:3389", "-port:22", "ssh", "vendor:acme"},
		{"port:22,2222", "-port:22,80", "-protocol:telnet", "net:192.0.2.0/24"},
		{"port:>1024", "port:<6000", "-port:3389", "-port:80"},
		{"-port:22", "-product:openssh", "-telnet", "-vendor:acme"},
		{"port:443", "vuln.kev:true", "-vuln:CVE-2014-0001", "vuln.suppressed:true"},
		{"-port:22", "-vuln:CVE-2014-0001", "vlan:30", "-switch:core-1"},
		{"ip:192.0.2.1", "-net:198.51.100.0/24", "aspace:main", "-aspace:guest"},
	} {
		want := ""
		permute(terms, func(p []string) {
			text := strings.Join(p, " ")
			q := Parse(text, Options{Phase: 7})
			if err := q.Err(); err != nil {
				t.Fatalf("%s: %v", text, err)
			}
			got := sortedOutline(q.Alternatives[0])
			if want == "" {
				want = got
			}
			if got != want {
				t.Errorf("%s means %s, but in another order it's %s", text, got, want)
			}
		})
	}
}

func permute(s []string, visit func([]string)) {
	if len(s) == 0 {
		visit(nil)
		return
	}
	for i := range s {
		rest := slices.Concat(s[:i], s[i+1:])
		permute(rest, func(p []string) { visit(append([]string{s[i]}, p...)) })
	}
}

// sortedOutline is outline with everything in alphabetical order.
func sortedOutline(a Alternative) string {
	byText := func(x, y Term) int { return strings.Compare(x.String(), y.String()) }
	var sortObjects func([]*Object)
	sortObjects = func(objects []*Object) {
		for _, o := range objects {
			for i := range o.Terms {
				slices.SortFunc(o.Terms[i].Bounds, func(x, y Bound) int { return int(x.Op) - int(y.Op) })
			}
			slices.SortFunc(o.Terms, byText)
			sortObjects(o.Present)
			sortObjects(o.Absent)
		}
		slices.SortFunc(objects, func(x, y *Object) int {
			return strings.Compare(strings.Join(outlineObjects([]*Object{x}, nil), ""), strings.Join(outlineObjects([]*Object{y}, nil), ""))
		})
	}
	slices.SortFunc(a.Device, byText)
	sortObjects(a.Present)
	sortObjects(a.Absent)
	return outline(a)
}

func TestExpansionLimits(t *testing.T) {
	t.Parallel()
	// The default window has to fit as well.
	full := "(tag:a OR tag:b) " + strings.Repeat("port:>1 ", 399)
	if err := Parse(full, Options{}).Err(); err != nil {
		t.Errorf("a query with the most terms was rejected: %v", err)
	}
	if q := Parse(full, Options{WindowDays: 30}); len(q.Errors) != 1 || q.Errors[0].Code != CodeTooComplex {
		t.Errorf("a query too big for its defaults has errors %v", q.Errors)
	}
	or := func(n int) string { return "(" + strings.TrimSuffix(strings.Repeat("tag:a OR ", n), " OR ") + ")" }
	tests := map[string]struct {
		text         string
		alternatives int // 0 if it's too complex
	}{
		"most":                         {strings.Repeat("(tag:a OR tag:b) ", 6), 64},
		"one too many":                 {or(5) + or(13), 0},
		"in one list":                  {or(64), 64},
		"too many in one list":         {or(65), 0},
		"far too many":                 {strings.Repeat("(a OR b) ", 400), 0},
		"many terms":                   {strings.Repeat("tag:a ", 600), 1},
		"too many terms":               {strings.Repeat("a ", 2000), 0},
		"many bare words":              {strings.Repeat("a ", 40), 1},
		"with a filter on services":    {strings.Repeat("a ", 4) + "port:22", 16},
		"one word too many":            {strings.Repeat("a ", 5) + "port:22", 0},
		"too many terms, multiplied":   {strings.Repeat("(a OR b) ", 6) + strings.Repeat("a ", 20), 0},
		"too many words":               {`"` + strings.Repeat("a ", 2000) + `"`, 0},
		"a long list is one condition": {"port:" + strings.TrimSuffix(strings.Repeat("1,22,333,", 400), ","), 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			q := Parse(tt.text, Options{})
			if tt.alternatives == 0 {
				if len(q.Errors) != 1 || q.Errors[0].Code != CodeTooComplex || q.Alternatives != nil || q.Normalized != "" {
					t.Errorf("errors: %v, with %d alternatives", q.Errors, len(q.Alternatives))
				}
				return
			}
			if err := q.Err(); err != nil || len(q.Alternatives) != tt.alternatives {
				t.Errorf("%d alternatives, %v, want %d", len(q.Alternatives), err, tt.alternatives)
			}
		})
	}
}

// TestSplit checks that sorting alternatives by what's in them loses and repeats none.
func TestSplit(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"", "a", "status:stale", "a OR status:stale", "a status:stale",
		"(a OR status:stale) (b OR status:active) (c OR d)",
		"(a OR (b status:stale OR c)) d (status:active OR (e f))",
	} {
		p := &parser{text: text, reg: Default(), phase: 3}
		tree := p.parse()
		if len(p.errors) > 0 {
			t.Fatal(p.errors)
		}
		isStatus := func(t Term) bool { return t.Field.Name == "status" }
		list := func(n *node) (out []string) {
			if n == nil {
				return nil
			}
			for _, terms := range n.expand() {
				out = append(out, strings.Join(outlineTerms(terms), " "))
			}
			return out
		}
		with, without := tree.split(isStatus)
		for _, s := range list(with) {
			if !strings.Contains(s, "status:") {
				t.Errorf("%s: %q was sorted with those that have a status", text, s)
			}
		}
		for _, s := range list(without) {
			if strings.Contains(s, "status:") {
				t.Errorf("%s: %q was sorted with those that have no status", text, s)
			}
		}
		got, want := slices.Concat(list(with), list(without)), list(tree)
		slices.Sort(got)
		slices.Sort(want)
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: the alternatives changed (-want +got):\n%s", text, diff)
		}
		if n := tree.alternatives(); n != len(want) {
			t.Errorf("%s: alternatives() = %d, want %d", text, n, len(want))
		}
		total := 0
		for _, terms := range tree.expand() {
			total += len(terms)
		}
		if n := tree.instances(); n != total {
			t.Errorf("%s: instances() = %d, want %d", text, n, total)
		}
	}
}

func TestWords(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]string{
		"":                      nil,
		"***":                   nil,
		"Apache Tomcat/9.0":     {"apache", "tomcat", "9", "0"},
		"SSH-2.0-OpenSSH_9.6p1": {"ssh", "2", "0", "openssh", "9", "6p1"},
		"café":                  {"café"},
		"cafe\u0301":            {"cafe\u0301"},
		"会议室printer":            {"会", "议", "室", "printer"},
	} {
		if diff := cmp.Diff(want, words(text)); diff != "" {
			t.Errorf("%q (-want +got):\n%s", text, diff)
		}
	}
}

func TestNeverMatches(t *testing.T) {
	t.Parallel()
	// Warnings are only right if the query really can't match, so check the near misses.
	for text, want := range map[string]bool{
		"port:22 -port:22":                                 true,
		"port:22 port:3389 -port:22":                       true, // -port:22 is about every service
		"port:22 port:80 -port:443":                        false,
		"port:22,80 -port:22":                              false,
		"port:22,80 -port:22,80":                           true,
		"port:22 -port:>20":                                true,
		"port:22 -port:>22":                                false,
		"port:>=22,<=22":                                   false,
		"port:>22,<=22":                                    true,
		"net:192.0.2.0/24 -net:192.0.2.0/25":               false,
		"net:192.0.2.0/25 -net:192.0.2.0/24":               true,
		"net:192.0.2.0/24 -ip:192.0.2.1":                   false,
		"ip:192.0.2.1 -net:192.0.2.0/24":                   true,
		"product:apache -product:tomcat":                   false,
		`product:"apache tomcat" -product:tomcat`:          true,
		`product:apache -product:"apache tomcat"`:          false,
		"vendor:acme vendor:example":                       false,
		"hostname:nas -hostname:nas":                       true,
		"hostname:nas -hostname:nas.example.com":           false,
		"site:office site:lab":                             false, // one could be a name and the other an ID
		"ssh -ssh":                                         true,
		"ssh -telnet":                                      false,
		"last_seen:>7d,<1d":                                false, // left alone; it depends on the clock
		"status:active -status:stale":                      false,
		"has_vuln:true -has_vuln:false":                    false,
		"ssh.fingerprint:ab -ssh.fingerprint:AB":           false, // case matters here
		"ssl.cert.fingerprint:ab -ssl.cert.fingerprint:AB": true,  // and not in hexadecimal
		"tag:Web -tag:web":                                 true,
	} {
		q := Parse(text, Options{Phase: 7})
		if err := q.Err(); err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		got := slices.ContainsFunc(q.Warnings, func(is Issue) bool { return is.Code == CodeNeverMatches })
		if got != want {
			t.Errorf("%s: warned = %v, want %v (%v)", text, got, want, q.Warnings)
		}
	}
}

func TestWhichQueriesFindVisitors(t *testing.T) {
	for text, want := range map[string][]bool{ // for each of its alternatives
		"port:22": {false}, "visitor:true": {true}, "visitor:false": {true}, "-visitor:true": {true}, "192.0.2.7 OR port:22": {true, false},
		"-ip:192.0.2.7": {false}, "mac:00:00:5e:00:53:01": {true}, "mac:00:00:5e": {false}, "net:192.0.2.0/24": {false},
	} {
		q := Parse(text, Options{Phase: 8})
		if err := q.Err(); err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		var got []bool
		for i := range q.Alternatives {
			got = append(got, q.Alternatives[i].FindsVisitors())
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
}
