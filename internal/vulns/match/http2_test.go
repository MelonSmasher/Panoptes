package match

import (
	"fmt"
	"testing"
)

func TestStateOfHTTP2(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		answered bool
		alpn     []string
		banner   string
		want     HTTP2State
	}{
		"nobody has looked":                       {false, nil, "", Unasked},
		"something that isn't a web server":       {false, nil, "Upgrade: h2c", Unasked},
		"TLS with it, and no request got through": {false, []string{"h2"}, "", Offered},
		"TLS with it":                             {true, []string{"h2"}, "HTTP/1.1 200 OK", Offered},
		"TLS with something older":                {true, []string{"http/1.1"}, "HTTP/1.1 200 OK", NotOffered},
		"TLS that agrees on nothing":              {true, nil, "HTTP/1.1 200 OK", NotOffered},
		"Apache httpd announces it":               {true, nil, "HTTP/1.1 200 OK\nServer: Apache/2.4.41\nUpgrade: h2,h2c\nConnection: Upgrade", Offered},
		"only without TLS":                        {true, nil, "HTTP/1.1 200 OK\nupgrade: h2c", Offered},
		"CUPS wants something else":               {true, nil, "HTTP/1.1 200 OK\nUpgrade: TLS/1.0,HTTP/1.1", NotOffered},
		"another header":                          {true, nil, "HTTP/1.1 200 OK\nX-Upgrade: h2c\nVary: Upgrade-Insecure-Requests", NotOffered},
		"in the middle of a line":                 {true, nil, "HTTP/1.1 200 OK\nX-Note: no Upgrade: h2c here", NotOffered},
	} {
		if got := StateOfHTTP2(tt.answered, tt.alpn, tt.banner); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// A CVE that only matters with HTTP/2 is no reason to wake somebody whose server has shown that it hasn't got it.
func TestOnlyWithHTTP2(t *testing.T) {
	t.Parallel()
	const reset, other = "CVE-2023-44487", "CVE-2021-23017"
	for name, tt := range map[string]struct {
		software, os string
		http2        HTTP2State
		id, want     string
	}{
		"it speaks HTTP/2":                       {"f5:nginx:1.20.0", "", Offered, reset, "likely []"},
		"it doesn't offer that":                  {"f5:nginx:1.20.0", "", NotOffered, reset, "possible [http2]"},
		"nobody knows":                           {"f5:nginx:1.20.0", "", Unasked, reset, "likely []"},
		"another CVE":                            {"f5:nginx:1.20.0", "", NotOffered, other, "likely []"},
		"there's another doubt already":          {"f5:nginx:1.20.0", "Debian", NotOffered, reset, "possible [packaged http2]"},
		"software that isn't in the list":        {"example:server:1.0", "", NotOffered, reset, "possible [http2]"},
		"the last nginx without it":              {"f5:nginx:1.9.4", "", Offered, reset, "none"},
		"the first nginx with it":                {"f5:nginx:1.9.5", "", Offered, reset, "likely []"},
		"the last Apache httpd without it":       {"apache:http_server:2.4.16", "", Unasked, reset, "none"},
		"the first Apache httpd with it":         {"apache:http_server:2.4.17", "", Unasked, reset, "likely []"},
		"an old Jetty":                           {"eclipse:jetty:8.1.8.v20121106", "", Unasked, reset, "none"},
		"the last Jetty without it":              {"eclipse:jetty:9.2.30.v20200428", "", Offered, reset, "none"},
		"the first Jetty with it":                {"eclipse:jetty:9.3.0.v20150612", "", Offered, reset, "likely []"},
		"its milestones":                         {"eclipse:jetty:9.3.0.m2", "", Offered, reset, "likely []"},
		"a Jetty that only says 9.4":             {"eclipse:jetty:9.4", "", Offered, reset, "likely []"},
		"the last lighttpd without it":           {"lighttpd:lighttpd:1.4.55", "", NotOffered, reset, "none"},
		"an old one, and a CVE that's about all": {"eclipse:jetty:8.1.8", "", NotOffered, other, "likely []"},
	} {
		s := New(Service{CPEs: names(tt.software), OS: tt.os, HTTP2: tt.http2})
		c := vulnerable(s.names[0].Vendor + ":" + s.names[0].Product + ":*")
		c.EndExcluding = "99"
		m, ok := s.Evaluate(one(c))
		if !ok {
			t.Fatalf("%s: no match at all", name)
		}
		got := "none"
		if m, ok = s.Speaking(m, Words{ID: tt.id}); ok {
			got = fmt.Sprint(m.Confidence, " ", m.Caveats)
			// Attackers using it is no reason to be sure that it's on.
			if len(m.Caveats) > 0 && m.WithoutRepair() {
				t.Errorf("%s: it counts as one without a repair", name)
			}
		}
		if got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}

	// Two ports with the same software aren't the same then.
	a, b := New(Service{CPEs: names("f5:nginx:1.20.0"), HTTP2: Offered}), New(Service{CPEs: names("f5:nginx:1.20.0"), HTTP2: NotOffered})
	if a.Key() == b.Key() {
		t.Error("a port with HTTP/2 and one without share a result")
	}
}

func TestListOfHTTP2(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, id := range needHTTP2 {
		if seen[id] {
			t.Errorf("%s is in there twice", id)
		}
		seen[id] = true
	}
	// These are about HTTP/2 to what's behind the server, or about all of HTTP.
	for _, id := range []string{"CVE-2025-49630", "CVE-2026-42055", "CVE-2026-42926", "CVE-2026-6790"} {
		if seen[id] {
			t.Errorf("%s matters without HTTP/2, too", id)
		}
	}
}
