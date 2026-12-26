package match

import (
	"fmt"
	"testing"
	"time"
)

// A distribution repairs old versions without changing their number, as long as it still does.
func TestWhoStillRepairsIt(t *testing.T) {
	t.Parallel()
	service := func(name, os, banner string) Service { return Service{CPEs: names(name), OS: os, Banner: banner} }
	const ssh, apache = "openbsd:openssh:", "apache:http_server:"
	for name, tt := range map[string]struct {
		service   Service
		others    []Service
		published string
		want      string
	}{
		"while Debian 10 was repaired":                                 {service(ssh+"7.9p1", "Debian", ""), nil, "2024-06-30", "possible [packaged]"},
		"and the day after":                                            {service(ssh+"7.9p1", "Debian", ""), nil, "2024-07-01", "likely []"},
		"the last day of Debian 9":                                     {service(ssh+"7.4p1", "Debian", ""), nil, "2022-06-30", "possible [packaged]"},
		"and the one after that":                                       {service(ssh+"7.4p1", "Debian", ""), nil, "2022-07-01", "likely []"},
		"it leaves out its name":                                       {service(ssh+"7.9p1", "", ""), nil, "2024-07-01", "likely []"},
		"Raspbian":                                                     {service(ssh+"7.9p1", "Raspbian", ""), nil, "2024-07-01", "likely []"},
		"Debian 12 is still repaired":                                  {service(ssh+"9.2p1", "Debian", ""), nil, "2026-12-01", "possible [packaged]"},
		"a version that no release is known for":                       {service(ssh+"9.9p1", "Debian", ""), nil, "2026-12-01", "possible [packaged]"},
		"Ubuntu, whose longer support can be free":                     {service(ssh+"7.6p1", "Ubuntu", ""), nil, "2026-12-01", "possible [packaged]"},
		"OpenSSH's own server":                                         {service(ssh+"7.9", "", ""), nil, "2024-07-01", "likely []"},
		"Apache httpd says it itself":                                  {service(apache+"2.4.38", "Debian", "Server: Apache/2.4.38 (Debian)"), nil, "2024-07-01", "likely []"},
		"the same number from another system":                          {service(apache+"2.4.38", "Linux", "Server: Apache/2.4.38 (Rocky Linux)"), nil, "2024-07-01", "possible [packaged]"},
		"next to the SSH of Debian 10":                                 {service("eclipse:jetty:9.4.16", "", ""), []Service{service(ssh+"7.9p1", "Debian", "")}, "2024-07-01", "likely []"},
		"a forwarded answer cannot extend host support":                {service("eclipse:jetty:9.4.16", "", ""), []Service{service(ssh+"7.9p1", "Debian", ""), {CPEs: names(ssh + "9.2p1"), Behind: true}}, "2024-07-01", "likely []"},
		"before that ended":                                            {service("eclipse:jetty:9.4.16", "", ""), []Service{service(ssh+"7.9p1", "Debian", "")}, "2023-07-01", "possible [packaged]"},
		"next to two, and one is newer":                                {service("eclipse:jetty:9.4.16", "", ""), []Service{service(ssh+"7.9p1", "Debian", ""), service(ssh+"10.0p2", "Debian", "")}, "2024-07-01", "possible [packaged]"},
		"a newer Debian in a container on an old one":                  {service(apache+"2.4.72", "Debian", "Server: Apache/2.4.72 (Debian)"), []Service{service(ssh+"7.9p1", "Debian", "")}, "2026-12-01", "possible [packaged]"},
		"an old one in a container on a newer one":                     {service(apache+"2.4.38", "Debian", "Server: Apache/2.4.38 (Debian)"), []Service{service(ssh+"10.0p2", "Debian", "")}, "2026-12-01", "likely []"},
		"the quiet SSH of Red Hat 8, and an old Debian in a container": {service(ssh+"8.0", "", ""), []Service{service(ssh+"7.9p1", "Debian", "")}, "2026-12-01", "possible [packaged]"},
		"something quiet next to these two":                            {service("eclipse:jetty:9.4.16", "", ""), []Service{service(ssh+"8.0", "", ""), service(ssh+"7.9p1", "Debian", "")}, "2026-12-01", "possible [packaged]"},
		"the old one next to the quiet one":                            {service(ssh+"7.9p1", "Debian", ""), []Service{service(ssh+"8.0", "", "")}, "2026-12-01", "likely []"},
		"next to an Apache httpd of Rocky Linux":                       {service("eclipse:jetty:9.4.16", "", ""), []Service{service(apache+"2.4.62", "Linux", ""), service(ssh+"7.9p1", "Debian", "")}, "2026-12-01", "possible [packaged]"},
		"a quiet Apache httpd on Ubuntu 12.04":                         {service(apache+"2.2.22", "", ""), []Service{service(ssh+"5.9p1", "Ubuntu", "")}, "2026-12-01", "possible [packaged]"},
		"nobody knows when it was published":                           {service(ssh+"7.9p1", "Debian", ""), nil, "", "possible [packaged]"},
	} {
		s := New(tt.service, tt.others...)
		var published time.Time
		if tt.published != "" {
			day, err := time.Parse(time.DateOnly, tt.published)
			if err != nil {
				t.Fatal(err)
			}
			published = day.Add(12 * time.Hour)
		}
		c := vulnerable(s.names[0].Vendor + ":" + s.names[0].Product + ":*")
		c.EndExcluding = "99"
		if m, ok := s.At(published).Evaluate(one(c)); !ok || fmt.Sprint(m.Confidence, " ", m.Caveats) != tt.want {
			t.Errorf("%s: %+v, want %s", name, m, tt.want)
		}
	}

	// Another reason for doubt stays one.
	c := vulnerable("openbsd:openssh:7.9:*:*:*:enterprise")
	s := New(service(ssh+"7.9p1", "Debian", ""))
	if m, _ := s.At(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Evaluate(one(c)); fmt.Sprint(m.Confidence, m.Caveats) != "possible[edition]" {
		t.Errorf("only an edition: %+v", m)
	}
}

// Each release of Debian, on the last day on which it was repaired and on the day after.
func TestWhenDebiansReleasesEnd(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ software, last, after string }{
		{"openbsd:openssh:5.1p1", "2012-02-06", "2012-02-07"},
		{"apache:http_server:2.2.9", "2012-02-06", "2012-02-07"},
		{"openbsd:openssh:5.5p1", "2016-02-29", "2016-03-01"},
		{"apache:http_server:2.2.16", "2016-02-29", "2016-03-01"},
		{"openbsd:openssh:6.0p1", "2018-05-31", "2018-06-01"},
		{"apache:http_server:2.2.22", "2018-05-31", "2018-06-01"},
		{"openbsd:openssh:6.7p1", "2020-06-30", "2020-07-01"},
		{"apache:http_server:2.4.10", "2020-06-30", "2020-07-01"},
		{"openbsd:openssh:7.4p1", "2022-06-30", "2022-07-01"},
		{"apache:http_server:2.4.25", "2022-06-30", "2022-07-01"},
		{"openbsd:openssh:7.9p1", "2024-06-30", "2024-07-01"},
		{"apache:http_server:2.4.38", "2024-06-30", "2024-07-01"},
		{"openbsd:openssh:8.4p1", "2026-08-31", "2026-09-01"},
		{"openbsd:openssh:9.2p1", "2028-06-30", "2028-07-01"},
	} {
		s := New(Service{CPEs: names(tt.software), OS: "Debian"})
		c := vulnerable(s.names[0].Vendor + ":" + s.names[0].Product + ":*")
		c.EndExcluding = "99"
		on := func(day string) Confidence {
			at, err := time.Parse(time.RFC3339, day+"T23:59:59Z")
			if err != nil {
				t.Fatal(err)
			}
			m, _ := s.At(at).Evaluate(one(c))
			return m.Confidence
		}
		if last, after := on(tt.last), on(tt.after); last != Possible || after != Likely {
			t.Errorf("%s: %s on %s, and %s on %s", tt.software, last, tt.last, after, tt.after)
		}
	}
}

// The NVD can name every version, and the vendor just this one. If nobody repairs it, that settles it.
func TestTheVendorIsSurerThanThePackage(t *testing.T) {
	t.Parallel()
	s := New(Service{CPEs: names("openbsd:openssh:7.9p1"), OS: "Debian"})
	every, before := vulnerable("openbsd:openssh:*"), vulnerable("openbsd:openssh:*")
	before.EndExcluding = "99"
	m, _ := s.At(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)).Weigh(one(every), one(before))
	if fmt.Sprint(m.Source, " ", m.Confidence, " ", m.Caveats) != "both likely []" {
		t.Errorf("%+v", m)
	}
}

// Distributions take over new versions of some databases, so an old number is an old package.
func TestPackagesThatFollowTheirMakers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ software, from, upTo, before, want string }{
		{"oracle:mysql:5.7.34-0ubuntu0.18.04.1", "5.7.0", "5.7.41", "", "likely []"},
		{"oracle:mysql:5.7.34-0ubuntu0.18.04.1", "5.7.0", "", "5.7.35", "likely []"},
		{"oracle:mysql:5.7.34-0ubuntu0.18.04.1", "5.7.0", "5.7.34", "", "possible [packaged]"}, // there may be no newer one
		{"oracle:mysql:5.7.34-0ubuntu0.18.04.1", "", "8.0.30", "", "possible [packaged]"},      // nobody says what repaired this branch
		{"mariadb:mariadb:10.11.6-mariadb-0+deb12u1", "10.11.1", "", "10.11.8", "likely []"},
		{"postgresql:postgresql:15.3-0+deb12u1", "15.0", "", "15.7", "likely []"},
		{"redis:redis:7.0.15-1~deb12u1", "7.0.0", "", "7.0.16", "possible [packaged]"}, // Debian repairs this one by itself
	} {
		s := New(Service{CPEs: names(tt.software), OS: "Debian"})
		c := vulnerable(s.names[0].Vendor + ":" + s.names[0].Product + ":*")
		c.StartIncluding, c.EndIncluding, c.EndExcluding = tt.from, tt.upTo, tt.before
		if m, ok := s.Evaluate(one(c)); !ok || fmt.Sprint(m.Confidence, " ", m.Caveats) != tt.want {
			t.Errorf("%s, from %q up to %q before %q: %+v, want %s", tt.software, tt.from, tt.upTo, tt.before, m, tt.want)
		}
	}
}
