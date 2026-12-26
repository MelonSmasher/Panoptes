package match

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// verdict says what comes of one criterion for one version of a product.
func verdict(os, product, version string, c Criterion) string {
	c.Vulnerable, c.Criteria = true, strings.Replace(c.Criteria, "PRODUCT", product, 1)
	m, ok := New(Service{CPEs: []string{"cpe:2.3:a:" + product + ":" + version + ":*:*:*:*:*:*:*"}, OS: os}).Evaluate([]Configuration{{Nodes: []Node{{Criteria: []Criterion{c}}}}})
	if !ok {
		return "no"
	}
	return strings.TrimSpace(fmt.Sprint(string(m.Confidence), " ", strings.Trim(fmt.Sprint(m.Caveats), "[]")))
}

// A zero at the end of what's known counts: 2.0 stands for 2.0.x, and not for all of 2.
func TestVersionsThatStartWithAZero(t *testing.T) {
	t.Parallel()
	pattern := func(v string) Criterion { return Criterion{Criteria: "cpe:2.3:a:PRODUCT:" + v + ":*:*:*:*:*:*:*"} }
	between := func(from, before string) Criterion {
		return Criterion{Criteria: "cpe:2.3:a:PRODUCT:*:*:*:*:*:*:*:*", StartIncluding: from, EndExcluding: before}
	}
	const apache = "apache:http_server" // three numbers
	for _, tt := range []struct {
		product, version string
		criterion        Criterion
		want             string
	}{
		{apache, "2.4.49", pattern("2.0.*"), "no"},
		{apache, "2.0.65", pattern("2.0.*"), "likely"},
		{apache, "2.0.0", pattern("2.0.*"), "likely"},
		{apache, "2.1.0", pattern("2.0.*"), "no"},
		{apache, "3.0.1", pattern("2.0.*"), "no"},
		{apache, "2.4.49", pattern("2.*"), "likely"},
		{apache, "2.4.49", pattern("2.4.*"), "likely"},
		{"f5:nginx", "1.0.15", pattern("1.0.0.*"), "no"},
		{"example:tool", "0.0.7", pattern("0.0.*"), "likely"},
		{"example:tool", "0.1.7", pattern("0.0.*"), "no"},
		{"postgresql:postgresql", "10.4", pattern("10.*"), "likely"},

		// The server only gives a part of its version.
		{apache, "2.0", pattern("2.4.49"), "no"},
		{apache, "2.0", pattern("2.0.52"), "possible part_of_version"},
		{apache, "2.0", between("2.4.0", "2.4.50"), "no"},
		{apache, "2.0", between("2.0.0", "2.0.65"), "possible part_of_version"},
		{apache, "2.0", between("2.0.0", "2.1.0"), "likely"},
		{apache, "2.0", pattern("2.0.*"), "likely"},
		{apache, "2", pattern("2.0.*"), "possible part_of_version"},
		{apache, "2", between("2.4.0", "2.4.50"), "possible part_of_version"},
		{"f5:nginx", "1.20", between("1.2.0", "1.2.9"), "no"},
	} {
		if got := verdict("", tt.product, tt.version, tt.criterion); got != tt.want {
			t.Errorf("%s %s, for %+v: %q, want %q", tt.product, tt.version, tt.criterion, got, tt.want)
		}
	}
}

// What a distribution adds to a version says that the package is its own, whether or not anything
// else says which system it is.
func TestVersionsOfPackages(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ product, version, want string }{
		{"openbsd:openssh", `8.9p1-3ubuntu0.10`, "possible packaged"},
		{"openbsd:openssh", `9.2p1-2\+deb12u3`, "possible packaged"},
		{"openbsd:openssh", `1\:8.9p1-3`, "possible packaged"}, // an epoch
		{"openbsd:openssh", `8.7p1-38.el9_4.1`, "possible packaged"},
		{"openbsd:openssh", `8.9p1`, "possible packaged"}, // with "DebianBanner no"
		{"openbsd:openssh", `8.9`, "likely"},              // what OpenSSH's own server says
		{"oracle:mysql", `8.0.36-0ubuntu0.22.04.1`, "possible packaged"},
		{"oracle:mysql", `8.0.36-log`, "likely"},
		{"php:php", `8.1.2-1ubuntu2.14`, "possible packaged"},
		{"php:php", `8.1.2\+dfsg1`, "possible packaged"},
		{"mariadb:mariadb", `5.5.5-10.11.6-mariadb-0\+deb12u1`, "possible packaged"},
		{"mariadb:mariadb", `5.5.5-10.11.6-mariadb`, "likely"}, // MariaDB says that itself
		{"mariadb:mariadb", `10.11.6-mariadb-log`, "likely"},
		{"f5:nginx", `1.24.0-2.fc39`, "possible packaged"},
		{"example:tool", `1.0-alpine`, "possible packaged"},
	} {
		for _, os := range []string{"", "Linux"} {
			if got := verdict(os, tt.product, tt.version, Criterion{Criteria: "cpe:2.3:a:PRODUCT:*:*:*:*:*:*:*:*", EndExcluding: "99"}); got != tt.want {
				t.Errorf("%s %s on %q: %q, want %q", tt.product, tt.version, os, got, tt.want)
			}
		}
	}

	// It's remembered for each name: another one of the same service can be somebody else's.
	s := New(Service{CPEs: []string{`cpe:2.3:a:php:php:8.1.2-1ubuntu2.14:*:*:*:*:*:*:*`, "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}})
	for product, want := range map[string]Confidence{"php:php": Possible, "f5:nginx": Likely} {
		m, _ := s.Evaluate([]Configuration{{Nodes: []Node{{Criteria: []Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: "99"}}}}}})
		if m.Confidence != want {
			t.Errorf("%s is %q, want %q", product, m.Confidence, want)
		}
	}
}

// If it takes two things together, it's only as sure as the one that's less sure.
func TestTwoVulnerableParts(t *testing.T) {
	t.Parallel()
	s := New(Service{CPEs: []string{"cpe:2.3:a:apache:http_server:2.4:*:*:*:*:*:*:*", "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*"}})
	apache := Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"} // only 2.4 is known
	php := Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:php:php:8.1.2:*:*:*:*:*:*:*"}
	enterprise := Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:php:php:8.1.2:*:*:*:enterprise:*:*:*"}
	one := func(c Criterion) Node { return Node{Criteria: []Criterion{c}} }
	for name, tt := range map[string]struct {
		nodes []Node
		want  string
	}{
		"both sure":                       {[]Node{one(php), one(php)}, "likely []"},
		"the first isn't":                 {[]Node{one(apache), one(php)}, "possible [part_of_version]"},
		"the second isn't":                {[]Node{one(php), one(apache)}, "possible [part_of_version]"},
		"neither is":                      {[]Node{one(enterprise), one(apache)}, "possible [edition part_of_version]"},
		"both in one node":                {[]Node{{Operator: "AND", Criteria: []Criterion{php, apache}}}, "possible [part_of_version]"},
		"either of them, so the sure one": {[]Node{{Operator: "OR", Criteria: []Criterion{apache, php}}}, "likely []"},
	} {
		m, ok := s.Evaluate([]Configuration{{Operator: "AND", Nodes: tt.nodes}})
		if got := fmt.Sprint(m.Confidence, " ", m.Caveats); !ok || got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
	// Putting them together leaves each of them as it was.
	if m, _ := s.Evaluate([]Configuration{{Nodes: []Node{one(php)}}}); m.Confidence != Likely || len(m.Caveats) != 0 {
		t.Errorf("PHP by itself is %+v", m)
	}
}

// one puts a criterion into a tree of its own.
func one(c Criterion) []Configuration {
	return []Configuration{{Nodes: []Node{{Criteria: []Criterion{c}}}}}
}

func vulnerable(criteria string) Criterion {
	return Criterion{Vulnerable: true, Criteria: "cpe:2.3:a:" + criteria + strings.Repeat(":*", 9-strings.Count(criteria, ":"))}
}

// What the NVD writes about single products, and what those say about themselves.
func TestProductsWithWaysOfTheirOwn(t *testing.T) {
	t.Parallel()
	within := func(criteria, from, before string) Criterion {
		c := vulnerable(criteria)
		c.StartIncluding, c.EndExcluding = from, before
		return c
	}
	upTo := func(criteria, last string) Criterion {
		c := vulnerable(criteria)
		c.EndIncluding = last
		return c
	}
	for _, tt := range []struct {
		product, version string
		criterion        Criterion
		want             string
	}{
		// OpenSSH's own servers never say p1, and nobody can tell 9.3p1 from 9.3p2.
		{"openbsd:openssh", "8.5", vulnerable("openbsd:openssh:8.5:p1"), "possible part_of_version"},
		{"openbsd:openssh", "9.3", within("openbsd:openssh:*", "", "9.3p2"), "possible part_of_version"},
		{"openbsd:openssh", "9.3", upTo("openbsd:openssh:*", "9.3p1"), "possible part_of_version"},
		{"openbsd:openssh", "9.3", vulnerable("openbsd:openssh:9.3"), "likely"},
		{"openbsd:openssh", "9.2", within("openbsd:openssh:*", "", "9.3p2"), "likely"},
		{"openbsd:openssh", "9.4", within("openbsd:openssh:*", "", "9.3p2"), "no"},
		{"openbsd:openssh", "9.3", within("openbsd:openssh:*", "", "9.3"), "no"},
		{"openbsd:openssh", "9.3p2", within("openbsd:openssh:*", "", "9.3p2"), "no"},
		{"openbsd:openssh", "9.3p1", within("openbsd:openssh:*", "", "9.3p2"), "possible packaged"},

		// The NVD has had another name for MySQL since 2023.
		{"oracle:mysql", "8.4.12", upTo("oracle:mysql_server:*", "8.4.12"), "likely"},
		{"oracle:mysql", "8.4.13", upTo("oracle:mysql_server:*", "8.4.12"), "no"},

		// SQL Server goes by years, and by builds.
		{"microsoft:sql_server", "15.0.4500", within("microsoft:sql_server_2019:*:*:*:*:*:*:x64", "15.0.4003.23", "15.0.4520.7"), "likely"},
		{"microsoft:sql_server", "15.0.4520", within("microsoft:sql_server_2019:*:*:*:*:*:*:x64", "15.0.4003.23", "15.0.4520.7"), "no"},
		{"microsoft:sql_server", "15.0.4003", within("microsoft:sql_server_2019:*:*:*:*:*:*:x64", "15.0.4003.23", "15.0.4520.7"), "likely"},
		{"microsoft:sql_server", "14.0.3000", within("microsoft:sql_server_2019:*", "", "15.0.2190.7"), "no"}, // that's 2017
		{"microsoft:sql_server", "15.0.2000", within("microsoft:sql_server_2019:*", "", "15.0.2190.7"), "likely"},
		{"microsoft:sql_server", "15.0.2000", vulnerable("microsoft:sql_server:2019"), "possible update"},
		{"microsoft:sql_server", "15.0.2000", vulnerable("microsoft:sql_server:2017:-"), "no"},
		{"microsoft:sql_server", "10.50.6000", vulnerable("microsoft:sql_server:2008:r2_sp3"), "possible update"},
		{"microsoft:sql_server", "10.50.6000", vulnerable("microsoft:sql_server:2008:sp4"), "no"},
		{"microsoft:sql_server", "10.0.6000", vulnerable("microsoft:sql_server:2008:sp4"), "possible update"},

		// Jetty says on which day it was built, and so does the NVD, in another place.
		{"eclipse:jetty", "9.4.42.v20210604", within("eclipse:jetty:*", "9.4.37", "9.4.43"), "likely"},
		{"eclipse:jetty", "9.4.43.v20210629", within("eclipse:jetty:*", "9.4.37", "9.4.43"), "no"},
		{"eclipse:jetty", "9.4.42.v20210604", upTo("eclipse:jetty:*", "9.4.42"), "likely"},
		{"eclipse:jetty", "9.4.42.v20210604", vulnerable("eclipse:jetty:9.4.42:20210604"), "likely"},
		{"eclipse:jetty", "9.4.43.v20210629", vulnerable("eclipse:jetty:9.4.42:20210604"), "no"},
		{"eclipse:jetty", "9.3.0.m1", vulnerable("eclipse:jetty:9.3.0:maintenance_1"), "likely"},
		{"eclipse:jetty", "9.3.0.v20150612", vulnerable("eclipse:jetty:9.3.0:maintenance_1"), "no"},

		// Jenkins has two lines. 2.426.3 repairs what 2.442 does.
		{"jenkins:jenkins", "2.426.3", within("jenkins:jenkins:*:*:*:*:-", "", "2.442"), "no"},
		{"jenkins:jenkins", "2.426.3", within("jenkins:jenkins:*:*:*:*:lts", "", "2.426.3"), "no"},
		{"jenkins:jenkins", "2.426.2", within("jenkins:jenkins:*:*:*:*:lts", "", "2.426.3"), "likely"},
		{"jenkins:jenkins", "2.426", within("jenkins:jenkins:*:*:*:*:lts", "", "2.426.3"), "no"},
		{"jenkins:jenkins", "2.441", within("jenkins:jenkins:*:*:*:*:-", "", "2.442"), "likely"},
		{"jenkins:jenkins", "2.442", within("jenkins:jenkins:*:*:*:*:-", "", "2.442"), "no"},
		{"jenkins:jenkins", "2.164.2", upTo("jenkins:jenkins:*", "2.171"), "possible branches"}, // before the NVD told them apart
		{"jenkins:jenkins", "2.170", upTo("jenkins:jenkins:*", "2.171"), "likely"},
		{"jenkins:jenkins", "1.466.1", upTo("jenkins:jenkins:*", "1.466.2"), "likely"},

		// Jetty in some other program, which only says 9.4.
		{"eclipse:jetty", "9.4.z-snapshot", within("eclipse:jetty:*", "9.4.0", "9.4.58"), "possible part_of_version"},
		{"eclipse:jetty", "9.4.z-snapshot", within("eclipse:jetty:*", "9.4.37", "9.4.43"), "possible part_of_version"},
		{"eclipse:jetty", "9.4.z-snapshot", within("eclipse:jetty:*", "9.3.0", "9.5"), "likely"},
		{"eclipse:jetty", "9.4.z-snapshot", within("eclipse:jetty:*", "10.0.0", "10.0.3"), "no"},

		// BIND for customers says so. The NVD doesn't repeat that in the versions.
		{"isc:bind", "9.18.50-s1", upTo("isc:bind:*:*:*:*:supported_preview", "9.18.50"), "likely"},
		{"isc:bind", "9.18.51-s1", upTo("isc:bind:*:*:*:*:supported_preview", "9.18.50"), "no"},
		{"isc:bind", "9.18.51-s1", within("isc:bind:*:*:*:*:supported_preview", "9.18.11", "9.18.51"), "no"},
		{"isc:bind", "9.18.49-s2", within("isc:bind:*:*:*:*:supported_preview", "9.18.11-s1", "9.18.49-s3"), "likely"},
		{"isc:bind", "9.18.49-s3", within("isc:bind:*:*:*:*:supported_preview", "9.18.11-s1", "9.18.49-s3"), "no"},
		{"isc:bind", "9.11.36-s1-p2", upTo("isc:bind:*:*:*:*:supported_preview", "9.11.36"), "no"},
		{"isc:bind", "9.11.36-s1-p2", upTo("isc:bind:*:*:*:*:supported_preview", "9.11.37"), "likely"},
		{"isc:bind", "9.18.50-s1", vulnerable("isc:bind:9.18.50:*:*:*:supported_preview"), "likely"},
		{"isc:bind", "9.18.51-s1", vulnerable("isc:bind:9.18.50:*:*:*:supported_preview"), "no"},
		{"isc:bind", "9.11.5-s3", vulnerable("isc:bind:9.11.5:s3:*:*:supported_preview"), "likely"},
		{"isc:bind", "9.11.5-s4", vulnerable("isc:bind:9.11.5:s3:*:*:supported_preview"), "no"},
		{"isc:bind", "9.18.49-s1", within("isc:bind:*:*:*:*:-", "9.18.11", "9.18.51"), "no"},
		{"isc:bind", "9.18.49-s1", within("isc:bind:*", "9.18.11", "9.18.51"), "likely"},
		{"isc:bind", "9.18.50", within("isc:bind:*:*:*:*:supported_preview", "9.18.11", "9.18.51"), "no"},
		{"isc:bind", "9.18.49-s1", within("isc:bind:*:*:*:*:supported_preview", "9.18.11", "9.18.51"), "likely"},
		{"isc:bind", "9.18.50", within("isc:bind:*:*:*:*:-", "9.18.11", "9.18.51"), "likely"},

		// Some only say the start of it.
		{"openprinting:cups", "2.4", within("openprinting:cups:*", "", "2.4.20"), "possible part_of_version"},
		{"openprinting:cups", "2.4", within("openprinting:cups:*", "", "2.4"), "no"},
		{"openprinting:cups", "2.4.12", within("apple:cups:*", "", "499.4"), "possible other_numbers"}, // of macOS
		{"openprinting:cups", "2.3", within("openprinting:cups:*", "", "2.4.20"), "likely"},
		{"genivia:gsoap", "2.8", vulnerable("genivia:gsoap:2.8.107"), "possible part_of_version"},
		{"genivia:gsoap", "2.8", vulnerable("genivia:gsoap:2.7.17"), "no"},

		// An update can be in the version, or next to it. A letter isn't one.
		{"openssl:openssl", "1.1.1p", vulnerable("openssl:openssl:1.1.1p"), "likely"},

		// Every version that there'll ever be is what somebody wrote who didn't know.
		{"openbsd:openssh", "10.6", vulnerable("openbsd:openssh:*"), "possible every_version"},
		{"openbsd:openssh", "10.6", vulnerable("openbsd:openssh:-"), "possible unspecific"},
		{"openssl:openssl", "1.1.1p", vulnerable("openssl:openssl:1.1.1"), "no"},
		{"openssl:openssl", "1.1.1p", within("openssl:openssl:*", "1.1.1", "1.1.1q"), "likely"},
		{"openssl:openssl", "1.1.1", vulnerable("openssl:openssl:1.1.1p"), "no"},
		{"proftpd:proftpd", "1.3.5rc3", vulnerable("proftpd:proftpd:1.3.5rc3"), "likely"},
		{"proftpd:proftpd", "1.3.5rc3", vulnerable("proftpd:proftpd:1.3.5:rc3"), "likely"},
		{"proftpd:proftpd", "1.3.5rc3", vulnerable("proftpd:proftpd:1.3.5rc4"), "no"},
		{"proftpd:proftpd", "1.3.5", vulnerable("proftpd:proftpd:1.3.5rc3"), "no"},
		{"openbsd:openssh", "7.1p1", vulnerable("openbsd:openssh:7.1p1"), "possible packaged"},
		{"openbsd:openssh", "7.1p2", vulnerable("openbsd:openssh:7.1p1"), "no"},
	} {
		if got := verdict("", tt.product, tt.version, tt.criterion); got != tt.want {
			t.Errorf("%s %s, for %+v: %q, want %q", tt.product, tt.version, tt.criterion, got, tt.want)
		}
	}
}

// Software that a distribution has built rarely says so. Something else on the device might.
func TestWhoBuiltIt(t *testing.T) {
	t.Parallel()
	nginx := Service{CPEs: []string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"}}
	on := func(s Service, os string) Service { s.OS = os; return s }
	ssh := Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"}}
	apache := Service{CPEs: []string{"cpe:2.3:a:apache:http_server:2.4.57:*:*:*:*:*:*:*"}}
	for name, tt := range map[string]struct {
		service Service
		others  []Service
		want    Confidence
	}{
		"nobody says anything":                      {nginx, []Service{ssh}, Likely},
		"it says so itself":                         {on(nginx, "Debian"), nil, Possible},
		"another service does":                      {nginx, []Service{ssh, on(ssh, "Debian")}, Possible},
		"it only says Linux, and another one which": {on(nginx, "Linux"), []Service{on(ssh, "Debian")}, Possible},
		"it only says Linux":                        {on(nginx, "Linux"), nil, Likely},
		"another one only says Linux":               {nginx, []Service{on(ssh, "Linux")}, Likely},
		"it's on Windows, whatever the others say":  {on(nginx, "Windows"), []Service{on(ssh, "Ubuntu")}, Likely},
		"another one is on Windows":                 {nginx, []Service{on(ssh, "Windows")}, Likely},
		"Apache httpd, from its makers":             {apache, nil, Likely},
		"Apache httpd (Rocky Linux)":                {on(apache, "Linux"), nil, Possible},
		"Apache httpd (Win64)":                      {on(apache, "Windows"), nil, Likely},
		"next to Apache httpd (AlmaLinux)":          {nginx, []Service{on(apache, "Linux")}, Possible},
	} {
		s := New(tt.service, tt.others...)
		product := strings.Join(strings.Split(tt.service.CPEs[0], ":")[3:5], ":")
		c := vulnerable(product + ":*")
		c.EndExcluding = "99"
		if m, ok := s.Evaluate(one(c)); !ok || m.Confidence != tt.want {
			t.Errorf("%s: %+v, want %s", name, m, tt.want)
		}
	}

	// Only that a distribution has built it. What it runs on, nobody has said.
	c := vulnerable("f5:nginx:*")
	tree := []Configuration{{Operator: "AND", Nodes: []Node{{Criteria: []Criterion{c}}, {Criteria: []Criterion{{Criteria: "cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*"}}}}}}
	if m, ok := New(nginx, on(ssh, "Ubuntu")).Evaluate(tree); !ok || m.Platform != Unconfirmed {
		t.Errorf("on Ubuntu, which only another service names: %+v", m)
	}
}

// Most hosts have SSH from Debian, Ubuntu, or Red Hat's family. What stands next to it can be from there too,
// or from elsewhere: a repository of its makers, or a container.
func TestWhatNoDistributionBuilds(t *testing.T) {
	t.Parallel()
	const none = ""
	ssh := map[string]Service{
		"Ubuntu":  {CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"}, OS: "Ubuntu", Banner: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"},
		"Debian":  {CPEs: []string{"cpe:2.3:a:openbsd:openssh:10.0p2:*:*:*:*:*:*:*"}, OS: "Debian", Banner: "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u1"},
		"Rocky":   {CPEs: []string{"cpe:2.3:a:openbsd:openssh:8.7:*:*:*:*:*:*:*"}, Banner: "SSH-2.0-OpenSSH_8.7"},
		"Nobody":  {CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"}, Banner: "SSH-2.0-OpenSSH_9.6p1"}, // "DebianBanner no"
		"Alpine":  {CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.7:*:*:*:*:*:*:*"}, Banner: "SSH-2.0-OpenSSH_9.7"},
		"Windows": {CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.5:*:*:*:*:*:*:*"}, OS: "Windows", Banner: "SSH-2.0-OpenSSH_for_Windows_9.5"},
	}
	const all, linuxes = "Alpine Debian Nobody Rocky Ubuntu Windows", "Debian Nobody Rocky Ubuntu"
	for _, tt := range []struct{ product, version, os, banner, builtByThem string }{
		{"jenkins:jenkins eclipse:jetty:12.1.14", "2.426.2", none, "", ""},
		{"elastic:elasticsearch", "8.15.0", none, "", ""},
		{"elastic:elasticsearch", "1.7.3", none, "", linuxes}, // Ubuntu 16.04 had that one
		{"mongodb:mongodb", "7.0.50", none, "", ""},
		{"mongodb:mongodb", "3.6.9", none, "", linuxes},
		{"microsoft:sql_server", "16.0.4305", none, "", ""},
		{"apache:couchdb", "3.5.4", none, "", ""},
		{"amazon:opensearch", "2.17.0", none, "", ""},
		{"minio:minio", "2025-01-01", none, "", ""},
		{"influxdata:influxdb", "2.7.10", none, "", ""},
		{"influxdata:influxdb", "1.6.7", none, "", linuxes},
		{"redis:redis", "7.4.12", "Linux", "# Server", linuxes}, // it could be either
		{"eclipse:jetty", "9.4.58", none, "", linuxes},

		// Those that would say so.
		{"f5:nginx", "1.27.5", none, "Server: nginx/1.27.5", "Debian Rocky"}, // only Ubuntu has had OpenSSH 9.6p1, and its nginx says so
		{"oracle:mysql", "8.4.13", none, "8.4.13", "Rocky"},
		{"oracle:mysql", "8.0.46", "Ubuntu", "8.0.46-0ubuntu0.24.04.6", all},
		{"isc:bind", "9.18.50", none, "version.bind: 9.18.50", ""},
		{"mariadb:mariadb", "11.8.10", "Ubuntu", "11.8.10-MariaDB-ubu2404", ""},
		{"mariadb:mariadb", "10.6.5", "Ubuntu", "5.5.5-10.6.5-MariaDB-1:10.6.5+maria~focal", ""},
		{"mariadb:mariadb", "11.8.9", "Debian", "11.8.9-MariaDB-0+deb13u1 from Debian", all},
		{"apache:http_server", "2.4.72", none, "Server: Apache/2.4.72 (Unix)", ""},
		{"apache:http_server", "2.4.58", none, "Server: Apache/2.4.58", linuxes}, // somebody has told it not to say
		{"apache:http_server", "2.4.62", "Linux", "Server: Apache/2.4.62 (Rocky Linux)", all},
	} {
		names := strings.Fields(tt.product)
		s := Service{CPEs: []string{"cpe:2.3:a:" + names[0] + ":" + tt.version + ":*:*:*:*:*:*:*"}, OS: tt.os, Banner: tt.banner}
		for _, more := range names[1:] {
			s.CPEs = append(s.CPEs, "cpe:2.3:a:"+more+":*:*:*:*:*:*:*")
		}
		var got []string
		for host, other := range ssh {
			if New(s, other).system.packaged {
				got = append(got, host)
			}
		}
		slices.Sort(got)
		if got := strings.Join(got, " "); got != tt.builtByThem {
			t.Errorf("%s %s (%s) counts as the system's next to SSH from %q, want %q", tt.product, tt.version, tt.banner, got, tt.builtByThem)
		}
	}
	for host, want := range map[string]bool{"Ubuntu": true, "Debian": true, "Nobody": true, "Rocky": true, "Alpine": false, "Windows": true} {
		if got := New(ssh[host]).system.packaged; got != want {
			t.Errorf("the SSH of %s by itself counts as the system's: %t", host, got)
		}
	}

	// Windows doesn't update the one that somebody has installed by hand.
	github := Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:9.8:*:*:*:*:*:*:*"}, OS: "Windows", Banner: "SSH-2.0-OpenSSH_for_Windows_9.8 Win32-OpenSSH-GitHub"}
	if New(github).system.packaged {
		t.Error("the SSH for Windows from GitHub counts as the one of Windows")
	}

	// The image of MariaDB's makers says that they've built it on Ubuntu. That says nothing about the host.
	couch := Service{CPEs: []string{"cpe:2.3:a:apache:couchdb:1.6.0:*:*:*:*:*:*:*"}, Banner: "Server: CouchDB/1.6.0"}
	image := Service{CPEs: []string{"cpe:2.3:a:mariadb:mariadb:11.8.10:*:*:*:*:*:*:*"}, OS: "Ubuntu", Banner: "11.8.10-MariaDB-ubu2404"}
	if New(couch, image).system.packaged {
		t.Error("something next to the image of MariaDB's makers counts as Ubuntu's")
	}
	if !New(couch, image, ssh["Ubuntu"]).system.packaged {
		t.Error("the same on a host with Ubuntu doesn't")
	}

	// The one that this is about: a known way into Jenkins, on a host with Ubuntu.
	c := vulnerable("jenkins:jenkins:*:*:*:*:lts")
	c.EndExcluding = "2.426.3"
	if m, ok := New(Service{CPEs: []string{"cpe:2.3:a:jenkins:jenkins:2.426.2:*:*:*:*:*:*:*"}}, ssh["Ubuntu"]).Evaluate(one(c)); !ok || m.Confidence != Likely {
		t.Errorf("Jenkins next to Ubuntu's SSH: %+v", m)
	}
}

// Nobody knows which version of an operating system it is, so a range of them is a question.
func TestSomeVersionsOfASystem(t *testing.T) {
	t.Parallel()
	software := vulnerable("example:server:1.5")
	for name, tt := range map[string]struct {
		os, platform string
		change       func(*Criterion)
		negate       bool
		want         string
	}{
		"every version of it":         {"Alpine Linux", "alpinelinux:alpine_linux", func(*Criterion) {}, false, "confirmed"},
		"versions before":             {"Alpine Linux", "alpinelinux:alpine_linux", func(c *Criterion) { c.EndExcluding = "3.21.10" }, false, "unconfirmed"},
		"versions from":               {"Alpine Linux", "alpinelinux:alpine_linux", func(c *Criterion) { c.StartIncluding = "3.21" }, false, "unconfirmed"},
		"versions of the kernel":      {"Ubuntu", "linux:linux_kernel", func(c *Criterion) { c.EndIncluding = "5.4" }, false, "unconfirmed"},
		"every version of the kernel": {"Ubuntu", "linux:linux_kernel", func(*Criterion) {}, false, "confirmed"},
		"another system":              {"Windows", "linux:linux_kernel", func(c *Criterion) { c.EndIncluding = "5.4" }, false, ""},
		"not on it":                   {"Alpine Linux", "alpinelinux:alpine_linux", func(*Criterion) {}, true, ""},
		"not on some versions of it":  {"Alpine Linux", "alpinelinux:alpine_linux", func(c *Criterion) { c.StartExcluding = "3.21" }, true, "unconfirmed"},
	} {
		platform := Criterion{Criteria: "cpe:2.3:o:" + tt.platform + ":*:*:*:*:*:*:*:*"}
		tt.change(&platform)
		m, ok := New(Service{CPEs: []string{"cpe:2.3:a:example:server:1.5:*:*:*:*:*:*:*"}, OS: tt.os}).Evaluate([]Configuration{
			{Operator: "AND", Nodes: []Node{{Criteria: []Criterion{software}}, {Negate: tt.negate, Criteria: []Criterion{platform}}}},
		})
		if ok != (tt.want != "") || string(m.Platform) != tt.want {
			t.Errorf("%s: %q, want %q", name, m.Platform, tt.want)
		}
	}
}

// If both say that it's affected, the one that's surer counts. If the vendor rules something out, that has
// to be about the software that the NVD means.
func TestTwoSources(t *testing.T) {
	t.Parallel()
	s := New(Service{CPEs: []string{"cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*", "cpe:2.3:a:openssl:openssl:3.0.2:*:*:*:*:*:*:*"}})
	unspecific, enterprise := one(vulnerable("f5:nginx:-")), one(vulnerable("f5:nginx:1.24.0:*:*:*:enterprise"))
	exact, doubtful := one(vulnerable("f5:nginx:1.24.0")), one(vulnerable("f5:nginx:1.24.0"))
	doubtful[0].Nodes[0].Criteria[0].Caveat = Branches
	other := one(vulnerable("openssl:openssl:1.1.1"))
	other[0].Closed = true
	same := one(vulnerable("f5:nginx:1.20.0"))
	same[0].Closed = true
	for name, tt := range map[string]struct {
		nvd, vendor []Configuration
		want        string
	}{
		"the vendor is surer":               {unspecific, exact, "both likely []"},
		"the NVD is":                        {exact, doubtful, "both likely []"},
		"neither is":                        {unspecific, doubtful, "both possible [unspecific]"},
		"only the NVD knows about editions": {enterprise, exact, "both possible [edition]"},
		"the vendor rules it out":           {exact, same, "nvd possible [disputed]"},
		"the vendor rules out OpenSSL":      {exact, other, "nvd likely []"},
	} {
		m, _ := s.Weigh(tt.nvd, tt.vendor)
		if got := fmt.Sprint(m.Source, " ", m.Confidence, " ", m.Caveats); got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// "Up to 9.0.1" from a vendor doesn't tell whether 8.4.13 has it. If the NVD says that it was repaired
// in 8.4.3, it doesn't.
func TestWhatTheNVDSettles(t *testing.T) {
	t.Parallel()
	in := func(from, last, before string, caveat Caveat) []Configuration {
		c := vulnerable("oracle:mysql_server:*")
		c.StartIncluding, c.EndIncluding, c.EndExcluding, c.Caveat = from, last, before, caveat
		return one(c)
	}
	both := func(a, b []Configuration) []Configuration { return append(a, b...) }
	exact := one(vulnerable("oracle:mysql_server:8.4.2"))
	for name, tt := range map[string]struct {
		version     string
		nvd, vendor []Configuration
		want        string
	}{
		"repaired in this branch":          {"8.4.13", both(in("8.4.0", "8.4.2", "", ""), in("9.0.0", "9.0.1", "", "")), in("8.0.39", "9.0.1", "", Branches), "no"},
		"the vendor names this one":        {"9.0.1", in("9.0.0", "", "9.0.1", ""), in("8.0.39", "9.0.1", "", Branches), "vendor possible [branches disputed]"},
		"repaired, and nobody says where":  {"8.4.13", in("8.4.0", "", "8.4.3", ""), in("8.0", "", "", Unrepaired), "no"},
		"only another branch is":           {"8.4.13", in("8.0.0", "8.0.39", "", ""), in("8.0.39", "9.0.1", "", Branches), "vendor possible [branches disputed]"},
		"the NVD only names one version":   {"8.4.1", exact, in("8.0.39", "9.0.1", "", Branches), "vendor possible [branches disputed]"},
		"the NVD means something else":     {"8.4.13", one(vulnerable("example:server:1.0")), in("8.0.39", "9.0.1", "", Branches), "vendor possible [branches disputed]"},
		"the vendor is clear about it":     {"8.4.13", in("8.4.0", "8.4.2", "", ""), in("8.4.0", "8.4.13", "", ""), "vendor possible [disputed]"},
		"the version that repairs it":      {"8.4.3", in("8.4.0", "", "8.4.3", ""), in("8.0.39", "9.0.1", "", Branches), "no"},
		"the NVD hasn't said anything yet": {"8.4.13", nil, in("8.0.39", "9.0.1", "", Branches), "vendor possible [branches]"},
		"both say that it's affected":      {"8.4.2", in("8.4.0", "8.4.2", "", ""), in("8.0.39", "9.0.1", "", Branches), "both likely []"},
	} {
		got := "no"
		if m, ok := New(Service{CPEs: []string{"cpe:2.3:a:oracle:mysql:" + tt.version + ":*:*:*:*:*:*:*"}}).Weigh(tt.nvd, tt.vendor); ok {
			got = fmt.Sprint(m.Source, " ", m.Confidence, " ", m.Caveats)
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
	}
}

// Whatever a server leaves out or adds: if its real version is affected, that's at least possible, and
// if it isn't, it's never likely.
func TestWhatServersSayRandom(t *testing.T) {
	t.Parallel()
	type release struct {
		numbers [3]int
		patch   int // only OpenSSH's
	}
	write := func(product string, r release) string {
		switch product {
		case "openbsd:openssh":
			s := fmt.Sprintf("%d.%d", r.numbers[0], r.numbers[1])
			if r.patch > 0 {
				s += fmt.Sprintf("p%d", r.patch)
			}
			return s
		case "microsoft:sql_server":
			return fmt.Sprintf("15.0.%d", 2000+r.numbers[2])
		}
		return fmt.Sprintf("%d.%d.%d", r.numbers[0], r.numbers[1], r.numbers[2])
	}
	says := map[string]func(s string, r release) string{
		"openbsd:openssh":    func(s string, _ release) string { s, _, _ = strings.Cut(s, "p"); return s },
		"openprinting:cups":  func(_ string, r release) string { return fmt.Sprintf("%d.%d", r.numbers[0], r.numbers[1]) },
		"apache:http_server": func(_ string, r release) string { return fmt.Sprintf("%d", r.numbers[0]) },
		"eclipse:jetty": func(s string, r release) string {
			return fmt.Sprintf("%s.v202%d0%d1%d", s, r.numbers[0], 1+r.numbers[1], r.numbers[2])
		},
		"example:server":       func(s string, _ release) string { return s },
		"microsoft:sql_server": func(s string, _ release) string { return s },
	}
	products := []string{"openbsd:openssh", "openprinting:cups", "apache:http_server", "eclipse:jetty", "example:server", "microsoft:sql_server"}
	eachSeed(t, 50_000, func(t *testing.T, rnd *rand.Rand) {
		product := products[rnd.IntN(len(products))]
		some := func() release {
			r := release{numbers: [3]int{rnd.IntN(3), rnd.IntN(3), rnd.IntN(3)}}
			switch product {
			case "openbsd:openssh":
				r.numbers[2], r.patch = 0, 1+rnd.IntN(2)
			case "microsoft:sql_server":
				r.numbers[0], r.numbers[1] = 0, 0
			}
			return r
		}
		before := func(a, b release) bool {
			return slices.Compare(append(a.numbers[:], a.patch), append(b.numbers[:], b.patch)) < 0
		}
		real, low, high := some(), some(), some()
		c, affected := vulnerable(product+":*"), true
		if product == "microsoft:sql_server" {
			c = vulnerable(product + "_2019:*:*:*:*:*:*:x64")
		}
		switch rnd.IntN(3) {
		case 0:
			c.StartIncluding, affected = write(product, low), affected && !before(real, low)
		case 1:
			c.StartExcluding, affected = write(product, low), affected && before(low, real)
		}
		switch rnd.IntN(4) {
		case 0:
			c.EndIncluding, affected = write(product, high), affected && !before(high, real)
		case 1:
			c.EndExcluding, affected = write(product, high), affected && before(real, high)
		case 2:
			version, update, _ := strings.Cut(write(product, high), "p")
			if update != "" && rnd.IntN(2) == 0 {
				version += ":p" + update
			} else if update != "" {
				version += "p" + update
			}
			c, affected = vulnerable(product+":"+version), high == real
		}
		said := says[product](write(product, real), real)
		m, ok := New(Service{CPEs: []string{"cpe:2.3:a:" + product + ":" + said + ":*:*:*:*:*:*:*"}}).Evaluate(one(c))
		if affected && !ok || !affected && ok && m.Confidence == Likely {
			t.Errorf("%s %s says %s, and is affected by %+v: %t. The match is %+v", product, write(product, real), said, c, affected, m)
		}
	})
}

// What a proxy passes on can be on another machine. So it's only possible, and it says nothing about the device's other ports. The system can still
// supply a packaged copy of the program.
func TestPassedOn(t *testing.T) {
	t.Parallel()
	const apache, nginx = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*", "cpe:2.3:a:f5:nginx:1.20.0:*:*:*:*:*:*:*"
	below := func(product, version string) []Configuration {
		return []Configuration{{Nodes: []Node{{Criteria: []Criterion{{Vulnerable: true, Criteria: "cpe:2.3:a:" + product + ":*:*:*:*:*:*:*:*", EndExcluding: version}}}}}}
	}
	verdicts := func(services ...Service) string {
		var out []string
		for _, s := range Device(services, false) {
			for _, c := range [][]Configuration{below("apache:http_server", "2.4.51"), below("f5:nginx", "1.21.0")} {
				if m, ok := s.Weigh(c, nil); ok {
					out = append(out, fmt.Sprint(m.Confidence, m.Caveats))
				}
			}
		}
		return strings.Join(out, " ")
	}
	front := Service{CPEs: []string{nginx}}
	behind := Service{CPEs: []string{apache}, OS: "Debian", PassedOn: []string{apache}}
	own := Service{CPEs: []string{apache}, OS: "Debian"}
	for name, tc := range map[string]struct{ got, want string }{
		"its own":                              {verdicts(Service{CPEs: []string{apache}, OS: "Windows"}), "likely[]"},
		"passed on":                            {verdicts(Service{CPEs: []string{apache}, OS: "Windows", PassedOn: []string{apache}}), "possible[passed_on]"},
		"one of two":                           {verdicts(Service{CPEs: []string{nginx, apache}, OS: "Windows", PassedOn: []string{apache}}), "possible[passed_on] likely[]"},
		"only a system behind a proxy":         {verdicts(front, Service{Behind: true, OS: "Debian"}), "likely[]"},
		"the proxy can pass on a package":      {verdicts(Service{CPEs: []string{nginx}, PassedOn: []string{nginx}, Behind: true}, own), "possible[packaged passed_on] possible[packaged]"},
		"next to one that tells the system":    {verdicts(front, own), "possible[packaged] possible[packaged]"},
		"next to one behind it that tells one": {verdicts(front, behind), "likely[] possible[packaged passed_on]"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %s, want %s", name, tc.got, tc.want)
		}
	}
	if a, b := New(own), New(behind); a.Key() == b.Key() {
		t.Error("two ports with the same software share a result, though only one of them is passed on")
	}
}

// The one that this is about: a way into OpenSSH that attackers use, and only on Alpine Linux. Nobody knows what
// a switch runs, so every switch counted as one that has it.
func TestOnlyOnACertainSystem(t *testing.T) {
	t.Parallel()
	software := vulnerable("openbsd:openssh:*")
	software.EndExcluding = "10.6"
	alpine, linux := Criterion{Criteria: "cpe:2.3:o:alpinelinux:alpine_linux:*:*:*:*:*:*:*:*", EndExcluding: "3.24.4"}, Criterion{Criteria: "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"}
	only := func(c Criterion) []Configuration {
		return []Configuration{{Operator: "AND", Nodes: []Node{{Criteria: []Criterion{software}}, {Criteria: []Criterion{c}}}}}
	}
	for name, tt := range map[string]struct {
		os          string
		nvd, vendor []Configuration
		want        string
	}{
		"nobody knows the system":                        {"", only(alpine), nil, "nvd possible [system] unconfirmed"},
		"the vendor only says that it's Linux":           {"", only(alpine), only(linux), "both possible [system] unconfirmed"},
		"the vendor doesn't say":                         {"", only(alpine), one(software), "both possible [system] unconfirmed"},
		"the NVD doesn't":                                {"", one(software), only(alpine), "both likely []"},
		"it's Alpine Linux, in some version":             {"Alpine Linux", only(alpine), only(linux), "both possible [packaged] unconfirmed"},
		"it's another system":                            {"Windows", only(alpine), only(linux), " "},
		"any Linux will do, and nobody knows the system": {"", only(linux), nil, "nvd likely [] unconfirmed"},
	} {
		m, _ := New(Service{CPEs: []string{"cpe:2.3:a:openbsd:openssh:8.1:*:*:*:*:*:*:*"}, OS: tt.os}).Weigh(tt.nvd, tt.vendor)
		got := fmt.Sprint(m.Source, " ", m.Confidence)
		if m.Source != "" {
			got = strings.TrimSpace(fmt.Sprint(got, " ", m.Caveats, " ", m.Platform))
		}
		if got != tt.want {
			t.Errorf("%s: %q, want %q", name, got, tt.want)
		}
		// Attackers using it is no reason to be sure of the system.
		if slices.Contains(m.Caveats, System) && m.WithoutRepair() {
			t.Errorf("%s: it counts as one without a repair", name)
		}
	}
}

// The page says what a match needs. A wrong sentence is worse than a general one, so there's a name only if it's clear.
func TestNeeds(t *testing.T) {
	t.Parallel()
	mine := vulnerable("example:server:1.5")
	node := func(list ...string) Node {
		var n Node
		for _, s := range list {
			n.Criteria = append(n.Criteria, Criterion{Criteria: "cpe:2.3:" + s + ":*:*:*:*:*:*:*:*"})
		}
		return n
	}
	with := func(c Criterion, nodes ...Node) Configuration {
		return Configuration{Operator: "AND", Nodes: append([]Node{{Criteria: []Criterion{c}}}, nodes...)}
	}
	negated, all := node("o:microsoft:windows"), node("a:example:one", "a:example:two")
	negated.Negate, all.Operator = true, "AND"
	forWindows, sibling := mine, vulnerable("example:tool:1.0")
	forWindows.Criteria, sibling.Criteria = "cpe:2.3:a:example:server:1.5:*:*:*:*:windows:*:*", "cpe:2.3:a:example:tool:1.0:*:*:*:*:wordpress:*:*"
	const windows, alpine, library = "o:microsoft:windows", "o:alpinelinux:alpine_linux", "a:example:some_library"
	for name, tt := range map[string]struct {
		criterion Criterion
		tree      []Configuration
		want      string
	}{
		"nothing":                              {mine, one(mine), "[] false"},
		"a system":                             {mine, []Configuration{with(mine, node(alpine, alpine))}, "[Alpine Linux] false"},
		"one of several":                       {mine, []Configuration{with(mine, node("o:microsoft:windows_server_2003", "o:apple:mac_os_x", "o:linux:linux_kernel"))}, "[Windows Server 2003 macOS Linux] false"},
		"a machine":                            {mine, []Configuration{with(mine, node("h:example:box_100"))}, "[Box 100] false"},
		"other software":                       {mine, []Configuration{with(mine, node(library))}, "[Some Library] true"},
		"the other way around":                 {mine, []Configuration{{Operator: "AND", Nodes: []Node{node(alpine), {Criteria: []Criterion{mine}}}}}, "[Alpine Linux] false"},
		"it's for one system":                  {forWindows, one(forWindows), "[Windows] false"},
		"letters of all kinds":                 {mine, []Configuration{with(mine, node("o:example:\\é_os"))}, "[É Os] false"},
		"another version is free":              {mine, append([]Configuration{with(mine, node(windows))}, one(vulnerable("example:server:2.0"))...), "[Windows] false"},
		"another version needs something else": {mine, []Configuration{with(vulnerable("example:server:2.0"), node(alpine)), with(mine, node(windows))}, "[Windows] false"},
		"a sibling is for something":           {mine, []Configuration{{Nodes: []Node{{Criteria: []Criterion{mine, sibling}}}}}, "[] false"},

		// None of these can be said in one list.
		"a system, or a library in another":  {mine, []Configuration{with(mine, node(windows)), with(mine, node(library))}, "[] false"},
		"a system or a library":              {mine, []Configuration{with(mine, node(windows, library))}, "[] false"},
		"two libraries at once":              {mine, []Configuration{with(mine, node("a:example:one"), node("a:example:two"))}, "[] false"},
		"two libraries at once, in one node": {mine, []Configuration{with(mine, all)}, "[] false"},
		"not on a system":                    {mine, []Configuration{with(mine, negated)}, "[] false"},
		"for one system, and with a library": {forWindows, []Configuration{with(forWindows, node(library))}, "[] false"},
		"it isn't in there":                  {mine, []Configuration{with(sibling, node(windows))}, "[] false"},
		"something that nobody can read":     {mine, []Configuration{with(mine, Node{Criteria: []Criterion{{Criteria: "nonsense"}}})}, "[] false"},
	} {
		names, software := Needs(tt.criterion, tt.tree)
		if got := fmt.Sprint(names, " ", software); got != tt.want {
			t.Errorf("%s: %s, want %s", name, got, tt.want)
		}
	}
}
