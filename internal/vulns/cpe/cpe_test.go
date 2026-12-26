package cpe

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func mustParse(t *testing.T, s string) Name {
	t.Helper()
	n, err := Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestParse(t *testing.T) {
	t.Parallel()
	n := mustParse(t, `cpe:2.3:O:Cisco:IOS:12.2\(33\)sxi4a:*:*:*:-:x\:y:*:\*`)
	want := Name{"o", "cisco", "ios", "12.2(33)sxi4a", Any, Any, Any, NA, "x:y", Any, `\*`}
	if n != want {
		t.Errorf("got %+v, want %+v", n, want)
	}
	if got := n.String(); got != `cpe:2.3:o:cisco:ios:12.2\(33\)sxi4a:*:*:*:-:x\:y:*:\*` {
		t.Errorf("it's written %s", got)
	}
	if got := (Name{Part: "a", Vendor: "example", Product: "server"}).String(); got != "cpe:2.3:a:example:server:*:*:*:*:*:*:*:*" {
		t.Errorf("a name without a version is written %s", got)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()
	for _, s := range []string{
		"", "cpe:/a:example:server", "cpe:2.3:a:example:server", "cpe:2.3:a:example:server:1:*:*:*:*:*:*:*:*",
		"cpe:2.3:x:example:server:1:*:*:*:*:*:*:*", "cpe:2.3:*:example:server:1:*:*:*:*:*:*:*",
		"cpe:2.3:a:*:server:1:*:*:*:*:*:*:*", "cpe:2.3:a:example:-:1:*:*:*:*:*:*:*",
		"cpe:2.3:a:example:server::*:*:*:*:*:*:*", `cpe:2.3:a:example:server:1:*:*:*:*:*:*:\`,
		"cpe:2.3:a:example:server:1\n:*:*:*:*:*:*:*", "cpe:2.3:a:example:server:\xff:*:*:*:*:*:*:*",
		"cpe:2.3:a:example:" + strings.Repeat("x", 2000) + ":1:*:*:*:*:*:*:*",
	} {
		if n, err := Parse(s); err == nil {
			t.Errorf("Parse(%.60q) returns %+v, want an error", s, n)
		}
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"openbsd:openssh:8.9p1":                                "openbsd:openssh:8.9:p1",
		"openbsd:openssh:1\\:8.9p1-3ubuntu0.10":                "openbsd:openssh:8.9:p1",
		"nginx:nginx:1.18.0":                                   "f5:nginx:1.18.0:*",
		"f5:nginx_open_source:1.18.0":                          "f5:nginx:1.18.0:*",
		"openssl:openssl:1.1.1k":                               "openssl:openssl:1.1.1k:*",
		"openssl:openssl:1.0.2k-fips":                          "openssl:openssl:1.0.2k:*",
		"mysql:mysql:5.7.42-0ubuntu0.18.04.1-log":              "oracle:mysql:5.7.42:*",
		"mariadb:mariadb:5.5.5-10.6.12-mariadb-0ubuntu0.22.04": "mariadb:mariadb:10.6.12:*",
		"isc:bind:9.16.1-ubuntu":                               "isc:bind:9.16.1:*",
		"isc:bind:9.10.3-p4-ubuntu":                            "isc:bind:9.10.3:p4",
		"exim:exim:4.94.2\\+fixes":                             "exim:exim:4.94.2:*",
		"proftpd_project:proftpd:1.3.5rc3":                     "proftpd:proftpd:1.3.5:rc3",
		"example:server:v1.2.3":                                "example:server:1.2.3:*",
		"example:server:1.2.3-4.el8_5":                         "example:server:1.2.3:*",
		"openbsd:openssh:9.2p1-2\\+deb12u3":                    "openbsd:openssh:9.2:p1",
		"openssl:openssl:1.1.1p":                               "openssl:openssl:1.1.1p:*", // a version of its own, and no patch
		"openssl:openssl:1.1.1pre9":                            "openssl:openssl:1.1.1:pre9",
		"openssl:openssl:3.0.0-alpha":                          "openssl:openssl:3.0.0:alpha",
		"eclipse:jetty:9.4.43.v20210629":                       "eclipse:jetty:9.4.43:*",
		"eclipse:jetty:9.4.z-snapshot":                         "eclipse:jetty:9.4.*:*",
		"eclipse:jetty:10.0.x":                                 "eclipse:jetty:10.0.*:*",
		"openssl:openssl:1.0.2z":                               "openssl:openssl:1.0.2z:*", // that's one
		"eclipse:jetty:9.4.0.rc3.v20161102":                    "eclipse:jetty:9.4.0:rc3",
		"mortbay:jetty:9.4.43:20210629":                        "eclipse:jetty:9.4.43:*",
		"example:server:9.4.43.v20210629":                      "example:server:9.4.43.v20210629:*",
		"musicpd:music_player_daemon:0.23.5":                   "musicpd:music_player_daemon:0.23:*", // that's its protocol
		"example:nas:6.2.3-25426":                              "example:nas:6.2.3-25426:*",
		"example:server:2019.78":                               "example:server:2019.78:*",
		"example:server:*":                                     "example:server:*:*",
		"example:server:-":                                     "example:server:-:*",
		"example:server:0":                                     "example:server:0:*",
		"example:server:...":                                   "example:server:*:*",
	} {
		in += strings.Repeat(":*", 9-strings.Count(strings.ReplaceAll(in, `\:`, ""), ":"))
		got := mustParse(t, "cpe:2.3:a:"+in).Normalize()
		if got.String() != "cpe:2.3:a:"+want+":*:*:*:*:*:*" {
			t.Errorf("%s becomes %s, want %s", in, got, want)
		}
		if again := got.Normalize(); again != got {
			t.Errorf("%s becomes %s, and that becomes %s", in, got, again)
		}
	}
}

func TestVersionsInOrder(t *testing.T) {
	t.Parallel()
	for product, list := range map[Product]string{
		{"openssl", "openssl"}: "0.9.8zh 1.0.0 1.0.1-beta1 1.0.1 1.0.1a 1.0.1f 1.0.1g 1.0.2 1.0.2k 1.0.2z 1.0.2za 1.0.2zd 1.1.0 1.1.1-pre9 1.1.1 1.1.1a 1.1.1k 1.1.1l 3.0.0-alpha1 3.0.0-beta1 3.0.0 3.0.2",
		{"openbsd", "openssh"}: "2.9.9p2 3.0 4.4 4.4p1 7.3 7.3p1 8.9 8.9p1 9.3 9.3p1 9.3p2 9.8 9.8p1 10.0p2",
		{"isc", "bind"}:        "9.9.0a1 9.9.0b1 9.9.0rc1 9.9.0 9.11.3 9.11.3-p1 9.11.3-s1 9.16.0",
		{"eclipse", "jetty"}:   "9.3.0.maintenance_0 9.3.0.m1 9.3.0.rc0 9.3.0.v20150612 9.4.42.v20210604 9.4.43 9.4.44.v20210927",
		{"apache", "tomcat"}:   "8.5.0 9.0.0.m1 9.0.0.m27 9.0.0-rc1 9.0.0 9.0.1 9.0.30 10.0.0-m1",
		{"proftpd", "proftpd"}: "1.3.5rc3 1.3.5 1.3.5a 1.3.5e 1.3.6 1.3.8b",
		EXOS:                   "15.3.1.4 15.3.1.4-patch1-2 15.3.1.4-patch1-10 15.3.2.11 30.7 30.7.1 30.7.1.1 30.7.1-patch1-9 30.7.1.1-patch1-9 30.7.1-patch1-10 30.7.1.1-patch2-1 30.7.2 31.1.1.3 31.7.10 33.1.100-patch1-9 33.1.100.133patch1-9 33.1.100.133-patch1-10",
		dsm:                    "9.1 9.1-91111 9.1-91111-1 9.1-91111-update_2 9.1-91111-10 9.1-91112 9.1.1 9.1.1-91234 9.1.1-91234-3 9.2-92222-4 9.2.1-92345 9.10-93456",
		srm:                    "1.8.5-8111-6 1.9-9000 1.9.1-9111 1.9.1-9111-update_1 1.9.1-9111-9 1.9.1-9111-10",
		{"example", "server"}:  "0.1 1.0-dev 1.0-alpha2 1.0-alpha10 1.0beta 1.0-rc.1 1.0 1.0a 1.0.1 1.1 1.9 1.10 2 15.2(4)e7 15.2(4)e10 2019.78 99999999999999999999 100000000000000000000",
	} {
		versions := strings.Fields(list)
		for i, a := range versions {
			for j, b := range versions {
				got, want := ParseVersion(product, a).Compare(ParseVersion(product, b)), 0
				if i < j {
					want = -1
				} else if i > j {
					want = 1
				}
				if got != want {
					t.Errorf("%s: %s compared with %s is %d, want %d", product.Name, a, b, got, want)
				}
			}
		}
	}
}

func TestVersionsThatAreTheSame(t *testing.T) {
	t.Parallel()
	p := Product{"example", "server"}
	for _, pair := range [][2]string{
		{"1.0", "1"}, {"1.0.0", "1.0"}, {"1.02", "1.2"}, {"1.0-rc1", "1.0.0rc1"}, {"8.9p1", "8.9-p1"}, {"1.0.0a", "1a"}, {"0", ""}, {"2.4-RC1", "2.4_rc1"},
	} {
		if c := ParseVersion(p, pair[0]).Compare(ParseVersion(p, pair[1])); c != 0 {
			t.Errorf("%q compared with %q is %d, want 0", pair[0], pair[1], c)
		}
	}
}

func TestSpan(t *testing.T) {
	t.Parallel()
	v := func(s string) *Version {
		if s == "" {
			return nil
		}
		v := ParseVersion(Product{"apache", "http_server"}, s)
		return &v
	}
	for _, test := range []struct {
		have, from, to string
		open           bool // the upper bound
		some, all      bool
	}{
		{"2.4.49", "2.4.0", "2.4.50", true, true, true},
		{"2.4.50", "2.4.0", "2.4.50", true, false, false},
		{"2.4.50", "2.4.0", "2.4.50", false, true, true},
		{"2.4.50", "", "", false, true, true},
		{"2.4", "2.4.0", "2.4.50", true, true, false},
		{"2.4", "2.4.10", "2.4.20", false, true, false},
		{"2.4", "2.2.0", "2.4.0", true, false, false},
		{"2.4", "2.2.0", "2.4.0", false, true, false},
		{"2.4", "2.2.0", "2.5.0", true, true, true},
		{"2.4", "2.5.0", "", false, false, false},
		{"2", "2.4.49", "2.4.49", false, true, false},
		{"2.4rc1", "2.4.0", "", false, false, false}, // it's complete, because of the letters
	} {
		n := mustParse(t, "cpe:2.3:a:apache:http_server:"+test.have+":*:*:*:*:*:*:*")
		some, all := n.Span().Within(v(test.from), v(test.to), false, test.open)
		if some != test.some || all != test.all {
			t.Errorf("%s in %q to %q: %t and %t, want %t and %t", test.have, test.from, test.to, some, all, test.some, test.all)
		}
	}
}

func TestAliases(t *testing.T) {
	t.Parallel()
	seen := map[Product]bool{}
	for _, group := range same {
		for _, p := range group {
			if seen[p] {
				t.Errorf("%v is in two groups", p)
			}
			seen[p] = true
			if p.Canonical() != group[0] {
				t.Errorf("%v is called %v, want %v", p, p.Canonical(), group[0])
			}
		}
	}
	for p := range numbers {
		if p.Canonical() != p {
			t.Errorf("numbers has %v, which is called %v", p, p.Canonical())
		}
	}
	for p := range abbreviated {
		if p.Canonical() != p {
			t.Errorf("abbreviated has %v, which is called %v", p, p.Canonical())
		}
	}
	// Each model of Meraki's firewalls has a name of its own at the NVD. Its access points and cameras run something else.
	for p, want := range map[Product]Product{
		{"cisco", "meraki_mx68_firmware"}: {"cisco", "meraki_mx_firmware"}, {"cisco", "meraki_z3_firmware"}: {"cisco", "meraki_mx_firmware"},
		{"cisco", "meraki_mr_firmware"}: {"cisco", "meraki_mr_firmware"}, {"cisco", "meraki_mv_firmware"}: {"cisco", "meraki_mv_firmware"},
		// The NVD has a name for each line of AXIS OS, and several for the controllers in servers.
		{"axis", "axis_os_2022"}: {"axis", "axis_os"}, {"dell", "emc_idrac9_firmware"}: {"dell", "idrac9_firmware"},
		{"hp", "integrated_lights-out_5"}: {"hpe", "integrated_lights-out_5_firmware"}, {"hp", "integrated_lights-out_6"}: {"hpe", "integrated_lights-out_6_firmware"},
	} {
		if p.Canonical() != want {
			t.Errorf("%v is called %v, want %v", p, p.Canonical(), want)
		}
	}
	other := Product{"example", "server"}
	if other.Canonical() != other || len(other.Aliases()) != 1 {
		t.Errorf("a product with one name has %v", other.Aliases())
	}
}

// eachSeed runs a property on many seeds. VULNS_ROUNDS sets how many, and VULNS_SEED the first.
func eachSeed(t *testing.T, rounds int, property func(t *testing.T, rnd *rand.Rand)) {
	t.Helper()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	first := env("VULNS_SEED", 1)
	for seed := first; seed < first+env("VULNS_ROUNDS", rounds); seed++ {
		property(t, rand.New(rand.NewPCG(uint64(seed), 0)))
		if t.Failed() {
			t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1", seed)
		}
	}
}

func randomVersion(rnd *rand.Rand) string {
	pieces := []string{"0", "1", "2", "10", "00", "01", "a", "b", "p", "rc", "beta", "alpha", "dev", "m", "zz", "é", "-", ".", ".", ".", "_", "+", "~", "(", ""}
	var b strings.Builder
	for range 1 + rnd.IntN(7) {
		b.WriteString(pieces[rnd.IntN(len(pieces))])
	}
	return b.String()
}

// Comparing has to be an order, or a range of versions would make no sense.
func TestVersionOrderRandom(t *testing.T) {
	t.Parallel()
	products := []Product{{"example", "server"}, {"isc", "bind"}, {"apache", "tomcat"}, EXOS}
	eachSeed(t, 50_000, func(t *testing.T, rnd *rand.Rand) {
		p := products[rnd.IntN(len(products))]
		s := [3]string{randomVersion(rnd), randomVersion(rnd), randomVersion(rnd)}
		var v [3]Version
		for i := range v {
			v[i] = ParseVersion(p, s[i])
		}
		if v[0].Compare(v[0]) != 0 || v[0].Compare(v[1]) != -v[1].Compare(v[0]) {
			t.Errorf("%q and %q compare as %d and %d", s[0], s[1], v[0].Compare(v[1]), v[1].Compare(v[0]))
		}
		if v[0].Compare(v[1]) <= 0 && v[1].Compare(v[2]) <= 0 && v[0].Compare(v[2]) > 0 {
			t.Errorf("%q <= %q <= %q, but not the first and the last", s[0], s[1], s[2])
		}
		if like := p.Prefix(s[0]); like.From.Compare(v[0]) != 0 || like.From.Compare(like.To) >= 0 {
			t.Errorf("%q isn't below the last version that starts with it", s[0])
		}
		// If all of a span is in a range, some of it is, and each end is.
		span := p.Prefix(s[0])
		some, all := span.Within(&v[1], &v[2], rnd.IntN(2) == 0, rnd.IntN(2) == 0)
		if all && !some {
			t.Errorf("all of %q is between %q and %q, but not some", s[0], s[1], s[2])
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add(`cpe:2.3:o:cisco:ios:12.2\(33\)sxi4a:*:*:*:-:x\:y:*:\*`)
	f.Add("cpe:2.3:a:openbsd:openssh:1\\:8.9p1-3ubuntu0.10:*:*:*:*:*:*:*")
	f.Add("cpe:2.3:a:example:server:2.4.*:?:*:*:*:*:*:*")
	f.Add("cpe:2.3:a:example:server:" + strings.Repeat("!", 900) + ":*:*:*:*:*:*:*")
	f.Fuzz(func(t *testing.T, s string) {
		n, err := Parse(s)
		if err != nil {
			return
		}
		again, err := Parse(n.String())
		if err != nil || again != n {
			t.Fatalf("%q is %+v, but as %q it's %+v (%v)", s, n, n.String(), again, err)
		}
		normal := n.Normalize()
		if back, err := Parse(normal.String()); err != nil || back != normal {
			t.Errorf("%q becomes %+v, but as %q it's %+v (%v)", s, normal, normal.String(), back, err)
		}
		if twice := normal.Normalize(); twice != normal {
			t.Errorf("%q becomes %s, and that becomes %s", s, normal, twice)
		}
		if n.HasVersion() {
			span := n.Span()
			if span.From.Compare(span.To) > 0 {
				t.Errorf("%q stands for versions that end before they start", s)
			}
		}
		_ = fmt.Sprint(n.Base(), n.Full())
	})
}

// The maker of SQL Server writes years, and its servers say something else.
func TestYears(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"microsoft:sql_server_2019:*:*": "15.0 false", "microsoft:sql_server_2016:-:sp2": "13.0 false", "microsoft:sql_server:2017:*": "14.0 true",
		"microsoft:sql_server:2008:sp3": "10.0 true", "microsoft:sql_server:2008:r2_sp3": "10.50 true", "microsoft:sql_server:2008_r2:sp3": "10.50 true",
		"microsoft:sql_server:7.0:sp4": "7.0 true", "microsoft:sql_server:15.0.2000:*": "", "microsoft:sql_server:*:*": "", "example:server:2019:*": "",
	} {
		start, instead, ok := mustParse(t, "cpe:2.3:a:"+name+":*:*:*:*:*:*").Year()
		got := ""
		if ok {
			got = fmt.Sprint(start, " ", instead)
		}
		if got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	// Servers say 15.0.4360, and Microsoft 15.0.4360.2.
	if c := ParseVersion(Product{"microsoft", "sql_server_2019"}, "15.0.4360.2").Compare(ParseVersion(sqlServer, "15.0.4360")); c != 0 {
		t.Errorf("the fourth number counts: %d", c)
	}
}

// What servers leave out of their versions.
func TestSpansOfProducts(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{ // whether it can be each of the two
		"openprinting:cups:2.4 | 2.4.1 2.5":                    "true false",
		"eclipse:jetty:9.4.z-snapshot | 9.4.58 10.0.1":         "true false",
		"example:server:1.x | 1.7 2.0":                         "true false",
		"openprinting:cups:2.4.7 | 2.4.7 2.4.8":                "true false",
		"genivia:gsoap:2.8 | 2.8.107 2.7.17":                   "true false",
		"openbsd:openssh:9.3 | 9.3p2 9.4":                      "true false",
		"openbsd:openssh:9.0 | 9.0p1 9.1p1":                    "true false",
		"openbsd:openssh:9.3p1 | 9.3p1 9.3p2":                  "true false",
		"musicpd:music_player_daemon:0.23.5 | 0.23.15 0.24":    "true false",
		"postgresql:postgresql:9.6 | 9.6.24 9.5.1":             "true false",
		"postgresql:postgresql:16.2 | 16.2 16.2.1":             "true false",
		"squid-cache:squid:3.5 | 3.5.28 3.4.1":                 "true false",
		"squid-cache:squid:6.10 | 6.10 6.10.1":                 "true false",
		"exim:exim:4.96 | 4.96 4.96.1":                         "true false",
		"tornadoweb:tornado:6.4 | 6.4 6.4.1":                   "true false", // it always gives all of it
		"redis:redis:7.2 | 7.2.4 7.4.0":                        "true false",
		"openresty:openresty:1.21.4 | 1.21.4.1 1.25.3.1":       "true false",
		"microsoft:internet_information_services:10.0 | 10 11": "true false",
	} {
		name, versions, _ := strings.Cut(in, " | ")
		n := mustParse(t, "cpe:2.3:a:"+name+":*:*:*:*:*:*:*").Normalize()
		var got []string
		for _, v := range strings.Fields(versions) {
			version := ParseVersion(n.Key(), v)
			some, _ := n.Span().Within(&version, &version, false, false)
			got = append(got, strconv.FormatBool(some))
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// Versions of numbers alone start with others exactly if their numbers do, zeros included.
func TestPrefixRandom(t *testing.T) {
	t.Parallel()
	p := Product{"example", "server"}
	eachSeed(t, 50_000, func(t *testing.T, rnd *rand.Rand) {
		numbers := func(n int) (list []string) {
			for range n {
				list = append(list, []string{"0", "0", "1", "2", "10", "65"}[rnd.IntN(6)])
			}
			return list
		}
		start, whole := numbers(1+rnd.IntN(3)), numbers(4)
		if rnd.IntN(2) == 0 {
			copy(whole, start)
		}
		v := ParseVersion(p, strings.Join(whole, "."))
		_, all := (Span{v, v}).Within(ptrTo(p.Prefix(strings.Join(start, ".")).From), ptrTo(p.Prefix(strings.Join(start, ".")).To), false, false)
		if want := slices.Equal(whole[:len(start)], start); all != want {
			t.Errorf("%q starts with %q: %t, want %t", whole, start, all, want)
		}
	})
}

func ptrTo[T any](v T) *T { return &v }

func TestPackaged(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]bool{
		`8.9p1-3ubuntu0.10`: true, `1\:8.9p1-3`: true, `8.1.2\+dfsg1`: true, `1.2.3\+ds-1`: true, `1.2\+really1.1-3`: true, `10.0.1-r0-alpine`: true, `5.2.1deb1`: true, `5.2.2deb1\+deb13u1`: true,
		`8.9p1`: false, `*`: false, `10.11.6-mariadb-log`: false, `1.2.3\+dsp`: false, `1.27.0\+git5`: false, `1.24.0`: false, `2.0-debug`: false, `1.2debug`: false,
	} {
		if got := mustParse(t, "cpe:2.3:a:example:tool:"+version+":*:*:*:*:*:*:*").Packaged(); got != want {
			t.Errorf("%s is packaged: %t, want %t", version, got, want)
		}
	}
}

// Applications say on their pages what they are, some with more than the number of a release.
func TestVersionsOnPages(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]struct {
		version string
		between bool
		whole   bool // whether it's a full version
	}{
		`phpmyadmin:phpmyadmin:5.2.1deb1`:          {"5.2.1", false, true},
		`phpmyadmin:phpmyadmin:5.2.2deb1\+deb13u1`: {"5.2.2", false, true},
		`phpmyadmin:phpmyadmin:5.2`:                {"5.2", false, false},
		`grafana:grafana:12.0.2\+security-01`:      {"12.0.2", true, true},
		`grafana:grafana:12.0.2`:                   {"12.0.2", false, true},
		`gitea:gitea:1.23.0\+dev-12-g0a1b2c`:       {"1.23.0", true, true},
		`proxmox:virtual_environment:8.2`:          {"8.2", false, true},
		`nextcloud:nextcloud_server:35.0`:          {"35.0", false, false},
	} {
		n := mustParse(t, "cpe:2.3:a:"+name+":*:*:*:*:*:*:*")
		if got := n.Between(); got != want.between {
			t.Errorf("%s is between two releases: %t, want %t", name, got, want.between)
		}
		n = n.Normalize()
		if span := n.BaseSpan(); n.Version != want.version || (span.From.Compare(span.To) == 0) != want.whole {
			t.Errorf("%s is read as %q, from %v to %v; want %q, and a full version: %t", name, n.Version, span.From, span.To, want.version, want.whole)
		}
	}
}

func TestBranch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ vendor, name, version, want string }{
		{"f5", "nginx", "1.25.3", "1.25"}, {"nginx", "nginx", "1.25.3", "1.25"}, {"openresty", "openresty", "1.25.3.1", "1.25.3"},
		{"postgresql", "postgresql", "16.2", "16"}, {"openbsd", "openssh", "9.7p1", ""}, {"postgresql", "postgresql", "9.6.24", "9.6"}, {"squid-cache", "squid", "3.5.28", "3.5"}, {"squid-cache", "squid", "6.10", "6"}, {"example", "unheard", "2.1.7", "2.1"},
		{"f5", "nginx", "1.25", ""}, {"f5", "nginx", "2", ""}, {"f5", "nginx", "r30.x.1", ""}, {"f5", "nginx", "1..3", ""},
		{"extremenetworks", "extremexos", "30.7.1.1-patch1-9", "30.7"}, {"extremenetworks", "exos", "30.7.4", "30.7"},
		// DSM gets its updates for each release, and the others for each line.
		{"synology", "diskstation_manager", "9.2.1-92345-2", "9.2.1"}, {"synology", "diskstation_manager", "9.2-92222", "9.2"}, {"synology", "router_manager", "1.9.1-9111-9", "1.9"}, {"synology", "beestation_os", "1.1-65999", "1.1"},
		{"example", "unheard", "9.2-92222", ""},
	} {
		if got := (Product{tt.vendor, tt.name}).Branch(tt.version); got != tt.want {
			t.Errorf("%s of %s is in the branch %q, want %q", tt.version, tt.name, got, tt.want)
		}
	}
}

func TestPattern(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]bool{
		"cpe:2.3:a:example:calendar*:*:*:*:*:*:*:*:*": true, "cpe:2.3:a:ex*:calendar:1.0:*:*:*:*:*:*:*": true,
		`cpe:2.3:a:example:c\*:*:*:*:*:*:*:*:*`: false, "cpe:2.3:a:example:calendar:2.*:*:*:*:*:*:*:*": false,
	} {
		n, err := Parse(s)
		if err != nil || n.Key().Pattern() != want {
			t.Errorf("%s: %t, %v; want %t", s, n.Key().Pattern(), err, want)
		}
	}
}

// Names that look alike aren't enough: some belong to something else.
func TestOtherNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"powerdns:authoritative_server": "powerdns:authoritative", "powerdns:pdns": "powerdns:authoritative", "powerdns:powerdns_recursor": "powerdns:recursor",
		"oracle:mysql_server": "oracle:mysql", "microsoft:sql_server_2022": "microsoft:sql_server", "open-xchange:dovecot": "dovecot:dovecot",
		"knot-dns:knot_dns": "nic:knot_dns", "extremenetworks:extremexos": "extremenetworks:exos", "apache:mina_sshd": "apache:sshd",
		// The PPP daemon of FreeBSD, an extension of TYPO3, and something on the command line.
		"mpd_project:mpd": "mpd_project:mpd", "caddy_project:caddy": "caddy_project:caddy", "amazon:aws_opensearch": "amazon:aws_opensearch",
	} {
		vendor, product, _ := strings.Cut(name, ":")
		if got := (Product{vendor, product}).Canonical(); got.Vendor+":"+got.Name != want {
			t.Errorf("%s is %v, want %s", name, got, want)
		}
	}
	for i, group := range same {
		for _, p := range group {
			if p.Canonical() != group[0] {
				t.Errorf("%v is in group %d, and in another one", p, i)
			}
		}
	}
	// TiDB 8.1 could be any 8.1.x.
	if n := mustParse(t, "cpe:2.3:a:pingcap:tidb:8.1:*:*:*:*:*:*:*"); n.Span().Exact() {
		t.Error("a part of a version of TiDB counts as all of it")
	}
}

func TestPart(t *testing.T) {
	t.Parallel()
	for p, want := range map[Product]string{
		EXOS: "o", {"extremenetworks", "extremexos"}: "o", {"f5", "nginx"}: "a", {"example", "server"}: "a",
		// What's called firmware always is one, and others have to be in the list.
		{"example", "phone_firmware"}: "o", {"example", "firmware_updater"}: "a",
		{"synology", "diskstation_manager"}: "o", {"synology", "router_manager"}: "o", // the NVD had the second one as software until 2023
		{"hp", "instantos"}: "o", {"hp", "futuresmart_5"}: "o", {"qnap", "qts"}: "o", {"sonicwall", "sonicos"}: "o",
		{"axis", "axis_os_2022"}: "o", {"dell", "idrac9"}: "o", {"hp", "integrated_lights-out_5"}: "o", {"polycom", "united_communications_software"}: "o",
		{"purestorage", "purity//fa"}: "a", {"cyberpower", "powerpanel"}: "a",
	} {
		if got := p.Part(); got != want {
			t.Errorf("%v is in part %q, want %q", p, got, want)
		}
	}
}

func TestReadEXOS(t *testing.T) {
	t.Parallel()
	for s, want := range map[string]EXOSVersion{
		"30.7.1.1":            {Release: [3]int{30, 7, 1}, Build: 1},
		"30.7":                {Release: [3]int{30, 7, 0}},
		"30.7.1.1-patch1-9":   {Release: [3]int{30, 7, 1}, Build: 1, Line: 1, Patch: 9, Suffix: "patch1-9"},
		"30.7.1.1patch1-9":    {Release: [3]int{30, 7, 1}, Build: 1, Line: 1, Patch: 9, Suffix: "patch1-9"},
		"30.7.1-Patch2-10":    {Release: [3]int{30, 7, 1}, Line: 2, Patch: 10, Suffix: "patch2-10"},
		"30.7.1.1-patch1cc-2": {Release: [3]int{30, 7, 1}, Build: 1, Suffix: "patch1cc-2", Odd: true},
		"30.7.1.1-p1-8":       {Release: [3]int{30, 7, 1}, Build: 1, Suffix: "p1-8", Odd: true},
	} {
		if got, ok := ReadEXOS(s); !ok || got != want {
			t.Errorf("%s is read as %+v, %t; want %+v", s, got, ok, want)
		}
		n := Name{Part: "o", Vendor: "extremenetworks", Product: "exos", Version: strings.ToLower(s)}.Normalize()
		if numbers, _, _ := strings.Cut(strings.ToLower(s), "p"); n.Version != strings.TrimSuffix(numbers, "-") || want.Suffix != "" && n.Update != want.Suffix {
			t.Errorf("%s is %q with the update %q", s, n.Version, n.Update)
		}
	}
	for _, s := range []string{"", "30", "v1598b7-patch1-9", "33.4.1.100.11", "30.7.1.1.", "x30.7.1.1"} {
		if v, ok := ReadEXOS(s); ok {
			t.Errorf("%q is read as %+v", s, v)
		}
	}
}
