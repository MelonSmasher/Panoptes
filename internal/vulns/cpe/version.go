package cpe

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// Version is a version, taken apart so that it can be compared.
type Version struct{ parts []part }

// kind is what a part of a version is. The order counts: where one version ends and the other
// goes on, 2.0rc1 comes before 2.0, and both 2.0a and 2.0.1 come after it.
type kind int8

const (
	before kind = iota // rc, beta and the like
	end
	letters
	number
	endless // after every number
)

type part struct {
	kind kind
	// text is the digits of a number, without leading zeros, or letters.
	text string
}

// early are the words for versions that come before the release, in their order.
var early = []string{"dev", "snapshot", "nightly", "test", "canary", "alpha", "beta", "milestone", "pre", "preview", "cr", "rc"}

// abbreviated are letters that stand for one of those words in the versions of some products.
// Elsewhere, a letter comes after the release: OpenSSL 1.1.1k is the eleventh after 1.1.1.
var abbreviated = map[Product]map[string]string{
	{"apache", "tomcat"}: {"m": "milestone"},
	{"eclipse", "jetty"}: {"m": "milestone", "maintenance": "milestone"}, // the NVD writes out what it takes M to mean
	{"isc", "bind"}:      {"a": "alpha", "b": "beta"},
}

// ParseVersion takes a version of a product apart. Two versions of different products can't be
// compared.
func ParseVersion(p Product, s string) Version { return Version{trimZeros(p.parts(s))} }

// day is when a version of Jetty was built, as in 9.4.43.v20210629. There's only one build of each.
var day = regexp.MustCompile(`[-_.]?v?(?:19|20)\d{6}$`)

var (
	jetty     = Product{"eclipse", "jetty"}
	sqlServer = Product{"microsoft", "sql_server"}
	openSSH   = Product{"openbsd", "openssh"}
	junos     = Product{"juniper", "junos"}
	evolved   = Product{"juniper", "junos_os_evolved"}
)

// spin is the number that Juniper gives a build of a release: 23.2R1.14, or 21.2X50-D10.3. A release that's repaired later on is 23.2R1-S2.
var spin = regexp.MustCompile(`^(\d+\.\d+(?:-?r|x\d+-d)\d+)(\.\d+)$`)

// parts takes a version apart, with all of its zeros.
func (p Product) parts(s string) []part {
	canonical := p.Canonical()
	if s = strings.ToLower(s); canonical == jetty {
		s = day.ReplaceAllString(s, "")
	}
	if canonical == EXOS {
		if v, ok := ReadEXOS(s); ok {
			return v.parts()
		}
	}
	if canonical == ESXi {
		if v, ok := ReadESXi(s); ok {
			if s = v.Text; v.Build > 0 {
				return v.parts()
			}
		}
	}
	if p.ofQNAP() {
		s = qnapNumbers(s)
	}
	if release, third, build, update, ok := p.synologyBuild(s); ok {
		// 7.2-64570 is older than 7.2.1-69057, so the third number has to be there.
		if s = release + cmp.Or(third, ".0") + "-" + build; update != "" {
			s += "-" + update
		}
	}
	if canonical == junos || canonical == evolved {
		// 23.2R1.14 is what came before 23.2R1-S1, and not after it.
		s = spin.ReplaceAllString(strings.TrimSuffix(s, "-evo"), "$1-s0$2")
	}
	short := abbreviated[canonical]
	var parts []part
	for _, word := range words(s) {
		if canonical == sqlServer && len(parts) == 3 {
			break // servers leave out the fourth number, and there's only one for each third
		}
		if word[0] >= '0' && word[0] <= '9' {
			parts = append(parts, part{number, strings.TrimLeft(word, "0")})
			continue
		}
		if long := short[word]; long != "" {
			word = long
		}
		if slices.Contains(early, word) {
			parts = append(parts, part{before, word})
		} else {
			parts = append(parts, part{letters, word})
		}
	}
	return parts
}

// words splits a version into runs of digits and runs of letters.
func words(s string) []string {
	var out []string
	class := func(b byte) int {
		switch {
		case b >= '0' && b <= '9':
			return 1
		case b >= 'a' && b <= 'z', b >= 0x80:
			return 2
		}
		return 0
	}
	start := 0
	for i := 1; i <= len(s); i++ {
		if i < len(s) && class(s[i]) == class(s[start]) && class(s[start]) != 0 {
			continue
		}
		if class(s[start]) != 0 {
			out = append(out, s[start:i])
		}
		start = i
	}
	return out
}

// trimZeros takes out the zeros at the end of each run of numbers: 2.0 is 2, and 2.0rc1 is 2rc1.
func trimZeros(parts []part) []part {
	var out []part
	for i, p := range parts {
		if p.kind == number && p.text == "" {
			rest := parts[i:]
			if n := slices.IndexFunc(rest, func(p part) bool { return p.kind != number || p.text != "" }); n < 0 || rest[n].kind != number {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

// IsZero reports whether there's nothing in the version to compare.
func (v Version) IsZero() bool { return len(v.parts) == 0 }

// Compare returns -1 if v is older than o, 1 if it's newer, and 0 if they're the same.
func (v Version) Compare(o Version) int {
	at := func(v Version, i int) part {
		if i < len(v.parts) {
			return v.parts[i]
		}
		return part{kind: end}
	}
	for i := range max(len(v.parts), len(o.parts)) {
		if c := at(v, i).compare(at(o, i)); c != 0 {
			return c
		}
	}
	return 0
}

func (p part) compare(o part) int {
	if c := cmp.Compare(p.kind, o.kind); c != 0 {
		return c
	}
	switch p.kind {
	case before:
		return cmp.Compare(slices.Index(early, p.text), slices.Index(early, o.text))
	case number: // without leading zeros, the longer one is larger
		return cmp.Or(cmp.Compare(len(p.text), len(o.text)), cmp.Compare(p.text, o.text))
	}
	return cmp.Compare(p.text, o.text)
}

// Prefix returns the versions that start like this. Zeros count here, although 2.0 and 2 are the same
// version: what starts with 2.0 is 2.0.1 and 2.0.65, and not 2.4.
func (p Product) Prefix(start string) Span {
	return Span{ParseVersion(p, start), Version{append(p.parts(start), part{kind: endless})}}
}

// numbers is how many numbers a full version of a product starts with. Some servers only give
// away the first one or two, and then nobody knows which version it is: "CUPS/2.4" is what every
// CUPS 2.4.x says. Products that aren't in here always give all of their version, even if that's
// only 6.4.
var numbers = map[Product]int{
	{"aiohttp", "aiohttp"}:                    3,
	{"amazon", "opensearch"}:                  3,
	{"apache", "couchdb"}:                     3,
	{"apache", "http_server"}:                 3,
	{"apache", "sshd"}:                        3,
	{"apache", "tomcat"}:                      3,
	{"boa", "boa"}:                            3,
	{"busybox", "busybox"}:                    3,
	{"caddyserver", "caddy"}:                  3,
	{"cherrypy", "cherrypy"}:                  3,
	{"coredns.io", "coredns"}:                 3,
	{"cyrus", "imap"}:                         3,
	{"dovecot", "dovecot"}:                    3,
	{"eclipse", "jetty"}:                      3,
	{"elastic", "elasticsearch"}:              3,
	{"elastic", "kibana"}:                     3,
	{"embedthis", "goahead"}:                  3,
	{"envoyproxy", "envoy"}:                   3,
	{"exim", "exim"}:                          2,
	{"f5", "nginx"}:                           3,
	{"filezilla-project", "filezilla_server"}: 3,
	{"forgejo", "forgejo"}:                    3,
	{"genivia", "gsoap"}:                      3,
	{"gitea", "gitea"}:                        3,
	{"grafana", "grafana"}:                    3,
	{"influxdata", "influxdb"}:                3,
	{"isc", "bind"}:                           3,
	{"lfprojects", "valkey"}:                  3,
	{"libssh", "libssh"}:                      3,
	{"lighttpd", "lighttpd"}:                  3,
	{"linuxfoundation", "vitess"}:             3,
	{"litespeedtech", "litespeed_web_server"}: 2,
	{"mariadb", "mariadb"}:                    3,
	{"memcached", "memcached"}:                3,
	{"microsoft", "sql_server"}:               3,
	{"mongodb", "mongodb"}:                    3,
	{"musicpd", "music_player_daemon"}:        3,
	{"net-snmp", "net-snmp"}:                  2,
	{"nextcloud", "nextcloud_server"}:         3,
	{"nic", "knot_dns"}:                       3,
	{"nlnetlabs", "unbound"}:                  3,
	{"octoprint", "octoprint"}:                3,
	{"openbsd", "openssh"}:                    2,
	{"openprinting", "cups"}:                  3,
	{"openresty", "openresty"}:                4,
	{"openssl", "openssl"}:                    3,
	{"oracle", "mysql"}:                       3,
	{"php", "php"}:                            3,
	{"phpmyadmin", "phpmyadmin"}:              3,
	{"pingcap", "tidb"}:                       3,
	{"plex", "media_server"}:                  4,
	{"postfix", "postfix"}:                    3,
	{"postgresql", "postgresql"}:              2,
	{"powerdns", "authoritative"}:             3,
	{"powerdns", "recursor"}:                  3,
	{"proftpd", "proftpd"}:                    3,
	{"proxmox", "virtual_environment"}:        2,
	{"pupnp_project", "pupnp"}:                3,
	{"qnap", "qts"}:                           4,
	{"qnap", "quts_hero"}:                     4,
	{"qnap", "qutscloud"}:                     4,
	{"readymedia_project", "readymedia"}:      3,
	{"redis", "redis"}:                        3,
	{"samba", "samba"}:                        3,
	{"sendmail", "sendmail"}:                  3,
	{"sftpgo_project", "sftpgo"}:              3,
	{"squid-cache", "squid"}:                  2,
	{"thekelleys", "dnsmasq"}:                 2,
	{"vsftpd_project", "vsftpd"}:              3,
}

// older are products whose versions had one number more before this one.
var older = map[Product]string{
	{"postgresql", "postgresql"}: "10", // 9.6.24, and then 10.1
	{"squid-cache", "squid"}:     "4",  // 3.5.28, and then 4.1
}

// complete reports whether nothing is missing at the end of the version: all of its numbers are
// there, or something comes after them.
func (n Name) complete() bool {
	if _, some := n.VersionPrefix(); some {
		return false
	}
	want, have, version := n.Key().wants(n.Version), 0, n.Version
	if n.Key().ofQNAP() {
		version = qnapNumbers(version)
	}
	for _, w := range words(version) {
		if w[0] < '0' || w[0] > '9' {
			return true
		}
		have++
	}
	return have >= want
}

// OneLine reports whether only the newest version of a product gets repairs. Then a range that ends with
// one covers all that came before.
func (p Product) OneLine() bool { return p.Canonical() == openSSH }

// wants returns how many numbers a full version of a product starts with, if it's this one or near it.
func (p Product) wants(version string) int {
	p = p.Canonical()
	if first := older[p]; first != "" && ParseVersion(p, version).Compare(ParseVersion(p, first)) < 0 {
		return numbers[p] + 1
	}
	return numbers[p]
}

// Branch returns the start that all versions have in common that get the same repairs, such as 1.25
// for 1.25.3. It's empty if that's not to be told from the version, or if there are no branches.
func (p Product) Branch(version string) string {
	if p.OneLine() {
		return ""
	}
	if release, third, _, _, ok := p.synologyBuild(strings.ToLower(version)); ok {
		if p.Canonical() == dsm {
			return release + third // 7.2.1 and 7.2.2 get their updates side by side
		}
		return release
	}
	if p.ofQNAP() {
		return qnapBranch(version)
	}
	parts := strings.Split(version, ".")
	most := p.wants(version) - 1
	if most < 1 {
		most = 2
	}
	if len(parts) <= most {
		return ""
	}
	for _, part := range parts[:most] {
		if strings.Trim(part, "0123456789") != "" || part == "" {
			return ""
		}
	}
	return strings.Join(parts[:most], ".")
}

// Span is what's known of a version: that it's between two, both included. They're the same if
// it's known exactly.
type Span struct{ From, To Version }

// Exact reports whether it can only be one version.
func (s Span) Exact() bool { return s.From.Compare(s.To) == 0 }

// Span returns the versions that the name can stand for. Its version has to be known at least in
// part.
func (n Name) Span() Span {
	v := n.Full()
	if n.Key().Canonical() == EXOS && n.hasUpdate() {
		if e, ok := ReadEXOS(n.known() + "-" + n.Update); ok && e.Odd {
			return e.AnyPatch()
		}
	}
	if _, _, _, update, ok := n.Key().synologyBuild(strings.ToLower(n.Version)); ok && update == "" && !n.hasUpdate() && n.Key().Canonical() != bsm {
		// Whoever says only the build doesn't say which update is installed.
		return Span{v, Version{append(slices.Clone(v.parts), part{kind: endless})}}
	}
	switch {
	case n.hasUpdate():
		return Span{v, v}
	case !n.complete():
		return n.BaseSpan()
	case n.Key().Canonical() == openSSH:
		// The makers' own only says 9.3, whether it's 9.3p1 or 9.3p2. Debian's says which.
		return Span{v, Version{append(slices.Clone(v.parts), part{letters, "p"}, part{kind: endless})}}
	}
	return Span{v, v}
}

// BaseSpan returns the versions that it can be without looking at updates: 9.3 for 9.3p1.
func (n Name) BaseSpan() Span {
	if v := n.Base(); n.complete() || n.hasUpdate() {
		return Span{v, v}
	}
	return n.Key().Prefix(n.known())
}

// known is the version as far as it's known: 9.4 for 9.4.*.
func (n Name) known() string {
	if start, some := n.VersionPrefix(); some {
		return start
	}
	return n.Version
}

func (n Name) hasUpdate() bool { return n.Update != Any && n.Update != NA && n.Update != "" }

// Full returns the version together with the update, which belongs to it: "8.9" and "p1" are
// the version 8.9p1.
func (n Name) Full() Version {
	s := n.known()
	if n.hasUpdate() {
		s += "-" + n.Update
	}
	return ParseVersion(n.Key(), s)
}

// Base returns the version without the update.
func (n Name) Base() Version { return ParseVersion(n.Key(), n.known()) }

var (
	// epoch is what Debian puts in front of a version, and pretense what MariaDB does.
	epoch    = regexp.MustCompile(`^\d+:`)
	pretense = regexp.MustCompile(`^5\.5\.5-(\d)`)
	// packaged is what a distribution adds to the version of a package, together with its own count.
	packaged = regexp.MustCompile(`(?:-\d[\d.]*)?[-+~][^-+~]*(?:ubuntu|debian|raspbian|deb\d|dfsg|bpo\d|rpi|mariadb|alpine|\.el\d|\.fc\d|\.amzn).*$`)
	// attached is the same without anything in between: phpMyAdmin from Debian says 5.2.1deb1.
	attached = regexp.MustCompile(`^(\d[\d.]*)deb\d.*$`)
	// built is a remark that isn't part of the version.
	built = regexp.MustCompile(`(?:[-+_]fips|-log|-standard|\+fixes|\+[0-9a-z.-]*)$`)
	// placeholder is a letter that stands for a number that nobody has filled in. Jetty calls itself
	// 9.4.z-SNAPSHOT when it's packed into some other programs.
	placeholder = regexp.MustCompile(`^(\d[\d.]*)\.[xyz](?:[-._+].*)?$`)
	// updated is a version with an update at the end, which the NVD keeps apart. A letter alone is
	// none: OpenSSL 1.1.1p isn't a patch of 1.1.1.
	updated = regexp.MustCompile(`^(\d[\d.]*?)[-_. ]?(?:(rc|beta|alpha|pre|preview)[-_.]?(\d*)|(p|sp|cr)[-_.]?(\d+))$`)
)

// distributed is what's in the versions of packages that a distribution has built, and in no others.
var distributed = regexp.MustCompile(`^\d+:|^\d[\d.]*deb\d|[-+~][^-+~]*(?:ubuntu|debian|raspbian|deb\d|dfsg|bpo\d|rpi|alpine|\.el\d|\.fc\d|\.amzn)|\+(?:ds|really)\d*(?:[-+~.]|$)`)

// Packaged reports whether the version is that of a distribution's package. Those repair old versions
// without changing the number in front. Normalize takes that part out, so this has to be asked first.
func (n Name) Packaged() bool { return n.HasVersion() && distributed.MatchString(n.Version) }

// between is what makers write for something that has more in it than the release with this number. Grafana's 12.0.2+security-01
// has a repair that 12.0.2 doesn't have, and Gitea's 1.23.0+dev-12 is somewhere before 1.23.0.
var between = regexp.MustCompile(`\+(?:security|dev)`)

// Between reports whether the version is of a build between two releases, whose number doesn't say what's repaired in it. Normalize
// takes that part out, too.
func (n Name) Between() bool { return n.HasVersion() && between.MatchString(n.Version) }

// Normalize brings the name of something that was found into the form that the NVD has: one name
// for each product, a version without what a distribution or a compiler has added, and the update
// where it belongs.
func (n Name) Normalize() Name {
	p := n.Key().Canonical()
	n.Vendor, n.Product = p.Vendor, p.Name
	if !n.HasVersion() || strings.ContainsRune(n.Version, wildcard) {
		return n
	}
	n = n.anyDay()
	v := n.Version
	for before := ""; v != before; {
		before = v
		v = epoch.ReplaceAllString(strings.TrimSpace(v), "")
		v = pretense.ReplaceAllString(v, "$1")
		v = packaged.ReplaceAllString(v, "")
		v = attached.ReplaceAllString(v, "$1")
		v = built.ReplaceAllString(v, "")
		v = strings.TrimPrefix(strings.TrimRight(v, ".-_+~"), "v")
	}
	if ParseVersion(p, v).IsZero() && strings.Trim(v, "0.") != "" || v == "" {
		n.Version = Any
		return n
	}
	n.Version = v
	if m := placeholder.FindStringSubmatch(v); m != nil {
		n.Version = m[1] + "." + string(wildcard)
		return n
	}
	if shown := protocol[p]; shown > 0 {
		if parts := strings.Split(v, "."); len(parts) > shown {
			n.Version = strings.Join(parts[:shown], ".")
		}
	}
	return n.Apart()
}

// protocol is for servers that give the version of their protocol and not their own. That's only the
// same up to this many numbers.
var protocol = map[Product]int{
	{"musicpd", "music_player_daemon"}: 2,
}

// Apart returns the name with the update where it belongs, if it's still in the version. The NVD
// has both forms.
func (n Name) Apart() Name {
	n = n.anyDay()
	if n.Key().Canonical() == EXOS {
		if v, ok := ReadEXOS(n.Version); ok && v.Suffix != "" && !n.hasUpdate() {
			n.Version, n.Update = strings.TrimRight(strings.TrimSuffix(n.Version, v.Suffix), "-_ +"), v.Suffix
		}
		return n
	}
	if m := updated.FindStringSubmatch(n.Version); m != nil && !n.hasUpdate() {
		n.Version, n.Update = strings.TrimRight(m[1], "."), m[2]+m[3]+m[4]+m[5]
	}
	return n
}

// anyDay leaves out the day of a version of Jetty, and what the number of the build says already in one of QNAP's.
func (n Name) anyDay() Name {
	if _, build, _ := n.Key().QNAPBuild(n.Version); build != "" && (qnapDay.ReplaceAllString(n.Update, "") == "" || qnapBeta.MatchString(n.Update)) {
		n.Update = Any
		return n
	}
	if n.Key().Canonical() != jetty {
		return n
	}
	if v := strings.TrimRight(day.ReplaceAllString(n.Version, ""), ".-_"); v != "" {
		n.Version = v
	}
	if day.ReplaceAllString(n.Update, "") == "" {
		n.Update = Any
	}
	return n
}

// years are what the versions of SQL Server start with. The NVD names most of them by the year.
var years = map[string]string{
	"7.0": "7.0", "2000": "8.0", "2005": "9.0", "2008": "10.0", "2008r2": "10.50", "2012": "11.0", "2014": "12.0",
	"2016": "13.0", "2017": "14.0", "2019": "15.0", "2022": "16.0", "2025": "17.0",
}

// Year returns the start of the versions that a criterion means by a year: 15.0 for SQL Server 2019. It's
// in the product's name, or it's there instead of a version, and then nothing says which of them.
func (n Name) Year() (start string, instead, ok bool) {
	if n.Key().Canonical() != sqlServer {
		return "", false, false
	}
	if start, ok = years[strings.TrimPrefix(n.Product, sqlServer.Name+"_")]; ok {
		return start, false, true
	}
	year := strings.ReplaceAll(n.Version, "_", "")
	if year == "2008" && strings.HasPrefix(n.Update, "r2") {
		year = "2008r2"
	}
	start, ok = years[year]
	return start, ok, ok
}

// Within reports whether a span overlaps the versions from one to another, and whether it's
// inside them altogether. A bound that's nil doesn't limit anything. A bound that's open leaves
// out the version itself.
func (s Span) Within(from, to *Version, fromOpen, toOpen bool) (some, all bool) {
	starts := func(v Version) bool { // v isn't below the range
		if from == nil {
			return true
		}
		c := v.Compare(*from)
		return c > 0 || c == 0 && !fromOpen
	}
	stops := func(v Version) bool { // v isn't above it
		if to == nil {
			return true
		}
		c := v.Compare(*to)
		return c < 0 || c == 0 && !toOpen
	}
	some = starts(s.To) && stops(s.From)
	return some, some && starts(s.From) && stops(s.To)
}

// VersionPrefix returns the start that every version has that a criterion means, if it's one such
// as "2.4.*".
func (n Name) VersionPrefix() (string, bool) {
	start, rest, ok := strings.Cut(n.Version, string(wildcard))
	return strings.TrimRight(start, ".-_"), ok && rest == "" && start != ""
}
