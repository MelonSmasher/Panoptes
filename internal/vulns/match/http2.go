package match

import (
	"regexp"
	"slices"

	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
)

// Some CVEs only matter if a web server speaks HTTP/2. The NVD's ranges don't say so, and most servers only do if
// somebody has turned it on. A scan can tell, without asking for anything on top.

// HTTP2State says whether a port has shown that it speaks HTTP/2.
type HTTP2State string

const (
	// Unasked means that nobody knows: it isn't a web server, or a scan didn't get that far.
	Unasked HTTP2State = ""
	// Offered means that it does.
	Offered HTTP2State = "offered"
	// NotOffered means that it had the chance to say so, and didn't. It still can: a server can have it on for some of its
	// names, and nginx since 1.25.1 says nothing of it on a port without TLS.
	NotOffered HTTP2State = "not_offered"
)

// upgrade is how Apache httpd says on every page that it has HTTP/2 on, also without TLS: "Upgrade: h2,h2c".
var upgrade = regexp.MustCompile(`(?im)^upgrade:[^\r\n]*\bh2c?\b`)

// StateOfHTTP2 returns what a port has shown. answered says that it's a web server that has answered a request, alpn is
// what it agreed on within TLS, where HTTP/2 is always offered to it, and banner has the headers of its answer.
func StateOfHTTP2(answered bool, alpn []string, banner string) HTTP2State {
	switch {
	case slices.Contains(alpn, "h2") || answered && upgrade.MatchString(banner):
		return Offered
	case answered:
		return NotOffered
	}
	return Unasked
}

// needHTTP2 are the CVEs that only matter to a server that speaks HTTP/2 with its clients. Each one's text says so, and
// was read in December 2026. Those about HTTP/2 between a proxy and what's behind it aren't in here, and neither are
// those about HTTP/3. What's missing counts as before. Whoever adds some raises Rules.
var needHTTP2 = []string{
	// HTTP/2 itself, whoever has built it. Attackers use the first one.
	"CVE-2023-44487", "CVE-2019-9511", "CVE-2019-9513", "CVE-2019-9516", "CVE-2019-9517",
	// nginx
	"CVE-2018-16843", "CVE-2018-16844", "CVE-2026-123007", "CVE-2026-123633",
	// Apache httpd
	"CVE-2016-1546", "CVE-2016-4979", "CVE-2016-8740", "CVE-2017-7659", "CVE-2017-9789", "CVE-2018-1302", "CVE-2018-1333", "CVE-2018-11763", "CVE-2018-17189",
	"CVE-2019-0196", "CVE-2019-0197", "CVE-2019-10081", "CVE-2019-10082", "CVE-2020-9490", "CVE-2020-11993", "CVE-2021-31618", "CVE-2021-33193", "CVE-2021-41524",
	"CVE-2023-43622", "CVE-2023-45802", "CVE-2024-27316", "CVE-2024-36387", "CVE-2026-23918", "CVE-2026-48913", "CVE-2026-57941", "CVE-2026-58577", "CVE-2026-106165",
	"CVE-2026-119618", "CVE-2026-130807", "CVE-2026-137827", "CVE-2026-137884", "CVE-2026-138782", "CVE-2026-138785", "CVE-2026-141404",
	// Jetty
	"CVE-2022-2048", "CVE-2023-36478", "CVE-2024-22201", "CVE-2025-1948", "CVE-2025-5115", "CVE-2026-12611",
}

// firstHTTP2 are the first versions that could speak it. What's older has none of these, whatever range the NVD gives.
var firstHTTP2 = map[cpe.Product]string{
	{Vendor: "eclipse", Name: "jetty"}:     "9.3.0.M0", // its milestones had it, too
	{Vendor: "f5", Name: "nginx"}:          "1.9.5",
	{Vendor: "lighttpd", Name: "lighttpd"}: "1.4.56",
	httpd:                                  "2.4.17",
}

// Speaking returns a match as it is once it counts whether the server speaks what the CVE is about, and is on a system that it's
// about. ok is false if it can't have it at all.
func (s Software) Speaking(m Match, w Words) (_ Match, ok bool) {
	if m, ok = s.byHand(m, w.ID); !ok || !slices.Contains(needHTTP2, w.ID) {
		return m, ok
	}
	if have, err := cpe.Parse(m.CPE); err == nil {
		p := have.Key().Canonical()
		if first := firstHTTP2[p]; first != "" && have.HasVersion() && have.Span().To.Compare(cpe.ParseVersion(p, first)) < 0 {
			return Match{}, false
		}
	}
	if s.http2 == NotOffered {
		m.Confidence, m.Caveats = Possible, append(slices.Clone(m.Caveats), HTTP2)
	}
	return m, true
}
