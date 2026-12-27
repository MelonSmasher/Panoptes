package scan

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
)

func TestTheSitesOfAWebServer(t *testing.T) {
	t.Parallel()
	const a, b, c, d = "a.example.com", "b.example.com", "c.example.com", "d.example.com"
	there := func(title string) *enrichv1.Site { return &enrichv1.Site{Answered: true, Status: 200, Title: title} }
	plain := func() *enrichv1.Service {
		return &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200, Title: proto.String("Everybody's")}}
	}
	for name, tc := range map[string]struct {
		on    map[uint16]*enrichv1.Service
		sites map[string]*enrichv1.Site
		asked string // the port and whether with TLS
		// want are the names that have something, with an "=" if that's what everybody gets. those is for the ones without.
		want, nothing []string
	}{
		"behind TLS": {
			map[uint16]*enrichv1.Service{80: plain(), 443: web("Everybody's"), 444: web("x")}, map[string]*enrichv1.Site{a: there("A"), c: there("Everybody's")},
			"443 true", []string{a, "=" + c}, []string{b, d},
		},
		"it turns everybody away": {map[uint16]*enrichv1.Service{443: refuses()}, map[string]*enrichv1.Site{b: there("B")}, "443 true", []string{b}, []string{a, c, d}},
		"it hangs up":             {map[uint16]*enrichv1.Service{443: {HangsUp: true}}, map[string]*enrichv1.Site{b: there("B")}, "443 true", []string{b}, []string{a, c, d}},
		"another port with TLS":   {map[uint16]*enrichv1.Service{80: plain(), 444: web("x")}, map[string]*enrichv1.Site{a: there("A")}, "444 true", []string{a}, []string{b, c, d}},
		"only without TLS":        {map[uint16]*enrichv1.Service{81: plain(), 80: plain()}, map[string]*enrichv1.Site{a: there("A")}, "80 false", []string{a}, []string{b, c, d}},
		"one that's out of reach": {map[uint16]*enrichv1.Service{443: web("x")}, map[string]*enrichv1.Site{a: nil, c: there("C")}, "443 true", []string{c}, []string{b, d}},
		"slow ones":               {map[uint16]*enrichv1.Service{443: web("x")}, map[string]*enrichv1.Site{a: {Unclear: true}, b: {Unclear: true}, c: {Unclear: true}, d: there("D")}, "443 true", []string{"?" + a, "?" + b, "?" + c, d}, nil},
		"three in a row are":      {map[uint16]*enrichv1.Service{443: web("x")}, map[string]*enrichv1.Site{a: nil, b: nil, c: nil, d: there("D")}, "443 true", nil, nil},
		"no web server":           {map[uint16]*enrichv1.Service{22: plain22()}, nil, "", nil, nil},
		"a machine":               {map[uint16]*enrichv1.Service{443: web("x"), 502: {}}, map[string]*enrichv1.Site{a: there("A")}, "", nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &host{ports: map[uint16]error{}, sites: tc.sites, identify: func(port uint16) *enrichv1.Service { return proto.CloneOf(tc.on[port]) }}
			for port := range tc.on {
				h.ports[port] = nil
			}
			j := job(600, one)
			j.Profile.UdpProbes, j.Targets[0].Sites = nil, []string{a, b, c, d}
			results, _ := run(t, t.Context(), j, &network{hosts: map[netip.Addr]*host{one: h}})
			var asked, want, nothing []string
			for _, how := range h.got {
				if port, site, ok := strings.Cut(how, " site "); ok {
					name, secure, _ := strings.Cut(site, " ")
					if asked = append(asked, name); port+" "+secure != tc.asked {
						t.Errorf("it was asked on %s", how)
					}
				}
			}
			if all := []string{a, b, c, d}; tc.asked != "" && !slices.Equal(asked, all[:len(asked)]) || tc.asked == "" && len(asked) > 0 {
				t.Errorf("it was asked for %q", asked)
			}
			if strings.HasPrefix(name, "three") && len(asked) != 3 {
				t.Errorf("it doesn't give up: %q", asked)
			}
			for _, r := range results {
				for _, target := range r.GetTargets() {
					for _, s := range target.GetSites() {
						switch {
						case s.GetUnclear():
							want = append(want, "?"+s.GetName())
						case !s.GetAnswered():
							nothing = append(nothing, s.GetName())
						case s.GetLikeAddress():
							want = append(want, "="+s.GetName())
						default:
							want = append(want, s.GetName())
						}
					}
				}
			}
			if !slices.Equal(want, tc.want) || !slices.Equal(nothing, tc.nothing) {
				t.Errorf("there are %q, and nothing for %q", want, nothing)
			}
		})
	}
}

func plain22() *enrichv1.Service { return plain(22) }

func TestWhatEverybodyGets(t *testing.T) {
	t.Parallel()
	ip, soon, later := netip.MustParseAddr("192.0.2.10"), timestamppb.New(timestamppb.Now().AsTime().AddDate(0, 1, 0)), timestamppb.New(timestamppb.Now().AsTime().AddDate(0, 2, 0))
	server := func(edit func(*enrichv1.Service)) *enrichv1.Service {
		s := &enrichv1.Service{Protocol: "http", Data: "HTTP/1.1 200 OK", Http: &enrichv1.Http{Status: 200, Title: proto.String("NAS")}, Ssl: &enrichv1.Ssl{Cert: &enrichv1.Certificate{NotAfter: soon}}}
		edit(s)
		return s
	}
	as := func(*enrichv1.Service) {}
	leads := func(s *enrichv1.Service) {
		s.Data, s.Http.Redirects = "HTTP/1.1 302 Found\nLocation: /login", []string{"https://192.0.2.10/login"}
	}
	for name, tc := range map[string]struct {
		server *enrichv1.Service
		site   *enrichv1.Site
		want   bool
	}{
		"the same":                       {server(as), &enrichv1.Site{Status: 200, Title: "NAS", CertNotAfter: soon}, true},
		"another title":                  {server(as), &enrichv1.Site{Status: 200, Title: "Wiki", CertNotAfter: soon}, false},
		"another certificate":            {server(as), &enrichv1.Site{Status: 200, Title: "NAS", CertNotAfter: later}, false},
		"it leads to its own login":      {server(leads), &enrichv1.Site{Status: 302, LeadsTo: "https://nas.example.com/login", CertNotAfter: soon}, true},
		"it leads elsewhere":             {server(leads), &enrichv1.Site{Status: 302, LeadsTo: "https://sso.example.com/login", CertNotAfter: soon}, false},
		"what's known is from its name":  {server(func(s *enrichv1.Service) { s.AskedAs = "nas.example.com" }), &enrichv1.Site{Status: 200, Title: "NAS", CertNotAfter: soon}, false},
		"nobody gets anything by itself": {&enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{}}, &enrichv1.Site{Status: 200}, false},
	} {
		if tc.site.Name = "nas.example.com"; likeAddress(tc.server, tc.site, ip) != tc.want {
			t.Errorf("%s: %t", name, !tc.want)
		}
	}
}

// The server takes each part by itself, and refuses one with the sites of a port that it says nothing about.
func TestSitesGoWithTheirPort(t *testing.T) {
	t.Parallel()
	for _, at := range []uint32{1000, 1020, 1039} {
		r := &enrichv1.TargetResult{Tcp: &enrichv1.Attempts{}, Udp: &enrichv1.Attempts{}, AskedNobody: true}
		for p := range uint32(40) {
			r.Services = append(r.Services, &enrichv1.Service{Transport: tcp, Port: 1000 + p, Data: strings.Repeat("x", partSize/10)})
		}
		for i := range contract.MaxSites {
			r.Sites = append(r.Sites, &enrichv1.Site{Port: at, Name: fmt.Sprintf("n%d.example.com", i), Title: strings.Repeat("x", contract.MaxText)})
		}
		there := 0
		for i, part := range split(r) {
			if part.GetAskedNobody() != (len(part.GetSites()) > 0) {
				t.Errorf("part %d says %t of a name that nobody has", i, part.GetAskedNobody())
			}
			if n := len(part.GetSites()); n == 0 {
				continue
			} else if there += n; !slices.ContainsFunc(part.GetServices(), func(s *enrichv1.Service) bool { return s.GetPort() == at }) {
				t.Errorf("part %d has the sites of port %d, and not the port", i, at)
			}
			if size := proto.Size(part); size > partSize*3/2 {
				t.Errorf("part %d has %d bytes", i, size)
			}
		}
		if there != contract.MaxSites {
			t.Errorf("there are %d sites on port %d", there, at)
		}
	}
}

func TestWhatNobodyGets(t *testing.T) {
	t.Parallel()
	const a, b, c, far, paged = "a.example.com", "b.example.com", "c.example.com", "x.example.net", "paged.example.com"
	soon, later := timestamppb.New(timestamppb.Now().AsTime().AddDate(0, 1, 0)), timestamppb.New(timestamppb.Now().AsTime().AddDate(0, 2, 0))
	gets := func(status uint32, title string, edits ...func(*enrichv1.Site)) *enrichv1.Site {
		s := &enrichv1.Site{Answered: true, Status: status, Title: title, CertNotAfter: soon}
		for _, edit := range edits {
			edit(s)
		}
		return s
	}
	own := func(s *enrichv1.Site) { s.CertNotAfter = later }
	to := func(where string) func(*enrichv1.Site) { return func(s *enrichv1.Site) { s.LeadsTo = where } }
	leads := func(before, after string) func(*enrichv1.Site) { // with the name in it, whatever that is
		return func(s *enrichv1.Site) { s.LeadsTo = before + "\x00" + after }
	}
	unclear := &enrichv1.Site{Unclear: true}
	notFor := func(s *enrichv1.Site) { s.CertForAnother = true }
	for name, tc := range map[string]struct {
		nobody []*enrichv1.Site
		sites  map[string]*enrichv1.Site
		want   string // one letter for each: a site, only a name, unclear, or nothing
	}{
		"an error for every name":              {[]*enrichv1.Site{gets(502, "")}, map[string]*enrichv1.Site{a: gets(200, "A"), b: gets(502, ""), c: gets(502, "Down"), far: gets(502, "")}, "s n s n -"},
		"the error has the name in its title":  {[]*enrichv1.Site{gets(404, "Nothing at \x00")}, map[string]*enrichv1.Site{a: gets(404, "Nothing at \x00"), b: gets(404, "")}, "n s - - -"},
		"another page":                         {[]*enrichv1.Site{gets(502, "")}, map[string]*enrichv1.Site{paged: gets(502, ""), b: gets(502, "")}, "- n - - s"},
		"one with a certificate of its own":    {[]*enrichv1.Site{gets(502, "")}, map[string]*enrichv1.Site{a: gets(502, "", own), b: gets(502, ""), far: gets(502, "", own)}, "s n - n -"},
		"no certificate for whoever nobody is": {[]*enrichv1.Site{gets(502, "", notFor)}, map[string]*enrichv1.Site{a: gets(502, ""), b: gets(502, "", notFor)}, "s n - - -"},
		"the certificate isn't for the domain": {[]*enrichv1.Site{gets(502, "")}, map[string]*enrichv1.Site{a: gets(502, "", notFor)}, "n - - - -"},
		"a page for every name":                {[]*enrichv1.Site{gets(200, "Welcome")}, map[string]*enrichv1.Site{a: gets(200, "Welcome"), b: gets(502, "")}, "s s - - -"},
		"all lead to themselves, but one":      {[]*enrichv1.Site{gets(302, "", to("/login"))}, map[string]*enrichv1.Site{a: gets(302, "", to("https://a.example.com/login")), b: gets(302, "", to("https://sso.example.com/login"))}, "n s - - -"},
		"a login in front of all of them":      {[]*enrichv1.Site{gets(302, "", leads("https://sso.example.com/?rd=https%3A%2F%2F", "%2F&for=me"))}, map[string]*enrichv1.Site{a: gets(302, "", to("https://sso.example.com/?rd=https%3A%2F%2Fa.example.com%2F&for=me")), b: gets(302, "", to("https://sso.example.com/?rd=https%3A%2F%2Fa.example.com%2F&for=me"))}, "n s - - -"},
		"it turns away whoever nobody is":      {nil, map[string]*enrichv1.Site{a: gets(200, "A"), b: gets(502, "")}, "s s - - -"},
		"it only says so the second time":      {[]*enrichv1.Site{unclear, gets(502, "")}, map[string]*enrichv1.Site{a: gets(200, "A"), b: gets(502, "")}, "s n - - -"},
		"it's only there the second time":      {[]*enrichv1.Site{nil, gets(502, "")}, map[string]*enrichv1.Site{a: gets(200, "A"), b: gets(502, "")}, "s n - - -"},
		"it never says so":                     {[]*enrichv1.Site{unclear}, map[string]*enrichv1.Site{a: gets(200, "A"), b: gets(502, ""), c: gets(302, "", to("/login")), far: gets(404, "Nothing")}, "s ? ? ? -"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := &enrichv1.Service{HangsUp: true}
			h := &host{ports: map[uint16]error{443: nil}, sites: tc.sites, nobody: tc.nobody, pages: map[string]string{paged: "another"}, identify: func(uint16) *enrichv1.Service { return proto.CloneOf(server) }}
			j := job(600, one)
			j.Profile.UdpProbes, j.Targets[0].Sites = nil, []string{a, b, c, far, paged}
			results, _ := run(t, t.Context(), j, &network{hosts: map[netip.Addr]*host{one: h}})
			var got []string
			for _, r := range results {
				for _, target := range r.GetTargets() {
					if target.GetAskedNobody() == (name == "it never says so") {
						t.Errorf("it says %t of a name that nobody has", target.GetAskedNobody())
					}
					for _, s := range target.GetSites() {
						if len(s.GetName()) > 50 {
							t.Errorf("the server hears of %s", s.GetName())
						}
						what := "s"
						switch {
						case s.GetUnclear():
							what = "?"
						case !s.GetAnswered():
							what = "-"
						case s.GetLikeUnknown():
							what = "n"
						}
						got = append(got, what)
					}
				}
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestANameThatNobodyHas(t *testing.T) {
	t.Parallel()
	for names, want := range map[string]string{
		"a.example.com b.example.com x.example.net": "example.com", "x.example.net a.example.com b.example.com": "example.com", "example.com": "example.com",
		"nas.lan": "nas.lan", "a.b.example.com": "b.example.com",
	} {
		first, second := nobodysName(strings.Fields(names)), nobodysName(strings.Fields(names))
		label, domain, _ := strings.Cut(first, ".")
		if domain != want || len(label) < 50 || first == second || !contract.SiteName(first) {
			t.Errorf("for %s, it's %s, and then %s", names, first, second)
		}
	}
	if got := nobodysName([]string{"a." + strings.Repeat("long.", 48) + "example.com"}); got != "" {
		t.Errorf("one that's too long: %s", got)
	}
}

// The name that nobody has is one of those that a server is asked for at most.
func TestNoMoreThanAllNames(t *testing.T) {
	t.Parallel()
	h := &host{ports: map[uint16]error{443: nil}, identify: func(uint16) *enrichv1.Service { return web("x") }}
	j := job(600, one)
	j.Profile.UdpProbes = nil
	for i := range contract.MaxSites {
		j.Targets[0].Sites = append(j.Targets[0].Sites, fmt.Sprintf("n%d.example.com", i))
	}
	run(t, t.Context(), j, &network{hosts: map[netip.Addr]*host{one: h}})
	names, nobody := 0, 0
	for _, how := range h.got {
		if strings.Contains(how, " site ") {
			names++
		}
		if strings.HasSuffix(how, "nobody") {
			nobody++
		}
	}
	if names != contract.MaxSites-1 || nobody != 1 {
		t.Errorf("it's asked for %d names, and %d times for one that nobody has", names, nobody)
	}
}
