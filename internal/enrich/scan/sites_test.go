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
		r := &enrichv1.TargetResult{Tcp: &enrichv1.Attempts{}, Udp: &enrichv1.Attempts{}}
		for p := range uint32(40) {
			r.Services = append(r.Services, &enrichv1.Service{Transport: tcp, Port: 1000 + p, Data: strings.Repeat("x", partSize/10)})
		}
		for i := range contract.MaxSites {
			r.Sites = append(r.Sites, &enrichv1.Site{Port: at, Name: fmt.Sprintf("n%d.example.com", i), Title: strings.Repeat("x", contract.MaxText)})
		}
		there := 0
		for i, part := range split(r) {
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
