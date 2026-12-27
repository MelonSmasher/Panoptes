package contract

import (
	"cmp"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func TestSiteNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"gitlab.example.com": true, "a.b": true, "_dmarc.example.com": true, "xn--bcher-kva.example": true, "nas-2.example.com": true,
		"gitlab": false, "": false, "*.example.com": false, "Gitlab.example.com": false, "gitlab.example.com.": false, "192.0.2.10": false,
		"2001:db8::1": false, "a b.example.com": false, "a.example.com:443": false, "a.example.com\r\nX: y": false, "-a.example.com": false, "a..example.com": false,
		strings.Repeat("a", 64) + ".example.com": false, strings.Repeat("a.", 126) + "ab": false,
	} {
		if SiteName(name) != want {
			t.Errorf("%q: %t", name, !want)
		}
	}
}

func TestNamesInAJob(t *testing.T) {
	t.Parallel()
	many := func(n int) (list []string) {
		for i := range n {
			list = append(list, fmt.Sprintf("site-%d.example.com", i))
		}
		return list
	}
	for what, tc := range map[string]struct {
		names []string
		ok    bool
	}{
		"dozens": {many(MaxNames), true}, "too many": {many(MaxNames + 1), false}, "twice": {[]string{"a.example.com", "a.example.com"}, false}, "a wildcard": {[]string{"*.example.com"}, false},
	} {
		j := job()
		j.Targets[0].Names = tc.names
		if err := CheckJob(j); (err == nil) != tc.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestWantsName(t *testing.T) {
	t.Parallel()
	page := func(status uint32, html string) *enrichv1.Service {
		return &enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: status, Html: html}}
	}
	behind := func(s *enrichv1.Service, cert string) *enrichv1.Service {
		s.Ssl = &enrichv1.Ssl{Ja3S: proto.String("0"), Cert: &enrichv1.Certificate{SubjectCn: cert}}
		return s
	}
	refused := &enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{}}
	broken := proto.CloneOf(refused)
	broken.Unfinished = true
	filled := page(200, "hello")
	filled.HangsUp = true
	for what, tc := range map[string]struct {
		s    *enrichv1.Service
		want bool
	}{
		"it hangs up":                       {&enrichv1.Service{HangsUp: true}, true},
		"it hangs up, and has said more":    {filled, false},
		"it ends the handshake":             {refused, true},
		"there was no time":                 {broken, false},
		"it wants a certificate":            {&enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{Ja3S: proto.String("0")}}, false},
		"something else behind TLS":         {behind(&enrichv1.Service{Protocol: "ssl"}, "nas.example.com"), false},
		"no such site here":                 {page(421, ""), true},
		"Traefik, without TLS":              {page(404, "404 page not found\n"), true},
		"Traefik, with its own certificate": {behind(page(404, "404 page not found\n"), "TRAEFIK DEFAULT CERT"), true},
		"the ingress":                       {behind(page(404, "<h1>404 Not Found</h1>"), "Kubernetes Ingress Controller Fake Certificate"), true},
		"Traefik with a page for everybody": {behind(page(200, "hello"), "TRAEFIK DEFAULT CERT"), false},
		"another program's missing page":    {page(404, "<h1>404 Not Found</h1>"), false},
		"a page":                            {page(200, "404 page not found"), false},
		"nothing":                           {&enrichv1.Service{}, false},
		"SSH":                               {&enrichv1.Service{Protocol: "ssh", Data: "SSH-2.0-Example"}, false},
	} {
		if got := WantsName(tc.s); got != tc.want {
			t.Errorf("%s: %t", what, got)
		}
	}
}

func TestTheNameInAResult(t *testing.T) {
	t.Parallel()
	for what, tc := range map[string]struct {
		s  *enrichv1.Service
		ok bool
	}{
		"a page":        {&enrichv1.Service{AskedAs: "a.example.com", Protocol: "http", Http: &enrichv1.Http{Status: 200}}, true},
		"it hangs up":   {&enrichv1.Service{HangsUp: true}, true},
		"on port 22":    {&enrichv1.Service{HangsUp: true, Port: 22}, false},
		"and speaks":    {&enrichv1.Service{HangsUp: true, Protocol: "ssh"}, false},
		"no web server": {&enrichv1.Service{AskedAs: "a.example.com", Protocol: "ssh"}, false},
		"no name":       {&enrichv1.Service{AskedAs: "192.0.2.10", Protocol: "http", Http: &enrichv1.Http{Status: 200}}, false},
	} {
		tc.s.ObservedAt, tc.s.Port = timestamppb.Now(), cmp.Or(tc.s.GetPort(), 443)
		if err := CheckService(tc.s); (err == nil) != tc.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
	j := job()
	j.Targets[0].Names = []string{"a.example.com"}
	for name, ok := range map[string]bool{"a.example.com": true, "b.example.com": false} {
		r := &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), Targets: []*enrichv1.TargetResult{{
			Ip: j.GetTargets()[0].GetIp(), Generation: j.GetTargets()[0].GetGeneration(), Responded: true,
			Tcp: &enrichv1.Attempts{Attempted: []*enrichv1.PortRange{{First: 443, Last: 443}}}, Udp: &enrichv1.Attempts{},
			Services: []*enrichv1.Service{{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: timestamppb.Now(), Protocol: "http", Http: &enrichv1.Http{Status: 200}, AskedAs: name}},
		}}}
		if err := CheckAnswers(j, r); (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSitesInAResult(t *testing.T) {
	t.Parallel()
	j := job()
	j.Targets[0].Sites = []string{"a.example.com", "b.example.com"}
	now := timestamppb.Now()
	good := func() []*enrichv1.Site {
		return []*enrichv1.Site{{Port: 443, Name: "a.example.com", ObservedAt: now, Secure: true, Answered: true, Status: 200, Title: "A", CertNotAfter: now}, {Port: 443, Name: "b.example.com", ObservedAt: now, Secure: true}}
	}
	for what, tc := range map[string]struct {
		edit func([]*enrichv1.Site)
		ok   bool
	}{
		"as it should be":       {func([]*enrichv1.Site) {}, true},
		"nobody asked for it":   {func(s []*enrichv1.Site) { s[1].Name = "c.example.com" }, false},
		"twice":                 {func(s []*enrichv1.Site) { s[1].Name = "a.example.com" }, false},
		"no name":               {func(s []*enrichv1.Site) { s[1].Name = "192.0.2.1" }, false},
		"another port":          {func(s []*enrichv1.Site) { s[1].Port = 80 }, false},
		"a closed port":         {func(s []*enrichv1.Site) { s[0].Port, s[1].Port = 80, 80 }, false},
		"nothing, with a page":  {func(s []*enrichv1.Site) { s[1].Title = "B" }, false},
		"a date without TLS":    {func(s []*enrichv1.Site) { s[0].Secure = false }, false},
		"like all others twice": {func(s []*enrichv1.Site) { s[0].LikeAddress, s[0].LikeUnknown = true, true }, false},
		"like others twice":     {func(s []*enrichv1.Site) { s[0].LikeAddress, s[0].LikeUnknown = true, true }, false},
		"like nobody's":         {func(s []*enrichv1.Site) { s[0].LikeUnknown = true }, true},
		"no status":             {func(s []*enrichv1.Site) { s[0].Status = 0 }, false},
		"a slow one":            {func(s []*enrichv1.Site) { s[1].Unclear = true }, true},
		"slow, and answered":    {func(s []*enrichv1.Site) { s[0].Unclear = true }, false},
		"no time":               {func(s []*enrichv1.Site) { s[0].ObservedAt = nil }, false},
		"control characters":    {func(s []*enrichv1.Site) { s[0].Title = "a\x00b" }, false},
	} {
		sites := good()
		tc.edit(sites)
		r := &enrichv1.Result{JobId: j.GetJobId(), DeviceId: j.GetDeviceId(), Targets: []*enrichv1.TargetResult{{
			Ip: j.GetTargets()[0].GetIp(), Generation: j.GetTargets()[0].GetGeneration(), Responded: true, StartedAt: now, FinishedAt: now, Sites: sites, AskedNobody: true,
			Tcp: &enrichv1.Attempts{Attempted: []*enrichv1.PortRange{{First: 443, Last: 443}}}, Udp: &enrichv1.Attempts{},
			Services: []*enrichv1.Service{{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP, ObservedAt: now, Protocol: "http", Http: &enrichv1.Http{Status: 200}}},
		}}}
		err := CheckResult(r)
		if err == nil {
			err = CheckAnswers(j, r)
		}
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", what, err)
		}
	}
}

func TestLikeNobodysOnlyIfSomebodyAsked(t *testing.T) {
	t.Parallel()
	r := &enrichv1.TargetResult{
		Services: []*enrichv1.Service{{Port: 443, Transport: enrichv1.Transport_TRANSPORT_TCP}},
		Sites:    []*enrichv1.Site{{Port: 443, Name: "a.example.com", ObservedAt: timestamppb.Now(), Answered: true, Status: 502, LikeUnknown: true}},
	}
	if checkSites(r) == nil {
		t.Error("it's like a name that nobody asked for")
	}
	if r.AskedNobody = true; checkSites(r) != nil {
		t.Error(checkSites(r))
	}
}
