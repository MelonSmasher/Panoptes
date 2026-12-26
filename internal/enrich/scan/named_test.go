package scan

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

func web(title string) *enrichv1.Service {
	return &enrichv1.Service{Protocol: "http", Product: title, Ssl: &enrichv1.Ssl{}, Http: &enrichv1.Http{Status: 200, Title: &title}}
}

func refuses() *enrichv1.Service {
	return &enrichv1.Service{Protocol: "ssl", Ssl: &enrichv1.Ssl{}}
}

func TestAskingByName(t *testing.T) {
	t.Parallel()
	const a, b, c = "a.example.com", "b.example.com", "c.example.com"
	lost := &enrichv1.Service{Protocol: "http", Http: &enrichv1.Http{Status: 404, Html: "404 page not found\n"}}
	for name, tc := range map[string]struct {
		names []string
		named map[string]*enrichv1.Service
		on443 *enrichv1.Service
		more  []uint16 // that are open as well, and refuse
		// asked is what was asked by name, as is the name that's stored for port 443, and product what's there.
		asked       []string
		as, product string
		unfinished  bool
	}{
		"the first one fits":             {names: []string{a, b}, named: map[string]*enrichv1.Service{a: web("A"), b: web("B")}, asked: []string{"443 as " + a + " true"}, as: a, product: "A"},
		"the second one fits":            {names: []string{a, b, c}, named: map[string]*enrichv1.Service{b: web("B"), c: web("C")}, asked: []string{"443 as " + a + " true", "443 as " + b + " true"}, as: b, product: "B"},
		"one that says there's no site":  {names: []string{a, b}, named: map[string]*enrichv1.Service{a: lost, b: web("B")}, asked: []string{"443 as " + a + " true", "443 as " + b + " true"}, as: b, product: "B"},
		"none fits":                      {names: []string{a}, asked: []string{"443 as " + a + " true"}},
		"it can't be reached":            {names: []string{a}, named: map[string]*enrichv1.Service{a: nil}, asked: []string{"443 as " + a + " true"}, unfinished: true},
		"it hangs up":                    {names: []string{a}, named: map[string]*enrichv1.Service{a: web("A")}, on443: &enrichv1.Service{HangsUp: true}, asked: []string{"443 as " + a + " true"}, as: a, product: "A"},
		"it says nothing at all":         {names: []string{a}, named: map[string]*enrichv1.Service{a: web("A")}, on443: &enrichv1.Service{}},
		"no names":                       {named: map[string]*enrichv1.Service{a: web("A")}},
		"it has an answer for everybody": {names: []string{a}, named: map[string]*enrichv1.Service{a: web("A")}, on443: web("Everybody's"), product: "Everybody's"},
		"a machine":                      {names: []string{a}, named: map[string]*enrichv1.Service{a: web("A")}, more: []uint16{502}, unfinished: true},
		"four ports at most": {
			names: []string{a}, more: []uint16{444, 445, 446, 447},
			asked: []string{"443 as " + a + " true", "444 as " + a + " true", "445 as " + a + " true", "446 as " + a + " true"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := &host{ports: map[uint16]error{443: nil}, named: tc.named, identify: func(port uint16) *enrichv1.Service {
				if port == 443 && tc.on443 != nil {
					return proto.CloneOf(tc.on443)
				}
				return refuses()
			}}
			for _, p := range tc.more {
				h.ports[p] = nil
			}
			j := job(600, one)
			j.Profile.UdpProbes = nil
			j.Targets[0].Names = tc.names
			results, _ := run(t, t.Context(), j, &network{hosts: map[netip.Addr]*host{one: h}})
			var asked []string
			for _, how := range h.got {
				if strings.Contains(how, " as ") {
					asked = append(asked, how)
				}
			}
			slices.Sort(asked)
			if !slices.Equal(asked, tc.asked) {
				t.Errorf("it was asked %q, want %q", asked, tc.asked)
			}
			ports := summarize(t, results, one).open[tcp]
			if len(tc.more) > maxNamed-1 && (!ports[447].GetUnfinished() || ports[446].GetUnfinished()) {
				t.Errorf("of the last two ports, there's %v and %v", ports[446], ports[447])
			}
			got := ports[443]
			if got.GetAskedAs() != tc.as || got.GetProduct() != tc.product || got.GetUnfinished() != tc.unfinished || got.GetObservedAt() == nil {
				t.Errorf("there's %v", got)
			}
		})
	}
}

// What's sent early doesn't take the place of what a name got the last time.
func TestTheEarlyResultWaitsForTheName(t *testing.T) {
	t.Parallel()
	h := &host{ports: map[uint16]error{443: nil}, identify: func(uint16) *enrichv1.Service { return refuses() }, named: map[string]*enrichv1.Service{"a.example.com": web("A")}}
	j := job(600, one)
	j.Targets[0].Names = []string{"a.example.com"}
	j.Profile.FirstTcpPorts = []*enrichv1.PortRange{{First: 443, Last: 443}}
	results, _ := run(t, t.Context(), j, &network{hosts: map[netip.Addr]*host{one: h}})
	early := results[0].GetTargets()[0].GetServices()
	if len(early) != 1 || !early[0].GetUnfinished() || early[0].GetAskedAs() != "" {
		t.Errorf("the first result has %v", early)
	}
	if last := summarize(t, results[1:], one).open[tcp][443]; last.GetUnfinished() || last.GetProduct() != "A" {
		t.Errorf("at the end, there's %v", last)
	}
}

// sees has a question for a web server called A, and remembers by which name it's asked.
type sees struct{ asked []string }

func (*sees) See(services []*enrichv1.Service) bool {
	return slices.ContainsFunc(services, func(s *enrichv1.Service) bool { return s.GetProduct() == "A" })
}

func (q *sees) Ask(_ context.Context, _ netip.Addr, services []*enrichv1.Service) {
	for _, s := range services {
		q.asked = append(q.asked, fmt.Sprintf("%d %s", s.GetPort(), s.GetAskedAs()))
	}
}

// What's there to ask is only known once the page is.
func TestQuestionsAfterTheName(t *testing.T) {
	t.Parallel()
	h := &host{ports: map[uint16]error{443: nil}, identify: func(uint16) *enrichv1.Service { return refuses() }, named: map[string]*enrichv1.Service{"a.example.com": web("A")}}
	j, n, q := job(600, one), &network{hosts: map[netip.Addr]*host{one: h}}, &sees{}
	j.Targets[0].Names = []string{"a.example.com"}
	if err := Run(t.Context(), j, n, prober{n}, nil, q, nil, slog.New(slog.DiscardHandler), func(*enrichv1.Result) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(q.asked, "443 a.example.com") {
		t.Errorf("it was asked at %q", q.asked)
	}
}

// films notes which web pages it sees.
type films struct{ seen []string }

func (*films) Look(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.ScreenLook {
	return nil
}

func (*films) Watch(context.Context, netip.Addr, []*enrichv1.Service) []*enrichv1.CameraLook {
	return nil
}

func (*films) Begun() *enrichv1.Looks { return &enrichv1.Looks{} }

func (f *films) Take(_ context.Context, ip netip.Addr, services []*enrichv1.Service) {
	for _, s := range services {
		if s.GetHttp() != nil {
			f.seen = append(f.seen, fmt.Sprintf("%s %d %s", ip, s.GetPort(), s.GetAskedAs()))
		}
	}
}

func TestPicturesAfterTheName(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		ports map[uint16]error
		want  []string
	}{
		"a site by its name": {map[uint16]error{443: nil}, []string{"192.0.2.10 443 a.example.com"}},
		"a machine":          {map[uint16]error{443: nil, 502: nil}, nil},
	} {
		h := &host{ports: tc.ports, identify: func(uint16) *enrichv1.Service { return refuses() }, named: map[string]*enrichv1.Service{"a.example.com": web("A")}}
		j, n, f := job(600, one), &network{hosts: map[netip.Addr]*host{one: h}}, &films{}
		j.Targets[0].Names = []string{"a.example.com"}
		if err := Run(t.Context(), j, n, prober{n}, nil, nil, f, slog.New(slog.DiscardHandler), func(*enrichv1.Result) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(f.seen, tc.want) {
			t.Errorf("%s: it sees %q, want %q", name, f.seen, tc.want)
		}
	}
}
