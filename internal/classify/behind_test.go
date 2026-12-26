package classify

import (
	"slices"
	"testing"
)

// What a proxy passes on isn't about the device that it's on.
func TestBehindAProxy(t *testing.T) {
	t.Parallel()
	page := func(title string) Service {
		return Service{Port: 443, Protocol: "http", Title: title, Server: "Apache", OS: "Debian"}
	}
	ssh := Service{Port: 22, Protocol: "ssh", Product: "OpenSSH", OS: "Ubuntu"}
	for name, tc := range map[string]struct {
		services       []Service
		itself, behind string // SSH with Ubuntu alone already says general purpose
	}{
		"storage":        {[]Service{page("TrueNAS SCALE"), ssh}, "storage-misc", General},
		"a balancer":     {[]Service{page("BIG-IP"), ssh}, "load balancer", General},
		"an application": {[]Service{page("Grafana"), ssh}, General, General},
		// It's a program on a computer, and says nothing about the type.
		"HAProxy's numbers": {[]Service{page("Statistics Report for HAProxy"), ssh}, General, General},
	} {
		if got := Default().Classify(Evidence{Services: tc.services}); got.Type != tc.itself {
			t.Errorf("%s by itself is %q, want %q", name, got.Type, tc.itself)
		}
		tc.services[0].Behind = true
		got := Default().Classify(Evidence{Services: tc.services})
		if got.Type != tc.behind {
			t.Errorf("%s behind a proxy is %q, want %q", name, got.Type, tc.behind)
		}
		if os := got.Fact(OS); os == nil || os.Value != "ubuntu" {
			t.Errorf("with %s behind a proxy, it runs %+v, and not what it says over SSH", name, os)
		}
	}
}

func TestOnlyAForwardedPage(t *testing.T) {
	t.Parallel()
	d := Default().Classify(Evidence{Services: []Service{{Port: 3000, Title: "Grafana", Behind: true}}})
	if d.Type != General {
		t.Errorf("a server page alone gave %q", d.Type)
	}
}

// Whoever keeps away from machines goes by the rules that fitted, also those that didn't count. A request to a proxy can end up at
// what's behind it.
func TestAMachineBehindAProxyIsStillKnown(t *testing.T) {
	t.Parallel()
	const rule = "serial-server-page"
	i := slices.IndexFunc(Default().Rules(), func(r Rule) bool { return r.ID == rule })
	if i < 0 || len(Default().Rules()[i].Yes) == 0 {
		t.Fatalf("there's no rule %s with an example", rule)
	}
	e := Default().Rules()[i].Yes[0].Evidence()
	for i := range e.Services {
		e.Services[i].Behind = true
	}
	d := Default().Classify(e)
	if d.Type != Unknown || !slices.ContainsFunc(d.Reasons, func(r Reason) bool { return r.Rule == rule && r.Overruled }) {
		t.Errorf("it's %q because of %+v", d.Type, d.Reasons)
	}
}
