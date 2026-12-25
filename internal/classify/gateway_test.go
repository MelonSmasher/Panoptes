package classify

import "testing"

// That something is an eye's gateway tells apart what nobody knows. It never changes what's known already: a firewall
// is one, and so is an access point that's a router, too.
func TestAGatewayStaysWhatItIs(t *testing.T) {
	t.Parallel()
	var all []Example
	for _, set := range []string{"measure", "others", "last"} {
		all = append(all, devices(t, set)...)
	}
	for _, r := range Default().Rules() {
		all = append(all, r.Yes...)
	}
	known, routers := 0, 0
	for _, x := range all {
		e := x.Evidence()
		before := Default().Classify(e).Type
		e.Gateway = true
		after := Default().Classify(e).Type
		switch {
		case before == Unknown || before == General:
			if after == "router" {
				routers++
			} else if after != before {
				t.Errorf("%q was %q, and as a gateway it's %q", x.What, before, after)
			}
		case after != before:
			t.Errorf("%q was %q, and as a gateway it's %q", x.What, before, after)
		default:
			known++
		}
	}
	if known < 200 || routers < 20 {
		t.Errorf("only %d stay what they are, and %d turn out to be routers", known, routers)
	}
}
