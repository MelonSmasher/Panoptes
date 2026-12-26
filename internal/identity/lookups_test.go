package identity_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// rdns returns a device's reverse DNS name.
func rdns(d identity.Device) string {
	for _, n := range d.Names {
		if n.Source == identity.NameRDNS {
			return n.Name
		}
	}
	return ""
}

// from sets the eye that did a lookup.
func from(eye string, o identity.LookupObservation) identity.LookupObservation {
	o.Reporter = eye
	return o
}

// Rule: a result is IP-only evidence at its lookup time. No outcome is evidence of liveness,
// presence or absence, and none creates a claim or a device.
func TestLookupIsNotPresence(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.lookups(looked(20, ip1, "nas.example"), looked(20, ip2, "nobody.example"), looked(20, ip3))
	d := l.device(macA)
	l.want("name", rdns(d), "nas.example")
	l.want("last seen", []time.Time{d.LastSeen, l.holder(ip1).LastObserved}, []time.Time{at(0), at(0)})
	l.want("devices", len(l.store.AllDevices()), 1)
	for _, ip := range []string{ip2, ip3} {
		if l.store.Address(key(ip)).Claim != nil {
			t.Errorf("a lookup of %s made a claim", ip)
		}
	}
}

// systemd-resolved makes up names for the addresses that it knows by itself. They're nobody's, whichever eye still sends them.
func TestNamesThatAreNobodys(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		says []string
		want string
	}{
		"the gateway":                  {[]string{"_gateway."}, ""},
		"in capitals, without the dot": {[]string{"_GATEWAY"}, ""},
		"the way out":                  {[]string{"_outbound"}, ""},
		"its own addresses":            {[]string{"_localdnsstub", "_localdnsproxy"}, ""},
		"next to a real one":           {[]string{"_gateway", "core.example"}, "core.example"},
		"in somebody's own zone":       {[]string{"_gateway.example"}, "_gateway.example"},
		"somebody's name":              {[]string{"gateway"}, "gateway"},
	} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA))
		l.lookups(looked(20, ip1, tc.says...))
		l.want(name, rdns(l.device(macA)), tc.want)
	}
	// It takes the place of one that was stored before.
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.lookups(looked(10, ip1, "old.example"))
	l.lookups(looked(20, ip1, "_gateway"))
	l.want("after an old name", rdns(l.device(macA)), "")
}

// Rule: with no device yet, a result waits on the address record. It's placed when a binding
// opens around its time, and only then.
func TestLookupWaitsForABinding(t *testing.T) {
	t.Parallel()
	for minute, want := range map[int]string{25: "nas.example", 50: ""} {
		l := newLab(t)
		l.lookups(looked(10, ip1, "nas.example"))
		l.want("waiting", len(l.store.Address(key(ip1)).Waiting), 1)
		l.apply(arp(minute, ip1, macA))
		l.want("name", rdns(l.device(macA)), want)
		l.want("still waiting", len(l.store.Address(key(ip1)).Waiting) == 1, want == "")
	}
	// It isn't an answer, but a provisional device's hold on the address counts as a binding.
	l := newLab(t)
	l.lookups(looked(10, ip1, "nas.example"))
	l.apply(answer(30, ip1, noSource()))
	l.want("a provisional device's name", rdns(l.provisional(ip1)), "nas.example")
}

// Rule: each binding keeps one result per eye. A newer names or no_name replaces only that
// eye's, and failed changes nothing. Any with names beats one without, and the newest wins.
func TestLookupsFromSeveralEyes(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA, every(4*time.Hour)))
	step := func(what, want string, o identity.LookupObservation) {
		t.Helper()
		l.lookups(o)
		l.want(what, rdns(l.device(macA)), want)
	}
	step("the first", "one.example", from("eye1", looked(10, ip1, "one.example")))
	step("another eye's, newer", "two.example", from("eye2", looked(20, ip1, "two.example")))
	step("an older one of the first eye", "two.example", from("eye1", looked(5, ip1, "old.example")))
	step("none, for the first eye", "two.example", from("eye1", looked(30, ip1)))
	failed := from("eye2", looked(40, ip1))
	failed.Outcome = identity.LookupFailed
	step("a failure", "two.example", failed)
	step("none, for the second eye", "", from("eye2", looked(50, ip1)))
	l.want("results kept", len(l.holder(ip1).Lookups), 2)
	step("an old one again", "", from("eye2", looked(20, ip1, "two.example")))
}

// Rule: a device's reverse DNS name comes from its open bindings that have one: IPv4 before
// IPv6, then the lowest address, then the first name alphabetically, in lower case and
// without the trailing dot. If none is open, it's its most recent binding's.
func TestDeviceNameFromItsBindings(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA), arp(1, ip2, macA), saw(identity.MethodND, 2, v6a, macA))
	name := func() string { return rdns(l.device(macA)) }
	l.lookups(looked(5, v6a, "six.example"))
	l.want("only IPv6 has one", name(), "six.example")
	l.lookups(looked(6, ip2, "Zeta.Example.", "beta.example"))
	l.want("IPv4 first, and the first name in order", name(), "beta.example")
	l.lookups(looked(7, ip1, "one.example"))
	l.want("the lowest address", name(), "one.example")

	l.closeAbsent(ip1, 90)
	l.want("the next open one", name(), "beta.example")
	l.closeAbsent(v6a, 90)
	l.closeAbsent(ip2, 90)
	l.want("the most recent, once none is open", name(), "six.example")
}

// Rule: a binding that reopens for the same device keeps its results if nobody else held the
// address in between.
func TestReopenedBindingKeepsItsLookups(t *testing.T) {
	t.Parallel()
	for _, between := range []bool{false, true} {
		l := newLab(t)
		l.apply(arp(0, ip1, macA))
		l.lookups(looked(5, ip1, "nas.example"))
		l.closeAbsent(ip1, 90)
		want := "nas.example"
		if between {
			l.apply(arp(100, ip1, macB))
			l.closeAbsent(ip1, 200)
			want = ""
		}
		l.apply(arp(20000, ip1, macA)) // two weeks later
		l.want("open", l.holder(ip1).Device, l.device(macA).ID)
		l.want("name", rdns(l.device(macA)), want)
	}
}

// Rule: or if it reopens on entry to a contest.
func TestLookupsSurviveEntryToAContest(t *testing.T) {
	t.Parallel()
	l := newSwept(t)
	l.apply(arp(0, ip1, macA))
	l.lookups(looked(5, ip1, "nas.example"))
	l.apply(arp(31, ip1, macB))
	l.want("name of the one that took it", rdns(l.device(macB)), "")
	l.apply(arp(61, ip1, macA))
	l.want("contested", l.holder(ip1).Contested, true)
	l.want("lookups of the binding that reopened", len(l.holder(ip1).Lookups), 1)
	l.want("name", rdns(l.device(macA)), "nas.example")
}

// Rule: a result from inside a contest's interval is kept apart, even if it was already
// waiting, and never replaces a waiting one.
func TestLookupsFromInsideAContest(t *testing.T) {
	t.Parallel()
	narrow, late := every(5*time.Minute), receivedAt(200)
	l := newSwept(t)
	l.apply(arp(20, ip1, macA, narrow))
	l.lookups(looked(10, ip1, "before.example")) // out of reach of any binding
	l.apply(arp(31, ip1, macB, narrow), arp(61, ip1, macA, narrow))
	l.lookups(looked(50, ip1, "whose.example"))
	reported := func(list []identity.Lookup) (out []string) {
		for _, x := range list {
			out = append(out, x.Names...)
		}
		return out
	}
	a := l.store.Address(key(ip1))
	l.want("waiting", reported(a.Waiting), []string{"before.example"})
	l.want("apart", reported(a.Apart), []string{"whose.example"})
	l.want("names", rdns(l.device(macA))+rdns(l.device(macB)), "")

	// One that was waiting when the contest was found.
	l = newSwept(t)
	l.apply(arp(20, ip1, macA, narrow), arp(61, ip1, macA, narrow))
	l.lookups(looked(50, ip1, "whose.example"))
	l.want("waiting before", reported(l.store.Address(key(ip1)).Waiting), []string{"whose.example"})
	l.apply(arp(31, ip1, macB, narrow, late))
	a = l.store.Address(key(ip1))
	l.want("waiting after", reported(a.Waiting), []string(nil))
	l.want("apart after", reported(a.Apart), []string{"whose.example"})
}

// Known limit: a contest that's found late can set aside a result that had already replaced
// an older, valid one. The next daily lookup repairs that.
func TestLimitALateContestLosesAWaitingLookup(t *testing.T) {
	t.Parallel()
	narrow, late := every(5*time.Minute), receivedAt(200)
	l := newSwept(t)
	l.apply(arp(20, ip1, macA, narrow), arp(61, ip1, macA, narrow))
	l.lookups(looked(30, ip1, "valid.example"))
	l.lookups(looked(50, ip1, "whose.example")) // replaces it
	l.apply(arp(31, ip1, macB, narrow, late))
	a := l.store.Address(key(ip1))
	l.want("waiting", a.Waiting, []identity.Lookup(nil))
	l.want("apart", len(a.Apart), 1)
}

// Rule: what joined a provisional device's hold moves on promotion or merge under the window
// rule. The rest goes back to waiting with the address.
func TestLookupsOfAProvisionalDevice(t *testing.T) {
	t.Parallel()
	for _, known := range []bool{false, true} {
		l := newLab(t)
		if known {
			l.apply(arp(0, ip2, macA))
		}
		l.apply(answer(0, ip1, noSource()), answer(60, ip1, noSource()))
		l.lookups(from("eye1", looked(10, ip1, "old.example")), from("eye2", looked(65, ip1, "new.example")))
		l.want("the provisional device's name", rdns(l.provisional(ip1)), "new.example")
		l.apply(arp(70, ip1, macA))
		l.want("the device's name", rdns(l.device(macA)), "new.example")
		waiting := l.store.Address(key(ip1)).Waiting
		l.want("back on the record", waiting, []identity.Lookup{{Reporter: "eye1", At: at(10), Names: []string{"old.example"}}})
	}
}

// Rule: device.hostname_changed fires when a device's primary hostname changes, and that
// includes losing it.
func TestLosingAName(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	l.apply(arp(0, ip1, macA))
	l.lookups(looked(5, ip1, "nas.example"))
	ch := l.lookups(looked(10, ip1))
	l.want("events", ch.Events, []identity.Event{{
		Type: identity.EventHostnameChanged, Device: l.device(macA).ID, At: at(10), OldName: "nas.example",
	}})
}

func TestDroppedLookups(t *testing.T) {
	t.Parallel()
	l := newLab(t)
	noTime := looked(5, ip1, "x")
	noTime.LookedUpAt = time.Time{}
	guess := looked(5, ip1, "x")
	guess.Outcome = "maybe"
	noAddress := looked(5, ip1, "x")
	noAddress.IP = netip.Addr{}
	ch := l.lookups(noTime, guess, noAddress, looked(5, "fe80::1", "x"))
	var got []identity.DropReason
	for _, d := range ch.DroppedLookups {
		got = append(got, d.Reason)
	}
	want := []identity.DropReason{identity.DropNoTime, identity.DropBadName, identity.DropNoAddress, identity.DropNoAddress}
	if !slices.Equal(got, want) {
		t.Errorf("dropped for %q, want %q", got, want)
	}
}
