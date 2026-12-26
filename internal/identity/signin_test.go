package identity_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
)

const signedInMAC = "00:00:5e:00:53:41"

// signIn is a server that lets a device into the network, as ingest hands it over.
func signIn(minute int) identity.Observation {
	o := saw(identity.MethodSignIn, minute, "", signedInMAC, by("nps"), inOffice())
	o.Link = ""
	return o
}

// told lists what people hear of, and in brackets what's only written down.
func (l *lab) told() string {
	var out []string
	for _, e := range l.events {
		what := strings.TrimPrefix(string(e.Type), "device.")
		if e.SignedIn {
			what = "(" + what + ")"
		}
		if e.SignedIn != e.Baseline {
			what += "?" // whoever doesn't know the flag has to keep quiet as well, and nothing else here is baseline
		}
		out = append(out, what)
	}
	return strings.Join(out, " ")
}

// That somebody signs in shows that there's a device. People hear of it as if nobody had signed in: once somebody else sees it.
func TestADeviceThatSignsIn(t *testing.T) {
	inTable := func(minute int) identity.Observation {
		o := saw(identity.MethodSNMPFDB, minute, "", signedInMAC, by("switch"), inOffice())
		o.Link = ""
		return o
	}
	stale := func(minute int) func(*lab) {
		return func(l *lab) { l.goStale(l.device(signedInMAC).ID, minute) }
	}
	see := func(o identity.Observation) func(*lab) { return func(l *lab) { l.apply(o) } }
	for name, tt := range map[string]struct {
		steps []func(*lab)
		told  string
	}{
		"only signs in":                          {[]func(*lab){see(signIn(0)), see(signIn(30))}, "(new)"},
		"and then a switch has it":               {[]func(*lab){see(signIn(0)), see(inTable(10)), see(inTable(20))}, "(new) new"},
		"and then it has an address":             {[]func(*lab){see(signIn(0)), see(arp(10, office, signedInMAC)), see(arp(20, office, signedInMAC))}, "(new) new"},
		"a switch has had it before":             {[]func(*lab){see(inTable(0)), see(signIn(10)), see(inTable(20))}, "new"},
		"all is quiet, and it signs in again":    {[]func(*lab){see(signIn(0)), stale(1500), see(signIn(1600))}, "(new) stale (returned)"},
		"all is quiet, and then a switch has it": {[]func(*lab){see(signIn(0)), stale(1500), see(inTable(1600))}, "(new) stale new"},
		"it's seen in a network for visitors":    {[]func(*lab){see(signIn(0)), see(arp(10, guest1, signedInMAC, onGuests()))}, "(new)"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t, guestsAndOffice)
			for _, step := range tt.steps {
				step(l)
			}
			l.want("what people hear of", l.told(), tt.told)
			d := l.device(signedInMAC)
			l.want("a visitor", d.Visitor(), name == "it's seen in a network for visitors")
			l.want("nobody knows where", d.Unplaced || d.Untold, false)
		})
	}
}

// It gives the device a name, but no address, and doesn't count as an answer.
func TestASignInIsNoSighting(t *testing.T) {
	l := newLab(t, guestsAndOffice)
	ch := l.batch(identity.Batch{Org: "org1", Now: at(1), Observations: []identity.Observation{signIn(0)}, Names: []identity.NameObservation{
		{Space: "s1", MAC: mac(signedInMAC), Source: identity.NameSignIn, Name: "PC-042", Reporter: "nps", ObservedAt: at(0), ReceivedAt: at(0)},
	}})
	d := l.device(signedInMAC)
	l.want("what it's called", d.PrimaryName().Name, "PC-042")
	l.want("addresses", len(ch.Bindings), 0)
	l.want("it has answered", d.LastConfirmedAlive.IsZero(), true)
	l.want("last seen", d.LastSeen, at(0))
}

// Whoever only signed in and is then seen in a network for visitors is a visitor, as if nobody had signed in: the network can have been marked as
// one since. Once it's seen in another one, it's news.
func TestAVisitorThatSignedIn(t *testing.T) {
	visitor := func(l *lab) bool {
		d := l.device(signedInMAC)
		return d.Visitor()
	}
	l := newLab(t, guestsAndOffice)
	l.apply(signIn(0))
	l.apply(arp(10, guest1, signedInMAC, onGuests()))
	l.want("a visitor", visitor(l), true)
	l.want("what people hear of", l.told(), "(new)")
	before := len(l.events)
	l.apply(arp(20, office, signedInMAC, inOffice()))
	l.want("a visitor in the office", visitor(l), false)
	if !slices.ContainsFunc(l.events[before:], func(e identity.Event) bool {
		return e.Type == identity.EventNew && !e.Baseline && !e.SignedIn && !e.VisitorSince.IsZero()
	}) {
		t.Errorf("in the office, people hear of %+v", l.events[before:])
	}
	// One that somebody has seen in the office is ours, wherever it signs in and goes.
	l = newLab(t, guestsAndOffice)
	l.apply(signIn(0))
	l.apply(arp(10, office, signedInMAC, inOffice()))
	l.apply(arp(20, guest1, signedInMAC, onGuests()))
	l.want("one of ours among the visitors", visitor(l), false)
}

// A name from a sign-in is no news, and it hides none: people hear of what the device says of itself, as if nobody had signed in.
func TestNamesBesideASignIn(t *testing.T) {
	l := newLab(t)
	name := func(source identity.NameSource, minute int, what string) {
		n := named(source, minute, signedInMAC, what)
		l.names(n)
	}
	changed := func(what string, want ...string) {
		t.Helper()
		var got []string
		for _, e := range l.events {
			if e.Type == identity.EventHostnameChanged {
				got = append(got, e.OldName+" "+e.NewName)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: people have heard of %q, want %q", what, got, want)
		}
	}
	l.apply(arp(0, ip1, signedInMAC))
	name(identity.NameMDNS, 1, "old-laptop")
	name(identity.NameSignIn, 2, "PC-042")
	l.want("what it's called", l.device(signedInMAC).PrimaryName().Name, "PC-042")
	changed("a name from a sign-in")
	name(identity.NameMDNS, 200, "new-laptop")
	changed("a new name below it", "old-laptop new-laptop")
	name(identity.NameSignIn, 201, "PC-043")
	changed("another name from a sign-in", "old-laptop new-laptop")
	name(identity.NameDHCP, 400, "desk")
	changed("a better one", "old-laptop new-laptop", "new-laptop desk")
}
