package api

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Only an access point that has never answered is one that's just known. If anything says that it could be read, or that it isn't clear who
// it is, that's what is said.
func TestKnownAndNotReadIsForWhatNeverAnswers(t *testing.T) {
	t.Parallel()
	at, now := netip.MustParseAddr("192.0.2.20"), time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tried := func(login, state string, signed bool) func(*gearNetwork, *find) {
		return func(n *gearNetwork, _ *find) {
			n.tries[at] = append(n.tries[at], gearTry{login: login, state: state, signed: signed, made: now})
		}
	}
	withV2C := func(n *gearNetwork, _ *find) { n.logins = append(n.logins, gearLogin{id: "old", v2c: true}) }
	for name, c := range map[string]struct {
		change []func(*gearNetwork, *find)
		known  bool
	}{
		"an access point":         {nil, true},
		"nobody can tell its MAC": {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.mac = "" }}, true},
		"a switch":                {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.Kind = "switch" }}, false},
		"nobody has asked it":     {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.State = apiv1.GearState_GEAR_STATE_WAITS }}, false},
		"it's left out":           {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.State = apiv1.GearState_GEAR_STATE_NOT_WANTED }}, false},
		"it answers":              {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.answers = []engineAnswer{{ip: at}} }}, false},
		"it was read":             {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.Record = &apiv1.Named{Id: "ap"} }}, false},
		"somebody wants it read":  {[]func(*gearNetwork, *find){func(n *gearNetwork, f *find) { n.choices[f.mac] = gearChoice{wanted: "read", at: now} }}, false},
		"it's something else":     {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.other = true }}, false},
		"somebody else is there":  {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.somebodyElse = true }}, false},
		"it may have moved here":  {[]func(*gearNetwork, *find){func(_ *gearNetwork, f *find) { f.trace = &trace{id: "other"} }}, false},
		"it has signed once":      {[]func(*gearNetwork, *find){tried("gone", "silent", true)}, false},
		"it has refused a login":  {[]func(*gearNetwork, *find){tried("gone", "refused", false)}, false},
		// What gets a login for SNMPv3 has answered before.
		"it fell silent with the login":               {[]func(*gearNetwork, *find){tried("new", "silent", false)}, false},
		"it could take the community string":          {[]func(*gearNetwork, *find){withV2C}, false},
		"it was never asked with it":                  {[]func(*gearNetwork, *find){withV2C, tried("old", "dropped", false)}, false},
		"it hasn't answered the community string":     {[]func(*gearNetwork, *find){withV2C, tried("old", "silent", false)}, true},
		"that was a login that's gone":                {[]func(*gearNetwork, *find){tried("gone", "silent", false)}, true},
		"nobody can press for a community string yet": {[]func(*gearNetwork, *find){withV2C, func(n *gearNetwork, _ *find) { n.atOnce = false }}, true},
	} {
		n := &gearNetwork{atOnce: true, logins: []gearLogin{{id: "new", v3: true}}, choices: map[string]gearChoice{}, tries: map[netip.Addr][]gearTry{}, widened: now.Add(-time.Hour)}
		f := &find{Gear: &apiv1.Gear{Kind: "access point", State: apiv1.GearState_GEAR_STATE_UNREACHABLE, Why: "it hasn't answered", Help: "turn it on"}, at: []netip.Addr{at}, mac: "00:00:5e:00:53:20"}
		for _, change := range c.change {
			change(n, f)
		}
		before := f.GetState()
		n.sayKnown([]*find{f})
		if known := f.GetState() == apiv1.GearState_GEAR_STATE_KNOWN; known != c.known {
			t.Errorf("%s: it's %v", name, f.GetState())
		} else if known && (!strings.HasPrefix(f.GetWhy(), "it hasn't answered, as is usual") || f.GetHelp() != "") {
			t.Errorf("%s: it says %q and %q", name, f.GetWhy(), f.GetHelp())
		} else if !known && (f.GetState() != before || f.GetWhy() != "it hasn't answered" || f.GetHelp() != "turn it on") {
			t.Errorf("%s: it's %v now, because %q", name, f.GetState(), f.GetWhy())
		}
	}
}
