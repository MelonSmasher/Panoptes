package hardware

import (
	"net/netip"
	"testing"
	"time"
)

func TestStarting(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	known := []Known{{ID: "core", Answer: Answer{Facts: made(ports(1, 1), "A", "B", "C", "D")}}, {ID: "edge", Answer: Answer{Facts: made(ports(5, 24), "E")}}}
	for name, test := range map[string]struct {
		facts   Facts
		minutes time.Duration
		want    string
	}{
		"one chassis, and a new master's address": {made(ports(2, 1), "C"), 3, "core"},
		"the same, later":                         {made(ports(2, 1), "C"), 11, ""},
		"all of it":                               {made(ports(1, 1), "A", "B", "C", "D"), 3, ""},
		"a single switch":                         {made(ports(5, 24), "E"), 3, ""},
		"nobody knows it":                         {made(ports(2, 1), "X"), 3, ""},
	} {
		who, is := Starting(Found{Answer: Answer{Facts: test.facts, Started: now.Add(-test.minutes * time.Minute)}}, known, now)
		if who != test.want || is != (test.want != "") {
			t.Errorf("%s: %q %v, want %q", name, who, is, test.want)
		}
	}
}

func TestWho(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC)
	ago := func(minutes int) time.Time { return now.Add(-time.Duration(minutes) * time.Minute) }
	old, here, third := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")
	one, two, three := ports(1, 24), ports(2, 24), ports(3, 24)
	list := func(a ...netip.Addr) []netip.Addr { return a }
	answer := func(at netip.Addr, f Facts, engine string, own ...netip.Addr) Answer {
		return Answer{Facts: f, At: at, Own: own, Engine: engine, Boots: 3, Started: ago(600)}
	}
	found := func(a Answer) Found { return Found{Answer: a, Read: ago(5)} }
	// looked is found once everything was looked for, with what had answered elsewhere before it.
	looked := func(a Answer, before ...Facts) Found {
		return Found{Answer: a, Read: ago(5), Split: ago(25 * 60), Others: before, Before: len(before), Looked: true}
	}
	// The known one answers now, or did an hour ago and hasn't since.
	alive := func(a Answer) Known { return Known{ID: "core", Answer: a, Signed: true, Read: ago(1)} }
	silent := func(a Answer, minutes int) Known {
		return Known{ID: "core", Answer: a, Signed: true, Read: ago(minutes), Failed: ago(1)}
	}
	with := func(k Known, change func(*Known)) Known { change(&k); return k }
	// Nobody reads it at its address any more, since something else answers there, and nobody knows yet what.
	away := func(k Known) Known { k.Failed = time.Time{}; return k }
	core, stack := made(one, "A"), made(join(one, two), "A", "B")
	// The surviving chassis answers at the stack's address with a new base MAC and engine.
	original := away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 3*24*60))
	last := answer(old, made(ports(7, 1), "C"), "f")
	for name, test := range map[string]struct {
		found Found
		known []Known
		want  Place
		who   string
	}{
		"nothing is known":                             {found(answer(here, core, "e")), nil, New, ""},
		"another switch":                               {found(answer(here, core, "e")), []Known{alive(answer(old, made(two, "B"), "f"))}, New, ""},
		"another switch, restored from one config":     {found(answer(here, core, "e")), []Known{alive(answer(old, made(two, "B"), "e"))}, New, ""},
		"the same after a power cut, at one moment":    {found(answer(here, core, "e", here)), []Known{silent(answer(old, made(two, "B"), "e"), 60)}, New, ""},
		"it's at both, and says so":                    {found(answer(here, core, "e", list(old, here)...)), []Known{alive(answer(old, core, "e", list(old, here)...))}, AlsoAt, "core"},
		"a management port in a table of its own":      {found(answer(here, core, "e", third)), []Known{alive(answer(old, core, "e", old, third))}, Doubtful, "core"},
		"a host passes our questions on to it":         {found(answer(here, core, "e", old)), []Known{alive(answer(old, core, "e", old))}, Doubtful, "core"},
		"the host was there first":                     {found(answer(here, core, "e", here)), []Known{alive(answer(old, core, "e", here))}, Moved, "core"},
		"a copy of the running one, engine and all":    {found(answer(here, core, "e", here)), []Known{alive(answer(old, core, "e", old))}, Doubtful, "core"},
		"a copy with another engine":                   {found(answer(here, core, "f", here)), []Known{alive(answer(old, core, "e", old))}, Doubtful, "core"},
		"a copy, between two readings of the real one": {found(answer(here, core, "f", here)), []Known{silent(answer(old, core, "e", old), 6)}, Waiting, "core"},
		"the same, with its engine":                    {found(answer(here, core, "e", here)), []Known{silent(answer(old, core, "e", old), 6)}, Waiting, "core"},
		"a copy of one that doesn't say where it is":   {found(answer(here, core, "e", here)), []Known{alive(answer(old, core, "e"))}, Doubtful, "core"},
		"both have answered, and then the known one is replaced": {
			found(answer(here, core, "f", here)), []Known{with(alive(answer(old, core, "e", old)), func(k *Known) { k.Displaced = true })}, Doubtful, "core",
		},
		"where it was read, it never said that, and now that it's at another one": {
			found(answer(here, core, "e", here)), []Known{alive(answer(old, core, "e", third))}, Doubtful, "core",
		},
		"the same, and nobody is there any more": {found(answer(here, core, "e", here)), []Known{silent(answer(old, core, "e", third), 60)}, Doubtful, "core"},
		"it's where it was, and lists nothing":   {found(answer(old, core, "f")), []Known{silent(answer(old, core, "e"), 60)}, Moved, "core"},
		"that address, elsewhere": {
			found(answer(old, core, "f")), []Known{with(silent(answer(old, core, "e"), 60), func(k *Known) { k.Space = "lab" })}, Doubtful, "core",
		},
		"it was silent days ago, and nobody has looked since": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, "e", old), 3000), func(k *Known) { k.Failed = ago(2900) })}, Waiting, "core",
		},
		"somebody at its address turns down the login": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, "e", old), 60), func(k *Known) { k.Failed, k.Refused = ago(50), ago(1) })}, Doubtful, "core",
		},
		"the same, and an eye sees another MAC address there": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, "e", old), 60), func(k *Known) { k.Failed, k.Refused, k.Replaced = ago(50), ago(1), true })}, Moved, "core",
		},
		"another MAC address is seen there, and it answers": {
			found(answer(here, core, "e", here)), []Known{with(alive(answer(old, core, "e", old)), func(k *Known) { k.Replaced = true })}, Doubtful, "core",
		},
		"it says nothing about its addresses":        {found(answer(here, core, "e")), []Known{alive(answer(old, core, "e"))}, Doubtful, "core"},
		"two with one number, both there":            {found(answer(here, made(two, "A"), "f")), []Known{alive(answer(old, core, "e"))}, New, ""},
		"it answered a moment ago":                   {found(answer(here, core, "e")), []Known{silent(answer(old, core, "e"), 10)}, Waiting, "core"},
		"it did, and says that it's here now":        {found(answer(here, core, "e", here)), []Known{silent(answer(old, core, "e"), 10)}, Waiting, "core"},
		"it says that it's at both":                  {found(answer(here, core, "e", here, old)), []Known{silent(answer(old, core, "e"), 10)}, Waiting, "core"},
		"it has moved":                               {found(answer(here, core, "e", here)), []Known{silent(answer(old, core, "e"), 30)}, Moved, "core"},
		"it has moved, and made up another engine":   {found(answer(here, core, "f", here)), []Known{silent(answer(old, core, "e"), 30)}, Moved, "core"},
		"it has moved, and doesn't list the address": {found(answer(here, core, "e", third)), []Known{silent(answer(old, core, "e"), 30)}, Doubtful, "core"},
		"it lists none at all":                       {found(answer(here, core, "e")), []Known{silent(answer(old, core, "e"), 3000)}, Doubtful, "core"},
		"it lists none, and nobody was there for a week": {
			found(answer(here, core, "e")), []Known{with(silent(answer(old, core, "e"), 12000), func(k *Known) { k.Silent = 7 })}, Moved, "core",
		},
		"it lists none, and something else is at its old address": {
			found(answer(here, core, "e")), []Known{with(silent(answer(old, core, "e"), 60), func(k *Known) { k.Displaced = true })}, Moved, "core",
		},
		"it lists others, though nobody was there for a week": {
			found(answer(here, core, "e", third)), []Known{with(silent(answer(old, core, "e"), 12000), func(k *Known) { k.Silent = 7 })}, Doubtful, "core",
		},
		"a part of a stack whose eye is off": {looked(answer(here, made(two, "B"), "e", here)), []Known{with(silent(answer(old, stack, "e"), 3000), func(k *Known) { k.Failed = time.Time{} })}, Waiting, "core"},
		"the same, for two days": {
			Found{Answer: answer(here, made(two, "B"), "e", here), Read: ago(48 * 60), Looked: true}, []Known{with(silent(answer(old, stack, "e"), 3000), func(k *Known) { k.Failed = time.Time{} })}, New, "",
		},
		"its eye is off, so nobody has tried": {
			found(answer(here, core, "e", here, old)), []Known{with(silent(answer(old, core, "e"), 600), func(k *Known) { k.Failed = time.Time{} })}, Waiting, "core",
		},
		"something else is at its old address": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, "e"), 6), func(k *Known) { k.Displaced, k.Failed = true, time.Time{} })}, Moved, "core",
		},
		"it was read over v2c": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, ""), 60), func(k *Known) { k.Signed = false })}, Doubtful, "core",
		},
		"it's out of service": {
			found(answer(here, core, "e", here)), []Known{with(silent(answer(old, core, "e"), 60), func(k *Known) { k.Out = true })}, OutOfService, "core",
		},
		"it says nothing about its hardware":             {found(answer(here, Facts{}, "f")), []Known{silent(answer(old, core, "e"), 60)}, New, ""},
		"it doesn't, and has the engine of a silent one": {found(answer(here, Facts{}, "e")), []Known{silent(answer(old, core, "e"), 60)}, Doubtful, "core"},
		"it has a few ports of it":                       {found(answer(here, made(join(one[:8], three[:16])), "f")), []Known{silent(answer(old, made(one), "e"), 60)}, Doubtful, "core"},
		"most of a stack elsewhere":                      {found(answer(here, made(join(one, two), "A", "B"), "e", here)), []Known{silent(answer(old, made(join(one, two, three), "A", "B", "C"), "e"), 30)}, Waiting, "core"},
		"most of a stack elsewhere, for a day": {
			Found{Answer: answer(here, made(join(one, two), "A", "B"), "e", here), Read: ago(25 * 60)}, []Known{silent(answer(old, made(join(one, two, three), "A", "B", "C"), "e"), 26*60)}, Moved, "core",
		},
		"half of a stack elsewhere, however long":              {found(answer(here, made(two, "B"), "e", here)), []Known{silent(answer(old, stack, "e"), 3000)}, Waiting, "core"},
		"half of a stack, and there's no other":                {looked(answer(here, made(two, "B"), "e", here)), []Known{silent(answer(old, stack, "e"), 70)}, Moved, "core"},
		"half of a stack, and the other is at the old address": {looked(answer(here, made(two, "B"), "e", here)), []Known{with(silent(answer(old, stack, "e"), 70), func(k *Known) { f := made(one, "A"); k.Here = &f })}, New, ""},
		"half of a stack, and the other answered before it":    {looked(answer(here, made(two, "B"), "e", here), made(one, "A")), []Known{silent(answer(old, stack, "e"), 70)}, New, ""},
		"a third at the old address, and a half elsewhere":     {looked(answer(here, made(join(one, two), "A", "B"), "e", here)), []Known{with(silent(answer(old, made(join(one, two, three, ports(4, 24)), "A", "B", "C", "D"), "e"), 70), func(k *Known) { f := made(three, "C"); k.Here = &f })}, Moved, "core"},
		"half of a stack, and the other is where it was":       {found(answer(here, made(two, "B"), "f", here)), []Known{alive(answer(old, made(one, "A"), "e"))}, New, ""},
		"the same, and nobody has read that one yet":           {found(answer(here, made(two, "B"), "f", here)), []Known{alive(answer(old, stack, "e"))}, New, ""},
		"two switches that share an extender":                  {found(answer(here, made(join(two, three), "B", "X"), "f", here)), []Known{alive(answer(old, made(join(one, three), "A", "X"), "e", old))}, New, ""},
		"half of a stack where it was, with another master":    {found(answer(old, made(ports(7, 1), "B"), "f")), []Known{silent(answer(old, made(ports(6, 1), "A", "B"), "e"), 60)}, Moved, "core"},
		"a third of one where it was":                          {found(answer(old, made(ports(7, 1), "B"), "f")), []Known{silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60)}, Waiting, "core"},
		"a third of one where it was, and there's no other":    {looked(answer(old, made(ports(7, 1), "B"), "f")), []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, Moved, "core"},
		"a third of one where it was, tried again just now":    {Found{Answer: answer(old, made(ports(7, 1), "B"), "f"), Read: ago(5), Looked: true}, []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, Waiting, "core"},
		"the same, and it had answered in an earlier try":      {Found{Answer: answer(old, made(ports(7, 1), "B"), "f"), Read: ago(5), Waits: ago(25 * 60), Looked: true}, []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, Moved, "core"},
		"the same, for two days, and nobody could look":        {Found{Answer: answer(old, made(ports(7, 1), "B"), "f"), Read: ago(5), Waits: ago(49 * 60)}, []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, New, ""},
		"an earlier try makes no twin of it":                   {Found{Answer: answer(here, core, "e", here), Read: ago(5), Waits: ago(3000)}, []Known{silent(answer(old, core, "e"), 30)}, Moved, "core"},
		"the same, and it's known that it has split":           {looked(answer(old, made(ports(7, 1), "B"), "f")), []Known{with(away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60)), func(k *Known) { f := made(ports(7, 1), "B"); k.Here = &f })}, Moved, "core"},
		"the same, and another third elsewhere was first":      {looked(answer(old, made(ports(7, 1), "B"), "f"), made(ports(8, 1), "C")), []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, Moved, "core"},
		"the same, and the larger part is elsewhere":           {looked(answer(old, made(ports(7, 1), "B"), "f"), made(ports(8, 1), "A", "C")), []Known{away(silent(answer(old, made(ports(6, 1), "A", "B", "C"), "e"), 60))}, New, ""},
		"the same, and one hasn't said its chassis":            {looked(answer(old, made(ports(7, 1), "B"), "f"), made(ports(8, 1))), []Known{away(silent(answer(old, made(join(ports(6, 1), ports(8, 1)), "A", "B", "C"), "e"), 60))}, Waiting, "core"},
		"last member just before a day":                        {Found{Answer: last, Read: ago(24*60 - 1), Looked: true}, []Known{original}, Waiting, "core"},
		"last member after a day without a full round":         {Found{Answer: last, Read: ago(24 * 60)}, []Known{original}, Waiting, "core"},
		"last member after a day and a full round":             {Found{Answer: last, Read: ago(24 * 60), Looked: true}, []Known{original}, Moved, "core"},
		"the round completes at the two-day limit":             {Found{Answer: last, Read: ago(48 * 60), Looked: true}, []Known{original}, Moved, "core"},
		"a new base MAC alone cannot identify the survivor":    {looked(answer(old, made(last.Ports), last.Engine)), []Known{original}, Doubtful, "core"},
		"the last member also matches a second stack": {
			looked(last), []Known{original, with(alive(answer(here, made(last.Ports, "C", "D", "E"), "g")), func(k *Known) { k.ID = "other" })}, Doubtful, "core",
		},
		"where it was, and nobody can tell":       {found(answer(old, Facts{}, "f")), []Known{silent(answer(old, Facts{}, "e"), 60)}, Doubtful, "core"},
		"two parts of a stack are together again": {found(answer(here, stack, "e", here)), []Known{silent(answer(old, made(one, "A"), "e"), 60), with(silent(answer(third, made(two, "B"), "f"), 60), func(k *Known) { k.ID = "other" })}, Doubtful, "core"},
		"one of those is out of service":          {found(answer(here, stack, "e", here)), []Known{with(silent(answer(third, made(two, "B"), "f"), 60), func(k *Known) { k.ID, k.Out = "other", true }), silent(answer(old, made(one, "A"), "e"), 60)}, Moved, "core"},
	} {
		place, who, why := Who(test.found, test.known, now)
		if place != test.want || who != test.who {
			t.Errorf("%s: %v %q (%s), want %v %q", name, place, who, why, test.want, test.who)
		}
		if place == Doubtful && why == "" {
			t.Errorf("%s: nobody says why", name)
		}
	}
}
