package hardware

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// ports are those of one switch: its number, and how many it has.
func ports(unit, n int) (out []identity.MAC) {
	for i := range n {
		out = append(out, identity.MustParseMAC(fmt.Sprintf("00:00:5e:00:%02x:%02x", unit, i+1)))
	}
	return out
}

func made(ports []identity.MAC, serials ...string) Facts {
	return Facts{Serials: serials, Ports: ports}
}

func join(lists ...[]identity.MAC) (out []identity.MAC) {
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// Two looks at an SNMP engine say that it's one device, that it's two, or neither.
func TestRuns(t *testing.T) {
	t.Parallel()
	at := func(minutes float64) time.Time {
		return time.Date(2028, 5, 14, 12, 0, 0, 0, time.UTC).Add(time.Duration(minutes * float64(time.Minute)))
	}
	was := Run{Engine: "e", Boots: 3, Started: at(-1000), At: at(0)}
	for name, test := range map[string]struct {
		is         Run
		one, isNot bool
	}{
		"the same":                                   {Run{"e", 3, at(-1000).Add(4 * time.Second), at(10)}, true, false},
		"by a clock that's off by a minute":          {Run{"e", 3, at(-999), at(10)}, false, false},
		"a copy that has started at another time":    {Run{"e", 3, at(-990), at(10)}, false, true},
		"a copy that has started more often":         {Run{"e", 4, at(-1000), at(10)}, false, true},
		"another engine":                             {Run{"f", 3, at(-1000), at(10)}, false, true},
		"another engine that doesn't say when":       {Run{"f", 0, time.Time{}, at(-10)}, false, true},
		"the same, and it doesn't say when":          {Run{"e", 0, time.Time{}, at(-10)}, false, false},
		"another engine that doesn't say when later": {Run{"f", 0, time.Time{}, at(10)}, false, false},
		"it has started again since":                 {Run{"e", 4, at(5), at(10)}, false, false},
		"another engine that has started since":      {Run{"f", 1, at(5), at(10)}, false, false},
		"before its last start":                      {Run{"e", 2, at(-3000), at(-2000)}, false, false},
		"nothing answered":                           {Run{At: at(10)}, false, false},
	} {
		for _, pair := range [][2]Run{{was, test.is}, {test.is, was}} {
			if one, isNot := pair[0].Is(pair[1]), pair[0].IsNot(pair[1]); one != test.one || isNot != test.isNot {
				t.Errorf("%s: one %v, two %v, want %v and %v", name, one, isNot, test.one, test.isNot)
			}
		}
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	one, two, three := ports(1, 24), ports(2, 24), ports(3, 24)
	made2 := []identity.MAC{identity.MustParseMAC("02:00:5e:00:00:01"), {}}
	for name, test := range map[string]struct {
		was, is Facts
		want    Verdict
	}{
		"the same again":                                     {made(one, "A"), made(one, "A"), Same},
		"a new switch where an old one was":                  {made(one, "A"), made(two, "B"), Another},
		"without serial numbers":                             {made(one), made(two), Another},
		"without serial numbers, the same":                   {made(one), made(one), Same},
		"it only says its number since an upgrade":           {made(one), made(one, "A"), Same},
		"another one, and only that says its number":         {made(one), made(two, "B"), Another},
		"a stack's master has failed":                        {made(join(one, two), "A", "B"), made(two, "B"), Same},
		"the same, without numbers":                          {made(join(one, two)), made(two), Same},
		"a stack has grown":                                  {made(one, "A"), made(join(one, two, three), "A", "B", "C"), Same},
		"all of a model have the same number":                {made(one, "123456789"), made(two, "123456789"), Unclear},
		"its numbers have changed, and its ports haven't":    {made(one, "A"), made(one, "B"), Unclear},
		"an uplink module has moved to another switch":       {made(join(one, ports(9, 4)), "A"), made(join(two, ports(9, 4)), "B"), Another},
		"the same without numbers":                           {made(join(one, ports(9, 4))), made(join(two, ports(9, 4))), Unclear},
		"nothing is known":                                   {made(nil), made(nil), Unclear},
		"nothing was known":                                  {made(nil), made(one, "A"), Unclear},
		"only a number, the same":                            {made(nil, "A"), made(one, "A"), Unclear},
		"two numbers, the same":                              {made(nil, "A", "B"), made(one, "A", "B", "C"), Same},
		"a stack with one MAC address has another master":    {made(ports(1, 1), "A", "B"), made(ports(2, 1), "A", "B"), Same},
		"the same, and one switch is left":                   {made(ports(1, 1), "A", "B"), made(ports(2, 1), "B"), Unclear},
		"only numbers, another":                              {made(nil, "A"), made(nil, "B"), Another},
		"MACs that software has made up are no hardware":     {made(made2), made(made2), Unclear},
		"and they don't keep a device from being recognized": {made(join(one, made2), "A"), made(one, "A"), Same},
		"an access point with one port":                      {made(ports(1, 1)), made(ports(1, 1)), Same},
		"most of its ports have been replaced":               {made(one), made(join(one[:8], two[:16])), Unclear},
	} {
		if got := Compare(test.was, test.is); got != test.want {
			t.Errorf("%s: it's %v, want %v", name, got, test.want)
		}
		if got := Compare(test.is, test.was); got != test.want {
			t.Errorf("%s, the other way around: it's %v, want %v", name, got, test.want)
		}
	}
}

func TestCompareHere(t *testing.T) {
	t.Parallel()
	one, two := ports(1, 24), ports(2, 24)
	for name, test := range map[string]struct {
		was, is Facts
		want    Verdict
	}{
		"only a number, the same":                         {made(nil, "A"), made(one, "A"), Same},
		"all of a model have the same number":             {made(one, "123456789"), made(two, "123456789"), Unclear},
		"a stack with one MAC address has another master": {made(ports(1, 1), "A", "B"), made(ports(2, 1), "B"), Same},
		"it hasn't said its numbers yet":                  {made(ports(1, 1), "A", "B"), made(ports(2, 1)), Unclear},
		"another stack with one MAC address":              {made(ports(1, 1), "A", "B"), made(ports(2, 1), "C"), Another},
		"an access point has been replaced":               {made(ports(1, 1)), made(ports(2, 1)), Another},
		"a new switch where an old one was":               {made(one, "A"), made(two, "B"), Another},
	} {
		if got := CompareHere(test.was, test.is); got != test.want {
			t.Errorf("%s: it's %v, want %v", name, got, test.want)
		}
		if got := CompareHere(test.is, test.was); got != test.want {
			t.Errorf("%s, the other way around: it's %v, want %v", name, got, test.want)
		}
	}
}

func TestTogether(t *testing.T) {
	t.Parallel()
	first, second := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("198.51.100.2")
	both := []netip.Addr{first, second}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	core := made(ports(1, 24), "A")
	extender := ports(9, 48)
	answer := func(at netip.Addr, f Facts, own []netip.Addr, engine string, started time.Time) Answer {
		return Answer{Facts: f, At: at, Own: own, Engine: engine, Boots: 3, Started: started}
	}
	for name, test := range map[string]struct {
		a, b   Answer
		want   Verdict
		listed bool
	}{
		"a router with two addresses": {answer(first, core, both, "x", start), answer(second, core, both, "x", start), Same, true},
		"a management port in a routing table of its own": {
			answer(first, core, both[:1], "x", start), answer(second, core, both[:1], "x", start.Add(3*time.Second)), Same, false,
		},
		"the same, with an empty address table": {answer(first, core, nil, "x", start), answer(second, core, nil, "x", start), Same, false},
		"two restored from one configuration, after a power cut": {
			answer(first, core, both[:1], "x", start), answer(second, made(ports(2, 24), "B"), both[1:], "x", start), Another, false,
		},
		"the same two, and nobody knows what they're made of": {
			answer(first, Facts{}, both[:1], "x", start), answer(second, Facts{}, both[1:], "x", start), Unclear, false,
		},
		"two that share a fabric extender": {
			answer(first, made(join(ports(1, 8), extender), "A", "X"), both[:1], "x", start), answer(second, made(join(ports(2, 8), extender), "B", "X"), both[1:], "y", start), Another, false,
		},
		"a stack, and the switch that has just left it": {
			answer(first, made(ports(1, 24), "A"), both[:1], "x", start), answer(second, made(join(ports(1, 24), ports(2, 24)), "A", "B"), both[1:], "x", start.Add(time.Hour)), Another, false,
		},
		"a host that passes on what it's asked": {
			answer(first, core, both[1:], "x", start), answer(second, core, both[1:], "x", start), Same, false,
		},
		"the same, and it has just been restarted in between": {
			answer(first, core, both[1:], "x", start.Add(time.Minute)), answer(second, core, both[1:], "x", start), Unclear, false,
		},
		"each lists the other, and the hardware contradicts itself": {
			answer(first, core, both, "x", start), answer(second, made(ports(2, 24), "A"), both, "x", start), Unclear, true,
		},
		"two strangers": {answer(first, Facts{}, nil, "", time.Time{}), answer(second, Facts{}, nil, "", time.Time{}), Another, false},
		"two that both list the other's address, and are made of something else": {
			answer(first, core, both, "x", start), answer(second, made(ports(2, 24), "B"), both, "x", start), Another, false,
		},
	} {
		if got, listed := Together(test.a, test.b); got != test.want || listed != test.listed {
			t.Errorf("%s: it's %v, %v, want %v, %v", name, got, listed, test.want, test.listed)
		}
		if got, listed := Together(test.b, test.a); got != test.want || listed != test.listed {
			t.Errorf("%s, the other way around: it's %v, %v, want %v, %v", name, got, listed, test.want, test.listed)
		}
	}
}

func TestReplacementWaitCoversStackRestart(t *testing.T) {
	if Wait <= StackStarts {
		t.Fatalf("hardware replacement decided after %v while a stack can still restart for %v", Wait, StackStarts)
	}
}
