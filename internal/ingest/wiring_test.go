package ingest

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// One machine can announce itself in several ways, and several can be on one port. Phones of a kind may all have the same name.
func TestOneMachine(t *testing.T) {
	t.Parallel()
	const none = ""
	says := func(protocol topology.Protocol, port, mac, name string, addresses ...string) neighborState {
		n := neighborState{device: "access-1", Neighbor: topology.Neighbor{Port: port, Protocol: protocol, Name: name}}
		if mac != none {
			n.portMAC = identity.MustParseMAC(mac)
		}
		for _, a := range addresses {
			n.Addresses = append(n.Addresses, netip.MustParseAddr(a))
		}
		return n
	}
	const one, other = "00:00:5e:00:53:71", "00:00:5e:00:53:72"
	for name, c := range map[string]struct {
		list     []neighborState
		resolved []string
		want     string // which one each of them is
	}{
		"both protocols, by the address":       {[]neighborState{says(topology.LLDP, "p", one, "a", "192.0.2.7"), says(topology.CDP, "p", none, "b", "192.0.2.7")}, nil, "0 0"},
		"both protocols, by the name":          {[]neighborState{says(topology.LLDP, "p", one, "Desk"), says(topology.CDP, "p", none, "desk")}, nil, "0 0"},
		"two of a kind":                        {[]neighborState{says(topology.LLDP, "p", one, "desk"), says(topology.LLDP, "p", other, "desk")}, nil, "0 1"},
		"two of a kind, and one speaks both":   {[]neighborState{says(topology.LLDP, "p", one, "desk"), says(topology.LLDP, "p", other, "desk"), says(topology.CDP, "p", none, "desk", "192.0.2.7")}, nil, "0 1 0"},
		"two of a kind that both speak both":   {[]neighborState{says(topology.LLDP, "p", one, "desk", "192.0.2.7"), says(topology.LLDP, "p", other, "desk", "192.0.2.8"), says(topology.CDP, "p", none, "desk", "192.0.2.8"), says(topology.CDP, "p", none, "desk", "192.0.2.7")}, nil, "0 1 1 0"},
		"neither has an address yet":           {[]neighborState{says(topology.LLDP, "p", one, "a", "0.0.0.0"), says(topology.CDP, "p", none, "b", "0.0.0.0")}, nil, "0 1"},
		"one on two ports of a LAG":            {[]neighborState{says(topology.LLDP, "p", one, "ap"), says(topology.LLDP, "q", one, "ap")}, nil, "0 0"},
		"two of a kind on two ports":           {[]neighborState{says(topology.LLDP, "p", none, "ap"), says(topology.CDP, "q", none, "ap")}, nil, "0 1"},
		"a switch that's read, by two entries": {[]neighborState{says(topology.LLDP, "p", none, "a"), says(topology.LLDP, "p", none, "b")}, []string{"core-1", "core-1"}, "0 0"},
	} {
		if c.resolved == nil {
			c.resolved = make([]string, len(c.list))
		}
		var got []string
		for _, id := range oneMachine(c.list, c.resolved) {
			got = append(got, strings.TrimPrefix(id, "machine "))
		}
		if s := strings.Join(got, " "); s != c.want {
			t.Errorf("%s: %s, want %s", name, s, c.want)
		}
	}
}

// Once it's clear that a port is crowded, what was there before doesn't count any more.
func TestCrowdBefore(t *testing.T) {
	t.Parallel()
	at := func(minutes int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes) * time.Minute)
	}
	readings := []topology.Reading{{At: at(0), Devices: 8}, {At: at(5), Devices: 2}, {At: at(10), Devices: 8}, {At: at(15), Devices: 7}}
	for name, c := range map[string]struct {
		is   topology.Crowd
		goes bool // on being one
		left int
	}{
		"none":                         {topology.Crowd{}, false, 4},
		"open":                         {topology.Crowd{State: topology.MaybeCrowd, Since: at(10)}, false, 4},
		"since one of them":            {topology.Crowd{State: topology.IsCrowd, Since: at(0)}, false, 4},
		"since before":                 {topology.Crowd{State: topology.IsCrowd, Since: at(-5)}, true, 4},
		"clear before":                 {topology.Crowd{State: topology.IsCrowd, Since: at(-10), Sure: at(-5)}, true, 4},
		"clear with one of them":       {topology.Crowd{State: topology.IsCrowd, Since: at(10), Sure: at(10)}, true, 1},
		"since before, and clear then": {topology.Crowd{State: topology.IsCrowd, Since: at(-5), Sure: at(10)}, true, 1},
	} {
		was, left := crowdBefore(c.is, slices.Clone(readings))
		if want := (topology.Crowd{}); c.goes && was != c.is || !c.goes && was != want || len(left) != c.left {
			t.Errorf("%s: it was %v, with %d readings since", name, was, len(left))
		}
		// The first look at a switch finds eight, and one goes home.
		if is, _ := topology.Crowding(was, left, true, time.Time{}); name == "clear with one of them" && is != c.is {
			t.Errorf("%s: it becomes %v", name, is)
		}
	}
}

// A LAG has a link for as long as one of its members does, and it's as old as the oldest of theirs, on both of the switches that share it.
func TestLinkLAGs(t *testing.T) {
	t.Parallel()
	at := func(minutes int) time.Time {
		return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(minutes) * time.Minute)
	}
	type link struct {
		up    bool
		since time.Time
	}
	never := time.Time{}
	for name, c := range map[string]struct {
		a, b []link // of the members on each switch
		want link
	}{
		"one that has never lost it": {a: []link{{true, never}, {true, at(10)}}, want: link{true, never}},
		"the same, the other way":    {a: []link{{true, at(10)}, {true, never}}, want: link{true, never}},
		"both have":                  {a: []link{{true, at(10)}, {true, at(5)}}, want: link{true, at(5)}},
		"one has it no more":         {a: []link{{false, at(20)}, {true, at(5)}}, want: link{true, at(5)}},
		"neither has":                {a: []link{{false, at(20)}, {false, at(30)}}, want: link{false, at(30)}},
		"only the other switch's":    {a: []link{{false, at(20)}}, b: []link{{true, at(10)}, {true, at(5)}}, want: link{true, at(5)}},
	} {
		var interfaces []interfaceState
		for device, members := range map[string][]link{"a": c.a, "b": c.b} {
			interfaces = append(interfaces, interfaceState{device: device, port: topology.Port{Name: "lag"}})
			for i, l := range members {
				interfaces = append(interfaces, interfaceState{device: device, port: topology.Port{Name: string(rune('1' + i)), LAG: "lag"}, hasLink: true, linkUp: l.up, linkSince: l.since})
			}
		}
		one := topology.Place{Device: "a", Port: "lag"}
		linkLAGs(interfaces, map[topology.Place]topology.Place{one: one, {Device: "b", Port: "lag"}: one})
		for _, x := range interfaces {
			if got := (link{x.linkUp, x.linkSince}); !x.hasLink || got != c.want {
				t.Errorf("%s: %s %s has %v, want %v", name, x.device, x.port.Name, got, c.want)
			}
		}
	}
}

func TestSecondLookAtSwitch(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0).UTC()
	s := &switches{wiring: topology.Wire(nil), read: map[string]tablesRead{
		"access": {forwarding: at, baselineUntil: at.Add(-time.Hour)},
	}}
	on := topology.Place{Device: "access", Port: "3"}
	is := topology.Assignment{Role: topology.Uplink, LeadsOn: true, Device: "other", Reason: topology.ByAddress}
	var before lead
	for _, after := range []time.Duration{time.Second, 4 * time.Second, 4 * time.Minute, 4*time.Minute + time.Second} {
		s.read["other"] = tablesRead{forwarding: at.Add(after)}
		next, news, err := s.leads(t.Context(), on, is, "other", true, before, true, topology.Crowd{}, true, time.Time{})
		if err != nil || (news != nil) != (after >= 4*time.Minute+time.Second) {
			t.Fatalf("after %v: news %v, error %v", after, news, err)
		}
		before = next
	}
}
