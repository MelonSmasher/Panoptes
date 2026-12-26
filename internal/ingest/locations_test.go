package ingest

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

func TestDecide(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	mac := identity.MustParseMAC("00:00:5e:00:53:21")
	w := topology.Wire([]topology.Switch{
		{Device: "a", LinksRead: at(0), Forwards: topology.ForwardsHosts, Ports: []topology.Port{{Name: "p1"}, {Name: "p2", LAG: "lag"}, {Name: "lag"}, {Name: "up"}},
			Links: []topology.Link{{Port: "up", Device: "b", Last: at(0)}}},
		{Device: "b", LinksRead: at(0), Forwards: topology.ForwardsHosts, Ports: []topology.Port{{Name: "p1"}}},
	})
	loc := func(device, port string, vlan uint32, since, last int) topology.Location {
		return topology.Location{VLAN: vlan, Place: topology.Place{Device: device, Port: port}, Since: at(since), Last: at(last)}
	}
	run := func(device, port string, vlan uint32, first, last int) topology.Run {
		return topology.Run{
			Entry: topology.Entry{MAC: mac, VLAN: vlan, Port: port}, Device: device, Span: topology.Span{First: at(first), Last: at(last)},
			Current: last == 100, Polled: at(100),
		}
	}
	minute := func(t time.Time) int { return int(t.Sub(start).Minutes()) }
	for _, c := range []struct {
		what   string
		stored []topology.Location
		found  []topology.Location
		runs   []topology.Run
		want   string
	}{
		{"new", nil, []topology.Location{loc("b", "p1", 30, 90, 100)}, []topology.Run{run("b", "p1", 30, 90, 100)}, "30:b/p1@90-100 here; ; differs"},
		{"the same as ever", []topology.Location{loc("b", "p1", 30, 0, 50)}, []topology.Location{loc("b", "p1", 30, 60, 100)}, []topology.Run{run("b", "p1", 30, 60, 100)},
			"30:b/p1@0-100 here; "},
		{"nowhere to be found", []topology.Location{loc("b", "p1", 30, 0, 50)}, nil, []topology.Run{run("b", "p1", 30, 0, 80)}, "30:b/p1@0-80 quiet; "},
		{"forgotten", []topology.Location{loc("b", "p1", 30, 0, 50)}, nil, nil, "30:b/p1@0-50 quiet; "},
		{"behind another switch all along", []topology.Location{loc("a", "up", 30, 0, 50)}, nil, []topology.Run{run("a", "up", 30, 0, 100)}, "; rewired a/up@105; differs"},
		{"on another switch, it turns out", []topology.Location{loc("a", "up", 30, 0, 50)}, []topology.Location{loc("b", "p1", 30, 60, 100)}, nil,
			"30:b/p1@60-100 quiet; rewired a/up@105; differs"},
		{"moved", []topology.Location{loc("a", "p1", 30, 0, 50)}, []topology.Location{loc("b", "p1", 30, 60, 100)}, []topology.Run{run("a", "p1", 30, 0, 55), run("b", "p1", 30, 60, 100)},
			"30:b/p1@60-100 here; moved a/p1@60; differs moved"},
		{"in another VLAN", []topology.Location{loc("b", "p1", 30, 0, 50)}, []topology.Location{loc("b", "p1", 40, 60, 100)}, []topology.Run{run("b", "p1", 40, 60, 100)},
			"40:b/p1@60-100 here; moved b/p1@60; differs vlan"},
		{"its VLAN is known at last", []topology.Location{loc("b", "p1", 0, 0, 50)}, []topology.Location{loc("b", "p1", 30, 60, 100)}, []topology.Run{run("b", "p1", 30, 60, 100)},
			"30:b/p1@0-100 here;  b/p1@105; differs"},
		{"its VLAN is no longer guessed", []topology.Location{loc("b", "p1", 4092, 0, 50)}, []topology.Location{loc("b", "p1", 0, 60, 100)}, []topology.Run{run("b", "p1", 0, 60, 100)},
			"0:b/p1@0-100 here;  b/p1@105; differs"},
		{"the port has joined a LAG", []topology.Location{loc("a", "p2", 30, 0, 50)}, []topology.Location{loc("a", "lag", 30, 0, 100)}, []topology.Run{run("a", "p2", 30, 0, 100)},
			"30:a/lag@0-100 here; ; differs"},
	} {
		var stored []located
		for _, l := range c.stored {
			stored = append(stored, located{Location: l, Switch: "s", Current: true})
		}
		m := decide(mac, stored, c.found, c.runs, w, at(105))
		var now, over []string
		for _, l := range m.now {
			state := "quiet"
			if l.Current {
				state = "here"
			}
			now = append(now, fmt.Sprintf("%d:%s/%s@%d-%d %s", l.VLAN, l.Device, l.Port, minute(l.Since), minute(l.Last), state))
		}
		for _, e := range m.ended {
			over = append(over, fmt.Sprintf("%s %s/%s@%d", e.reason, e.Device, e.Port, minute(e.at)))
		}
		got := strings.Join(now, " ") + "; " + strings.Join(over, " ")
		if m.differs {
			got += "; differs"
		}
		for _, x := range m.changes {
			if x.Moved {
				got += " moved"
			}
			if x.VLANChanged {
				got += " vlan"
			}
		}
		if got != c.want {
			t.Errorf("%s:\n  %q\nwant\n  %q", c.what, got, c.want)
		}
	}
}

func TestDecidePreservesLastKnownVLANAcrossUnknown(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	mac := identity.MustParseMAC("00:00:5e:00:53:21")
	w := topology.Wire([]topology.Switch{
		{Device: "b", LinksRead: at(0), Forwards: topology.ForwardsHosts, Ports: []topology.Port{{Name: "p1"}}},
	})
	v := view{Wiring: w, hosts: map[topology.Place]int{{Device: "b", Port: "p1"}: 1}, asked: map[topology.Place]bool{}}
	mkRun := func(vlan uint32, first, last, polled int) topology.Run {
		return topology.Run{
			Entry: topology.Entry{MAC: mac, VLAN: vlan, Port: "p1"}, Device: "b",
			Span: topology.Span{First: at(first), Last: at(last)}, Current: last == polled, Polled: at(polled),
		}
	}

	// Test after 1 hour (just past Linger) and after 48 hours (after forwarding_runs retention).
	for _, tc := range []struct {
		name           string
		t1End, t2Start int
		t2End, t3Start int
		t3End          int
		dropOldRuns    bool
	}{
		{"after 1 hour", 10, 75, 80, 90, 95, false},
		{"after 48 hours", 10, 75, 49 * 60, 49*60 + 5, 49*60 + 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Step 1: host seen in VLAN 10 on b/p1.
			runs1 := []topology.Run{mkRun(10, 0, tc.t1End, tc.t1End)}
			found1, _ := topology.Locate(runs1, v)
			m1 := decide(mac, nil, found1, runs1, w, at(tc.t1End))
			if len(m1.now) != 1 || m1.now[0].VLAN != 10 || m1.now[0].LastKnownVLAN != 0 {
				t.Fatalf("step 1: got %+v", m1.now)
			}

			// Step 2: VLAN becomes unknown (0) on b/p1 -> stored VLAN is 0 (unknown), last known
			// VLAN 10 and its confirmation time are kept apart, original Since stays, no event.
			var runs2 []topology.Run
			if !tc.dropOldRuns {
				runs2 = append(runs2, mkRun(10, 0, tc.t1End, tc.t2End))
			}
			runs2 = append(runs2, mkRun(0, tc.t2Start, tc.t2End, tc.t2End))
			found2, _ := topology.Locate(runs2, v)
			m2 := decide(mac, m1.now, found2, runs2, w, at(tc.t2End))
			if len(m2.now) != 1 || m2.now[0].VLAN != 0 || m2.now[0].LastKnownVLAN != 10 || !m2.now[0].LastKnownVLANAt.Equal(at(tc.t1End)) || !m2.now[0].Since.Equal(at(0)) {
				t.Fatalf("step 2 (10->0): now=%+v", m2.now)
			}
			if len(m2.ended) != 1 || m2.ended[0].reason != "" || !m2.differs || len(m2.changes) != 0 {
				t.Fatalf("step 2 (10->0): ended=%+v differs=%t changes=%+v", m2.ended, m2.differs, m2.changes)
			}

			// Step 2b: another unknown poll later -> stays vlan=0, LastKnownVLANAt does NOT advance.
			runs2b := []topology.Run{mkRun(0, tc.t2Start, tc.t2End+5, tc.t2End+5)}
			found2b, _ := topology.Locate(runs2b, v)
			m2b := decide(mac, m2.now, found2b, runs2b, w, at(tc.t2End+5))
			if len(m2b.now) != 1 || m2b.now[0].VLAN != 0 || m2b.now[0].LastKnownVLAN != 10 || !m2b.now[0].LastKnownVLANAt.Equal(at(tc.t1End)) || m2b.differs || len(m2b.changes) != 0 {
				t.Fatalf("step 2b (0->0): now=%+v differs=%t changes=%+v", m2b.now, m2b.differs, m2b.changes)
			}

			// Step 3a: VLAN 10 returns -> restores vlan=10, keeps original Since, no history, no event.
			runs3a := []topology.Run{mkRun(10, tc.t3Start, tc.t3End, tc.t3End)}
			found3a, _ := topology.Locate(runs3a, v)
			m3a := decide(mac, m2b.now, found3a, runs3a, w, at(tc.t3End))
			if len(m3a.now) != 1 || m3a.now[0].VLAN != 10 || m3a.now[0].LastKnownVLAN != 0 || !m3a.now[0].Since.Equal(at(0)) {
				t.Errorf("step 3a (10->0->10) now: got %+v", m3a.now)
			}
			if len(m3a.ended) != 1 || m3a.ended[0].reason != "" || !m3a.differs || len(m3a.changes) != 0 {
				t.Errorf("step 3a (10->0->10): ended=%+v differs=%t changes=%+v", m3a.ended, m3a.differs, m3a.changes)
			}

			// Step 3b: VLAN 20 arrives -> VLAN change detected (10->20), vlan=0 ended with endMoved, VLANChanged event emitted.
			runs3b := []topology.Run{mkRun(20, tc.t3Start, tc.t3End, tc.t3End)}
			found3b, _ := topology.Locate(runs3b, v)
			m3b := decide(mac, m2b.now, found3b, runs3b, w, at(tc.t3End))
			if len(m3b.now) != 1 || m3b.now[0].VLAN != 20 || m3b.now[0].LastKnownVLAN != 0 || !m3b.now[0].Since.Equal(at(tc.t3Start)) {
				t.Errorf("step 3b (10->0->20) now: got %+v", m3b.now)
			}
			if len(m3b.ended) != 1 || m3b.ended[0].VLAN != 0 || m3b.ended[0].reason != endMoved {
				t.Errorf("step 3b (10->0->20) ended: got %+v, want VLAN 0 %q", m3b.ended, endMoved)
			}
			if !m3b.differs || len(m3b.changes) != 1 || !m3b.changes[0].VLANChanged || m3b.changes[0].Moved || m3b.changes[0].From.VLAN != 10 || m3b.changes[0].To.VLAN != 20 {
				t.Errorf("step 3b (10->0->20) changes: differs=%t changes=%+v", m3b.differs, m3b.changes)
			}
		})
	}
}

// A host can be in several VLANs on one port, such as one with virtual machines. Only one of them can be remembered while the
// switch doesn't tell. The others go into the history, or nobody would ever know of them again.
func TestDecideKeepsEveryVLANOfAPortThatStopsTelling(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	at := func(minutes int) time.Time { return start.Add(time.Duration(minutes) * time.Minute) }
	mac := identity.MustParseMAC("00:00:5e:00:53:21")
	w := topology.Wire([]topology.Switch{{Device: "b", LinksRead: at(0), Forwards: topology.ForwardsHosts, Ports: []topology.Port{{Name: "p1"}}}})
	v := view{Wiring: w, hosts: map[topology.Place]int{{Device: "b", Port: "p1"}: 1}, asked: map[topology.Place]bool{}}
	run := func(vlan uint32, first, last, polled int) topology.Run {
		return topology.Run{
			Entry: topology.Entry{MAC: mac, VLAN: vlan, Port: "p1"}, Device: "b",
			Span: topology.Span{First: at(first), Last: at(last)}, Current: last == polled, Polled: at(polled),
		}
	}
	for _, last := range [][2]int{{10, 10}, {10, 5}, {5, 10}} {
		step := func(stored []located, now int, runs ...topology.Run) move {
			found, _ := topology.Locate(runs, v)
			return decide(mac, stored, found, runs, w, at(now))
		}
		both := step(nil, 10, run(10, 0, last[0], 10), run(20, 2, last[1], 10))
		if len(both.now) != 2 {
			t.Fatalf("in two VLANs: %+v", both.now)
		}
		quiet := step(both.now, 80, run(0, 75, 80, 80))
		if len(quiet.now) != 1 || quiet.now[0].VLAN != 0 || len(quiet.changes) != 0 {
			t.Fatalf("the switch doesn't tell: now %+v, changes %+v", quiet.now, quiet.changes)
		}
		var known []uint32
		for _, e := range quiet.ended {
			if e.reason != "" {
				known = append(known, e.VLAN)
			}
		}
		if known = append(known, quiet.now[0].LastKnownVLAN); len(known) != 2 || known[0]+known[1] != 30 {
			t.Errorf("seen last at %v: of VLANs 10 and 20, only %v are still known", last, known)
		}
		if back := step(quiet.now, 95, run(10, 90, 95, 95), run(20, 90, 95, 95)); len(back.now) != 2 || len(back.changes) != 0 {
			t.Errorf("it tells again: now %+v, changes %+v", back.now, back.changes)
		}
	}
}

// Somebody who gets to another VLAN at the same port was plugged in there before if any VLAN says so, in whatever order they come.
func TestKnownAtInAnotherVLAN(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	at := func(port string, vlan uint32, exact *bool) located {
		return located{Location: topology.Location{VLAN: vlan, Place: topology.Place{Device: "sw", Port: port}}, Exact: exact}
	}
	behind, exact, elsewhere := at("0/1", 30, &no), at("0/1", 40, &yes), at("0/2", 50, &yes)
	for _, c := range []struct {
		name string
		was  []located
		vlan uint32
		want uint32
	}{
		{"the exact one is last", []located{elsewhere, behind, exact}, 50, 40},
		{"the exact one is first", []located{exact, behind, elsewhere}, 50, 40},
		{"the same VLAN comes before that", []located{exact, behind}, 30, 30},
		{"only behind it", []located{elsewhere, behind}, 50, 30},
		{"only elsewhere", []located{elsewhere}, 50, 0},
	} {
		var got uint32
		if l := knownAt(c.was, at("0/1", c.vlan, nil).Location); l != nil {
			got = l.VLAN
		}
		if got != c.want {
			t.Errorf("%s: it's VLAN %d, want %d", c.name, got, c.want)
		}
	}
}

// A second VLAN still has an exact location, so there is no lookup of the last exact place
// in history. The move itself must say that the first place was exact too.
func TestMoveOutOfATemporaryCrowd(t *testing.T) {
	t.Parallel()
	at := time.Unix(1000, 0)
	from := topology.Location{Place: topology.Place{Device: "sw", Port: "0/1"}, VLAN: 30, Since: at, Last: at}
	to := topology.Location{Place: topology.Place{Device: "sw", Port: "0/2"}, VLAN: 30, Since: at.Add(time.Minute)}
	other := topology.Location{Place: topology.Place{Device: "sw", Port: "0/3"}, VLAN: 40, Since: at}
	yes, no := true, false
	old := located{Location: from, Exact: &no}
	stays := located{Location: other, Exact: &yes}
	m := move{
		was:     []located{old, stays},
		ended:   []endedLocation{{located: old}},
		now:     []located{{Location: to, Current: true}, stays},
		runs:    []topology.Run{{Device: from.Device, Entry: topology.Entry{Port: from.Port, VLAN: from.VLAN}, Span: topology.Span{First: at, Last: at}}},
		changes: []topology.Change{{From: from, To: to, Moved: true}},
	}
	s := switches{wiring: topology.Wire(nil), passed: map[topology.Place]span{from.Place: {at, at}}}
	if err := s.settleExact(t.Context(), &m); err != nil {
		t.Fatal(err)
	}
	changes, _, err := s.whatHappened(t.Context(), "device", m, topology.Location{})
	if err != nil || len(changes) != 1 || !changes[0].Moved || !m.ended[0].exact() {
		t.Errorf("move after the crowd cleared: %v, history %v, error %v", changes, m.ended, err)
	}
}
