package single

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/query"
)

func TestReadingTransitions(t *testing.T) {
	for _, test := range []struct {
		q         string
		bad, good float64
		first     bool
	}{
		{"power:battery", 5, 3, true}, {"runtime:<10", 9, 10, false}, {"ink:<15", 14.99, 15, false}, {"toner:<15", 14.99, 15, false}, {"volume:>=90", 90, 89.99, false},
	} {
		t.Run(test.q, func(t *testing.T) {
			term, mixed := query.ParseStored(test.q, 7).ReadingRule()
			if mixed || term.Field == nil {
				t.Fatal("reading not recognized")
			}
			at := time.Now()
			var s State
			var prev time.Time
			poll := func(n *float64) {
				at = at.Add(time.Minute)
				s.observe(term, Line{Number: n}, prev, at, at, 2*time.Minute, 0)
				prev = at
			}
			poll(&test.bad)
			if s.Pending != test.first {
				t.Fatal(s)
			}
			poll(nil)
			poll(&test.bad)
			if s.Pending != test.first {
				t.Fatal("missing did not break streak", s)
			}
			at = at.Add(3 * time.Minute)
			poll(&test.bad)
			if s.Pending != test.first {
				t.Fatal("expired streak", s)
			}
			poll(&test.bad)
			poll(&test.good)
			poll(nil)
			poll(&test.good)
			if !s.Pending || !s.Active {
				t.Fatal("missing rearmed", s)
			}
			poll(&test.good)
			if !s.Pending || s.Active {
				t.Fatal("lost pending", s)
			}
			s.Pending = false
			poll(&test.bad)
			poll(&test.bad)
			if !s.Pending {
				t.Fatal("did not rearm", s)
			}
		})
	}
}

func TestReadingDiskIdentity(t *testing.T) {
	g := &pb.Group{MibObject: "hrStorageTable", Complete: true}
	for i := uint32(1); i <= 3; i++ {
		typ := "4"
		if i == 3 {
			typ = "2"
		}
		for name, c := range map[string]*pb.Cell{"hrStorageType": {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1." + typ}}, "hrStorageDescr": {Value: &pb.Cell_Text{Text: "Data"}}, "hrStorageUsed": num(90), "hrStorageSize": num(100), "hrStorageAllocationUnits": num(4096)} {
			c.Column = name
			c.Index = []uint32{i}
			g.Cells = append(g.Cells, c)
		}
	}
	var s snapshot
	s.updateDisks(g, false)
	a, b := s.Disks["[1]"], s.Disks["[2]"]
	if len(s.Disks) != 2 || a.Token == "" || a.Token == b.Token {
		t.Fatal(s.Disks)
	}
	a.Hidden = true
	s.Disks["[1]"] = a
	s.updateDisks(g, false)
	if s.Disks["[1]"] != a || s.Disks["[2]"] != b {
		t.Fatal(s.Disks)
	}
	raw, err := proto.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1800000000, 0)
	s.Stamps = map[string]Stamp{g.MibObject: {At: at}}
	s.Readings = map[string][]byte{g.MibObject: raw}
	out, _, next, err := s.project(3, at)
	if err != nil || out == nil || len(out.Volume) != 1 || next == nil || !next.Equal(at.Add(10*time.Minute)) {
		t.Fatal(out, next, err)
	}
	out, _, _, err = s.project(3, at.Add(10*time.Minute))
	if err != nil || len(out.Volume) != 0 || out.Stale != "" {
		t.Fatal(out, err)
	}
	out, _, _, err = s.project(3, at.Add(25*time.Minute))
	if err != nil || out.Stale != "stale" {
		t.Fatal(out, err)
	}
	for _, c := range g.Cells {
		if c.Column == "hrStorageSize" || c.Column == "hrStorageAllocationUnits" {
			c.Value = &pb.Cell_Number{Number: 8192}
		}
	}
	s.updateDisks(g, false)
	if s.Disks["[1]"] != a {
		t.Fatal("resizing unhid disk")
	}
	copyOf := snapshot{Disks: s.Disks}
	copyOf.updateDisks(g, true)
	if !copyOf.Forgotten || copyOf.Disks["[1]"].Hidden || copyOf.Disks["[1]"].Token == a.Token {
		t.Fatal("ambiguous restart", copyOf)
	}
	copyOf.updateDisks(&pb.Group{Complete: true}, false)
	if copyOf.Forgotten {
		t.Fatal("no disks remain to identify")
	}
	g.Complete = false
	g.Cells = g.Cells[5:]
	s.updateDisks(g, false)
	if s.Disks["[1]"] != a {
		t.Fatal("partial table forgot hidden disk")
	}
	g.Complete = true
	s.updateDisks(g, false)
	if len(s.Disks) != 1 || s.Disks["[2]"] != b {
		t.Fatal(s.Disks)
	}

	b.Hidden = true
	s.Disks["[2]"] = b
	for _, c := range g.Cells {
		if c.Index[0] == 2 {
			c.Index[0] = 9
		}
	}
	s.updateDisks(g, true)
	if !s.Disks["[9]"].Hidden || s.Disks["[9]"].Token == b.Token || s.From["[9]"] != "[2]" || s.Forgotten {
		t.Fatal("unique reboot", s)
	}
}
func TestPowerRecoveryAndRepeat(t *testing.T) {
	term, _ := query.ParseStored("power:battery", 7).ReadingRule()
	for _, source := range []int64{1, 2, 3, 4, 6, 7} {
		at := time.Unix(1800000000, 0)
		var s State
		poll := func(n int64, late time.Duration) {
			g := &pb.Group{MibObject: "upsOutputSource", Cells: []*pb.Cell{{Column: "upsOutputSource", Value: &pb.Cell_Number{Number: n}}}}
			l := Measure(g)[0]
			s.observe(term, l, at.Add(-time.Minute), at, at.Add(late), 2*time.Minute, time.Hour)
			at = at.Add(time.Minute)
		}
		poll(5, 15*time.Minute)
		if !s.Pending || len(s.Events) != 1 || !s.Events[0].At.Equal(at.Add(-time.Minute)) {
			t.Fatal("late cut", s)
		}
		poll(source, 0)
		poll(source, 0)
		if s.Active != (source < 3) || s.Events[0].Restored.IsZero() != (source < 3) {
			t.Fatal(source, s)
		}
		s.Pending = false
		s.Events = nil
		s.Told = at
		poll(5, 0)
		if s.Pending != (source >= 3) {
			t.Fatal("rearm", source, s)
		}
		s.Pending = false
		s.Events = nil
		s.Told = at
		poll(5, 0)
		if s.Pending {
			t.Fatal("early repeat", source)
		}
		at = at.Add(time.Hour)
		poll(5, 0)
		if !s.Pending {
			t.Fatal("repeat missing", source)
		}
	}
}

func TestReadingBriefRestoration(t *testing.T) {
	term, _ := query.ParseStored("power:battery", 7).ReadingRule()
	var s State
	at := time.Unix(1800000000, 0)
	for _, n := range []float64{5, 3, 5} {
		s.observe(term, Line{Number: &n}, at.Add(-time.Minute), at, at, 2*time.Minute, 0)
		at = at.Add(time.Minute)
	}
	if len(s.Events) != 1 || !s.Events[0].Restored.IsZero() || !s.Active {
		t.Fatal(s)
	}
}
