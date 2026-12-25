package single

import (
	"math"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func num(n int64) *pb.Cell { return &pb.Cell{Value: &pb.Cell_Number{Number: n}} }
func TestSupplyLevels(t *testing.T) {
	for _, tt := range []struct {
		class, kind, unit, level, max int64
		want                          string
	}{
		{3, 3, 19, 12, -1, "12 %"}, {3, 21, 13, 12, 24, "50 %"}, {3, 5, 19, 0, 0, "0 %"}, {3, 6, 19, 100, 0, "100 %"}, {3, 7, 19, -3, 0, "Some left"},
		{3, 3, 19, -2, 0, "Unknown"}, {3, 3, 19, -1, 0, "Other"}, {4, 3, 19, 50, 100, ""}, {3, 9, 19, 50, 100, ""}, {3, 3, 19, 101, 200, ""}, {3, 3, 13, 3, 0, ""}, {3, 3, 13, 4, 3, ""}, {3, 3, 2, 2, 3, ""}, {3, 3, 19, -4, 0, ""},
	} {
		r := row{"prtMarkerSuppliesClass": num(tt.class), "prtMarkerSuppliesType": num(tt.kind), "prtMarkerSuppliesSupplyUnit": num(tt.unit), "prtMarkerSuppliesLevel": num(tt.level), "prtMarkerSuppliesMaxCapacity": num(tt.max)}
		if got := supply(r).Value; got != tt.want {
			t.Errorf("%+v got %q", tt, got)
		}
	}
	const big = "Too large for this device to report"
	for _, tt := range []struct {
		typ              string
		size, used, unit int64
		want             string
	}{
		{"4", 100, 91, 1, "91 % full"}, {"2", 100, 63, 1, "63 % used, with cache"}, {"3", 100, 5, 1, ""}, {"4", math.MaxInt32, 2, 1, big}, {"4", 2, 2, math.MaxInt64, big}, {"4", 0, 0, 1, ""}, {"4", 1, -1, 1, ""}, {"4", 1, 2, 1, ""}, {"4", 1, 1, 0, ""},
	} {
		r := row{"hrStorageType": {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1." + tt.typ}}, "hrStorageSize": num(tt.size), "hrStorageUsed": num(tt.used), "hrStorageAllocationUnits": num(tt.unit)}
		if got := storage(r).Value; got != tt.want {
			t.Errorf("%+v got %q", tt, got)
		}
	}
	for _, tt := range []struct {
		name string
		n    int64
		want string
	}{
		{"upsOutputSource", 5, "On battery"}, {"upsOutputSource", 8, ""}, {"upsEstimatedMinutesRemaining", 0, ""}, {"upsEstimatedMinutesRemaining", 34, "About 34 min"}, {"upsEstimatedChargeRemaining", 101, ""}, {"upsEstimatedChargeRemaining", 0, "0 %"}, {"upsSecondsOnBattery", 720, "At least 12 min"}, {"sysUpTime", 6000, "1 minute"}, {"upsBatteryStatus", 4, "Depleted"},
	} {
		if got := scalar(tt.name, row{tt.name: num(tt.n)}).Value; got != tt.want {
			t.Errorf("%+v got %q", tt, got)
		}
	}
}

func TestObservationLimits(t *testing.T) {
	now := time.Now()
	issued := now.Add(-8 * 24 * time.Hour)
	for _, tt := range []struct {
		at, issued time.Time
		ok         bool
	}{
		{now.Add(-7 * 24 * time.Hour), issued, true}, {now.Add(-7*24*time.Hour - time.Second), issued, false},
		{now.Add(time.Minute), issued, true}, {now.Add(time.Minute + time.Second), issued, false},
		{now, now, true}, {now, now.Add(time.Second), false},
	} {
		if valid(tt.at, tt.issued, now) != tt.ok {
			t.Errorf("at %v, issued %v, want %v", tt.at, tt.issued, tt.ok)
		}
	}
}

func TestFullIndexAndColor(t *testing.T) {
	g := &pb.Group{MibObject: "prtMarkerSuppliesTable"}
	for _, device := range []uint32{1, 2} {
		for column, n := range map[string]int64{"Class": 3, "Type": 3, "SupplyUnit": 19, "Level": int64(device) * 10, "MarkerIndex": 1, "ColorantIndex": 2} {
			c := num(n)
			c.Column = "prtMarkerSupplies" + column
			c.Index = []uint32{device, 1}
			g.Cells = append(g.Cells, c)
		}
	}
	got := measure(g, map[colorKey]string{{1, 1, 2}: "Black", {2, 1, 2}: "Cyan"})
	if len(got) != 2 || got[0].Label != "Black toner" || got[0].Value != "10 %" || got[1].Label != "Cyan toner" || got[1].Value != "20 %" {
		t.Fatalf("%+v", got)
	}
	g.Cells = append(g.Cells, g.Cells[0])
	if validCells(g) {
		t.Fatal("repeated column")
	}
	g.Cells = g.Cells[:1]
	g.Cells[0].Index = []uint32{1}
	if validCells(g) {
		t.Fatal("short index")
	}
	g.Cells[0].Index = []uint32{1, 1}
	g.Cells[0].Column = "private"
	if validCells(g) {
		t.Fatal("nonstandard column")
	}
}

func TestMarkerUnitsAndUntrustedSerial(t *testing.T) {
	for _, tt := range []struct {
		unit int64
		want string
	}{{7, "Impressions"}, {8, "Sheets"}, {4, ""}} {
		group := &pb.Group{MibObject: "prtMarkerTable"}
		for col, value := range map[string]int64{"prtMarkerCounterUnit": tt.unit, "prtMarkerLifeCount": 48210} {
			c := num(value)
			c.Column = col
			c.Index = []uint32{1, 1}
			group.Cells = append(group.Cells, c)
		}
		got := Measure(group)
		if tt.want == "" && len(got) == 0 {
			continue
		}
		if len(got) != 1 || got[0].Label != tt.want || got[0].Value != "48,210" {
			t.Fatalf("unit %d: %+v", tt.unit, got)
		}
	}
	g := &pb.Group{MibObject: "prtGeneralTable", Cells: []*pb.Cell{{Column: "prtGeneralSerialNumber", Index: []uint32{1}, Value: &pb.Cell_Text{Text: "A\u202eB\x00C"}}}}
	if got := Measure(g); len(got) != 1 || got[0].Value != "ABC" {
		t.Fatal(got)
	}
	g.Cells[0].Column = "sysName"
	if got := Measure(g); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestGroupReplacement(t *testing.T) {
	s := snapshot{Stamps: map[string]stamp{}, Readings: map[string][]byte{}}
	first := time.Now()
	c := num(48)
	c.Column = "upsEstimatedChargeRemaining"
	g := &pb.Group{MibObject: c.Column, Complete: true, Cells: []*pb.Cell{c}, Sequence: 1}
	if err := s.replace(g, first); err != nil {
		t.Fatal(err)
	}
	old := string(s.Readings[c.Column])
	g.Cells = nil
	g.Complete = false
	g.Sequence++
	if err := s.replace(g, first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if string(s.Readings[c.Column]) != old || !s.Stamps[c.Column].At.Equal(first) {
		t.Fatal("partial read refreshed the old measurement")
	}
	g.Complete = true
	g.Sequence++
	if err := s.replace(g, first.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if string(s.Readings[c.Column]) == old || s.Stamps[c.Column].Sequence != 3 {
		t.Fatal("complete empty group kept old value")
	}
}

func TestRestart(t *testing.T) {
	s := snapshot{Stamps: map[string]stamp{}, Readings: map[string][]byte{}}
	c := num(40000)
	c.Column = "sysUpTime"
	at := time.Now()
	g := &pb.Group{MibObject: c.Column, Complete: true, Cells: []*pb.Cell{c}, Sequence: 1, ObservedAt: timestamppb.New(at)}
	if err := s.replace(g, at); err != nil {
		t.Fatal(err)
	}
	groups := map[string]*pb.Group{c.Column: g}
	if s.restarted(groups) {
		t.Fatal("same uptime")
	}
	for _, step := range []struct {
		ticks   int64
		delta   time.Duration
		restart bool
	}{
		{7000, 10 * time.Second, true}, {5000, 20 * time.Second, true}, {5100, 5 * time.Minute, false}, {math.MaxUint32, time.Minute, false}, {0, time.Second, true},
	} {
		at = at.Add(step.delta)
		g.ObservedAt = timestamppb.New(at)
		c.Value = &pb.Cell_Number{Number: step.ticks}
		if s.restarted(groups) != step.restart {
			t.Errorf("ticks %d after %s, expected restart %v", step.ticks, step.delta, step.restart)
		}
		if err := s.replace(g, at); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBarsUseTheUnroundedLevel(t *testing.T) {
	r := row{"prtMarkerSuppliesClass": num(3), "prtMarkerSuppliesType": num(3), "prtMarkerSuppliesSupplyUnit": num(13), "prtMarkerSuppliesMaxCapacity": num(1000), "prtMarkerSuppliesLevel": num(149)}
	if l := supply(r); l.Percent == nil || *l.Percent != 14.9 || l.Value != "15 %" {
		t.Fatal(l)
	}
	r["prtMarkerSuppliesLevel"] = num(-3)
	if supply(r).Percent != nil {
		t.Fatal("invented a bar for Some left")
	}
	disk := row{"hrStorageType": {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, "hrStorageSize": num(1000), "hrStorageUsed": num(901), "hrStorageAllocationUnits": num(4096)}
	if l := storage(disk); l.Percent == nil || *l.Percent != 90.1 {
		t.Fatal(l)
	}
	disk["hrStorageSize"] = num(math.MaxInt32)
	if storage(disk).Percent != nil {
		t.Fatal("invented a bar for an unreportable size")
	}
}

func TestReportedFields(t *testing.T) {
	if got := scalar("upsSecondsOnBattery", row{"upsSecondsOnBattery": num(5)}).Value; got != "Less than 1 min" {
		t.Error(got)
	}
	for _, label := range []string{"/dev", "/sys/fs", "/proc", "/run", "/tmp", "/tmp/sub"} {
		got := storage(row{"hrStorageType": {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, "hrStorageSize": num(1 << 22), "hrStorageUsed": num(42), "hrStorageAllocationUnits": num(4096), "hrStorageDescr": {Value: &pb.Cell_Text{Text: label}}})
		if !got.Other {
			t.Error(label)
		}
	}
	if validCells(&pb.Group{MibObject: "hrStorageTable", Cells: []*pb.Cell{{Index: []uint32{1}, Column: "hrStorageType", Value: &pb.Cell_Text{Text: "disk"}}}}) {
		t.Error("text in OID column")
	}
}

func TestUnknownColor(t *testing.T) {
	for _, name := range []string{"unknown", "Other", "UNKNOWN"} {
		g := &pb.Group{Cells: []*pb.Cell{{Column: "prtMarkerColorantValue", Index: []uint32{1, 1}, Value: &pb.Cell_Text{Text: name}}}}
		if len(colorants(g)) != 0 {
			t.Errorf("used %q as a color", name)
		}
	}
}
