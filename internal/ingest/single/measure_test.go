package single

import (
	"math"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	cfg "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	pb "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func num(n int64) *pb.Cell { return &pb.Cell{Value: &pb.Cell_Number{Number: n}} }
func TestSupplyLevels(t *testing.T) {
	for _, tt := range []struct {
		class, kind, unit, level, max int64
		want                          string
	}{
		{3, 3, 19, 12, -1, "12%"}, {3, 21, 13, 12, 24, "50%"}, {3, 5, 19, 0, 0, "0%"}, {3, 6, 19, 100, 0, "100%"}, {3, 7, 19, -3, 0, "Some left"},
		{3, 3, 19, -2, 0, "Unknown"}, {3, 3, 19, -1, 0, "Other"}, {4, 3, 19, 50, 100, ""}, {3, 9, 19, 50, 100, ""}, {3, 3, 19, 101, 200, "100%"}, {3, 3, 19, 121, 200, ""}, {3, 3, 13, 3, 0, ""}, {3, 3, 13, 4, 3, ""}, {3, 3, 2, 2, 3, "67%"}, {3, 3, 19, -4, 0, ""},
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
		{"4", 100, 91, 1, "91% full"}, {"2", 100, 63, 1, "63% used, with cache"}, {"3", 100, 5, 1, ""}, {"4", math.MaxInt32, 2, 1, big}, {"4", 2, 2, math.MaxInt64, big}, {"4", 0, 0, 1, ""}, {"4", 1, -1, 1, ""}, {"4", 1, 2, 1, ""}, {"4", 1, 1, 0, ""},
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
		{"upsOutputSource", 5, "On battery"}, {"upsOutputSource", 8, ""}, {"upsEstimatedMinutesRemaining", 0, "Less than 1 min"}, {"upsEstimatedMinutesRemaining", 34, "About 34 min"}, {"upsEstimatedChargeRemaining", 101, ""}, {"upsEstimatedChargeRemaining", 0, "0%"}, {"upsSecondsOnBattery", 720, "At least 12 min"}, {"sysUpTime", 6000, "1 minute"}, {"upsBatteryStatus", 4, "Depleted"},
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
	if len(got) != 2 || got[0].Label != "Black toner" || got[0].Value != "10%" || got[1].Label != "Cyan toner" || got[1].Value != "20%" {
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
	if l := supply(r); l.Percent == nil || *l.Percent != 14.9 || l.Value != "15%" {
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

func TestPreviewSaysWhatThePageWill(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	n := func(column string, v int64, index ...uint32) *pb.Cell {
		return &pb.Cell{Index: index, Column: column, Value: &pb.Cell_Number{Number: v}}
	}
	text := func(column, v string, index ...uint32) *pb.Cell {
		return &pb.Cell{Index: index, Column: column, Value: &pb.Cell_Text{Text: v}}
	}
	// The colour is in a table of its own, and only the page puts them together.
	got, err := Preview(cfg.SingleDevice_KIND_PRINTER, []*pb.Group{
		{MibObject: "prtMarkerColorantTable", Complete: true, Cells: []*pb.Cell{n("prtMarkerColorantMarkerIndex", 1, 1, 1), text("prtMarkerColorantValue", "cyan", 1, 1)}},
		{MibObject: "prtMarkerSuppliesTable", Complete: true, Cells: []*pb.Cell{
			n("prtMarkerSuppliesMarkerIndex", 1, 1, 1), n("prtMarkerSuppliesColorantIndex", 1, 1, 1), n("prtMarkerSuppliesClass", 3, 1, 1), n("prtMarkerSuppliesType", 3, 1, 1),
			text("prtMarkerSuppliesDescription", "Toner", 1, 1), n("prtMarkerSuppliesSupplyUnit", 19, 1, 1), n("prtMarkerSuppliesMaxCapacity", 100, 1, 1), n("prtMarkerSuppliesLevel", 12, 1, 1),
		}},
	}, now)
	if err != nil || len(got) != 1 || got[0].Label != "Cyan toner" || got[0].Value != "12%" || got[0].Percent == nil || got[0].Stale {
		t.Errorf("a printer: %+v, %v", got, err)
	}
	got, err = Preview(cfg.SingleDevice_KIND_UPS, []*pb.Group{{MibObject: "upsOutputSource", Complete: true}, {MibObject: "sysUpTime", Complete: true, Cells: []*pb.Cell{n("sysUpTime", 6000)}}}, now)
	if err != nil || len(got) != 2 || got[0].Object != "poll" || got[0].Value != "This device reports no standard UPS readings." {
		t.Errorf("a battery backup without the standard: %+v, %v", got, err)
	}
	if _, err := Preview(cfg.SingleDevice_KIND_UPS, []*pb.Group{{MibObject: "hrStorageTable", Complete: true}}, now); err == nil {
		t.Error("an answer about something else was taken")
	}
}

func TestAnswersAs(t *testing.T) {
	group := func(name string, complete bool, cells ...*pb.Cell) map[string]*pb.Group {
		return map[string]*pb.Group{name: {MibObject: name, Complete: complete, Cells: cells}}
	}
	cell := func(column string, v int64, index ...uint32) *pb.Cell {
		return &pb.Cell{Index: index, Column: column, Value: &pb.Cell_Number{Number: v}}
	}
	disk := func(typ string) []*pb.Cell {
		return []*pb.Cell{
			{Index: []uint32{1}, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1." + typ}},
			cell("hrStorageAllocationUnits", 4096, 1), cell("hrStorageSize", 1000, 1), cell("hrStorageUsed", 100, 1),
		}
	}
	for _, tt := range []struct {
		what   string
		kind   cfg.SingleDevice_Kind
		groups map[string]*pb.Group
		want   bool
	}{
		{"a battery backup", cfg.SingleDevice_KIND_UPS, group("upsOutputSource", true, cell("upsOutputSource", 3)), true},
		{"one without the standard", cfg.SingleDevice_KIND_UPS, group("upsOutputSource", true), false},
		{"half an answer", cfg.SingleDevice_KIND_UPS, group("upsOutputSource", false, cell("upsOutputSource", 3)), false},
		{"only that it runs", cfg.SingleDevice_KIND_UPS, group("sysUpTime", true, cell("sysUpTime", 100)), false},
		{"a printer", cfg.SingleDevice_KIND_PRINTER, group("prtMarkerTable", true, cell("prtMarkerCounterUnit", 7, 1, 1), cell("prtMarkerLifeCount", 9, 1, 1)), true},
		{"a disk", cfg.SingleDevice_KIND_STORAGE, group("hrStorageTable", true, disk("4")...), true},
		{"only memory", cfg.SingleDevice_KIND_STORAGE, group("hrStorageTable", true, disk("2")...), false},
	} {
		if got := answersAs(tt.kind, tt.groups); got != tt.want {
			t.Errorf("%s: %t, want %t", tt.what, got, tt.want)
		}
	}
}

func TestRealDeviceQuirksMeasure(t *testing.T) {
	t.Run("supply units other(1) and unknown(2) count as share when max > 0", func(t *testing.T) {
		for _, tt := range []struct {
			unit, level, max int64
			want             string
		}{
			{1, 12, 100, "12%"},
			{2, 2, 3, "67%"},
			{1, 12, 0, ""},
			{2, 12, -2, ""},
		} {
			r := row{
				"prtMarkerSuppliesClass":       num(3),
				"prtMarkerSuppliesType":        num(3),
				"prtMarkerSuppliesSupplyUnit":  num(tt.unit),
				"prtMarkerSuppliesMaxCapacity": num(tt.max),
				"prtMarkerSuppliesLevel":       num(tt.level),
				"prtMarkerSuppliesDescription": {Value: &pb.Cell_Text{Text: "Black Cartridge"}},
			}
			l := supply(r)
			if l.Value != tt.want {
				t.Errorf("unit=%d level=%d max=%d: got %q, want %q", tt.unit, tt.level, tt.max, l.Value, tt.want)
			}
			if tt.want != "" && (l.Percent == nil || l.Field != "toner") {
				t.Errorf("unit=%d: expected percent and toner field, got %+v", tt.unit, l)
			}
		}
	})

	t.Run("container and snap mounts fold into Other disks", func(t *testing.T) {
		diskRow := func(label string) Line {
			return storage(row{
				"hrStorageType":            {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}},
				"hrStorageSize":            num(1 << 22),
				"hrStorageUsed":            num(100),
				"hrStorageAllocationUnits": num(4096),
				"hrStorageDescr":           {Value: &pb.Cell_Text{Text: label}},
			})
		}
		for _, label := range []string{
			"/var/lib/docker", "/var/lib/docker/overlay2/layer",
			"/var/lib/containerd", "/var/lib/containerd/io.containerd.snapshotter",
			"/mnt/.ix-apps", "/mnt/.ix-apps/app_mounts/db",
			"/volume1/@docker", "/volume2/@docker/btrfs",
			"/snap", "/snap/core22/100",
		} {
			if got := diskRow(label); !got.Other {
				t.Errorf("%q: expected Other=true", label)
			}
		}
		for _, label := range []string{"/volume1/data", "/snapshots", "/volume1/backups/@docker", "/var/lib/postgresql"} {
			if got := diskRow(label); got.Other {
				t.Errorf("%q: expected Other=false", label)
			}
		}
	})

	t.Run("up to 20 percent over max or size clamps to 100 percent", func(t *testing.T) {
		for _, tt := range []struct {
			used int64
			want string
		}{
			{1050, "100% full"},
			{1200, "100% full"},
			{1201, ""},
		} {
			l := storage(row{
				"hrStorageType":            {Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}},
				"hrStorageSize":            num(1000),
				"hrStorageUsed":            num(tt.used),
				"hrStorageAllocationUnits": num(4096),
			})
			if l.Value != tt.want {
				t.Errorf("disk used=%d/1000: got %q, want %q", tt.used, l.Value, tt.want)
			}
			if tt.want != "" && (l.Percent == nil || *l.Percent != 100) {
				t.Errorf("disk used=%d/1000: got percent %v, want 100", tt.used, l.Percent)
			}
		}
		for _, tt := range []struct {
			unit, level, max int64
			want             string
		}{
			{13, 1150, 1000, "100%"},
			{13, 1200, 1000, "100%"},
			{13, 1201, 1000, ""},
			{19, 120, 100, "100%"},
			{19, 121, 100, ""},
		} {
			l := supply(row{
				"prtMarkerSuppliesClass":       num(3),
				"prtMarkerSuppliesType":        num(3),
				"prtMarkerSuppliesSupplyUnit":  num(tt.unit),
				"prtMarkerSuppliesMaxCapacity": num(tt.max),
				"prtMarkerSuppliesLevel":       num(tt.level),
			})
			if l.Value != tt.want {
				t.Errorf("supply unit=%d level=%d/%d: got %q, want %q", tt.unit, tt.level, tt.max, l.Value, tt.want)
			}
			if tt.want != "" && (l.Percent == nil || *l.Percent != 100) {
				t.Errorf("supply unit=%d level=%d/%d: got percent %v, want 100", tt.unit, tt.level, tt.max, l.Percent)
			}
		}
	})

	t.Run("zero minutes left emits runtime 0 when present and nothing when absent", func(t *testing.T) {
		g := &pb.Group{
			MibObject: "upsEstimatedMinutesRemaining",
			Complete:  true,
			Cells:     []*pb.Cell{{Column: "upsEstimatedMinutesRemaining", Value: &pb.Cell_Number{Number: 0}}},
		}
		got := Measure(g)
		if len(got) != 1 || got[0].Value != "Less than 1 min" || got[0].Field != "runtime" || got[0].Number == nil || *got[0].Number != 0 {
			t.Fatalf("Measure(0 min): got %+v", got)
		}
		empty := &pb.Group{MibObject: "upsEstimatedMinutesRemaining", Complete: true}
		if got := Measure(empty); len(got) != 0 {
			t.Fatalf("Measure(empty): got %+v, want empty", got)
		}
	})
}

// An eye from before it knew that sends 0 on mains, too.
func TestNoTimeLeftOnlyCountsOnBattery(t *testing.T) {
	for _, c := range []struct {
		source int64
		want   string
	}{{3, "Not reported"}, {5, "Less than 1 min"}, {0, "Not reported"}} {
		number := func(name string, n int64) *pb.Group {
			return &pb.Group{MibObject: name, Complete: true, Cells: []*pb.Cell{{Column: name, Value: &pb.Cell_Number{Number: n}}}}
		}
		groups := []*pb.Group{number("upsEstimatedMinutesRemaining", 0)}
		if c.source > 0 {
			groups = append(groups, number("upsOutputSource", c.source))
		}
		got, err := Preview(cfg.SingleDevice_KIND_UPS, groups, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range got {
			if r.Object == "upsEstimatedMinutesRemaining" && r.Value != c.want {
				t.Errorf("0 minutes with the output source %d: %q, want %q", c.source, r.Value, c.want)
			}
		}
	}
}

// What isn't valid is refused, also if it would have been dropped.
func TestPreviewLooksBeforeItDrops(t *testing.T) {
	g := &pb.Group{MibObject: "upsEstimatedMinutesRemaining", Complete: true, Cells: []*pb.Cell{{Index: []uint32{7}, Column: "upsEstimatedMinutesRemaining", Value: &pb.Cell_Number{Number: 0}}}}
	if got, err := Preview(cfg.SingleDevice_KIND_UPS, []*pb.Group{g}, time.Now()); err == nil {
		t.Errorf("a scalar with an index gave %+v", got)
	}
}

// A page that shows some of the disks says how many it doesn't.
func TestDisksThatAreLeftOut(t *testing.T) {
	disk := []*pb.Cell{
		{Index: []uint32{1}, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, {Index: []uint32{1}, Column: "hrStorageDescr", Value: &pb.Cell_Text{Text: "/mnt/tank"}},
		{Index: []uint32{1}, Column: "hrStorageAllocationUnits", Value: &pb.Cell_Number{Number: 4096}}, {Index: []uint32{1}, Column: "hrStorageSize", Value: &pb.Cell_Number{Number: 1 << 30}},
		{Index: []uint32{1}, Column: "hrStorageUsed", Value: &pb.Cell_Number{Number: 1 << 29}},
	}
	for left, want := range map[uint32]string{0: "", 1: "One more disk isn’t shown, and no alert watches it. ", 1148: "1,148 more disks aren’t shown, and no alert watches them. "} {
		got, err := Preview(cfg.SingleDevice_KIND_STORAGE, []*pb.Group{{MibObject: "hrStorageTable", Complete: true, Cells: disk, LeftOut: left}}, time.Now())
		if err != nil || len(got) == 0 || got[0].Label != "/mnt/tank" {
			t.Fatalf("%+v, %v", got, err)
		}
		said := ""
		for _, r := range got {
			if r.Object == "poll" {
				said = r.Value
			}
		}
		if !strings.HasPrefix(said, want) || (said == "") != (want == "") {
			t.Errorf("with %d left out, it says %q", left, said)
		}
	}
}

// A disk that's left out this time is still there, so what somebody has said about it stays. Without any left out, it's gone.
func TestLeftOutDisksKeepTheirChoice(t *testing.T) {
	disk := func(index uint32, path string) []*pb.Cell {
		at := []uint32{index}
		return []*pb.Cell{
			{Index: at, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: "1.3.6.1.2.1.25.2.1.4"}}, {Index: at, Column: "hrStorageDescr", Value: &pb.Cell_Text{Text: path}},
			{Index: at, Column: "hrStorageAllocationUnits", Value: &pb.Cell_Number{Number: 4096}}, {Index: at, Column: "hrStorageSize", Value: &pb.Cell_Number{Number: 1 << 30}},
			{Index: at, Column: "hrStorageUsed", Value: &pb.Cell_Number{Number: 1 << 29}},
		}
	}
	both := &pb.Group{MibObject: "hrStorageTable", Complete: true, Cells: append(disk(1, "/mnt/tank"), disk(2, "/mnt/tank/deep")...)}
	for left, want := range map[uint32]bool{1: true, 0: false} {
		s := snapshot{}
		s.updateDisks(both, false)
		d := s.Disks["[2]"]
		if d.Token == "" {
			t.Fatalf("the disks are %v", s.Disks)
		}
		d.Hidden = true
		s.Disks["[2]"] = d
		s.updateDisks(&pb.Group{MibObject: "hrStorageTable", Complete: true, Cells: disk(1, "/mnt/tank"), LeftOut: left}, false)
		s.updateDisks(both, false)
		if got := s.Disks["[2]"].Hidden; got != want {
			t.Errorf("%d were left out in between, and it's hidden: %t", left, got)
		}
	}
	// After a restart that reuses the hidden disk's old row number while leaving it out,
	// its identity keeps the choice until it fits back in at a new index.
	s := snapshot{}
	s.updateDisks(both, false)
	d := s.Disks["[2]"]
	d.Hidden = true
	s.Disks["[2]"] = d
	s.updateDisks(&pb.Group{MibObject: "hrStorageTable", Complete: true, Cells: disk(2, "/mnt/tank"), LeftOut: 1}, true)
	if s.Disks["[2]"].Hidden {
		t.Fatal("other disk at reused row number must not inherit hidden choice")
	}
	reordered := &pb.Group{MibObject: "hrStorageTable", Complete: true, Cells: append(disk(2, "/mnt/tank"), disk(9, "/mnt/tank/deep")...)}
	s.updateDisks(reordered, false)
	if !s.Disks["[9]"].Hidden {
		t.Errorf("left-out hidden disk lost its choice across restart + row reuse: %+v", s.Disks)
	}
}

func TestStorageAtTheCounterLimit(t *testing.T) {
	disk := func(index uint32, typ string, size, used, unit int64) []*pb.Cell {
		n := func(column string, v int64) *pb.Cell {
			return &pb.Cell{Index: []uint32{index}, Column: column, Value: &pb.Cell_Number{Number: v}}
		}
		return []*pb.Cell{
			{Index: []uint32{index}, Column: "hrStorageType", Value: &pb.Cell_Oid{Oid: ".1.3.6.1.2.1.25.2.1." + typ}},
			{Index: []uint32{index}, Column: "hrStorageDescr", Value: &pb.Cell_Text{Text: "Volume"}},
			n("hrStorageSize", size), n("hrStorageUsed", used), n("hrStorageAllocationUnits", unit),
		}
	}
	const limit = math.MaxInt32
	const name = "hrStorageTable"
	for _, tt := range []struct {
		what           string
		cells          []*pb.Cell
		complete, want bool
	}{
		{"fixed disk", disk(1, "4", limit, 100, 4096), true, true},
		{"both counters at the limit", disk(1, "4", limit, limit, 16384), true, true},
		{"incomplete table", disk(1, "4", limit, 100, 4096), false, false},
		{"memory with the same label", disk(1, "2", limit, 100, 4096), true, false},
		{"wrapped size", disk(1, "4", -1, 100, 4096), true, false},
		{"out of range size", disk(1, "4", limit+1, 100, 4096), true, false},
		{"out of range use", disk(1, "4", limit, limit+1, 4096), true, false},
		{"out of range unit", disk(1, "4", limit, 100, limit+1), true, false},
		{"overflow", disk(1, "4", 2, 1, math.MaxInt64), true, false},
		{"missing use", disk(1, "4", limit, 100, 4096)[:3], true, false},
	} {
		g := &pb.Group{MibObject: name, Complete: tt.complete, Cells: tt.cells}
		if got := answersAs(cfg.SingleDevice_KIND_STORAGE, map[string]*pb.Group{name: g}); got != tt.want {
			t.Errorf("%s: answers as storage = %t, want %t", tt.what, got, tt.want)
		}
		for _, l := range Measure(g) {
			if l.Percent != nil || l.Number != nil || l.Field != "" {
				t.Errorf("%s: unexpected measurement %+v", tt.what, l)
			}
		}
	}
	// A larger allocation unit can represent a 16 TiB volume exactly.
	g := &pb.Group{MibObject: name, Complete: true, Cells: append(disk(1, "4", limit, 100, 4096), disk(2, "4", 1<<30, 1<<29, 16384)...)}
	lines := Measure(g)
	if len(lines) != 2 || lines[0].Percent != nil || lines[1].Percent == nil || *lines[1].Percent != 50 || lines[1].Field != "volume" {
		t.Errorf("disk next to a saturated counter: %+v", lines)
	}
}
