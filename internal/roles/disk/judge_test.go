package disk

import (
	"math"
	"testing"
	"time"
)

const gb = 1 << 30

var start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// hours returns a sample for each of so many hours, on a disk of 100 GB. free says how much there is
// after so many days.
func hours(n int, free func(days float64) float64) []Sample {
	var all []Sample
	for h := range n {
		all = append(all, Sample{
			At: start.Add(time.Duration(h) * time.Hour), Holds: []string{Database}, Total: 100 * gb,
			Free: int64(free(float64(h)/24) * gb), Parts: map[string]int64{},
		})
	}
	return all
}

func TestJudge(t *testing.T) {
	t.Parallel()
	still := func(gb float64) func(float64) float64 { return func(float64) float64 { return gb } }
	losing := func(from, perDay float64) func(float64) float64 {
		return func(d float64) float64 { return from - perDay*d }
	}
	for name, tt := range map[string]struct {
		samples []Sample
		told    Level
		want    Level
		days    float64
	}{
		"enough":                    {hours(72, still(50)), Fine, Fine, math.Inf(1)},
		"one look, and enough":      {hours(1, still(50)), Fine, Fine, math.Inf(1)},
		"one look, and little":      {hours(1, still(19)), Fine, Notice, math.Inf(1)},
		"one look, and very little": {hours(1, still(9)), Fine, Urgent, math.Inf(1)},
		"slowly":                    {hours(73, losing(53, 1)), Fine, Fine, 50},
		"in ten days":               {hours(73, losing(65, 5)), Fine, Notice, 10},
		"in two days":               {hours(73, losing(125, 25)), Fine, Urgent, 2},
		"getting better":            {hours(73, losing(30, -3)), Fine, Fine, math.Inf(1)},
		// The first hours of an installation, when everything is loaded.
		"too early to tell": {hours(20, losing(90, 60)), Fine, Fine, math.Inf(1)},
		// Longer ago than a few days, things were different.
		"it was worse": {hours(240, func(d float64) float64 { return 40 + 60*math.Exp(-2*d) }), Fine, Fine, math.NaN()},
		// One backup that's written and deleted again isn't a trend.
		"an odd hour": {func() []Sample {
			all := hours(73, still(60))
			all[70].Free = 25 * gb
			return all
		}(), Fine, Fine, math.NaN()},

		// Once people know, it takes clearly more room until it's over.
		"just above the edge": {hours(1, still(21)), Notice, Notice, math.Inf(1)},
		"it was urgent":       {hours(1, still(15)), Urgent, Notice, math.Inf(1)},
		"clearly above":       {hours(1, still(30)), Urgent, Fine, math.Inf(1)},
		"in fifteen days":     {hours(73, losing(57, 3.2)), Notice, Notice, 14.8},
		"that's no news":      {hours(73, losing(57, 3.2)), Fine, Fine, 14.8},
	} {
		f := Judge(tt.samples, tt.told)
		if f.Level != tt.want {
			t.Errorf("%s: the level is %d, want %d (%.1f days)", name, f.Level, tt.want, f.Days)
		}
		if !math.IsNaN(tt.days) && math.Abs(f.Days-tt.days) > 0.1 && f.Days != tt.days {
			t.Errorf("%s: %.2f days, want %.2f", name, f.Days, tt.days)
		}
	}
}

func TestWhatGrowsFastest(t *testing.T) {
	t.Parallel()
	all := hours(73, func(d float64) float64 { return 60 - 3*d })
	for i := range all {
		d := float64(i) / 24
		all[i].Parts = map[string]int64{History: int64((1 + 2*d) * gb), Search: int64((5 + 0.5*d) * gb), Database: 40 * gb, Messages: int64((9 - d) * gb)}
	}
	delete(all[3].Parts, History) // it couldn't be measured then
	f := Judge(all, Fine)
	if f.Fastest != History || math.Abs(float64(f.PerDay)/gb-2) > 0.05 {
		t.Errorf("%q grows by %d a day, want the history by 2 GB", f.Fastest, f.PerDay)
	}
	// Something else fills the disk.
	for i := range all {
		all[i].Parts = map[string]int64{Database: 40 * gb}
	}
	if f := Judge(all, Fine); f.Fastest != "" || f.PerDay != 0 {
		t.Errorf("%q grows by %d a day, and nothing does", f.Fastest, f.PerDay)
	}
}

func TestALargerDiskStartsOver(t *testing.T) {
	t.Parallel()
	all := hours(73, func(d float64) float64 { return 30 - 8*d })
	for i := 70; i < len(all); i++ {
		all[i].Total, all[i].Free = 500*gb, 400*gb
	}
	if f := Judge(all, Urgent); f.Level != Fine || !math.IsInf(f.Days, 1) {
		t.Errorf("after it was enlarged, the level is %d, with %.1f days", f.Level, f.Days)
	}
}

func TestMerge(t *testing.T) {
	t.Parallel()
	got := merge(start, []space{
		{Database, 1000 * gb, 500 * gb}, {Messages, 1000 * gb, 499 * gb}, // the same, a moment later
		{Pictures, 1000 * gb, 100 * gb}, // as large, and another
		{Search, 200 * gb, 100 * gb},
	}, map[string]map[string]int64{Database: {History: 1, Database: 2}, Messages: {Messages: 3}, Pictures: {Pictures: 4}, Search: {Search: 5}})
	if len(got) != 3 || len(got[0].Holds) != 2 || got[0].Free != 499*gb || len(got[0].Parts) != 3 || got[1].Holds[0] != Pictures || got[2].Parts[Search] != 5 {
		t.Errorf("that comes to %+v", got)
	}
}
