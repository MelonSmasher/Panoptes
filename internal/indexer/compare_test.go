package indexer

import (
	"testing"
	"time"
)

func TestWhenToCompare(t *testing.T) {
	t.Parallel()
	noon := time.Date(2027, 1, 15, 12, 0, 0, 0, time.Local) //nolint:gosmopolitan // quiet hours are the host's
	night := noon.Add(-9 * time.Hour)
	made := noon.Add(-1000 * time.Hour)
	other := made.Add(time.Minute)
	ago := func(now time.Time, d time.Duration) *time.Time { t := now.Add(-d); return &t }
	for name, tt := range map[string]struct {
		now  time.Time
		s    standing
		want bool
	}{
		"a new installation":             {noon, standing{since: *ago(noon, time.Hour)}, false},
		"its first night":                {night, standing{since: *ago(night, 21*time.Hour)}, true},
		"this night already":             {night, standing{finished: ago(night, time.Hour)}, false},
		"the night after":                {night, standing{finished: ago(night, 23*time.Hour)}, true},
		"by day":                         {noon, standing{finished: ago(noon, 33*time.Hour)}, false},
		"not for two days":               {noon, standing{finished: ago(noon, 48*time.Hour)}, true},
		"somebody asks":                  {noon, standing{finished: ago(noon, time.Hour), requested: ago(noon, time.Second)}, true},
		"it's to be done later":          {noon, standing{finished: ago(noon, time.Hour), requested: ago(noon, -time.Hour)}, false},
		"later, by a clock ahead":        {noon, standing{finished: ago(noon, time.Hour), requested: ago(noon, -99*time.Hour)}, true},
		"the same queue":                 {noon, standing{finished: ago(noon, time.Hour), queue: &made}, false},
		"the queue was lost":             {noon, standing{finished: ago(noon, time.Hour), queue: &other}, true},
		"last time, the clock was ahead": {noon, standing{finished: ago(noon, -9*time.Hour)}, true},
	} {
		if got := tt.s.due(tt.now, made); got != tt.want {
			t.Errorf("%s: due is %t", name, got)
		}
	}
}

func TestWhatIsWorthTelling(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		c    Comparison
		want bool
	}{
		"nothing":                   {Comparison{Devices: 9}, false},
		"a handful of few":          {Comparison{Devices: 40, Missing: 20}, false},
		"many of few":               {Comparison{Devices: 40, Missing: 11, Old: 5, Extra: 5}, true},
		"many, but of very many":    {Comparison{Devices: 50_000, Missing: 500}, false},
		"more of very many":         {Comparison{Devices: 50_000, Missing: 501}, true},
		"the same one again":        {Comparison{Devices: 50_000, Missing: 1, Again: 1}, true},
		"a backup, and it's mended": {Comparison{Devices: 40, Missing: 30, Ahead: 1}, false},
	} {
		if got := tt.c.worthTelling(); got != tt.want {
			t.Errorf("%s: worth telling is %t", name, got)
		}
	}
}

func TestHowADeviceDiffers(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		version int64
		s       State
		known   bool
		want    lag
	}{
		"right":                  {3, State{Version: 3}, true, upToDate},
		"missing":                {0, State{Version: 3}, true, missing},
		"old":                    {2, State{Version: 3}, true, old},
		"ahead":                  {4, State{Version: 3}, true, ahead},
		"gone":                   {3, State{Version: 4, Gone: true}, true, extra},
		"gone here and there":    {0, State{Version: 4, Gone: true}, true, upToDate},
		"unknown":                {3, State{}, false, extra},
		"unknown here and there": {0, State{}, false, upToDate},
	} {
		if got := lagOf(tt.version, tt.s, tt.known); got != tt.want {
			t.Errorf("%s: got %d, want %d", name, got, tt.want)
		}
	}
}

func TestWhichIndexToCompare(t *testing.T) {
	t.Parallel()
	x := &Indexer{format: "new"}
	is := index{name: "v1", live: true, target: true, format: "new"}
	with := func(change func(*index)) index { i := is; change(&i); return i }
	for name, tt := range map[string]struct {
		all  []index
		want string
	}{
		"one":                        {[]index{is}, "v1"},
		"an old one is still there":  {[]index{is, {name: "v0"}}, "v1"},
		"none":                       {nil, ""},
		"another is being built":     {[]index{{name: "v2", target: true, format: "new"}, is}, ""},
		"it hasn't been checked yet": {[]index{with(func(i *index) { i.unchecked = true })}, ""},
		"it's of another version":    {[]index{with(func(i *index) { i.format = "old" })}, ""},
	} {
		if got := x.settled(tt.all); got != tt.want {
			t.Errorf("%s: got %q, want %q", name, got, tt.want)
		}
	}
}
