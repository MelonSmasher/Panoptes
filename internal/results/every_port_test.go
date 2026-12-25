package results

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/enrich/profile"
)

func TestHowLongARoundTakes(t *testing.T) {
	t.Parallel()
	if s := partSeconds(20); s < 190 || s > 200 {
		t.Errorf("a device that refuses takes %.0f s, want about three minutes", s)
	}
	if s := partSeconds(3000); s < 930 || s > 980 {
		t.Errorf("a device that says nothing takes %.0f s, want about a quarter of an hour", s)
	}
	for name, tt := range map[string]struct {
		team          team
		days, workers int
	}{
		"a few devices": {team{workers: 1, places: 4, forRounds: 2, busy: 20 * 140, need: 20 * 300}, 7, 0},
		"a hundred that say nothing: some days are left out": {team{workers: 1, places: 4, forRounds: 2, busy: 100 * 900, need: 100 * 900}, 9, 2},
		"half of the places are too few":                     {team{workers: 1, places: 4, forRounds: 2, busy: 0.5 * day24, need: 4 * day24}, 18, 4},
		"the usual scans take more than there's left":        {team{workers: 1, places: 4, forRounds: 2, busy: 2.5 * day24, need: 3 * day24}, 15, 3},
		"no time at all": {team{workers: 1, places: 4, forRounds: 2, busy: 8 * day24, need: 12 * day24}, 0, 8},
		"nobody there":   {team{}, 0, 0},
	} {
		if days, workers := tt.team.days(); days != tt.days || workers != tt.workers {
			t.Errorf("%s: %d days and %d workers, want %d and %d", name, days, workers, tt.days, tt.workers)
		}
	}
	for name, tt := range map[string]struct{ perMinute, scanned, devices, days int }{
		"200 devices":                       {1800, 200, 180, 7},
		"1,000 devices":                     {1800, 1000, 1000, 58},
		"the usual scans fill it":           {1800, 3000, 3000, 0},
		"nobody takes part":                 {1800, 3000, 0, 7},
		"a small router, at 10 connections": {600, 70, 70, 7},
	} {
		if days := throughRouters(tt.perMinute, tt.scanned, tt.devices); days != tt.days {
			t.Errorf("%s: %d days, want %d", name, days, tt.days)
		}
	}
	if n := perHour(100, 7); n < 38_900 || n > 39_100 {
		t.Errorf("100 devices make %d connections an hour", n)
	}
	if n := perHour(100, 0); n != 0 {
		t.Errorf("no round makes %d connections an hour", n)
	}
}

func TestWhenADeviceIsDone(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	at := func(days float64) *time.Time {
		v := now.Add(-time.Duration(days * 24 * float64(time.Hour)))
		return &v
	}
	whole := func(days ...float64) map[int]covered {
		have := map[int]covered{}
		for i, d := range days {
			_, last := profile.BlockBounds(i)
			have[i] = covered{to: int(last), began: at(d), at: at(d)}
		}
		return have
	}
	for name, tt := range map[string]struct {
		have      map[int]covered
		low, high float64 // in days from now
	}{
		"one part, this morning":          {whole(0.25), 5.7, 5.8},
		"one a day":                       {whole(2.5, 1.5, 0.5), 3.4, 3.6},
		"every other day":                 {whole(4, 2, 0), 6.6, 6.7},
		"by hand, all within an hour":     {whole(0.04, 0.02, 0), 3.9, 4.1},
		"nothing for a long time":         {whole(30, 29), 1, 1},
		"250 a day, for ten days":         {map[int]covered{0: {to: 2500, began: at(9), at: at(0)}}, 250, 255},
		"250 on its first day, of course": {map[int]covered{0: {to: 250, began: at(0), at: at(0)}}, 260, 263},
	} {
		if got := doneBy(tt.have, now).Sub(now).Hours() / 24; got < tt.low-0.001 || got > tt.high+0.001 {
			t.Errorf("%s: in %.2f days, want %.1f to %.1f", name, got, tt.low, tt.high)
		}
	}
	if !doneBy(nil, now).IsZero() || !doneBy(whole(6, 5, 4, 3, 2, 1, 0), now).IsZero() {
		t.Error("without anything to go by, or with nothing left, there's still a day")
	}
}
