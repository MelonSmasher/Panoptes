//go:build integration

package api

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"
)

// The server's clock was a year ahead when five turned a login down, and has been set right since. Neither that pause nor those refusals hold anything up
// for a year: new gear is tried, and so are those five once more. If five turn it down again, it's paused for an hour, as the first time, and not once
// more after that because of what's from the future.
func TestIntegrationAPauseFromAClockThatWasAhead(t *testing.T) {
	t.Parallel()
	y := newYard(t)
	y.press(y.list())
	refuse := func() {
		t.Helper()
		all := y.tried()
		if len(all) != 5 {
			t.Fatalf("%d are tried, want five", len(all))
		}
		for ip := range all {
			y.ends(ip, "refused")
		}
		y.tend()
		p := y.list().GetPaused()
		if len(p) != 1 || !p[0].GetSince().AsTime().Equal(y.clock.now()) || p[0].GetUntil().AsTime().Sub(p[0].GetSince().AsTime()) != time.Hour {
			t.Fatalf("it's %v, and paused are %v", y.clock.now(), p)
		}
	}
	for n := 1; n <= 5; n++ {
		ip := fmt.Sprintf("10.0.0.%d", n)
		y.there(n, ip, true)
		y.answers(ip, engineNo(n))
	}
	y.tend()
	refuse()
	y.exec(`UPDATE gear_pauses SET since = since + interval '1 year', until = until + interval '1 year'`)
	y.exec(`UPDATE gear_tries SET made_at = made_at + interval '1 year', ended_at = ended_at + interval '1 year'`)

	y.clock.advance(time.Minute)
	y.there(20, "10.0.0.20", true)
	y.answers("10.0.0.20", engineNo(20))
	y.tend()
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("once the clock is right, paused are %v", p)
	}
	if all := slices.Sorted(maps.Keys(y.tried())); !slices.Contains(all, "10.0.0.20") {
		t.Errorf("once the clock is right, %q are tried, and the new one isn't", all)
	}
	refuse()
	y.clock.advance(61 * time.Minute)
	y.tend()
	if p := y.list().GetPaused(); len(p) != 0 {
		t.Errorf("an hour later, paused are %v", p)
	}
}
