//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// hears has an eye get an answer from every device with an address.
func (w *world) hears() {
	w.t.Helper()
	w.exec(`UPDATE bindings SET last_confirmed_alive = $1 WHERE closed_at IS NULL`, w.now)
}

// A device's only port closes for real. Every ordinary scan is refused for two weeks, and then it has.
func TestIntegrationBlocksTheOnlyPortCloses(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		// on is what happens on each day, before its scan.
		on func(w *world, day int)
		// silent is a day on which nothing answers.
		silent, unheard int
		closed          bool
	}{
		"refused on each day":           {closed: true},
		"silent in between":             {silent: 8},
		"no eye heard it for some days": {unheard: 8},
		"a block in between": {on: func(w *world, n int) {
			if n == 8 {
				w.exec(`UPDATE device_block_state SET last_block_at = $1`, w.now)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("d1", home, ports{80: {Protocol: "http"}})
			for n := range 16 {
				w.step(day)
				if c.on != nil {
					c.on(w, n)
				}
				if c.unheard == 0 || n < c.unheard-1 || n > c.unheard {
					w.hears()
				}
				j, closed := w.askAlone("d1", "lan"), []uint16{80}
				if (j.GetBlock() != nil) != (n == 0) && w.one(`SELECT count(*) FROM active_services`) == "1" { // on the first day, nobody knows yet
					t.Fatalf("day %d: a block: %v", n, j.GetBlock() != nil)
				}
				if c.silent > 0 && n == c.silent {
					closed = nil
				}
				w.apply(w.found(j, 0, complete, nil, closed, nil))
				w.clean()
				if open := w.one(`SELECT count(*) FROM active_services`); n < 14 && open != "1" {
					t.Fatalf("it has closed on day %d", n)
				}
			}
			if closed := w.one(`SELECT count(*) FROM active_services`) == "0"; closed != c.closed {
				t.Errorf("closed: %v, want %v", closed, c.closed)
			}
		})
	}
}

// off is what's told of devices that are off.
func (w *world) offAlerts() int {
	w.t.Helper()
	for _, at := range []time.Time{w.now, w.now.Add(offWaits)} { // a single device waits a day for others
		if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			return tellRoundsOff(ctx, tx, "acme", at)
		}); err != nil {
			w.t.Fatal(err)
		}
	}
	return len(w.told("d1", "device.rounds_off"))
}

// A phone that's off only because it sleeps gets another try after 30 days, twice, and nobody is told until that's over. A plug that hung,
// or a device behind a security system, waits for a person.
func TestIntegrationBlocksAPhoneIsTriedAgain(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		sleeps, heard, refused bool
		tries                  int
	}{
		"a phone":                         {sleeps: true, tries: 2},
		"a plug that hung":                {},
		"one that an eye heard meanwhile": {sleeps: true, heard: true},
		"one that refused everything":     {sleeps: true, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("d1", home, usualTwo)
			// One day it's there, and the next one it may sleep.
			days := func(n int) {
				for i := range n {
					w.step(day)
					if c.sleeps && i%2 == 0 {
						w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, nil, nil))
						continue
					}
					w.hears()
					j := w.askAlone("d1", "lan")
					w.apply(w.found(j, 0, complete, usualTwo, nil, nil))
					if j.GetBlock() != nil {
						w.goesWell(j)
					}
				}
			}
			days(10)
			// The harm: no silence of its own in the week before, so that it doesn't count as sleep.
			harm := func() {
				w.exec(`UPDATE enrichment_runs SET after_stop = true`)
				w.exec(`UPDATE device_block_state SET last_block_at = NULL`)
				w.step(day)
				w.hears()
				w.hangs(w.block("d1"))
				w.step(day)
				j := w.askAlone("d1", "lan")
				if c.heard {
					w.hears()
				}
				if c.refused {
					w.apply(w.found(j, 0, complete, nil, []uint16{22, 80}, nil))
					w.step(day)
					w.exec(`UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected'`)
					w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, usualTwo, nil, nil))
				} else {
					w.apply(w.found(j, 0, complete, nil, nil, nil))
				}
				w.clean()
				if why := w.whyNot("d1"); why != BlockWhyHarmSuspected {
					t.Fatalf("it isn't off: %q", why)
				}
			}
			tries := 0
			for harm(); tries < 5; harm() {
				if n := w.offAlerts(); (n > 0) != (tries >= c.tries) {
					t.Errorf("after %d tries, %d alerts", tries, n)
				}
				days(29)
				w.clean()
				if w.whyNot("d1") != BlockWhyHarmSuspected {
					t.Fatal("it's tried again too early")
				}
				days(5)
				w.clean()
				if w.whyNot("d1") == BlockWhyHarmSuspected {
					break
				}
				tries++
				days(2)
			}
			if tries != c.tries {
				t.Errorf("it was tried again %d times, want %d", tries, c.tries)
			}
		})
	}
}
