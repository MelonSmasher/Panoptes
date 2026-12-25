//go:build integration

package results

import (
	"context"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// parts takes "part" out of "one", with its address. since is when they were merged, or zero if they never were two.
func (w *world) parts(ip string, since time.Time) {
	w.t.Helper()
	w.exec(`DELETE FROM device_aliases WHERE old_device_id = 'part'`)
	w.exec(`UPDATE bindings SET device_id = 'part' WHERE host(ip) = $1`, ip)
	var rec *inventory.Record
	if !since.IsZero() {
		rec = &inventory.Record{Record: identity.Record{Goes: []identity.DeviceID{"part"}}}
	}
	if err := w.r.store.Update(w.t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		tx.Undoing(rec, since, w.now)
		return Parted(ctx, tx, "acme", "one", "part", rec)
	}); err != nil {
		w.t.Fatal(err)
	}
}

// merged has "part" become a part of "one".
func (w *world) merged() time.Time {
	w.t.Helper()
	w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'part', 'one', $1)`, w.now)
	w.exec(`UPDATE bindings SET device_id = 'one' WHERE device_id = 'part'`)
	return w.now
}

const partsIP = "192.0.2.11"

// trouble is what can come to a device that then gets no more ports, or none for now.
var trouble = map[string]struct {
	comes func(w *world)
	why   BlockWhy
}{
	"three usual scans in a row didn't get to their end": {func(w *world) {
		for range stoppedLooksLimit {
			w.step(day)
			w.stops(w.t.Context(), w.askAlone("one", "lan"))
		}
	}, BlockWhyStoppedAnswering},
	"it takes every connection": {func(w *world) {
		w.step(day)
		w.apply(w.blockResult(w.block("one"), cutShort, 0, nil, nil, false, true, false, false))
	}, BlockWhyTakesEverything},
	"it hung, and rests": {func(w *world) {
		w.step(day)
		w.hangs(w.block("one"))
	}, BlockWhyPaused},
}

// Two devices were one, and somebody splits them. Nobody can tell which of them it was that hung, so neither is asked again before the other.
func TestIntegrationBlocksBothKeepTroubleAfterASplit(t *testing.T) {
	t.Parallel()
	for name, c := range trouble {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("one", home, usualTwo)
			c.comes(w)
			w.device("part")
			w.bind("one", "lan", partsIP)
			w.exec(`DELETE FROM block_harm_events`) // as after 90 days
			w.parts(partsIP, time.Time{})
			for _, id := range []string{"one", "part"} {
				if why := w.whyNot(id); why != c.why {
					t.Errorf("%s: %q, want %q", id, why, c.why)
				}
			}
		})
	}
	t.Run("a part of it was off", func(t *testing.T) {
		t.Parallel()
		w := blocksWorld(t, true)
		w.comes("one", home, usualTwo)
		w.comes("was", "192.0.2.12", usualTwo)
		w.exec(`UPDATE device_block_state SET blocked_off = true, blocked_reason = 'harm_suspected', harm_count = 3 WHERE device_id = 'was'`)
		w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'was', 'one', $1)`, w.now)
		w.exec(`UPDATE bindings SET device_id = 'one'`)
		w.device("part")
		w.bind("one", "lan", partsIP)
		w.parts(partsIP, time.Time{})
		if why := w.whyNot("part"); why != BlockWhyHarmSuspected {
			t.Errorf("%q", why)
		}
	})
}

// Harm goes along with the address where it happened, too. That's the same one, and doesn't count twice.
func TestIntegrationBlocksHarmCountsOnceAfterASplit(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("one", home, usualTwo)
	w.step(day)
	w.hangs(w.block("one"))
	w.step(day + time.Hour)
	w.looksAt("one", usualTwo)
	w.step(day)
	w.hangs(w.block("one"))
	w.device("part")
	w.parts(home, time.Time{})
	w.step(time.Hour)
	w.looksAt("part", usualTwo)
	w.want("how often each was harmed", `SELECT device_id || ' ' || harm_count || ' ' || blocked_off FROM device_block_state ORDER BY 1`, "one 2 false", "part 2 false")
	if why := w.whyNot("part"); why != BlockWhyPaused {
		t.Errorf("it rests for a week: %q", why)
	}
}

// Somebody undoes a merge. Each is as it was before that, but for what has come to them since: neither is asked again because nobody knows whose
// that was.
func TestIntegrationBlocksAfterAMergeIsUndone(t *testing.T) {
	t.Parallel()
	for name, c := range trouble {
		t.Run("since then, "+name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("one", home, usualTwo)
			w.comes("part", partsIP, usualTwo)
			w.step(time.Hour)
			since := w.merged()
			w.step(day)
			w.looksAt("one", usualTwo) // what became one has to be scanned first
			c.comes(w)
			w.exec(`UPDATE block_harm_events SET ip = NULL`) // nobody knows at which address
			if why := w.whyNot("one"); why != c.why {
				t.Fatalf("while they're one: %q", why)
			}
			w.parts(partsIP, since)
			for _, id := range []string{"one", "part"} {
				if why := w.whyNot(id); why != c.why {
					t.Errorf("%s: %q, want %q", id, why, c.why)
				}
			}
		})
	}
	for _, had := range []string{"one", "part"} {
		t.Run("before that, only "+had, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("one", home, usualTwo)
			w.comes("part", partsIP, usualTwo)
			w.exec(`UPDATE device_block_state SET blocked_off = true, blocked_reason = 'stopped_answering', off_at = $2, takes_everything_at = $2, last_stopped_at = $2, last_harm_at = $2 WHERE device_id = $1`, had, w.now)
			w.step(time.Hour)
			since := w.merged()
			if why := w.whyNot("one"); why != BlockWhyStoppedAnswering {
				t.Errorf("while they're one: %q", why)
			}
			w.step(time.Hour)
			w.parts(partsIP, since)
			for _, id := range []string{"one", "part"} {
				want := BlockWhyNone
				if id == had {
					want = BlockWhyStoppedAnswering
				}
				if why := w.whyNot(id); why != want {
					t.Errorf("%s: %q, want %q", id, why, want)
				}
			}
		})
	}
}
