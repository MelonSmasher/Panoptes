//go:build integration

package results

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// ofThisVersion is a version that has it for nobody, except for the devices that the setting names.
func ofThisVersion(ctx context.Context, names ...string) context.Context {
	return context.WithValue(context.WithValue(ctx, notInThisVersion{}, true), onlyThese{}, names)
}

// agreed has somebody switch it on for these.
func (w *world) agreed(names ...string) {
	w.t.Helper()
	w.exec(`UPDATE organizations SET whole_blocks = true, every_port_names = $1, every_port_since = $2`, agreedFor(names), w.now)
}

// issueAs is issue in another version.
func (w *world) issueAs(ctx context.Context) []*enrichv1.Job {
	w.t.Helper()
	if err := w.r.issue(ctx); err != nil {
		w.t.Fatal(err)
	}
	rows, _ := w.pool.Query(ctx, `DELETE FROM outbox WHERE subject LIKE 'enrich.%' RETURNING payload`)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrichv1.Job, error) {
		var b []byte
		j := &enrichv1.Job{}
		return j, errors.Join(row.Scan(&b), proto.Unmarshal(b, j))
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return list
}

// The switch in the database is on, every device could take it, and somebody asks for each of them by hand. Parts only go to those that the
// setting names. Without any names, that's nobody, and nothing is written about it either.
func TestIntegrationOnlyTheNamedDevicesGetParts(t *testing.T) {
	t.Parallel()
	devices := map[string]string{"d1": home, "d2": "192.0.2.11", "d3": "192.0.2.12"}
	for name, c := range map[string]struct {
		setting string
		want    []string
	}{
		"nothing":              {"", nil},
		"a comma":              {" ,\n", nil},
		"one":                  {"d1", []string{"d1"}},
		"a part of one":        {"was, nobody", nil},
		"another part of it":   {"d2", nil},
		"all parts of one":     {"d2, was", []string{"d2"}},
		"one that isn't there": {"nobody", nil},
	} {
		for _, byHand := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", by hand", false: ", daily"}[byHand], func(t *testing.T) {
				t.Parallel()
				w := blocksWorld(t, !byHand)
				for id, ip := range devices {
					w.newcomer(id, ip)
				}
				w.device("was")
				w.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'was', 'd2', $1)`, w.now.Add(-time.Hour))
				ctx := ofThisVersion(t.Context(), namesIn(c.setting)...)
				w.agreed(namesIn(c.setting)...)
				var got []string
				for d := range 4 {
					w.step(day)
					w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', unnest(ARRAY['d1', 'd2', 'd3']), 'lan', $1, 'scheduled'
						ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1`, w.now)
					for range 2 { // the usual scans, and then what somebody asked for
						for _, j := range w.issueAs(ctx) {
							if j.GetBlock() != nil {
								got = append(got, j.GetDeviceId())
							}
							if j.GetBlock().GetOnly() {
								continue
							}
							if err := w.r.apply(ctx, w.found(j, 0, complete, usualTwo, nil, nil), w.now); err != nil {
								t.Fatal(err)
							}
						}
						if !byHand || d == 0 {
							continue
						}
						for id := range devices {
							err := pgx.BeginFunc(ctx, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return RequestAllPorts(ctx, tx, "acme", identity.DeviceID(id), w.now) })
							if err == nil && !slices.Contains(c.want, id) {
								t.Errorf("somebody can ask for every port of %s", id)
							}
						}
						w.step(time.Minute)
					}
				}
				for id := range devices {
					if in, err := inTrial(ctx, w.pool, "acme", id); err != nil || in != slices.Contains(c.want, id) {
						t.Errorf("%s takes part: %v, %v", id, in, err)
					}
				}
				slices.Sort(got)
				if got = slices.Compact(got); !slices.Equal(got, c.want) {
					t.Errorf("parts went to %q, want %q", got, c.want)
				}
				if len(namesIn(c.setting)) == 0 {
					w.nothingOfBlocks("without any names")
				}
			})
		}
	}
}

// All ports at once, every day, is what somebody chose for two devices. Only the one that gets them in parts now loses that.
func TestIntegrationTheOldChoiceStaysForTheOthers(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.newcomer("d1", home)
	w.newcomer("d2", "192.0.2.11")
	w.exec(`INSERT INTO enrichment_settings (org_id, device_id, profile) VALUES ('acme', 'd1', 'full'), ('acme', 'd2', 'full')`)
	ctx := ofThisVersion(t.Context(), "d1")
	w.agreed("d1")
	if err := pgx.BeginFunc(ctx, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return ForgetFullScans(ctx, tx, "acme") }); err != nil {
		t.Fatal(err)
	}
	w.want("what's still chosen", `SELECT device_id FROM enrichment_settings WHERE profile = 'full'`, "d2")
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', unnest(ARRAY['d1', 'd2']), 'lan', $1, 'scheduled'
		ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1`, w.now)
	for _, j := range w.issueAs(ctx) {
		if full := j.GetProfile().GetName() == "full"; full != (j.GetDeviceId() == "d2") {
			t.Errorf("%s gets all ports at once: %v", j.GetDeviceId(), full)
		}
	}
}

// It's on, and nothing is scanned. The settings say why, until there's a part.
func TestIntegrationEveryPortSaysWhyNothingHappens(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	ctx := ofThisVersion(t.Context(), "d1")
	says := func(when string, want *Standstill) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			e, err := EveryPortNow(ctx, tx, "acme", w.now)
			if err == nil {
				if diff := cmp.Diff(want, e.Standstill); diff != "" {
					t.Errorf("%s (-want +got):\n%s", when, diff)
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	scanned := func(device string) {
		t.Helper()
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', $1, 'lan', $2, 'scheduled') ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $2`, device, w.now)
		jobs := w.issueAs(ctx)
		if len(jobs) != 1 || jobs[0].GetBlock() != nil {
			t.Fatalf("a usual scan of %s comes to %v", device, jobs)
		}
		if err := w.r.apply(ctx, w.found(jobs[0], 0, complete, usualTwo, nil, nil), w.now); err != nil {
			t.Fatal(err)
		}
	}
	due := func() (at time.Time) {
		t.Helper()
		if err := w.pool.QueryRow(t.Context(), `SELECT due_at FROM enrichment_schedule WHERE device_id = 'd1'`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	w.newcomer("d1", home)
	w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) VALUES ('acme', 'd1', 'lan', $1, 'scheduled')`, w.now)
	says("before anybody has switched it on", nil)
	w.agreed("d1")
	says("before the first usual scan", &Standstill{})
	scanned("d1")
	says("after it", &Standstill{Next: due()})
	w.newcomer("new", "192.0.2.11")
	says("with a neighbor that nobody has scanned", &Standstill{Why: BlockWhyRangeUnknown, Because: NamedDevice{ID: "new", Name: "192.0.2.11"}})
	scanned("new")
	says("once it's been scanned", &Standstill{Next: due()})

	w.now = due()
	w.exec(`UPDATE enrichment_schedule SET due_at = $1::timestamptz + interval '1 day' WHERE device_id = 'new'`, w.now)
	if jobs := w.issueAs(ctx); len(jobs) != 1 || jobs[0].GetBlock() == nil {
		t.Fatalf("the second usual scan comes to %v, want one with a part", jobs)
	}
	says("while the first part is scanned", nil)
	ended := w.now
	w.exec(`UPDATE enrichment_jobs SET finished_at = $1, outcome = 'complete', phase1_done = true, block_done = true WHERE finished_at IS NULL`, ended)
	w.exec(`UPDATE device_block_state SET last_block_at = $1, paused_until = $1::timestamptz + interval '7 days' WHERE device_id = 'd1'`, ended)
	w.step(26 * time.Hour)
	says("a day later", nil)
	w.step(2 * time.Hour)
	says("when it's paused for longer", &Standstill{Last: ended, Why: BlockWhyPaused})
}

// The usual scans of a device never get to their end. The others in its range wait for it until their own next scan, and then the settings name it.
func TestIntegrationNobodyWaitsForGood(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.newcomer("breaks", "192.0.2.11")
	named := func(names ...string) []string {
		t.Helper()
		ctx, ids := t.Context(), []string{}
		if names != nil {
			ctx = ofThisVersion(ctx, names...)
		}
		if err := pgx.BeginFunc(ctx, w.pool, func(tx pgx.Tx) error {
			e, err := EveryPortNow(ctx, tx, "acme", w.now)
			if err == nil {
				for _, d := range e.Unscanned.First {
					ids = append(ids, d.ID)
				}
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ids
	}
	for d := range 5 {
		if d > 0 {
			w.step(day)
			w.looksAt("d1", usualTwo)
			w.apply(w.found(w.askAlone("breaks", "lan"), 0, cutShort, usualTwo, nil, nil))
		}
		want, list := BlockWhyRangeUnknown, []string{}
		if d > 0 {
			want, list = BlockWhyNone, []string{"breaks"}
		}
		if got := w.whyNot("d1"); got != want {
			t.Errorf("after %d days: %q, want %q", d, got, want)
		}
		if got := named(); !slices.Equal(got, list) {
			t.Errorf("after %d days, the settings name %q, want %q", d, got, list)
		}
	}
	if got := named("d1"); !slices.Equal(got, []string{"breaks"}) {
		t.Errorf("on trial with the one that waited, the settings name %q", got)
	}
	if got := named("breaks"); len(got) > 0 {
		t.Errorf("on trial with itself, the settings name %q", got)
	}
	// One that's new is waited for again.
	w.newcomer("new", "192.0.2.12")
	if got := w.whyNot("d1"); got != BlockWhyRangeUnknown {
		t.Errorf("with a new one there: %q", got)
	}
	w.step(19 * time.Hour)
	if got := w.whyNot("d1"); got != BlockWhyRangeUnknown {
		t.Errorf("19 hours after a new one has come: %q", got)
	}
	w.step(2 * time.Hour)
	if got := w.whyNot("d1"); got != BlockWhyNone {
		t.Errorf("21 hours after a new one has come: %q", got)
	}
	w.looksAt("new", usualTwo)
	w.looksAt("breaks", usualTwo)
	if got := named(); len(got) > 0 || w.whyNot("d1") != BlockWhyNone {
		t.Errorf("all have been scanned, and the settings name %q", got)
	}
}

// A yes is about the devices that were named then. Once the setting names others, or nobody, it's off, and it's taken back at the start,
// so that it doesn't come back with the next names.
func TestIntegrationAYesIsForThoseNames(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		then, now []string
		holds     bool
	}{
		"the same":           {[]string{"d1", "d2"}, []string{"d2", "d1", "d1"}, true},
		"one more":           {[]string{"d1"}, []string{"d1", "d2"}, false},
		"one less":           {[]string{"d1", "d2"}, []string{"d1"}, false},
		"nobody any more":    {[]string{"d1"}, nil, false},
		"it was for all":     {nil, []string{"d1"}, false},
		"it was for nothing": {nil, nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t, Config{})
			var log strings.Builder
			w.r.log = slog.New(slog.NewTextHandler(&log, nil))
			before, after := ofThisVersion(t.Context(), c.then...), ofThisVersion(t.Context(), c.now...)
			if len(c.then) == 0 {
				before = t.Context()
			}
			if err := pgx.BeginFunc(before, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return SetWholeBlocks(before, tx, "acme", true, w.now) }); err != nil {
				t.Fatal(err)
			}
			is := func(ctx context.Context, when string, want bool) {
				t.Helper()
				if on, err := WholeBlocksEnabled(ctx, w.pool, "acme"); err != nil || on != want {
					t.Errorf("%s, it's on: %v, %v", when, on, err)
				}
			}
			is(before, "right after the yes", true)
			is(after, "with the names of now", c.holds)
			if err := w.r.takeBack(after); err != nil {
				t.Fatal(err)
			}
			is(after, "after the start", c.holds)
			is(before, "with the names from before", c.holds)
			if said := strings.Contains(log.String(), "switched off again"); said == c.holds {
				t.Errorf("the log says %q", log.String())
			}
		})
	}
}

// The longer list, with all ports that only machines have, goes to those that try it out, and to whoever is next to one of them until one such scan has
// got to its end. Nothing changes for anybody else.
func TestIntegrationOnlyNeighborsGetTheLongerList(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r2', 'hq', 'lan', 'e1', 'attached', '198.51.100.0/24', 'eth1')`)
	for id, ip := range map[string]string{"d1": home, "beside": "192.0.2.11", "far": "198.51.100.10", "two": "198.51.100.11"} {
		w.newcomer(id, ip)
	}
	outcome := cutShort
	gets := func(ctx context.Context, want ...string) {
		t.Helper()
		w.step(day)
		// All who are there by now. When the next scan is due is up to chance otherwise.
		w.exec(`INSERT INTO enrichment_schedule (org_id, device_id, address_space_id, due_at, reason) SELECT 'acme', device_id, 'lan', $1, 'scheduled' FROM devices
			ON CONFLICT (org_id, device_id, address_space_id) DO UPDATE SET due_at = $1`, w.now)
		var got []string
		for _, j := range w.issueAs(ctx) {
			if triesReadOnly(j) {
				got = append(got, j.GetDeviceId())
			}
			if err := w.r.apply(ctx, w.found(j, 0, outcome, usualTwo, nil, nil), w.now); err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("the longer list goes to %q, want %q", got, want)
		}
	}
	w.agreed("d1")
	gets(ofThisVersion(t.Context(), "d1"), "beside", "d1")
	outcome = complete
	gets(ofThisVersion(t.Context(), "d1"), "beside", "d1")
	gets(ofThisVersion(t.Context(), "d1"), "d1")
	w.newcomer("new", "192.0.2.12")
	gets(ofThisVersion(t.Context(), "d1"), "d1", "new")
	w.exec(`UPDATE ranges SET every_port_off = true WHERE range_id = 'r1'`)
	gets(ofThisVersion(t.Context(), "d1"), "d1")
	gets(ofThisVersion(t.Context()))
	w.agreed()
	gets(t.Context(), "beside", "d1", "far", "new", "two")
}

// A neighbor has a serial adapter's port open, which only the longer list has. Once that scan is over, nobody asks the port again, whether it's still
// switched on or not. One that was known before it was switched on for the first time is asked as ever.
func TestIntegrationWhatOnlyTheLongerListFindsIsntAskedAgain(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.comes("beside", "192.0.2.11", ports{22: ssh("9.6"), 4002: {}})
	w.step(day)
	w.agreed("d1")
	on, off := ofThisVersion(t.Context(), "d1"), ofThisVersion(t.Context())
	w.exec(`DELETE FROM device_block_state`) // what comes wrote with everybody taking part
	open := ports{22: ssh("9.6"), 4001: {}, 4002: {}}
	for i, c := range []struct {
		ctx  context.Context
		want []uint16
	}{{on, []uint16{4001, 4002, 4003}}, {on, []uint16{4002}}, {off, []uint16{4002}}, {off, []uint16{4002}}} {
		w.step(day)
		w.exec(`UPDATE enrichment_schedule SET due_at = $1 WHERE device_id = 'beside'`, w.now)
		w.exec(`UPDATE enrichment_schedule SET due_at = 'infinity' WHERE device_id = 'd1'`)
		jobs := w.issueAs(c.ctx)
		if len(jobs) != 1 {
			t.Fatalf("scan %d: %d jobs", i, len(jobs))
		}
		tcp, err := contract.PortsIn(jobs[0].GetProfile().GetTcpPorts())
		if err != nil {
			t.Fatal(err)
		}
		var got []uint16
		for _, p := range []uint16{4001, 4002, 4003} {
			if tcp.Has(p) {
				got = append(got, p)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("scan %d tries %v, want %v", i, got, c.want)
		}
		there := ports{}
		for p, v := range open {
			if tcp.Has(p) {
				there[p] = v
			}
		}
		if err := w.r.apply(c.ctx, w.found(jobs[0], 0, complete, there, nil, nil), w.now); err != nil {
			t.Fatal(err)
		}
	}
	w.want("what's known", `SELECT port FROM active_services WHERE device_id = 'beside' ORDER BY 1`, "22", "4001", "4002")
}

// The list is changed, everything is restarted, and somebody says yes again before a worker has asked. It never hears of the no, so what has a block
// has to be cancelled: one that goes on after its usual scan, one that a worker hasn't begun, and a round by hand.
func TestIntegrationANewListEndsWhatGoesOn(t *testing.T) {
	t.Parallel()
	for name, again := range map[string]bool{"results starts first": false, "somebody says yes first": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.exec(`UPDATE workers SET places = 8, checked_at = 'infinity' WHERE worker_id = 'w1'`)
			devices := map[string]string{"goes": home, "waits": "192.0.2.11", "hand": "192.0.2.12", "next": "192.0.2.13"}
			for id, ip := range devices {
				w.comes(id, ip, usualTwo)
			}
			old, now := ofThisVersion(t.Context(), "goes", "waits", "hand"), ofThisVersion(t.Context(), "next")
			w.agreed("goes", "waits", "hand")
			w.step(day)
			w.exec(`UPDATE enrichment_schedule SET due_at = CASE WHEN device_id IN ('goes', 'waits') THEN $1::timestamptz ELSE 'infinity' END`, w.now)
			jobs := map[string]*enrichv1.Job{}
			for _, j := range w.issueAs(old) {
				jobs[j.GetDeviceId()] = j
			}
			w.exec(`UPDATE enrichment_schedule SET due_at = $1 WHERE device_id = 'hand'`, w.now.Add(day))
			if err := pgx.BeginFunc(old, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return RequestAllPorts(old, tx, "acme", "hand", w.now) }); err != nil {
				t.Fatal(err)
			}
			for _, j := range w.issueAs(old) {
				jobs[j.GetDeviceId()] = j
			}
			if len(jobs) != 3 || jobs["goes"].GetBlock() == nil || jobs["waits"].GetBlock() == nil || !jobs["hand"].GetBlock().GetOnly() {
				t.Fatalf("not everything has a block: %v", jobs)
			}
			if err := w.r.apply(old, w.found(jobs["goes"], 0, complete, usualTwo, nil, nil), w.now); err != nil {
				t.Fatal(err)
			}

			yes := func() error {
				return pgx.BeginFunc(now, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return SetWholeBlocks(now, tx, "acme", true, w.now) })
			}
			steps := []func() error{func() error { return w.r.takeBack(now) }, yes}
			if again {
				slices.Reverse(steps)
			}
			for _, do := range steps {
				w.step(5 * time.Second)
				if err := do(); err != nil {
					t.Fatal(err)
				}
			}
			if on, err := WholeBlocksEnabled(now, w.pool, "acme"); err != nil || !on {
				t.Fatalf("it's on for the new list: %v, %v", on, err)
			}
			w.want("what the workers are told to end", `SELECT device_id FROM enrichment_jobs WHERE cancelled_at IS NOT NULL AND (finished_at IS NULL OR has_block AND NOT block_done) ORDER BY 1`, "goes", "hand", "waits")
			w.want("rounds by hand", `SELECT device_id FROM device_block_state WHERE manual_next_block IS NOT NULL`)

			// The usual scan that was cancelled along with its block is done again at once, without one.
			w.step(20 * time.Second)
			end := w.found(jobs["waits"], 0, cutShort, nil, nil, nil)
			if err := w.r.apply(now, end, w.now); err != nil {
				t.Fatal(err)
			}
			if err := w.r.apply(now, w.blockResult(jobs["waits"], refused, 0, nil, nil, false, false, false, false), w.now); err != nil {
				t.Fatal(err)
			}
			w.step(time.Minute)
			found := false
			for _, j := range w.issueAs(now) {
				found = found || j.GetDeviceId() == "waits"
				if j.GetBlock() != nil {
					t.Errorf("a block for %s", j.GetDeviceId())
				}
			}
			if !found {
				t.Error("the usual scan isn't done again")
			}
		})
	}
}

// Somebody says yes with a list, then the setting is emptied, and then somebody says no. Only what the yes was about loses its old choice.
func TestIntegrationANoIsOnlyForTheOldNames(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	for _, id := range []string{"d1", "d2"} {
		w.device(id)
		w.exec(`INSERT INTO enrichment_settings (org_id, device_id, profile) VALUES ('acme', $1, 'full')`, id)
	}
	forget := func() {
		t.Helper()
		ctx := ofThisVersion(t.Context())
		if err := pgx.BeginFunc(ctx, dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return ForgetFullScans(ctx, tx, "acme") }); err != nil {
			t.Fatal(err)
		}
	}
	forget()
	w.want("without a yes", `SELECT device_id FROM enrichment_settings WHERE profile = 'full' ORDER BY 1`, "d1", "d2")
	w.agreed("d1")
	forget()
	w.want("after a yes for d1", `SELECT device_id FROM enrichment_settings WHERE profile = 'full' ORDER BY 1`, "d2")
}

// What the page shows goes by the names of the role that sends the scans.
func TestIntegrationThePageGoesByWhatResultsDoes(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	api := ofThisVersion(t.Context(), "d2")
	is := func(want []string, differ bool) {
		t.Helper()
		as, differs, err := AsResultsDo(api, w.pool, "acme")
		if _, names := liftedFor(as); err != nil || differs != differ || !slices.Equal(names, want) {
			t.Errorf("it goes by %q, and differs: %v (%v), want %q and %v", names, differs, err, want, differ)
		}
	}
	is([]string{"d2"}, false) // results hasn't said yet
	for _, c := range []struct {
		names  []string
		differ bool
	}{{[]string{"d1", "d2"}, true}, {nil, true}, {[]string{"d2"}, false}} {
		if err := w.r.takeBack(ofThisVersion(t.Context(), c.names...)); err != nil {
			t.Fatal(err)
		}
		is(c.names, c.differ)
	}
}
