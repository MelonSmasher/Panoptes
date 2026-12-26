//go:build integration

package results

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/enrich/contract"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Somebody asks for every port of a device, and the one next to it hasn't been scanned yet. It could be a controller.
func TestIntegrationBlocksWaitForTheRange(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.newcomer("new", "192.0.2.11")
	why := func(want BlockWhy, what string) {
		t.Helper()
		if got := w.whyNot("d1"); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	why("range_not_scanned", "one hasn't been scanned")
	w.exec(`INSERT INTO exclusions (org_id, exclusion_id, cidr, reason) VALUES ('acme', 'x', '192.0.2.11/32', '')`)
	why(BlockWhyNone, "it's excluded, so nobody ever scans it")
	w.exec(`DELETE FROM exclusions`)
	w.looksAt("new", nil)
	why(BlockWhyNone, "it never answers")
	w.step(time.Hour)
	w.looksAt("new", usualTwo)
	why(BlockWhyNone, "it has been scanned")
	w.step(time.Hour)
	res := w.found(w.askAlone("new", "lan"), 0, cutShort, usualTwo, nil, nil)
	w.apply(res)
	why(BlockWhyNone, "once is enough")
	w.newcomer("far", "198.51.100.11")
	why(BlockWhyNone, "one in another network")
	w.newcomer("phone", "192.0.2.12")
	why("range_not_scanned", "another one hasn't been scanned")
	w.exec(`UPDATE devices SET randomized = true WHERE device_id = 'phone'`)
	why(BlockWhyNone, "it makes up its MAC address")
}

// The center and an eye are in the same network as a computer, and nobody ever scans the two. The computer's second usual scan has its first part.
func TestIntegrationBlocksPanoptesItselfHoldsNobodyUp(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	hosts := map[string]string{"center": "192.0.2.20", "eye": "192.0.2.21"}
	for id, ip := range hosts {
		w.r.cfg.Never = append(w.r.cfg.Never, netip.PrefixFrom(netip.MustParseAddr(ip), 32))
		w.newcomer(id, ip)
		if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
			return Ask(t.Context(), tx, "acme", identity.DeviceID(id), "lan", identity.EnrichNewDevice)
		}); err != nil {
			t.Fatal(err)
		}
	}
	w.exec(`UPDATE enrichment_schedule SET due_at = $1, asked_at = $1`, w.now)
	if jobs := w.issue(); len(jobs) > 0 {
		t.Fatalf("%d jobs for Panoptes' own hosts", len(jobs))
	}
	w.newcomer("d1", home)
	if j := w.looksAt("d1", usualTwo); j.GetBlock() != nil {
		t.Error("the first scan has a part, and nobody knew yet what the device is")
	}
	if why := w.whyNot("d1"); why != BlockWhyNone {
		t.Errorf("after its first scan, it's %q", why)
	}
	if err := w.pool.QueryRow(t.Context(), `SELECT due_at FROM enrichment_schedule WHERE device_id = 'd1'`).Scan(&w.now); err != nil {
		t.Fatal(err)
	}
	jobs := w.issue()
	if len(jobs) != 1 || jobs[0].GetDeviceId() != "d1" || jobs[0].GetBlock() == nil {
		t.Fatalf("the second usual scan comes to %v, want one for d1 with a part", jobs)
	}
	w.want("who's never due", `SELECT string_agg(device_id, ' ' ORDER BY device_id) FROM enrichment_schedule WHERE due_at = 'infinity'`, "center eye")
}

// A usual scan has been waiting for more than an hour. Then there are no blocks, by hand or daily.
func TestIntegrationBlocksGiveWay(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		waits time.Duration
		want  bool
	}{"for a moment": {10 * time.Minute, true}, "for two hours": {2 * time.Hour, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := blocksWorld(t, true)
			w.comes("d1", home, usualTwo)
			w.comes("d2", "192.0.2.11", usualTwo)
			w.comes("late", "192.0.2.12", usualTwo)
			w.step(day)
			w.exec(`UPDATE enrichment_schedule SET due_at = CASE device_id WHEN 'd1' THEN $1::timestamptz WHEN 'd2' THEN $1::timestamptz + interval '1 day' ELSE $1::timestamptz - $2::interval END`, w.now, c.waits)
			if err := w.everyPort("d2"); err != nil {
				t.Fatal(err)
			}
			blocks := 0
			for _, j := range w.issue() {
				if j.GetBlock() != nil && j.GetDeviceId() != "late" {
					blocks++
				}
			}
			if got := blocks == 2; got != c.want {
				t.Errorf("%d blocks", blocks)
			}
			if !w.progress("d2").ManualRunning {
				t.Error("the round by hand is gone")
			}
		})
	}
}

// A device is in two address spaces. What a block did to it in one holds in the other.
func TestIntegrationBlocksHarmHoldsInEverySpace(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'w1', 'lab')`)
	w.bind("d1", "lab", "198.51.100.10")
	w.apply(w.found(w.askAlone("d1", "lab"), 0, complete, usualTwo, nil, nil))
	in := func(space string) BlockWhy {
		t.Helper()
		st, err := BlockProgress(t.Context(), w.pool, "acme", "d1", space, w.now)
		if err != nil {
			t.Fatal(err)
		}
		return st.WhyNot
	}
	if why := in("lab"); why != BlockWhyNone {
		t.Fatalf("before that: %q", why)
	}
	w.step(day)
	w.exec(`UPDATE enrichment_schedule SET due_at = 'infinity' WHERE address_space_id = 'lab'`)
	w.hangs(w.block("d1"))
	if why := in("lab"); why != BlockWhyPaused {
		t.Errorf("in the other one: %q", why)
	}
}

// The blocks of a network are stopped, because something is wrong on the way there. Meanwhile, nothing closes until a port is open again.
func TestIntegrationBlocksNothingClosesDuringAStop(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, ports{22: ssh("9.6"), 80: {Protocol: "http"}, 443: {Protocol: "http"}})
	w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, worker_id, cidr, reason, created_at, until_at) VALUES ('acme', 's', 'lan', 'w1', '192.0.2.0/24', 'x', $1, $2)`, w.now, w.now.Add(5*day))
	for range 3 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{80, 443}, []uint16{22}))
		w.clean()
	}
	w.want("during the stop", `SELECT port FROM active_services WHERE port <> 22 ORDER BY 1`, "80", "443")
	for range 2 {
		w.step(day / 2)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, ports{443: {Protocol: "http"}}, []uint16{80}, nil))
		w.clean()
	}
	w.want("and one is open again", `SELECT port FROM active_services WHERE port <> 22 ORDER BY 1`, "443")
}

// What takes every connection does so tomorrow, too. A person can have it tried again.
func TestIntegrationBlocksWhatTakesEverythingIsLeftAlone(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	w.apply(w.blockResult(w.block("d1"), cutShort, 0, nil, nil, false, true, false, false))
	w.step(day)
	if j := w.looksAt("d1", usualTwo); j.GetBlock() != nil {
		t.Error("it gets another block")
	}
	if st := w.progress("d1"); st.WhyNot != BlockWhyTakesEverything || !st.MayAllow {
		t.Errorf("%+v", st)
	}
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error { return AllowAllPorts(t.Context(), tx, "acme", "d1") }); err != nil && !errors.Is(err, ErrNothingToAllow) {
		t.Fatal(err)
	}
	if why := w.whyNot("d1"); why != BlockWhyNone {
		t.Errorf("allowed again: %q", why)
	}
}

// A block came across a port that says nothing, and nobody knows what kind of device it is. So it only listened, and a usual scan would ask.
func TestIntegrationBlocksWhatWasOnlyListenedTo(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, true)
	w.comes("d1", home, usualTwo)
	w.step(day)
	j := w.block("d1")
	if !j.GetBlock().GetListenOnly() {
		t.Fatal("it doesn't only listen")
	}
	w.apply(w.blockResult(j, complete, j.GetBlock().GetEndPort(), ports{5123: {}, 5124: {Protocol: "ssh"}}, nil, false, false, false, false))
	tries := func(j *enrichv1.Job, port uint16) bool {
		tcp, err := contract.PortsIn(j.GetProfile().GetTcpPorts())
		if err != nil {
			t.Fatal(err)
		}
		return tcp.Has(port)
	}
	w.step(day)
	j = w.looksAt("d1", usualTwo)
	if tries(j, 5123) || !tries(j, 5124) {
		t.Errorf("the usual scan tries the silent port: %v, the other one: %v", tries(j, 5123), tries(j, 5124))
	}
	w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'd1', 'computer', 1, 'x', '[]', 1, now())`)
	w.step(day)
	if j = w.looksAt("d1", usualTwo); !tries(j, 5123) {
		t.Error("its type is known, and the port isn't tried")
	}
}

// A range that somebody has left out has a stop without an end. Nothing is wrong on the way there, so its ports close as anywhere else, and the
// device's page names that first.
func TestIntegrationBlocksARangeThatsLeftOutIsNoTrouble(t *testing.T) {
	t.Parallel()
	w := blocksWorld(t, false)
	w.comes("d1", home, usualTwo)
	w.newcomer("new", "192.0.2.11")
	w.exec(`INSERT INTO block_stops (org_id, stop_id, address_space_id, cidr, reason, created_at, until_at) VALUES ('acme', 's', 'lan', '192.0.2.0/24', $1, $2, $3)`, rangeStopReason, w.now, w.now.Add(100000*day))
	if why := w.whyNot("d1"); why == "range_not_scanned" {
		t.Errorf("%q, and not that the range is left out", why)
	}
	for range 3 {
		w.step(day)
		w.apply(w.found(w.askAlone("d1", "lan"), 0, complete, nil, []uint16{80}, []uint16{22}))
		w.clean()
	}
	w.want("in a range that's left out", `SELECT port FROM active_services WHERE port = 80`)
}
