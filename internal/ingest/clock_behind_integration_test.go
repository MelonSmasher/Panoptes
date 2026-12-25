//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A run whose start is older than any outbox keeps means the eye's clock is set back. Its times
// can't be trusted, so it's refused: not applied, not stored, and a gap of its own says so.
func TestIntegrationARunFromBeforeTheOutboxIsRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	now := w.at(0)

	// Started eight days ago, received now: no outbox keeps a message that long.
	stale := w.sweep(now.Add(-8*24*time.Hour), macA+" 192.0.2.10")
	stale.GetSnapshot().Header.SnapshotId = "stale"
	w.arrive(t, i, now, stale)

	w.want(t, "the run isn't stored", `SELECT count(*) AS a FROM collection_runs WHERE snapshot_id = 'stale'`, "0")
	w.want(t, "its evidence isn't applied", `SELECT count(*) AS a FROM bindings WHERE ip = '192.0.2.10'`, "0")
	w.want(t, "a clock_behind gap is left", `SELECT count(*) AS a FROM collection_gaps WHERE reason = 'clock_behind'`, "1")

	// A run from within the week is trusted as before.
	fresh := w.sweep(now.Add(-6*24*time.Hour), macA+" 192.0.2.10")
	fresh.GetSnapshot().Header.SnapshotId = "fresh"
	w.arrive(t, i, now, fresh)
	w.want(t, "a run from within the week is stored", `SELECT count(*) AS a FROM collection_runs WHERE snapshot_id = 'fresh'`, "1")
	w.want(t, "and its device is there", `SELECT mac AS a FROM bindings WHERE ip = '192.0.2.10' AND closed_at IS NULL`, macA)
}

// A flood of runs with a wrong clock leaves gaps, but not one row each: the last is stretched, as
// the run cap does.
func TestIntegrationAClockBehindFloodDoesntFloodGaps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	now := w.at(0)
	for n := range few.runs + 30 {
		env := w.sweep(now.Add(-30*24*time.Hour+time.Duration(n)*time.Millisecond), macA+" 192.0.2.10")
		env.GetSnapshot().Header.SnapshotId = fmt.Sprintf("cb%d", n)
		w.arrive(t, i, now, env)
	}
	w.want(t, "some gaps, but not one per run", `SELECT (count(*) BETWEEN 1 AND 21)::text AS a FROM collection_gaps WHERE reason = 'clock_behind'`, "true")
}

// The same goes for what an eye has overheard: a small computer without a battery for its clock begins with some time in the past.
// Nothing that it hears until it knows better may change since when a device is known, or have one that's there hidden.
func TestIntegrationWhatWasOverheardBeforeTheOutboxIsRefused(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	now, past := w.at(0), w.at(-100*24*60)
	w.arrive(t, i, now, w.arp(now, macA, "192.0.2.10"))
	w.arrive(t, i, now.Add(time.Minute), w.arp(past, macA, "192.0.2.10"), w.arp(past, macB, "192.0.2.11"),
		w.dhcp(past, envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_ACK, macC, func(d *envelopev1.DhcpEvent) { d.YourIp = addr("192.0.2.12") }))
	if err := i.expireDevices(t.Context(), "acme", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "who's there, and since when", `SELECT m.mac AS a, d.status AS b, d.first_seen > now() - interval '30 days' AS c FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.mac IN ('`+macA+`', '`+macB+`') ORDER BY 1`, macA+" active true")
	w.want(t, "on which days", `SELECT count(*) AS a FROM device_days WHERE day < (now() - interval '30 days')::date`, "0")
	w.want(t, "a clock_behind gap is left for each", `SELECT count(*) AS a FROM collection_gaps WHERE reason = 'clock_behind'`, "3")

	// What it had kept while it was cut off is as good as ever, and so is what it hears once its clock is right.
	w.arrive(t, i, now.Add(3*time.Minute), w.arp(w.at(-6*24*60), macB, "192.0.2.11"))
	w.want(t, "from within the week", `SELECT count(*) AS a FROM device_macs WHERE mac = '`+macB+`'`, "1")
}
