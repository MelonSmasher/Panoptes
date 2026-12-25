//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// few are limits that a test reaches quickly.
var few = caps{runs: 20, contexts: 60, interfaces: 5, unfinished: 4}

func (w *world) refresh(at time.Time, complete bool) *envelopev1.Envelope {
	env := w.run("east", at, envelopev1.Method_METHOD_ARP_REFRESH, rangeTarget("office", "192.0.2.0/24"), func(c *envelopev1.SnapshotChunk) {
		c.Rows = &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: &envelopev1.ArpRefreshRows{}}
	})
	if !complete {
		w.failed(env, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
	}
	return env
}

// Over its hourly limit for a method and target, an eye's runs still count as evidence, but their
// bulky rows aren't kept. An honest eye never reaches the limit.
func TestIntegrationRunRowsAreCappedPerHour(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	now := w.at(0)
	const rows = `SELECT count(*) AS a FROM collection_runs WHERE method = 'arp_sweep' AND target = 'office'`
	for n := range few.runs + 10 {
		env := w.sweep(now.Add(time.Duration(n)*time.Millisecond), macR+" 192.0.2.1", macA+" 192.0.2.10")
		env.GetSnapshot().Header.SnapshotId = fmt.Sprintf("s%d", n)
		w.deliver(t, i, env)
	}
	w.want(t, "rows kept for the hour", rows, fmt.Sprint(few.runs))
	w.want(t, "but the device is there all the same", `SELECT mac AS a FROM bindings WHERE ip = '192.0.2.10' AND closed_at IS NULL`, macA)
	w.want(t, "and coverage is still current", `SELECT (last_started_at IS NOT NULL)::text AS a FROM collection_coverage WHERE method = 'arp_sweep' AND target = 'office'`, "true")

	env := w.sweep(now.Add(time.Hour), macR+" 192.0.2.1")
	env.GetSnapshot().Header.SnapshotId = "next-hour"
	w.deliver(t, i, env)
	w.want(t, "a new hour's run is kept", rows, fmt.Sprint(few.runs+1))
}

// arrive has the bus receive envelopes at one time, whenever they were made.
func (w *world) arrive(t *testing.T, i *Ingest, received time.Time, envs ...*envelopev1.Envelope) {
	t.Helper()
	for batch := range slices.Chunk(envs, 64) {
		var list []*delivery
		for _, env := range batch {
			m, err := open(subjectOf(env), received, encode(t, env))
			if err != nil {
				t.Fatal(err)
			}
			list = append(list, &delivery{message: m})
		}
		if err := i.apply(t.Context(), "acme", list); err != nil {
			t.Fatal(err)
		}
		for _, d := range list {
			if d.refused != nil {
				t.Fatal(d.refused)
			}
		}
	}
}

// An honest eye never reaches the limits: not when a backlog of its runs arrives at once, and not
// with a switch that has a table for each VLAN. Here they're just large enough for what it does in an
// hour, and it does much more than that in all.
func TestIntegrationHonestEyesKeepTheirRows(t *testing.T) {
	t.Parallel()
	const hours, vlans, anHour = 6, 10, 12
	if most := (caps{runs: 5 * 60, contexts: 50 * 60, interfaces: 50, unfinished: 50}); defaultCaps.runs < most.runs || defaultCaps.contexts < most.contexts ||
		defaultCaps.interfaces < most.interfaces || defaultCaps.unfinished < most.unfinished {
		t.Errorf("the limits are %+v, too close to what the poller can do in an hour, which is 60 of each", defaultCaps)
	}
	w := newWorld(t)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address, poller_eye_id)
		VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250', 'east')`)
	i := w.ingest(t, Config{caps: caps{runs: anHour, contexts: anHour * vlans, interfaces: 5, unfinished: 4}})
	hour := w.start.Truncate(time.Hour)
	var backlog, tables []*envelopev1.Envelope
	for n := range hours * anHour {
		backlog = append(backlog, w.refresh(hour.Add(-5*time.Minute*time.Duration(n+1)), true))
	}
	for n := range vlans * anHour {
		vlan := &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_VlanId{VlanId: uint32(1 + n%vlans)}}
		target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1", Context: vlan}}}
		tables = append(tables, w.run("east", hour.Add(time.Duration(n/vlans)*5*time.Minute), envelopev1.Method_METHOD_SNMP_FDB, target, func(c *envelopev1.SnapshotChunk) {
			c.Rows = &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{}}
		}))
	}
	w.arrive(t, i, w.at(60), backlog...)
	w.arrive(t, i, w.at(60), tables...)
	w.want(t, "the rows", `SELECT method AS a, count(*) AS b FROM collection_runs GROUP BY 1 ORDER BY 1`,
		fmt.Sprintf("arp_refresh %d", len(backlog)), fmt.Sprintf("snmp_fdb %d", len(tables)))
}

// Counters go once nothing comes for their hour any more, and the ones near a limit much later.
func TestIntegrationCountersOfRuns(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	for n, target := range []string{"small", "large"} {
		w.exec(t, `INSERT INTO collection_run_counts (org_id, eye_id, method, target, hour, n, received) VALUES ('acme', 'east', 'm', '`+target+`', date_trunc('hour', now()), `+fmt.Sprint(1+n*few.runs)+`, now())`)
	}
	for _, x := range []struct {
		after time.Duration
		want  []string
	}{{time.Hour, []string{"large", "small"}}, {3 * time.Hour, []string{"large"}}, {9 * 24 * time.Hour, nil}} {
		if err := i.tidy(t.Context(), "acme", time.Now().Add(x.after)); err != nil {
			t.Fatal(err)
		}
		w.want(t, x.after.String()+" later", `SELECT target AS a FROM collection_run_counts ORDER BY 1`, x.want...)
	}
}

// Making up start times, VLANs and VRFs doesn't get an eye many more rows.
func TestIntegrationMadeUpRuns(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, site_id, address_space_id, address, poller_eye_id)
		VALUES ('acme', 'sw1', 'Core', 'hq', 'lan', '192.0.2.250', 'east')`)
	i := w.ingest(t, Config{caps: few})
	var old, tables []*envelopev1.Envelope
	for n := range few.runs + 5 {
		old = append(old, w.refresh(w.at(0).Add(-time.Duration(n+200)*time.Hour), true)) // each in an hour of its own
	}
	w.arrive(t, i, w.at(60), old...)
	// Started more than a week before the bus received them: no outbox keeps a message that long, so
	// the eye's clock is wrong and the runs are refused, each leaving a clock_behind gap (capped).
	w.want(t, "runs from before any outbox are refused", `SELECT count(*) AS a FROM collection_runs`, "0")
	w.want(t, "and they leave clock_behind gaps, capped", `SELECT (count(*) BETWEEN 1 AND `+fmt.Sprint(few.runs+1)+`)::text AS a FROM collection_gaps WHERE reason = 'clock_behind'`, "true")
	for n := range few.contexts + 5 {
		vrf := &envelopev1.SnmpContext{Context: &envelopev1.SnmpContext_Vrf{Vrf: fmt.Sprintf("%d %0500d", n, 0)}}
		target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "sw1", Context: vrf}}}
		tables = append(tables, w.run("east", w.at(0), envelopev1.Method_METHOD_SNMP_ADDRESSES, target, func(c *envelopev1.SnapshotChunk) {
			c.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{}}
		}))
	}
	w.arrive(t, i, w.at(60), tables...)
	w.want(t, "runs in made-up contexts", `SELECT count(*) AS a FROM collection_runs WHERE method = 'snmp_addresses'`, fmt.Sprint(few.contexts))
	w.want(t, "their counters", `SELECT count(*) AS a FROM collection_run_counts WHERE method = 'snmp_addresses'`, fmt.Sprint(few.contexts+1))
}

// A sweep that failed keeps the ones around it apart, so that two misses aren't two in a row. Over
// the limit a gap does that, and there's a limit to those as well.
func TestIntegrationFailedSweepsOverTheLimit(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	w.start = w.start.Truncate(time.Hour)
	var good, bad []*envelopev1.Envelope
	for n := range few.runs {
		good = append(good, w.refresh(w.at(0).Add(time.Duration(n)*time.Second), true))
	}
	for n := range few.runs + 5 {
		bad = append(bad, w.refresh(w.at(20).Add(time.Duration(n)*time.Second), false))
	}
	w.arrive(t, i, w.at(40), good...)
	w.arrive(t, i, w.at(40), bad...)
	w.want(t, "what's kept", `SELECT (SELECT count(*) FROM collection_runs) AS a, (SELECT count(*) FROM collection_gaps) AS b`, fmt.Sprintf("%d %d", few.runs, few.runs))
	w.want(t, "what the gaps cover", `SELECT to_char(min(lost_from) - '`+w.start.Format(time.RFC3339)+`', 'MI') AS a, to_char(max(lost_to) - '`+w.start.Format(time.RFC3339)+`', 'MI:SS') AS b FROM collection_gaps`, "20 21:24")
}

// A run on an interface the centre can't place leaves no row, but keeps its coverage, so what it
// finds can still be news. The number of such interfaces is capped.
func TestIntegrationUnknownInterfaceKeepsCoverageNotRows(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	w.deliver(t, i, w.probe(w.at(0), "vlan30", macA, "2001:db8:30::5"))   // office is on vlan30: known
	w.deliver(t, i, w.probe(w.at(0), "vlan9999", macA, "2001:db8:30::6")) // invented
	w.want(t, "only the known interface has a run row", `SELECT target AS a FROM collection_runs WHERE method = 'ipv6_probe' ORDER BY 1`, "vlan30")
	w.want(t, "but the unknown one still has coverage", `SELECT target AS a FROM collection_coverage WHERE method = 'ipv6_probe' ORDER BY 1`, "vlan30", "vlan9999")
}

// Only so many interfaces the centre can't place get coverage, whether by runs or by listening.
func TestIntegrationUnknownInterfacesAreCapped(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	for k := range few.interfaces {
		w.deliver(t, i, w.probe(w.at(0), fmt.Sprintf("made-up-%d", k), macA, "2001:db8:30::5"), on(fmt.Sprintf("heard-%d", k), w.arp(w.at(0), macB, "192.0.2.11")))
	}
	w.deliver(t, i, w.probe(w.at(1), "vlan30", macA, "2001:db8:30::5"), w.arp(w.at(1), macB, "192.0.2.11"))
	w.want(t, "interfaces with coverage", `SELECT count(DISTINCT target) AS a, count(DISTINCT target) FILTER (WHERE target = 'vlan30') AS b FROM collection_coverage WHERE target_kind = 'interface'`,
		fmt.Sprintf("%d 1", few.interfaces+1))
}

// Many tiny half-received snapshots can't pile up: a new one evicts the eye's oldest unfinished,
// rather than being refused, so a stuck snapshot never blocks the eye.
func TestIntegrationHalfSnapshotsEvictTheOldest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	for k := range few.unfinished + 3 {
		env := w.sweep(w.at(0), macR+" 192.0.2.1")
		env.GetSnapshot().Header.SnapshotId = fmt.Sprintf("half%d", k)
		env.GetSnapshot().ChunkCount = 2 // only the first chunk, so it never completes
		for _, d := range w.deliver(t, i, env) {
			if d.refused != nil {
				t.Fatalf("a new half-snapshot was refused: %v", d.refused)
			}
		}
	}
	w.want(t, "only the newest unfinished snapshots are kept", `SELECT count(DISTINCT snapshot_id) AS a FROM snapshot_chunks`, fmt.Sprint(few.unfinished))
	w.want(t, "the oldest was evicted", `SELECT count(*) AS a FROM snapshot_chunks WHERE snapshot_id = 'half0'`, "0")
	w.want(t, "the newest was kept", `SELECT count(*) AS a FROM snapshot_chunks WHERE snapshot_id = 'half6'`, "1")
}

// An eye can't fill the disk with gap markers either: beyond the hourly limit they stretch the
// last gap instead of adding rows.
func TestIntegrationGapRowsAreCappedPerHour(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: few})
	gap := func(n int) *envelopev1.Envelope {
		g := w.message("east", envelopev1.Kind_KIND_GAP, w.at(float64(n)/1000))
		g.MessageId = fmt.Sprintf("g%d", n)
		g.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
			LostFrom: timestamppb.New(w.at(float64(n) / 1000)), LostTo: timestamppb.New(w.at(float64(n)/1000 + 0.1)), Reason: envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE,
		}}
		return g
	}
	for n := range few.runs + 10 {
		w.deliver(t, i, gap(n))
	}
	var rows int
	if err := w.seen.QueryRow(t.Context(), `SELECT count(*) FROM collection_gaps WHERE eye_id = 'east'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != few.runs {
		t.Errorf("%d gap rows, want the hourly cap of %d", rows, few.runs)
	}
	last := w.at(float64(few.runs+9)/1000 + 0.1).Truncate(time.Microsecond).Format(time.RFC3339Nano)
	w.want(t, "the last gap stretched to cover the final marker", `SELECT (max(lost_to) >= '`+last+`'::timestamptz)::text AS a FROM collection_gaps WHERE eye_id = 'east'`, "true")
}
