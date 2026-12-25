//go:build integration

package ingest

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// enroll gives an eye a key, as of the start. revoke takes it away.
func (w *world) enroll(t testing.TB, eye string) {
	t.Helper()
	key := strings.ToUpper(eye) + strings.Repeat("A", 55-len(eye))
	w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at) VALUES ('acme', $1, $2, $3, $4)`, eye, "U"+key, "X"+key, w.at(0))
}

func (w *world) revoke(t testing.TB, eye string, minute float64) {
	t.Helper()
	w.exec(t, `UPDATE eye_keys SET revoked_at = $2 WHERE eye_id = $1`, eye, w.at(minute))
}

// quiet has the timer look for what's gone at some minutes, one after the other.
func (w *world) quiet(t testing.TB, i *Ingest, minutes ...float64) {
	t.Helper()
	for _, m := range minutes {
		for _, step := range []step{i.syncCoverage, i.noticeQuiet, i.expireServices} {
			if err := step(t.Context(), "acme", w.at(m)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

const (
	bindingsNow = `SELECT host(ip) AS a, coalesce(close_reason, 'open') AS b FROM bindings ORDER BY ip, opened_at`
	devicesNow  = `SELECT m.mac AS a, d.status AS b, array_to_string(d.unwatched_by, ',') AS c FROM devices d JOIN device_macs m USING (device_id) ORDER BY 1`
)

// Whatever an eye had made up stayed for good once it was shut out, because
// nobody was left whose silence could have shown that nothing is there.
func TestIntegrationRevokedEye(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.deliver(t, i, w.sweep(w.at(0), macR+" 192.0.2.1", macA+" 192.0.2.10"))
	w.deliver(t, i, w.chatter(0, 10)...)

	// An outage shows nothing, however long it is.
	w.quiet(t, i, 30, 120, 600)
	w.want(t, "during an outage", bindingsNow, "192.0.2.1 open", "192.0.2.10 open")
	w.want(t, "where the eyes are to look", `SELECT reporter AS a, range_id AS b, posted_from IS NULL AS c, posted_until IS NULL AS d FROM watch_posts ORDER BY 2`,
		"east annex true true", "east office true true")

	w.revoke(t, "east", 700)
	w.quiet(t, i, 700, 755)
	w.want(t, "right after it was revoked", bindingsNow, "192.0.2.1 open", "192.0.2.10 open")
	w.quiet(t, i, 765)
	w.want(t, "the bindings", bindingsNow, "192.0.2.1 unwatched", "192.0.2.10 unwatched")
	w.want(t, "the devices", devicesNow, macR+" stale east", macA+" stale east")
	w.want(t, "when they ended", `SELECT DISTINCT closed_at = '`+w.at(760).Format(time.RFC3339)+`' AS a FROM bindings`, "true")

	// It's told once, and each device knows why.
	w.quiet(t, i, 800, 900)
	w.want(t, "the events", eventLog, "device.new 2", "device.stale 2", "eye.last_watch 1")
	last := w.lastEvent(t, "eye.last_watch").GetEyeLastWatch()
	if last.GetEyeId() != "east" || last.GetEyeName() != "East" || last.GetSiteId() != "hq" || last.GetDevices() != 2 ||
		last.GetReason() != eventsv1.EyeLastWatch_REASON_REVOKED || !last.GetLeftAt().AsTime().Equal(w.at(700)) {
		t.Errorf("the last watch was told as %v", last)
	}
	if by := w.lastEvent(t, "device.stale").GetDeviceStale().GetUnwatchedByEyeIds(); len(by) != 1 || by[0] != "east" {
		t.Errorf("the device was last watched by %v", by)
	}

	// Somebody else comes to look, and finds one of them.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
	w.west(t, i, 1000, macR+" 192.0.2.1")
	w.quiet(t, i, 1001)
	w.want(t, "the devices when another eye looks", `SELECT m.mac AS a, d.status AS b FROM devices d JOIN device_macs m USING (device_id) ORDER BY 1`, macR+" active", macA+" stale")
}

// west has the other eye sweep the office too, at some minute.
func (w *world) west(t testing.TB, i *Ingest, minute float64, pairs ...string) {
	t.Helper()
	env := w.sweep(w.at(minute), pairs...)
	env.Producer.ProducerId = "west"
	r := env.GetSnapshot().GetHeader().GetTarget().GetRange()
	r.RangeId, r.InterfaceName = "office-too", &[]string{"eth1"}[0]
	w.deliver(t, i, env)
}

// What another eye looks after goes by that eye alone.
func TestIntegrationAnotherEyeLooksToo(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	w.enroll(t, "east")
	w.enroll(t, "west")
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.west(t, i, 1, macA+" 192.0.2.10")
	w.quiet(t, i, 2)
	w.revoke(t, "east", 20)
	for m := 31.0; m <= 211; m += 30 {
		for n := m - 20; n < m; n += 10 { // it's never quiet for long
			clock = w.at(n)
			env := on("eth1", w.arp(clock, macA, "192.0.2.10"))
			env.Producer.ProducerId = "west"
			w.deliver(t, i, env)
		}
		clock = w.at(m + 1)
		w.west(t, i, m, macA+" 192.0.2.10")
		w.quiet(t, i, m+2)
	}
	w.want(t, "the devices", devicesNow, macA+" active ", macB+" stale ")
	w.want(t, "the bindings", bindingsNow, "192.0.2.10 open", "192.0.2.11 absent")
	w.want(t, "the events", eventLog, "device.new 2", "device.stale 1")
}

// An eye that isn't to look somewhere any more doesn't hold anything there, even while it goes on
// elsewhere.
func TestIntegrationRangeIsTakenAway(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"), w.answers(w.at(1), "198.51.100.10"))
	w.quiet(t, i, 5)
	w.exec(t, `DELETE FROM collection_coverage WHERE target = 'office'`)
	w.exec(t, `DELETE FROM ranges WHERE range_id = 'office'`)
	w.quiet(t, i, 10)
	for m := 30.0; m <= 90; m += 30 {
		w.deliver(t, i, w.answers(w.at(m), "198.51.100.10"))
		w.quiet(t, i, m+2)
	}
	w.want(t, "the bindings", bindingsNow, "192.0.2.10 unwatched", "198.51.100.10 open")
	if last := w.lastEvent(t, "eye.last_watch").GetEyeLastWatch(); last.GetReason() != eventsv1.EyeLastWatch_REASON_UNASSIGNED || !last.GetLeftAt().AsTime().Equal(w.at(10)) || last.GetDevices() != 1 {
		t.Errorf("the last watch was told as %v", last)
	}

	// It's given back, and doesn't seem to have been there all along.
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'office', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'vlan30')`)
	w.quiet(t, i, 200)
	w.want(t, "where it was to look", `SELECT range_id AS a, posted_from = '`+w.at(200).Format(time.RFC3339)+`' AS b, posted_until IS NULL AS c FROM watch_posts ORDER BY 1, 3`,
		"annex - true", "office - false", "office true true")
}

// An eye that hasn't been heard for longer than it keeps anything isn't waited for. If it comes
// back, what it sees counts again.
func TestIntegrationEyeIsSilentForAWeek(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', 'east', $1, $1, 'ok')`, w.at(day))
	w.quiet(t, i, 7*day+90, 8*day, 8*day+55)
	w.want(t, "a week after the last heartbeat", bindingsNow, "192.0.2.10 open")
	w.quiet(t, i, 8*day+65)
	w.want(t, "an hour later", devicesNow, macA+" stale east")
	if last := w.lastEvent(t, "eye.last_watch").GetEyeLastWatch(); last.GetReason() != eventsv1.EyeLastWatch_REASON_SILENT || !last.GetLeftAt().AsTime().Equal(w.at(8*day)) {
		t.Errorf("the last watch was told as %v", last)
	}
	w.deliver(t, i, w.sweep(w.at(9*day), macA+" 192.0.2.10"))
	w.quiet(t, i, 9*day+90)
	w.want(t, "when it's back", bindingsNow, "192.0.2.10 unwatched", "192.0.2.10 open")
	w.want(t, "the events", eventLog, "device.new 1", "device.returned 1", "device.stale 1", "eye.last_watch 1")
}

// What only a switch has seen goes with the eye that reads it.
func TestIntegrationNobodyReadsASwitch(t *testing.T) {
	t.Parallel()
	w, n := newWorldBeside(t), office()
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.quiet(t, i, 5, 600)
	const hosts = `SELECT m.mac AS a, d.status AS b, array_to_string(d.unwatched_by, ',') AS c FROM devices d JOIN device_macs m USING (device_id) WHERE d.kind = 'mac' ORDER BY 1`
	w.want(t, "during an outage", hosts, pc+" active ", pc2+" active ", printer+" active ")
	w.revoke(t, "east", 610)
	w.quiet(t, i, 675)
	w.want(t, "when nobody reads them", hosts, pc+" stale east", pc2+" stale east", printer+" stale east")
	if last := w.lastEvent(t, "eye.last_watch").GetEyeLastWatch(); last.GetDevices() != 3 {
		t.Errorf("the last watch was told as %v", last)
	}
}

// Services that a revoked eye heard end too, even those that don't end by themselves.
func TestIntegrationServicesOfARevokedEye(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.deliver(t, i, append([]*envelopev1.Envelope{w.arp(w.at(0), macA, "192.0.2.10")}, w.mdns(w.at(1), macA, "192.0.2.10", srv(631, 120), txt("x"), host("192.0.2.10")))...)
	w.exec(t, `UPDATE passive_services SET expires_at = NULL`)
	w.want(t, "the services", `SELECT port AS a FROM passive_services`, "631")
	w.revoke(t, "east", 100)
	w.quiet(t, i, 150)
	w.want(t, "the services right after", `SELECT port AS a FROM passive_services`, "631")
	w.quiet(t, i, 165)
	w.want(t, "the services", `SELECT port AS a FROM passive_services`)
	w.want(t, "why they ended", `SELECT port AS a, end_reason AS b FROM passive_service_history`, "631 unwatched")
}

// An eye only overhears who's in a network that it's in itself. In a routed one, and among the IPv6 addresses that it asks for
// on its link, it can't be waited for.
func TestIntegrationWhereEyesOverhear(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `UPDATE ranges SET kind = CASE range_id WHEN 'office' THEN 'attached' ELSE 'routed' END WHERE range_id IN ('office', 'annex')`)
	w.enroll(t, "east")
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.quiet(t, i, 30)
	got := map[string]bool{}
	if err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		posts, err := tx.Absence(w.at(30)).(absence.PostLoader).Posts(ctx, "acme")
		for _, p := range posts {
			if p.Prefix.IsValid() {
				got[p.Prefix.String()] = p.Attached
			}
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "map[192.0.2.0/24:true 198.51.100.0/24:false]" {
		t.Errorf("the eye overhears who's in %v", got)
	}
}

// syncCoverage marks ARP coverage closed by a silent eye with ended_silent = true (and false for a
// revoked eye), and Archive keeps that row while a switch's login is still held for that contest.
func TestIntegrationSilentEyeMarksCoverageAndArchiveKeepsIt(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.enroll(t, "west")
	w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
		('acme', 'west-lan', 'hq', 'lan', 'west', 'attached', '198.51.100.0/24', 'eth1')`)
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES
		('acme', 'east', $1, $1, 'ok'), ('acme', 'west', $1, $1, 'ok')`, w.at(day))
	w.quiet(t, i, day+1)
	w.revoke(t, "west", day+2)
	w.quiet(t, i, 8*day+65)

	w.want(t, "ended_silent by range",
		`SELECT range_id AS a, ended_silent AS b FROM arp_coverage WHERE covered_until IS NOT NULL ORDER BY range_id`,
		"office true", "west-lan false")

	// A switch in office whose login was withheld for a contest keeps office's silent coverage row past Archive.
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, site_id, address_space_id, name, address, poller_eye_id)
		VALUES ('acme', 'sw1', 'hq', 'lan', 'Core', '192.0.2.10', 'east')`)
	w.exec(t, `INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, contest_held_at)
		VALUES ('acme', 'sw1', 'x', 'v2c', $1)`, w.at(day))
	if err := i.store.Archive(t.Context(), "acme", w.at(20*day)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "coverage kept by Archive while contest_held_at is set",
		`SELECT range_id AS a, ended_silent AS b FROM arp_coverage ORDER BY range_id`,
		"office true")

	// Once the contest hold clears, Archive removes the old coverage row.
	w.exec(t, `UPDATE infrastructure_snmp SET contest_held_at = NULL WHERE infrastructure_device_id = 'sw1'`)
	if err := i.store.Archive(t.Context(), "acme", w.at(20*day)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "coverage after contest_held_at clears", `SELECT range_id AS a FROM arp_coverage`)
}

// If an eye passes 7 days of silence and is revoked (no active key) BEFORE the
// timer tick closes its arp_coverage row, syncCoverage must NEVER mark ended_silent = true.
func TestIntegrationRevokedAfterSilenceDoesNotMarkEndedSilent(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', 'east', $1, $1, 'ok')`, w.at(day))
	w.quiet(t, i, day+1)
	// East goes silent for 8 days, then an administrator revokes it with the password BEFORE syncCoverage runs.
	w.revoke(t, "east", 9*day)
	w.quiet(t, i, 9*day+5)

	w.want(t, "revoked eye must never set ended_silent",
		`SELECT range_id AS a, ended_silent AS b FROM arp_coverage WHERE covered_until IS NOT NULL ORDER BY range_id`,
		"office false")
}

// Ranges with sweep_interval > 7d (up to 30d) must keep at least the latest 3 arp_sweeps
// rows across Archive so a returned eye can accumulate the 3 sweeps needed to clear a silent-eye hold.
func TestIntegrationArchiveKeepsThreeARPSweepsPerRange(t *testing.T) {
	t.Parallel()
	const day = 24 * 60
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.enroll(t, "east")
	// 4 sweeps 10 days apart; Archive runs with before = day 25 (so sweeps at day 10 and day 20 are older than before,
	// while sweep at day 30 is newer). Archive must retain the latest 3 sweeps (days 10, 20, 30) and drop day 0.
	for idx, d := range []int{0, 10, 20, 30} {
		w.exec(t, `INSERT INTO arp_sweeps (org_id, snapshot_id, range_id, address_space_id, cidr, started_at, finished_at)
			VALUES ('acme', $1, 'office', 'lan', '192.0.2.0/24', $2, $3)`,
			fmt.Sprintf("sw%d", idx), w.at(float64(d*day)), w.at(float64(d*day+1)))
	}
	if err := i.store.Archive(t.Context(), "acme", w.at(25*day)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "latest 3 arp_sweeps retained across Archive",
		`SELECT snapshot_id AS a FROM arp_sweeps WHERE range_id = 'office' ORDER BY started_at`,
		"sw1", "sw2", "sw3")
}
