//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/connected"
)

// connections are the times that are written down, in minutes of the story, by what the hosts are called. Behind a slash is until when it was
// plugged in, if that's longer than it was heard.
func (w *world) connections(t *testing.T, names map[string]string) string {
	t.Helper()
	minute := func(column string) string {
		return fmt.Sprintf("coalesce(round("+minutes+")::text, 'still')", column, w.at(0).Format(time.RFC3339))
	}
	var out []string
	for _, row := range w.query(t, fmt.Sprintf(`SELECT mac::text AS a, CASE WHEN or_earlier THEN '<' ELSE '' END || %s || ' to ' || %s || CASE WHEN until_at IS DISTINCT FROM heard_until THEN '/' || %s ELSE '' END || CASE WHEN or_later THEN '>' ELSE '' END AS b
		FROM connections WHERE org_id = 'acme' ORDER BY from_at, mac`, minute("from_at"), minute("heard_until"), minute("until_at"))) {
		mac, rest, _ := strings.Cut(row, " ")
		if name := names[mac]; name != "" {
			out = append(out, name+" "+rest)
		}
	}
	return strings.Join(out, ", ")
}

// note writes the times down at some minute, and checks that a page said the same just before that, and that a second run changes nothing.
func (w *world) note(t *testing.T, minute float64, names map[string]string) string {
	t.Helper()
	var macs []string
	for mac := range names {
		macs = append(macs, mac)
	}
	slices.Sort(macs)
	list := func() string {
		got, err := connected.List(t.Context(), w.pool, "acme", macs, w.at(minute), 100)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(got)
	}
	before := list()
	if _, err := connected.Run(t.Context(), w.pool, "acme", w.at(minute)); err != nil {
		t.Fatal(err)
	}
	if after := list(); before != after {
		t.Errorf("at %v, a page said %s, and then %s was written down", minute, before, after)
	}
	if done, err := connected.Run(t.Context(), w.pool, "acme", w.at(minute)); err != nil || done != (connected.Done{}) {
		t.Errorf("at %v, a second run does something: %v, %v", minute, done, err)
	}
	return w.connections(t, names)
}

// A computer that's unplugged for a while has two times, and so has one that only sleeps, but that one stays plugged in meanwhile. The office's switch is read every 5 minutes, its
// ports every 15, and once nobody reads it for an hour.
func TestIntegrationHowLongDevicesWereConnected(t *testing.T) {
	t.Parallel()
	w := newWired(t, Config{}, nil)
	names := map[string]string{pc: "unplugged", pc2: "asleep", printer: "printer"}
	link := func(state envelopev1.InterfaceOperStatus) {
		w.ports["0/1"] = func(r *envelopev1.InterfaceRow) { r.OperStatus = state.Enum() }
	}
	link(upNow)
	w.read(t, 4, envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces, envelopev1.Method_METHOD_SNMP_ADDRESSES, lldp)
	for m := 5.0; m <= 600; m += 5 {
		switch m {
		case 200:
			w.hush(true, pc, pc2)
			link(downNow)
		case 400:
			w.hush(false, pc, pc2)
			link(upNow)
			w.exec(t, `INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'signs', 'Signs', 'signs')`)
			w.exec(t, `INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider)
				VALUES ('acme', 'signs', $1::text::macaddr, 'person', 'S-1-5-21-1', '', $2::timestamptz::date, $2, $2, 1, 1, 1, 'EXAMPLE\sam', '', '', 'Ethernet', '', '')`, pc, w.at(398))
		}
		if m > 100 && m < 160 {
			continue // the eye is off
		}
		if int(m)%15 == 0 {
			w.read(t, m, interfaces)
		}
		w.read(t, m, fdb)
		// The printer is on the other switch, which has been read only once.
		want := map[float64]string{
			60:  "printer <0 to 0>, unplugged <5 to 60/still, asleep <5 to 60/still",
			300: "printer <0 to 0>, unplugged <5 to 195, asleep <5 to 195/still",
			600: "printer <0 to 0>, unplugged <5 to 195, asleep <5 to 195/400, unplugged 398 to 600/still, asleep 400 to 600/still",
		}[m]
		if want == "" {
			continue
		}
		if got := w.note(t, m, names); got != want {
			t.Errorf("after %v minutes:\n got %s\nwant %s", m, got, want)
		}
	}

	// Nobody can say which of two devices with one address it was, and of visitors, nothing stays.
	w.exec(t, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'elsewhere', 'Elsewhere')`)
	w.exec(t, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) SELECT 'acme', $1::text::macaddr, 'elsewhere', device_id FROM device_macs WHERE mac = $2::text::macaddr`, pc, printer)
	if list, err := connected.List(t.Context(), w.pool, "acme", []string{pc}, w.at(600), 100); err != nil || len(list) > 0 {
		t.Errorf("of an address that two devices have, a page says %v: %v", list, err)
	}
	if got, want := w.note(t, 600, map[string]string{pc: "shared"}), "shared <5 to 195, shared 398 to 600>"; got != want {
		t.Errorf("no time of a shared address goes on: %s, want %s", got, want)
	}
	// If one of the two is a visitor, it may be the other one's.
	w.exec(t, `UPDATE devices SET visitor_since = $2 WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr)`, printer, w.at(0))
	if got, want := w.note(t, 600, map[string]string{pc: "shared"}), "shared <5 to 195, shared 398 to 600>"; got != want {
		t.Errorf("of an address that a visitor has as well: %s, want %s", got, want)
	}
	w.exec(t, `UPDATE devices SET visitor_since = $2 WHERE device_id = (SELECT device_id FROM device_macs WHERE mac = $1::text::macaddr)`, pc2, w.at(0))
	if got := w.note(t, 600, map[string]string{pc2: "visitor"}); got != "" {
		t.Errorf("of a visitor, it still says %s", got)
	}
}

// A deleted device takes its times along, and they don't come back with the next run.
func TestIntegrationADeletedDeviceHasNoTimes(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	names := map[string]string{pc: "pc", pc2: "other"}
	if got, want := w.note(t, 5, names), "pc <0 to 0/still, other <0 to 0/still"; got != want {
		t.Fatalf("before: %s, want %s", got, want)
	}
	w.deletesAt(t, d, pc, w.at(10))
	if got, want := w.note(t, 15, names), "other <0 to 0/still"; got != want {
		t.Errorf("after: %s, want %s", got, want)
	}
}

// Ten minutes into the story, the computers are there. twoSwitches is what the stories below begin with.
func twoSwitches(t *testing.T) (w *world, i *Ingest, n *lan, d *dbtest.DB) {
	t.Helper()
	d = dbtest.New(t)
	w, n = newWorldOn(t, d), office()
	i = w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.one(t, i, n.read(t, w, w.at(10), "core-1", "access-1")...)
	return w, i, n, d
}

// While somebody is deleting devices, no times are written: an address can go over to another device and be deleted with that one, and then its
// times would be back for good.
func TestIntegrationTimesWaitForADeletion(t *testing.T) {
	t.Parallel()
	w, _, _, _ := twoSwitches(t)
	tx, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	if _, err := tx.Exec(t.Context(), `SELECT pg_advisory_xact_lock(hashtextextended('deleting acme', 0))`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := connected.Run(t.Context(), w.pool, "acme", w.at(15))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("it didn't wait: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if _, err := tx.Exec(t.Context(), `DELETE FROM device_macs WHERE org_id = 'acme' AND mac = $1::text::macaddr`, pc); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, want := w.connections(t, map[string]string{pc: "pc", pc2: "other"}), "other <0 to 10/still"; got != want {
		t.Errorf("afterwards: %s, want %s", got, want)
	}
}

// A switch that's deleted takes its tables along at once. Whoever was there for days was there until then, as far as anybody knows.
func TestIntegrationTimesOnADeletedSwitch(t *testing.T) {
	t.Parallel()
	w, i, _, _ := twoSwitches(t)
	names := map[string]string{pc: "pc"}
	w.exec(t, `INSERT INTO connections (org_id, mac, from_at, heard_until, or_earlier, or_later) VALUES ('acme', $1::text::macaddr, $2, $3, false, false)`, pc, w.at(-5*24*60), w.at(5))
	if got, want := w.note(t, 15, names), "pc -7200 to 10/still"; got != want {
		t.Fatalf("before: %s, want %s", got, want)
	}
	w.exec(t, `DELETE FROM infrastructure_devices`) // or else the other one has them behind its port to this one
	if got, want := w.note(t, 20, names), "pc -7200 to 10>"; got != want {
		t.Errorf("right after: %s, want %s", got, want)
	}
	if err := i.reviewSwitches(t.Context(), "acme", w.at(22)); err != nil {
		t.Fatal(err)
	}
	if got, want := w.note(t, 75, names), "pc -7200 to 10>"; got != want {
		t.Errorf("an hour later: %s, want %s", got, want)
	}
}

// Once a port has turned out to lead to another switch, whoever is in its table is somewhere behind it, or gone. Then neither the table nor
// the link says anything about them.
func TestIntegrationTimesOnAPortThatLeadsOn(t *testing.T) {
	t.Parallel()
	w, i, n, _ := twoSwitches(t)
	for _, m := range []float64{20, 30, 40, 50, 60} {
		w.one(t, i, n.read(t, w, w.at(m), "access-1")...)
	}
	w.exec(t, `DELETE FROM locations WHERE mac = $1::text::macaddr`, pc)
	w.exec(t, `INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact)
		SELECT 'acme', $1::text::macaddr, 30, 'access-1', coalesce(device_id, ''), '0/1', $2, $3, $4, 'rewired', true FROM infrastructure_devices WHERE infrastructure_device_id = 'access-1'`, pc, w.at(0), w.at(30), w.at(32))
	if got, want := w.note(t, 62, map[string]string{pc: "pc"}), "pc <0 to 30"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
}

// If the database takes offence at one address, the others are written, and the tables are tidied up.
func TestIntegrationOneAddressStopsNobody(t *testing.T) {
	t.Parallel()
	w, i, _, d := twoSwitches(t)
	if _, err := d.Owner(t).Exec(t.Context(), `ALTER TABLE connections ADD CONSTRAINT refused CHECK (mac <> '`+pc+`')`); err != nil {
		t.Fatal(err)
	}
	done, err := connected.Run(t.Context(), w.pool, "acme", w.at(15))
	if err != nil || done.LeftOut != 1 || done.Changed < 2 {
		t.Errorf("it has done %+v: %v", done, err)
	}
	if got, want := w.connections(t, map[string]string{pc: "pc", pc2: "other"}), "other <0 to 10/still"; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	const later = 3 * 24 * 60
	w.exec(t, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at) SELECT 'acme', id, $1, $1 FROM unnest(ARRAY['access-1', 'core-1']) id`, w.at(later))
	w.exec(t, `UPDATE forwarding_runs SET last_at = greatest(first_at, $1) WHERE last_at IS NULL`, w.at(10))
	if err := i.tidySwitches(t.Context(), "acme", w.at(later)); err != nil {
		t.Errorf("the tidying doesn't go on: %v", err)
	}
	w.want(t, "what's left of the tables", `SELECT count(*) AS n FROM forwarding_runs`, "0")
}

// Whoever was only there for a moment, on a switch that's out of service by the time that somebody writes the times down, was there all the same.
func TestIntegrationTimesOfAMomentOnASwitchThatIsOut(t *testing.T) {
	t.Parallel()
	w, i, _, _ := twoSwitches(t)
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at = $1`, w.at(12))
	if err := i.reviewSwitches(t.Context(), "acme", w.at(14)); err != nil {
		t.Fatal(err)
	}
	if got := w.query(t, `SELECT count(*) AS n FROM locations WHERE mac = $1::text::macaddr`, pc); got[0] != "0" {
		t.Fatalf("it's still located there: %s", got)
	}
	if got, want := w.note(t, 75, map[string]string{pc: "pc"}), "pc <0 to 10>"; got != want {
		t.Errorf("an hour later: %s, want %s", got, want)
	}
}

// If the times can't be written down, what they go by stays until they are.
func TestIntegrationNothingIsTidiedUpWithoutTheTimes(t *testing.T) {
	t.Parallel()
	w, i, n, d := twoSwitches(t)
	const later = 3 * 24 * 60
	n.plug(pc, "core-1", 3, 30)
	w.one(t, i, n.read(t, w, w.at(20), "core-1", "access-1")...)
	for _, m := range []float64{later - 10, later} { // three days on
		w.exec(t, `INSERT INTO forwarding_polls (org_id, infrastructure_device_id, polled_at, received_at) VALUES ('acme', 'access-1', $1, $1)`, w.at(m))
	}
	left := `SELECT count(*) AS n FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND port = '0/1'`
	w.want(t, "at first", left, "1")
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `REVOKE INSERT ON connections FROM panoptes_app`); err != nil {
		t.Fatal(err)
	}
	if err := i.tidySwitches(t.Context(), "acme", w.at(later)); err == nil {
		t.Error("nobody hears that the times couldn't be written")
	}
	w.want(t, "without the times", left, "1")
	if _, err := owner.Exec(t.Context(), `GRANT INSERT ON connections TO panoptes_app`); err != nil {
		t.Fatal(err)
	}
	if err := i.tidySwitches(t.Context(), "acme", w.at(later)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "with them", left, "0")
	if got := w.connections(t, map[string]string{pc: "pc"}); !strings.HasPrefix(got, "pc <0 to ") {
		t.Errorf("what's written down: %s", got)
	}
}
