//go:build integration

package deletion

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

const day = 24 * time.Hour

var (
	now   = time.Now().UTC().Truncate(time.Second)
	rules = Rules{Kept: 730 * day, Randomized: 180 * day}
)

type fixture struct {
	*testing.T
	app, owner *pgxpool.Pool
}

func newFixture(t *testing.T) *fixture {
	db := dbtest.New(t)
	f := &fixture{t, db.App, db.Owner(t)}
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme'), ('other', 'Other')`)
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN'), ('acme', 'lab', 'Lab')`)
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan'), ('acme', 'barn', 'Barn', 'lan')`)
	f.watched("hq", 1000, 0)

	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.Helper()
	if _, err := f.app.Exec(f.Context(), sql, args...); err != nil {
		f.Fatalf("%s: %v", sql, err)
	}
}

// sweeps says that all deletions were so long ago, and wants what's left of so many devices to be dealt with.
func (f *fixture) sweeps(ago string, want int) {
	f.Helper()
	f.super(`UPDATE deleted_devices SET deleted_at = now() - $1::text::interval`, ago)
	if n, err := Leftovers(f.Context(), f.app, "acme"); err != nil || n != want {
		f.Errorf("%s after the deletion, what's left of %d devices is dealt with, want %d (%v)", ago, n, want, err)
	}
}

// watched says that somebody was watching at a site, from so many days ago until so many days ago.
func (f *fixture) watched(site string, from, to int) {
	f.Helper()
	f.exec(`INSERT INTO watched_days (org_id, site_id, day, hours) SELECT 'acme', $1, (now() AT TIME ZONE 'UTC')::date - n, 63 FROM generate_series($3::integer, $2::integer) n`, site, from, to)
	f.exec(`INSERT INTO network_watches(org_id,site_id,day,address_space_id,network,skipped)
 SELECT 'acme',$1,(now() AT TIME ZONE 'UTC')::date-n,'lan','192.0.2.0/24','{192.0.2.91/32}'
 FROM generate_series($3::integer,$2::integer) n ON CONFLICT DO NOTHING`, site, from, to)
}

func (f *fixture) device(org, id, status string, randomized bool, unseen time.Duration, into any) {
	f.Helper()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ($1, $2, 1, 'mac', $3, $4, $5, $4, $4, $4, $6)`, org, id, status, now.Add(-unseen), randomized, into)
	if org == "acme" && (status == "retired" || status == "stale") {
		f.exec(`UPDATE devices SET site_id='hq',site_at=last_seen WHERE org_id='acme' AND device_id=$1`, id)
		f.exec(`INSERT INTO bindings(org_id,binding_id,address_space_id,ip,device_id,generation,opened_at,closed_at,close_reason,last_observed,source_interval,relevant_until)
 SELECT org_id,'old-'||device_id,'lan','192.0.2.90',device_id,1,last_seen,last_seen,'absent',last_seen,'5 minutes',last_seen FROM devices WHERE org_id='acme' AND device_id=$1`, id)
	}
}

func (f *fixture) look(at time.Time) *Report {
	f.Helper()
	var r *Report
	err := pgx.BeginTxFunc(f.Context(), f.app, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		r, err = Look(f.Context(), tx, "acme", at, now, rules)
		return err
	})
	if err != nil {
		f.Fatal(err)
	}
	return r
}

// settle turns on that old devices are deleted, by the same days as rules, and that administrators can delete any.
func (f *fixture) settle() {
	f.Helper()
	f.exec(`INSERT INTO deletion_settings (org_id, by_age, by_hand, kept_days, randomized_days, set_at) VALUES ('acme', true, true, 730, 180, now())`)
	f.told("8 days")
}

// told says that people had the notice so long ago.
func (f *fixture) told(ago string) {
	f.Helper()
	f.exec(`INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', now() - $1::text::interval) ON CONFLICT (org_id) DO UPDATE SET announced_at = EXCLUDED.announced_at`, ago)
}

func (f *fixture) super(sql string, args ...any) {
	f.Helper()
	if _, err := f.owner.Exec(f.Context(), sql, args...); err != nil {
		f.Fatalf("%s: %v", sql, err)
	}
}

func (f *fixture) delete(o Order) (why Refusal) {
	f.Helper()
	if err := pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) (err error) {
		why, err = Delete(f.Context(), tx, o)
		return err
	}); err != nil {
		f.Fatal(err)
	}
	return why
}

func ids(r *Report) string {
	var out []string
	for _, d := range r.Devices {
		out = append(out, d.ID)
	}
	return strings.Join(out, " ")
}

func TestIntegrationWhoWouldGo(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "old", "retired", false, 731*day, nil)
	f.device("acme", "phone", "retired", true, 181*day, nil)
	f.device("acme", "not-yet", "retired", false, 729*day, nil)
	f.device("acme", "phone-not-yet", "retired", true, 179*day, nil)
	f.device("acme", "never-hidden", "stale", false, 900*day, nil)
	f.device("acme", "part", "merged", false, 900*day, "never-hidden")
	f.device("other", "theirs", "retired", false, 900*day, nil)
	f.device("acme", "tagged", "retired", false, 900*day, nil)
	f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ('acme', 'tagged', 'spare')`)
	alert := func(id, device string, at time.Time) {
		f.exec(`INSERT INTO alerts (org_id, alert_id, type, created_at, content, trigger) VALUES ('acme', $1, 'alert', $3, json_build_object('event', json_build_object('device', json_build_object('id', $2::text))), 'new_device')`, id, device, at)
	}
	f.device("acme", "alerted", "retired", false, 900*day, nil)
	alert("a1", "alerted", now.Add(-29*day))
	f.device("acme", "alerted-before", "retired", false, 899*day, nil)
	alert("a2", "alerted-before", now.Add(-31*day))
	if r := f.look(now); ids(r) != "alerted-before old phone" || r.Meant != 1 || r.Alerted != 1 {
		t.Errorf("%q would go, %d mean something and %d are in alerts", ids(r), r.Meant, r.Alerted)
	}
	// In a year, if nobody sees any of them again. By then they're all hidden.
	if r := f.look(now.Add(365 * day)); ids(r) != "alerted never-hidden alerted-before old not-yet phone phone-not-yet" || r.Meant != 1 {
		t.Errorf("in a year, %q would go, and %d mean something", ids(r), r.Meant)
	}
	if _, err := Look(t.Context(), nil, "acme", now, now, Rules{Kept: day}); err == nil {
		t.Error("devices would go at once if somebody forgot a setting")
	}
}

// An eye looks who has the address before it sends a community string. So if deleted gear answers one, the MAC address that it was sent to
// is one of that gear's, also while its login is on the way to SNMPv3 and it's still read with the string.
func TestIntegrationWhoAnsweredACommunityString(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, by_network) VALUES ('acme', 'old', 'Old', '192.0.2.1', 'hq', 'lan', true)`)
	f.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, username, approved_macs, pressed_attached, login_change_id, old_credentials, old_version, old_priv_protocol)
		VALUES ('acme', 'old', '\x01', 'v3', 'reader', '{00:00:5e:00:53:09}', true, 'c', '\x01', 'v2c', '')`)
	f.exec(`INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, addresses, deleted_at, deleted_by) VALUES ('acme', 'gone', '{00:00:5e:00:53:01,00:00:5e:00:53:02}', '{}', '{}', now(), 'admin')`)
	if err := pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) error {
		is, err := NoteAnswer(f.Context(), tx, "acme", "old", Heard{Ports: []string{"00:00:5e:00:53:01", "00:00:5e:00:53:02"}}, "")
		if err == nil && !is {
			f.Error("deleted gear has answered, and nobody notices")
		}
		return err
	}); err != nil {
		f.Fatal(err)
	}
	var macs string
	if err := f.app.QueryRow(f.Context(), `SELECT array_to_string(macs, ' ') FROM deleted_gear`).Scan(&macs); err != nil || macs != "00:00:5e:00:53:01 00:00:5e:00:53:02 00:00:5e:00:53:09" {
		f.Errorf("what was deleted has %q: %v", macs, err)
	}
}

// Two devices are in every table: one that would go, and one that stays. The count finds the first in each of them, and only
// what's said about it. So does whoever reads all tables word by word, which knows nothing of the list of stores.
func TestIntegrationEverythingAboutADeviceIsCounted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "going", "retired", true, 200*day, nil)
	f.loose()
	f.device("acme", "going-part", "merged", true, 300*day, "going")
	f.device("acme", "staying", "active", true, time.Hour, nil)
	f.fill("going", "going-part", "da:a1:19:00:53:01", "192.0.2.1")
	f.fill("staying", "", "da:a1:19:00:53:02", "192.0.2.2")

	r := f.look(now)
	if ids(r) != "going" {
		t.Fatalf("%q would go", ids(r))
	}
	counted := map[string]int64{}
	for _, s := range r.Stores {
		counted[s.Table] += s.Rows
	}
	found, others := f.mentions("going", "da:a1:19:00:53:01"), f.mentions("staying", "da:a1:19:00:53:02")
	for _, s := range Stores {
		if s.Of == "" || keep(s.Table) {
			continue
		}
		if counted[s.Table] == 0 {
			t.Errorf("nothing of the device is found in %s", s.Table)
		} else if all := f.count(s.Table); counted[s.Table]+max(others[s.Table], 1) > all {
			t.Errorf("%s has %d rows, of which %d are about the other device, and %d are counted", s.Table, all, others[s.Table], counted[s.Table])
		}
		if n := found[s.Table]; n > counted[s.Table] {
			t.Errorf("%s has %d rows with the device in them, and only %d are counted", s.Table, n, counted[s.Table])
		}
	}
	for table := range found {
		if counted[table] == 0 && !slices.ContainsFunc(Stores, func(s Store) bool { return s.Table == table && s.Fate == Stays }) {
			t.Errorf("%s has the device in it, and that isn't in the list", table)
		}
	}
}

// Nothing is left of a device that's deleted, in any table, whether or not it's in the list of stores. Nothing of another one
// goes with it, though that one is in the same tables, and nothing still points to what's gone.
func TestIntegrationNothingIsLeftOfADeletedDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.loose()
	f.device("acme", "going", "retired", true, 200*day, nil)
	f.device("acme", "going-part", "merged", true, 300*day, "going")
	f.device("acme", "staying", "active", true, time.Hour, nil)
	f.fill("going", "going-part", "da:a1:19:00:53:01", "192.0.2.1")
	f.fill("staying", "", "da:a1:19:00:53:02", "192.0.2.2")
	const conflict = "conflict"
	host := func(id, mac string) *eventsv1.DeviceIpConflict_Host {
		m := identity.MustParseMAC(mac)
		return &eventsv1.DeviceIpConflict_Host{DeviceId: id, Mac: m[:]}
	}
	theirs := &eventsv1.Event{OrgId: "acme", EventId: conflict, Detail: &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
		AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 2}, Hosts: []*eventsv1.DeviceIpConflict_Host{host("staying", "da:a1:19:00:53:02"), host("going", "da:a1:19:00:53:01")},
	}}}
	b, err := proto.Marshal(theirs)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.ip_conflict', 'staying', false, $3)`, conflict, now.Add(-201*day), b)
	before := f.mentions("staying", "da:a1:19:00:53:02")

	f.settle()
	if why := f.delete(Order{Org: "acme", Device: "staying", How: ByAge}); why != NotHidden {
		t.Errorf("one that's here isn't deleted because of %q", why)
	}
	if why := f.delete(Order{Org: "acme", Device: "going", How: ByAge}); why != "" {
		t.Fatalf("it isn't deleted: %s", why)
	}
	left := func(when string, but ...string) {
		t.Helper()
		for table, n := range f.mentions("going", "da:a1:19:00:53:01") {
			// One says that it was deleted, and the other tells the search index.
			if table != "deleted_devices" && table != "outbox" && table != "gear_tries" && !slices.Contains(but, table) {
				t.Errorf("%s, %s still has %d rows with the device in them", when, table, n)
			}
		}
		// Which login it has turned down is known by its MAC address for a while, and nothing else of it.
		var tried string
		if err := f.app.QueryRow(t.Context(), `SELECT state || ' ' || system_name || cardinality(serial_numbers) || cardinality(port_macs) || cardinality(own_addresses) || length(engine_id) || why FROM gear_tries WHERE mac = 'da:a1:19:00:53:01'`).Scan(&tried); err != nil || tried != "refused 0000" {
			t.Errorf("%s, a login that was tried on it says %q (%v)", when, tried, err)
		}
	}
	left("right away", "events") // the other one's conflict, until an hour later
	if after := f.mentions("staying", "da:a1:19:00:53:02"); !maps.Equal(before, after) {
		t.Errorf("of the other one there was\n%v\nand there is\n%v", before, after)
	}
	if why := f.delete(Order{Org: "acme", Device: "going", How: ByAge}); why != Unknown {
		t.Errorf("a second time it says %q", why)
	}

	// What others were still writing at that moment goes too, an hour later, and conflicts forget who it was.
	f.insert("vuln_news", map[string]any{"device_id": "going", "what": "late"})
	f.insert("alert_rule_matches", map[string]any{"device_id": "going-part"})
	f.sweeps("50 minutes", 0)
	f.sweeps("70 minutes", 2)
	f.sweeps("70 minutes", 0)
	if err := f.app.QueryRow(t.Context(), `SELECT event FROM events WHERE event_id = $1`, conflict).Scan(&b); err != nil {
		t.Fatal(err)
	}
	left("an hour later")
	var conflicted eventsv1.Event
	if err := proto.Unmarshal(b, &conflicted); err != nil {
		t.Fatal(err)
	}
	c := conflicted.GetDeviceIpConflict()
	if len(c.GetHosts()) != 2 || c.GetHosts()[0].GetDeviceId() != "staying" || strings.Trim(c.GetHosts()[1].GetDeviceId(), "-") != "" || !bytes.Equal(c.GetHosts()[1].GetMac(), make([]byte, 6)) || len(c.GetIp()) != 4 {
		t.Errorf("the other one's conflict says %v", c)
	}
	// A role that was days behind can write something even later. After a week that's looked for once more, and then never again.
	f.insert("vuln_news", map[string]any{"device_id": "going", "what": "very late"})
	f.sweeps("6 days", 0)
	f.sweeps("7 days 1 hour", 2)
	left("a week later")
	f.sweeps("1 year", 0)
	var from *time.Time
	if err := f.app.QueryRow(t.Context(), `SELECT max(coalesce(seen_from, seen_until)) FROM deleted_devices`).Scan(&from); err != nil || from != nil {
		t.Errorf("it still says when the device was there: %v (%v)", from, err)
	}
}

// If another device has the same MAC address somewhere else, only this one's part goes.
func TestIntegrationACloneKeepsItsPart(t *testing.T) {
	t.Parallel()
	const shared = "00:00:5e:00:53:01"
	for _, c := range []struct {
		name, going, staying, want string
	}{
		{"everywhere but in the lab", "", "lab", "lan"},
		{"only in the lab", "lab", "", "lab"},
		{"each in one", "lab", "lan", "lab"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.device("acme", "going", "retired", false, 900*day, nil)
			f.device("acme", "staying", "active", false, 0, nil)
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1, $2, 'going'), ('acme', $1, $3, 'staying')`, shared, c.going, c.staying)
			f.exec(`INSERT INTO dhcp_clients (org_id, mac, address_space_id) VALUES ('acme', $1, 'lan'), ('acme', $1, 'lab')`, shared)
			f.loose()
			f.insert("locations", map[string]any{"mac": shared})
			var got []string
			rows, _ := f.app.Query(t.Context(), `WITH `+relations+` SELECT t.address_space_id FROM dhcp_clients t WHERE t.org_id = $1 AND `+macThere("mac")+` ORDER BY 1`, "acme", []string{"going"})
			got, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil || strings.Join(got, " ") != c.want {
				t.Errorf("what it said in %q goes, want %q (%v)", got, c.want, err)
			}
			// Switches don't say in which address space a port is, so nobody can tell whose this is.
			for _, s := range f.look(now).Stores {
				if s.Table == "locations" {
					t.Errorf("%d switch ports go, which may be the other one's", s.Rows)
				}
			}
		})
	}
}

// A part of a list of leases goes with a device whose MAC address another one has by now. It can't be told whose it was.
func TestIntegrationAPartOfAListGoesWithASharedAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const shared = "da:a1:19:00:53:01"
	f.device("acme", "going", "retired", true, 200*day, nil)
	f.device("acme", "staying", "active", true, 0, nil)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1, 'lan', 'going'), ('acme', $1, 'lab', 'staying')`, shared)
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id) VALUES ('acme', 'one', 'DHCP 1', 'lan')`)
	f.exec(`INSERT INTO lease_parts (org_id, server_id, snapshot_id, part, parts, sent_at, received_at, leases, refused, unread, known)
		VALUES ('acme', 'one', 'x', 1, 2, now(), now(), 1, '{}', '{}', jsonb_build_array(jsonb_build_object('mac', $1::text)))`, shared)
	f.settle()
	if why := f.delete(Order{Org: "acme", Device: "going", How: ByAge}); why != "" {
		t.Fatal(why)
	}
	if n := f.count("lease_parts"); n != 0 {
		t.Errorf("%d parts are left", n)
	}
}

func TestIntegrationWaitingChoicesForgetDeletedBorrowers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.device("acme", "going", "retired", false, 800*day, nil)
	f.device("acme", "part", "merged", false, 820*day, "going")
	f.exec(`UPDATE devices SET kind = 'provisional' WHERE org_id = 'acme'`)
	// The missing devices have MACs. The device borrowing their restrictions has none.
	f.exec(`INSERT INTO waiting_choices (org_id, device_id, off, profile, macs, places, lent) VALUES
		('acme', 'one', true, 'default', '{da:a1:19:00:53:01}', '[]', '{last,going,part,going,first}'),
		('acme', 'two', true, 'default', '{da:a1:19:00:53:02}', '[]', '{going}'),
		('acme', 'going', true, 'default', '{da:a1:19:00:53:03}', '[]', '{going}'),
		('other', 'one', true, 'default', '{da:a1:19:00:53:01}', '[]', '{going}')`)
	f.exec(`INSERT INTO waiting_choices (org_id, device_id, off, profile, macs, places, applied)
		VALUES ('acme','known',true,'default','{da:a1:19:00:53:04}','[]','{part,remaining,going}')`)
	f.settle()
	var counted int64
	for _, s := range f.look(now).Stores {
		if s.Table == "waiting_choices" {
			counted += s.Rows
		}
	}
	if counted != 4 {
		t.Errorf("the preview counts %d waiting choices, want 4", counted)
	}
	if why := f.delete(Order{Org: "acme", Device: "going", How: ByAge}); why != "" {
		t.Fatal(why)
	}
	var left []string
	if err := f.app.QueryRow(t.Context(), `SELECT ARRAY(SELECT org_id || '/' || device_id || lent::text || applied::text
		FROM waiting_choices WHERE off ORDER BY org_id, device_id)`).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(left, []string{"acme/known{}{remaining}", "acme/one{last,first}{}", "acme/two{}{}", "other/one{going}{}"}) {
		t.Errorf("restrictions left after deletion: %v", left)
	}
}

// keep says that a row in there keeps its device, so nothing of one that would go is ever in it.
func keep(table string) bool {
	return table == "single_alerts" || table == "single_approvals" || table == "single_values" || table == "device_tags" || table == "device_type_choices" || table == "device_fact_choices" || table == "device_whose_choices" || table == "enrichment_settings" || table == "own_ports" || table == "picture_choices"
}

// fill puts a row about a device into every table that has something about devices.
func (f *fixture) fill(id, part, mac, ip string) {
	f.Helper()
	// Which of the two it is, for what stays and only loses the device.
	which := mac[len(mac)-2:]
	own, job, alert := map[string]any{"device_id": id}, "job-"+which, "alert-"+id
	with := func(more map[string]any) map[string]any {
		out := maps.Clone(own)
		maps.Copy(out, more)
		return out
	}
	at := map[string]any{"address_space_id": "lan", "ip": ip}
	place := with(at)
	port := with(map[string]any{"address_space_id": "lan", "ip": ip, "transport": "tcp", "port": 443})
	hardware := map[string]any{"mac": mac, "address_space_id": "lan"}
	content := func(path string) string { return fmt.Sprintf(path, id, mac) }
	other := part
	if other == "" {
		other = id + "-before"
	}
	rawMAC := identity.MustParseMAC(mac)
	hostName, serial := id+"-unique-name", "SN-"+id+"-9988"
	lldpRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{
		Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{
			Neighbors: []*envelopev1.LldpNeighborRow{{
				LocalPortNum: 1,
				System: &envelopev1.LldpSystem{
					ChassisId:         &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: rawMAC[:]},
					SystemName:        proto.String(hostName),
					SystemDescription: proto.String("phone " + serial),
				},
			}},
		}},
	})
	if err != nil {
		f.Fatal(err)
	}
	chunkRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{
		Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: &envelopev1.ArpSweepRows{
			Rows: []*envelopev1.ArpSweepRow{{Mac: rawMAC[:]}},
		}},
	})
	if err != nil {
		f.Fatal(err)
	}
	asideRaw := []byte(fmt.Sprintf(`{"device_id": "%s", "mac": "%s", "name": "%s", "serial": "%s"}`, id, mac, hostName, serial))
	rows := map[string]map[string]any{
		"device_macs":              {"device_id": id, "mac": mac, "address_space_id": ""},
		"device_aliases":           {"old_device_id": other, "new_device_id": id},
		"device_decisions":         {"decision_id": "decision-" + id, "device_id": id, "kind": "merge", "had": content(`[{"device": "%s", "mac": "%s"}]`)},
		"device_edits":             with(map[string]any{"event_id": "edit-" + id}),
		"device_names":             with(map[string]any{"mac": mac, "source": "dhcp", "name": hostName}),
		"device_name_history":      with(map[string]any{"mac": mac, "source": "dhcp", "name": hostName}),
		"probable_makers":          with(map[string]any{"mac": mac}),
		"bindings":                 with(map[string]any{"binding_id": "binding-" + id, "address_space_id": "lan", "ip": ip, "mac": mac}),
		"binding_history":          with(map[string]any{"binding_id": "binding-" + id, "ip": ip, "mac": mac, "close_reason": "absent"}),
		"events":                   with(map[string]any{"event_id": "event-" + id}),
		"sightings":                {"mac": mac, "address_space_id": "lan", "ip": ip},
		"interface_sightings":      {"mac": mac, "address_space_id": "lan", "ip": ip},
		"hidden_hosts":             {"mac": mac, "address_space_id": "lan", "ip": ip},
		"router_reached":           {"mac": mac, "address_space_id": "lan", "ip": ip},
		"locations":                {"mac": mac},
		"location_history":         {"mac": mac, "end_reason": "moved"},
		"forwarding_runs":          {"mac": mac},
		"router_listings":          {"mac": mac, "address_space_id": "lan", "ip": ip, "listing_id": "listing-" + id},
		"address_disputes":         {"other_device_id": id, "device_id": "somebody", "address_space_id": "lan", "ip": ip},
		"dhcp_clients":             hardware,
		"dhcp_askers":              {"mac": mac, "source_mac": mac, "address_space_id": "lan"},
		"device_announcements":     {"mac": mac, "address_space_id": "lan", "kind": "dhcp"},
		"passive_records":          {"src_mac": mac, "address_space_id": "lan", "protocol": "mdns", "name": id},
		"passive_services":         place,
		"ended_announcements":      with(map[string]any{"address_space_id": "lan", "ip": ip, "protocol": "mdns"}),
		"passive_service_history":  with(map[string]any{"address_space_id": "lan", "ip": ip, "end_reason": "expired"}),
		"responders":               {"mac": mac, "address_space_id": "lan", "kind": "reflector"},
		"eye_neighbors":            {"neighbor": mac, "protocol": "lldp"},
		"infrastructure_neighbors": {"neighbor": mac, "protocol": "lldp", "system_name": hostName, "description": serial},
		"overheard":                {"kind": "user", "subject": ip, "said": mac},
		"active_services":          port,
		"active_service_history":   with(map[string]any{"address_space_id": "lan", "ip": ip, "transport": "tcp", "port": 443, "end_reason": "closed"}),
		"tried_ports":              place,
		"doubted_closings":         place,
		"single_endings":           with(map[string]any{"kind": 1, "ip": ip, "why": "address_taken"}),
		"single_kinds":             with(map[string]any{"kind": 1}),
		"web_pages":                place,
		"web_sites":                place,
		"enrichment_schedule":      with(map[string]any{"address_space_id": "lan"}),
		"enrichment_jobs":          with(map[string]any{"job_id": job}),
		"enrichment_runs":          {"job_id": job},
		"block_stops":              with(map[string]any{"stop_id": "stop-" + which, "address_space_id": "lan"}),
		"enrichment_uploads":       {"job_id": job, "upload_id": "upload-" + which, "secret_hash": which},
		"vuln_device_cves":         with(map[string]any{"cve_id": "CVE-2026-0001"}),
		"vuln_matches":             {"address_space_id": "lan", "ip": ip, "transport": "tcp", "port": 443, "cve_id": "CVE-2026-0001", "confidence": "likely"},
		"vuln_suppressions":        with(map[string]any{"suppression_id": "aside-" + id, "cve_id": "CVE-2026-0001", "reason": "accepted", "ended_at": "2026-06-02T00:00:00Z"}),
		"alert_rule_matches":       with(map[string]any{"gone_at": "2026-06-02T00:00:00Z"}),
		"alerts":                   {"alert_id": alert, "content": content(`{"event": {"device": {"id": "%s", "macs": [{"mac": "%s"}]}}}`)},
		"alert_deliveries":         {"alert_id": alert, "state": "delivered"},
		"alert_digest_items":       {"event_id": "event-" + id, "alert_id": alert, "content": content(`{"device": {"id": "%s", "macs": [{"mac": "%s"}]}}`)},
		"addresses":                {"address_space_id": "lan", "ip": ip, "provisional_device_id": id},
		"address_askers":           {"mac": mac, "address_space_id": "lan", "ip": "192.0.2.50"},
		"address_signs":            {"entered_mac": mac, "entered_on": "2026-06-01", "address_space_id": "lan", "ip": ip},
		"unsettled_addresses":      {"address_space_id": "lan", "ip": ip, "announced_device_id": id},
		"eye_disagreements":        {"eye_id": "east-" + which, "device_ids": "{somebody," + id + "}"},
		"eye_gateways":             {"eye_id": "east-" + which, "next_mac": mac, "next_since": "2026-06-01T00:00:00Z"},
		"eye_networks":             {"range_id": "range-" + which, "eye_id": "east-" + which, "cidr": "192.0.2.0/24", "gateways": fmt.Sprintf(`[{"ip": "%s", "mac": "%s", "last": 0}]`, ip, mac), "members": fmt.Sprintf(`[{"ip": "%s", "mac": "%s"}]`, ip, mac)},
		"eye_network_reports":      {"eye_id": "east-" + which, "network_id": "range-" + which, "state": "own", "gateways": fmt.Sprintf(`[{"ip": "%s", "mac": "%s"}]`, ip, mac)},
		"dhcp_servers":             {"eye_id": "east-" + which, "named_by": mac},
		"dhcp_leases":              {"mac": mac, "ip": ip, "confirmed_at": now.Add(-200 * day)}, // a newer one would keep it
		"deletion_held":            {"device_id": id, "told_at": now.Add(-30 * day)},
		"lease_names":              {"mac": mac},
		"lease_parts":              {"snapshot_id": "list-" + which, "known": fmt.Sprintf(`[{"mac": "%s", "ip": "%s"}]`, mac, ip)},
		"infrastructure_claims":    {"mac": mac},
		"gear_tries":               {"try_id": "try-" + which, "mac": mac, "address_space_id": "lan", "ip": ip, "state": "refused", "system_name": id, "serial_numbers": "{" + id + "}", "port_macs": "{" + mac + "}", "own_addresses": "{" + ip + "}", "why": "it looks like " + id},
		"connections":              {"mac": mac},
		"waiting_choices":          {"device_id": "before-" + which, "macs": "{" + mac + "}"},
		"signin_days":              {"mac": mac}, "signin_waiting": {"mac": mac}, "signin_wifi": {"mac": mac}, "signin_newcomers": {"mac": mac}, "wifi_seen": {"mac": mac},
		"signin_refusals": {"mac": mac, "kind": "unknown", "account": "", "identity_key": "", "reason": "wrong password", "code": 0}, "signin_let_in": {"mac": mac, "account": "x"}, "signin_tries": {"kind": "device", "about": mac},
		"signin_guesses": {"kind": "device", "about": mac},
		"signin_seen":    {"mac": mac, "kind": "person"}, "signin_taken": {"mac": mac}, "signin_names_dismissed": {"mac": mac},
		"directory_computer_places": {"mac": mac, "object_id": "computer-" + which},
		"block_harm_events":         {"event_id": "harm-" + which, "device_id": id},
		"round_finds":               {"job_id": job, "address_space_id": "lan", "ip": ip, "port": 41235, "device_id": id},
		"infrastructure_snapshots":  {"infrastructure_device_id": "sw-" + which, "method": "snmp_lldp", "context": "", "snapshot_id": "snap-" + which, "snapshot": `\x` + hex.EncodeToString(lldpRaw)},
		"snapshot_chunks":           {"eye_id": "east-" + which, "snapshot_id": "chunk-" + which, "chunk_index": 0, "chunk_count": 2, "chunk": `\x` + hex.EncodeToString(chunkRaw)},
		"bus_set_aside":             {"stream": "ingest-" + which, "seq": 1, "message_id": "aside-" + which, "data": `\x` + hex.EncodeToString(asideRaw)},
	}
	for _, s := range Stores {
		given, ok := rows[s.Table]
		if s.Of != "" && s.Table != "devices" && !keep(s.Table) {
			if !ok {
				given = own
			}
			if s.Table == "waiting_choices" && s.Fate == Changes {
				given = map[string]any{"device_id": "waiting-" + which, "macs": "{da:a1:19:01:53:" + which + "}", "lent": "{" + id + "}"}
			}
			if s.Table == "events" && s.Fate == Changes {
				given = map[string]any{"event_id": "guess-" + which, "type": "signin.guessing", "event": "\\x0a06" + strings.ReplaceAll(mac, ":", "")}
			}
			guess := `{"event": {"title": [{"text": "` + mac + `"}], "details": {"mac": "` + mac + `"}, "url": "https://panoptes.example.com/monitor/refused?mac=` + url.QueryEscape(mac) + `"}}`
			if s.Table == "alerts" && s.Fate == Changes {
				given = map[string]any{"alert_id": "guess-" + which, "type": "alert", "trigger": "password_guessing", "content": guess}
			}
			if s.Table == "alert_digest_items" && s.Fate == Changes {
				given = map[string]any{"event_id": "guess-" + which, "trigger": "password_guessing", "content": guess}
			}
			f.insert(s.Table, given)
		}
	}
}

func (f *fixture) count(table string) (n int64) {
	f.Helper()
	if err := f.owner.QueryRow(f.Context(), "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		f.Fatal(err)
	}
	return n
}

// mentions goes through every table, and says how many rows have one of these texts in them, in whatever column. Bytes are
// read as text, and MAC addresses are looked for as six bytes too.
func (f *fixture) mentions(device, mac string) map[string]int64 {
	f.Helper()
	rows, _ := f.owner.Query(f.Context(), `SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.Fatal(err)
	}
	hostName, serial := device+"-unique-name", "SN-"+device+"-9988"
	out := map[string]int64{}
	for _, table := range tables {
		var n int64
		if err := f.owner.QueryRow(f.Context(), `SELECT count(*) FROM `+table+` t WHERE t::text ~ ('\m(' || $1 || '|' || $1 || '-part|' || $2 || '|' || replace($2, ':', '') || '|' || $3 || '|' || $4 || ')\M')
			OR position(encode(convert_to($1, 'UTF8'), 'hex') IN t::text) > 0
			OR position(encode(convert_to($2, 'UTF8'), 'hex') IN lower(t::text)) > 0
			OR position(encode(convert_to($3, 'UTF8'), 'hex') IN lower(t::text)) > 0
			OR position(encode(convert_to($4, 'UTF8'), 'hex') IN lower(t::text)) > 0
			OR position(replace($2, ':', '') IN t::text) > 0`, device, mac, hostName, serial).Scan(&n); err != nil {
			f.Fatal(err)
		}
		if n > 0 {
			out[table] = n
		}
	}
	return out
}

// loose takes the conditions and the foreign keys off all tables, so that a row in one of them needs nothing in the others.
func (f *fixture) loose() {
	f.Helper()
	rows, _ := f.owner.Query(f.Context(), `SELECT format('ALTER TABLE %s DROP CONSTRAINT %I CASCADE', conrelid::regclass, conname) FROM pg_constraint
		WHERE connamespace = 'public'::regnamespace AND contype IN ('f', 'c') AND conparentid = 0 AND conislocal AND conrelid <> 0`)
	drops, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.Fatal(err)
	}
	if _, err := f.owner.Exec(f.Context(), strings.Join(drops, ";")); err != nil {
		f.Fatal(err)
	}
}

// insert puts a row into a table: what's given, and anything in the other columns that need something. A trigger may have
// been faster.
func (f *fixture) insert(table string, given map[string]any) {
	f.Helper()
	rows, _ := f.owner.Query(f.Context(), `SELECT column_name::text, udt_name::text FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1
		AND is_nullable = 'NO' AND column_default IS NULL AND is_generated = 'NEVER' AND is_identity = 'NO'`, table)
	values := map[string]any{"org_id": "acme"}
	var column, kind string
	if _, err := pgx.ForEachRow(rows, []any{&column, &kind}, func() error {
		if _, ok := values[column]; !ok {
			values[column] = anything(kind)
		}
		return nil
	}); err != nil {
		f.Fatal(err)
	}
	maps.Copy(values, given)
	columns := slices.Sorted(maps.Keys(values))
	var places []string
	var args []any
	for i, c := range columns {
		places, args = append(places, fmt.Sprintf("$%d", i+1)), append(args, values[c])
	}
	_, err := f.owner.Exec(f.Context(), `INSERT INTO `+table+` (`+strings.Join(columns, ", ")+`) VALUES (`+strings.Join(places, ", ")+`) ON CONFLICT DO NOTHING`, append([]any{pgx.QueryExecModeSimpleProtocol}, args...)...)
	if err != nil {
		f.Errorf("%s: %v", table, err)
	}
}

func anything(kind string) any {
	switch kind {
	case "timestamptz":
		return "2026-06-01T00:00:00Z"
	case "date":
		return "2026-06-01"
	case "int4", "int8", "int2", "float4", "float8", "numeric":
		return 1
	case "bool":
		return false
	case "json", "jsonb":
		return "[]"
	case "inet":
		return "192.0.2.9"
	case "macaddr":
		return "00:00:5e:00:53:99"
	case "interval":
		return "30 minutes"
	case "bytea":
		return "\\x00"
	}
	if strings.HasPrefix(kind, "_") || strings.HasSuffix(kind, "multirange") {
		return "{}"
	}
	return "x"
}

// People were told of somebody guessing on a device that nobody knew. Once it's known and deleted, no alert has its address any more: not in the words, not in
// the link, and not where it's one of many. Everything else stays as it was.
func TestIntegrationAnAlertOfGuessingForgetsTheAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.loose()
	f.device("acme", "going", "retired", true, 200*day, nil)
	const gone, other = "da:a1:19:00:53:01", "da:a1:19:00:53:02"
	f.insert("device_macs", map[string]any{"device_id": "going", "mac": gone, "address_space_id": ""})
	about := func(mac string) string {
		return `{"title": [{"text": "Somebody may be guessing on "}, {"text": "` + mac + `"}], "details": {"mac": "` + mac + `", "names": 12}, "url": "https://panoptes.example.com/monitor/refused?mac=` + url.QueryEscape(mac) + `"}`
	}
	alert := func(id, typ, trigger, content string) {
		f.insert("alerts", map[string]any{"alert_id": id, "type": typ, "trigger": trigger, "content": content})
	}
	alert("one", "alert", "password_guessing", `{"event": `+about(gone)+`}`)
	alert("other", "alert", "password_guessing", `{"event": `+about(other)+`}`)
	alert("many", "digest", "", `{"summary": {"total": 2, "events": [`+about(gone)+`, `+about(other)+`]}}`)
	f.insert("alert_digest_items", map[string]any{"event_id": "waits", "trigger": "password_guessing", "content": about(gone)})
	f.settle()
	if why := f.delete(Order{Org: "acme", Device: "going", How: ByAge}); why != "" {
		t.Fatalf("it isn't deleted: %s", why)
	}
	zeros := "00:00:00:00:00:00"
	blank := strings.ReplaceAll(strings.ReplaceAll(about(gone), url.QueryEscape(gone), zeros), gone, zeros)
	for what, want := range map[string][2]string{
		"the alert":      {`SELECT content::text FROM alerts WHERE alert_id = 'one'`, `{"event": ` + blank + `}`},
		"another one":    {`SELECT content::text FROM alerts WHERE alert_id = 'other'`, `{"event": ` + about(other) + `}`},
		"one of many":    {`SELECT content::text FROM alerts WHERE alert_id = 'many'`, `{"summary": {"total": 2, "events": [` + blank + `, ` + about(other) + `]}}`},
		"what's waiting": {`SELECT content::text FROM alert_digest_items`, blank},
	} {
		var got string
		if err := f.app.QueryRow(t.Context(), want[0]).Scan(&got); err != nil || got != want[1] {
			t.Errorf("%s says %s, want %s (%v)", what, got, want[1], err)
		}
	}
}
