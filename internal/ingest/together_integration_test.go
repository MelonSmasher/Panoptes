//go:build integration

package ingest

import (
	"slices"
	"strings"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// outcome is what the readings of switches lead to, without what's made up anew each time. Moments count from the start of the story.
func outcome(t *testing.T, w *world) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for what, sql := range map[string]string{
		"locations": `SELECT mac AS a, infrastructure_device_id AS b, port AS c, vlan AS d, current AS e, exact AS f, extract(epoch FROM since - $1)::int AS g FROM locations ORDER BY 1, 2, 3, 4`,
		"history":   `SELECT mac AS a, infrastructure_device_id AS b, port AS c, vlan AS d, exact AS e, end_reason AS f, extract(epoch FROM since - $1)::int AS g FROM location_history ORDER BY 1, 2, 3, 4, 7`,
		"ports": `SELECT infrastructure_device_id AS a, name AS b, role AS c, role_reason AS d, leads_to AS e, leads_on AS f, by_crowd AS g, crowd AS h, leads_told AS i,
			lag_up AS j, extract(epoch FROM lag_since - $1)::int AS k, extract(epoch FROM leads_seen_at - $1)::int AS l, extract(epoch FROM crowd_at - $1)::int AS m FROM infrastructure_interfaces ORDER BY 1, 2`,
		"links":     `SELECT infrastructure_device_id AS a, port AS b, status AS c, link AS d, extract(epoch FROM link_by - $1)::int AS e FROM port_states ORDER BY 1, 2`,
		"neighbors": `SELECT infrastructure_device_id AS a, port AS b, protocol AS c, neighbor AS d, current AS e, remote_device_id AS f, remote_interface AS g, extract(epoch FROM last_seen - $1)::int AS h FROM infrastructure_neighbors ORDER BY 1, 2, 3, 4`,
		"tables":    `SELECT infrastructure_device_id AS a, context AS b, extract(epoch FROM polled_at - $1)::int AS c FROM forwarding_polls ORDER BY 1, 2, 3`,
		"runs":      `SELECT infrastructure_device_id AS a, context AS b, mac AS c, port AS d, extract(epoch FROM first_at - $1)::int AS e, extract(epoch FROM last_at - $1)::int AS f FROM forwarding_runs ORDER BY 1, 2, 3, 4, 5`,
		// A switch is new with its first reading. Of a group, that's the last message of the reading, and nobody is told anyway.
		"events": `SELECT type AS a, baseline AS b, CASE WHEN NOT (type = 'device.new' AND baseline) THEN extract(epoch FROM occurred_at - $1)::int END AS c, coalesce((SELECT min(m.mac::text) FROM device_macs m WHERE m.org_id = e.org_id AND m.device_id = e.device_id), '') AS d
			FROM events e ORDER BY 1, 2, 3, 4`,
	} {
		out[what] = w.query(t, sql, w.start)
	}
	return out
}

func sameOutcome(t *testing.T, what string, got, want map[string][]string) {
	t.Helper()
	for table, rows := range want {
		if slices.Equal(got[table], rows) {
			continue
		}
		var diff []string
		for _, r := range rows {
			if !slices.Contains(got[table], r) {
				diff = append(diff, "- "+r)
			}
		}
		for _, r := range got[table] {
			if !slices.Contains(rows, r) {
				diff = append(diff, "+ "+r)
			}
		}
		t.Errorf("%s, the %s are others:\n  %s", what, table, strings.Join(diff, "\n  "))
	}
}

// asItComes says which messages the role works on together, if all of them wait.
func asItComes(t *testing.T, envs []*envelopev1.Envelope) (groups [][]*envelopev1.Envelope) {
	t.Helper()
	var list []*incoming
	of := map[string]*envelopev1.Envelope{}
	for _, env := range envs {
		data := encode(t, env)
		m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), data)
		if err != nil {
			t.Fatal(err)
		}
		of[m.id] = env
		list = append(list, &incoming{Msg: sized{bytes: len(data)}, delivery: delivery{message: m}})
	}
	for _, group := range shareOut(list) {
		var g []*envelopev1.Envelope
		for _, in := range group {
			g = append(g, of[in.id])
		}
		groups = append(groups, g)
	}
	return groups
}

// Whether the readings of switches are taken in one by one, or all that wait at once, it comes to the same: also for what happened between
// two readings that waited together. So it does if messages come again, as when this program is ended after it has stored something and
// before the bus knows. Then they're worked on one by one.
func TestIntegrationTogetherAsOneByOne(t *testing.T) {
	t.Parallel()
	const one, group, again = "one by one", "together", "together, and then all of them again"
	outcomes := map[string]map[string][]string{}
	for _, how := range []string{one, group, again} {
		w, n := newWorldOn(t, dbtest.New(t)), cisco()
		n.add("lag-1", 3).lag = []int{3, 4}
		n.connect("core-1", 6, "lag-1", 8)
		for h := range 10 {
			n.plug(macNo(20+h), "lag-1", 3, 30)
		}
		i := w.ingest(t, Config{Now: n.time})
		names := []string{"core-1", "access-1", "lag-1"}
		for _, name := range names {
			n.registerAt(t, w, w.at(-1), name)
		}
		var waiting []*envelopev1.Envelope
		read := func(minutes ...float64) {
			t.Helper()
			for _, m := range minutes {
				waiting = append(waiting, n.read(t, w, w.at(m), names...)...)
			}
		}
		take := func() {
			t.Helper()
			if how == one {
				w.one(t, i, waiting...)
			} else {
				for _, g := range asItComes(t, waiting) {
					for _, d := range w.deliver(t, i, g...) {
						if d.refused != nil {
							t.Fatalf("%s: %v", how, d.refused)
						}
					}
					if how == again {
						w.one(t, i, g...)
					}
				}
			}
			waiting = nil
		}
		for _, m := range []float64{0, 70, 80} {
			read(m)
			take()
		}
		// Somebody moves, and somebody else brings a switch along.
		n.plug(pc, "access-1", 4, 30)
		for h := range 10 {
			n.plug(macNo(h), "access-1", 5, 30)
		}
		read(200, 210)
		n.boxes["access-1"].down = []int{5}
		read(220)
		n.boxes["access-1"].down = nil
		for h := range 10 {
			n.hosts[macNo(h)].quiet = true
		}
		read(230, 240)
		take()
		// There and back, and to a third place.
		n.plug(pc, "access-1", 6, 30)
		n.plug(pc2, "access-1", 3, 40)
		read(300)
		n.plug(pc, "access-1", 4, 30)
		n.plug(pc2, "access-1", 5, 40)
		read(310, 320)
		take()
		// All cables of a LAG are somewhere else for a while.
		n.boxes["lag-1"].down = []int{3, 4}
		read(400)
		n.boxes["lag-1"].down = nil
		read(410, 420)
		take()
		// Another switch announces itself.
		n.boxes["desk"] = &box{name: "desk", number: 9, says: isSwitch}
		n.connect("access-1", 2, "desk", 1)
		n.plug(macNo(40), "desk", 2, 30)
		read(500, 515, 530)
		take()
		if err := i.reviewSwitches(t.Context(), "acme", w.at(532)); err != nil {
			t.Fatal(err)
		}
		if how == one {
			w.want(t, "it was there in between", `SELECT DISTINCT port AS a FROM location_history WHERE mac = '`+pc+`' AND port = '0/6'`, "0/6")
			w.want(t, "the LAG has a new link", `SELECT lag_since IS NOT NULL AS a FROM infrastructure_interfaces WHERE infrastructure_device_id = 'lag-1' AND name = 'lag1'`, "true")
			if len(w.query(t, `SELECT 1 AS a FROM events WHERE type = 'switch.on_port' AND NOT baseline`)) == 0 {
				t.Error("nobody hears of the switch")
			}
		}
		outcomes[how] = outcome(t, w)
	}
	sameOutcome(t, group, outcomes[group], outcomes[one])
	sameOutcome(t, again, outcomes[again], outcomes[group])
}

// Two switches turn out to share a LAG, and neither has anything new to say. Whoever is on it is at the end that stands for both then.
func TestIntegrationAPairWithoutNews(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), newLAN()
	for k, name := range []string{"access-1", "access-2"} {
		b := n.add(name, k+1)
		b.lag, b.quiet = []int{3, 4}, true
		n.plug(macNo(100+k), name, 1, 30)
	}
	n.connect("access-1", 8, "access-2", 8)
	n.plug(pc, "access-1", 3, 30)
	n.plug(pc2, "access-2", 3, 30)
	i := w.ingest(t, Config{Now: n.time})
	n.reads(t, w, i, 0, "access-1", "access-2")
	n.reads(t, w, i, 60, "access-1", "access-2")
	const where = `SELECT DISTINCT infrastructure_device_id AS a FROM locations WHERE port = 'lag1' AND current ORDER BY 1`
	w.want(t, "each at its own", where, "access-1", "access-2")
	w.exec(t, `UPDATE infrastructure_interfaces SET mlag_id = 7 WHERE name = 'lag1'`)
	w.exec(t, `UPDATE infrastructure_state SET mlag_peers = CASE infrastructure_device_id WHEN 'access-1' THEN '[{"name": "access-2", "ip": "192.0.2.2"}]' ELSE '[{"name": "access-1", "ip": "192.0.2.1"}]' END::jsonb`)
	if err := i.reviewSwitches(t.Context(), "acme", w.at(62)); err != nil {
		t.Fatal(err)
	}
	if got := w.query(t, where); len(got) != 1 {
		t.Errorf("they're at %v, and not at one end", got)
	}
}

// One message in a group always fails. The others are stored all the same, and it's tried again until it works.
func TestIntegrationOneOfAGroupFails(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	names, at := []string{"core-1", "access-1"}, time.Now().UTC().Add(-10*time.Minute).Truncate(time.Second)
	for _, name := range names {
		n.registerAt(t, w, at.Add(-time.Hour), name)
	}
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `CREATE FUNCTION fails() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'made up'; END $$;
		CREATE TRIGGER fails BEFORE INSERT ON infrastructure_neighbors FOR EACH ROW WHEN (NEW.infrastructure_device_id = 'core-1') EXECUTE FUNCTION fails()`); err != nil {
		t.Fatal(err)
	}
	b := newBus(t)
	b.publish(t, n.read(t, w, at, names...)...)
	b.start(t, w.pool, Config{retry: 100 * time.Millisecond})
	const tables = `SELECT infrastructure_device_id AS a, method AS b FROM infrastructure_snapshots WHERE method IN ('snmp_fdb', 'snmp_lldp') ORDER BY 1, 2`
	eventually(t, "the others are stored", func() bool { return len(w.query(t, tables)) == 3 })
	w.want(t, "all but the one", tables, "access-1 snmp_fdb", "access-1 snmp_lldp", "core-1 snmp_fdb")
	if _, err := owner.Exec(t.Context(), `DROP TRIGGER fails ON infrastructure_neighbors`); err != nil {
		t.Fatal(err)
	}
	b.settle(t)
	eventually(t, "that one too", func() bool { return len(w.query(t, tables)) == 4 })
}

// The database is away for a moment. The messages of the group come again, and nothing is missing then.
func TestIntegrationAGroupWithoutADatabase(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	names, at := []string{"core-1", "access-1"}, time.Now().UTC().Add(-10*time.Minute).Truncate(time.Second)
	for _, name := range names {
		n.registerAt(t, w, at.Add(-time.Hour), name)
	}
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE SEQUENCE tries; CREATE FUNCTION is_away() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
			IF nextval('public.tries') = 3 THEN RAISE EXCEPTION 'made up' USING ERRCODE = '57P01'; END IF; RETURN NEW; END $$;
		CREATE TRIGGER is_away BEFORE INSERT ON infrastructure_snapshots FOR EACH ROW EXECUTE FUNCTION is_away()`); err != nil {
		t.Fatal(err)
	}
	b := newBus(t)
	b.publish(t, n.read(t, w, at, names...)...)
	b.start(t, w.pool, Config{retry: 100 * time.Millisecond})
	b.settle(t)
	w.want(t, "all of them", `SELECT infrastructure_device_id AS a, count(*) AS b FROM infrastructure_snapshots GROUP BY 1 ORDER BY 1`, "access-1 5", "core-1 5")
	w.want(t, "where everyone is", `SELECT mac AS a, infrastructure_device_id || ':' || port AS b FROM locations WHERE mac IN ('`+pc+`', '`+pc2+`', '`+printer+`') ORDER BY 1`,
		pc+" access-1:0/1", pc2+" access-1:0/2", printer+" core-1:0/1")
}
