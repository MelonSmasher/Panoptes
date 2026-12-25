//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func fmtMinutes(w *world, col string) string {
	return fmt.Sprintf(minutes, col, w.at(0).Format(time.RFC3339))
}

// Who answers is kept, for each eye. It makes no device, no news and no address of anybody's, and an eye can't say it of
// a network or an address where it wasn't to ask.
func TestIntegrationWhoAnswersOverSNMPv3(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO management_networks (org_id, management_network_id, address_space_id, cidr, site_id) VALUES ('acme', 'gear', 'lan', '192.0.2.0/24', 'hq')`)
	w.exec(t, `INSERT INTO management_network_eyes (org_id, management_network_id, eye_id) VALUES ('acme', 'gear', 'east')`)
	type answer struct {
		ip, engine     string
		boots, seconds uint32
	}
	run := func(eye string, minute float64, id, space, network string, length uint32, complete bool, answers ...answer) *envelopev1.Envelope {
		target := &envelopev1.Target{Target: &envelopev1.Target_Range{Range: &envelopev1.RangeTarget{RangeId: id, AddressSpaceId: space, Prefix: &envelopev1.IpPrefix{NetworkIp: addr(network), Length: length}}}}
		return w.run(eye, w.at(minute), envelopev1.Method_METHOD_ENGINE_DISCOVERY, target, func(c *envelopev1.SnapshotChunk) {
			rows := &envelopev1.EngineDiscoveryRows{}
			for _, a := range answers {
				rows.Rows = append(rows.Rows, &envelopev1.EngineDiscoveryRow{
					Ip: addr(a.ip), Engine: &envelopev1.SnmpEngine{Id: []byte("\x80\x00\x7e\xd9\x04" + a.engine), Boots: a.boots, Seconds: a.seconds}, AnsweredAt: timestamppb.New(w.at(minute)),
				})
			}
			c.Rows = &envelopev1.SnapshotChunk_EngineDiscovery{EngineDiscovery: rows}
			if !complete {
				c.Header.Complete = false
				c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED, Message: "the eye stopped"}}
			}
		})
	}
	is := func(what string, want ...string) {
		t.Helper()
		m := func(col string) string { return fmtMinutes(w, col) }
		w.want(t, what, `SELECT host(ip) AS a, eye_id AS b, substr(convert_from(substr(engine_id, 6), 'UTF8'), 1) AS c, boots AS d, `+m("started_at")+` AS e, `+m("first_at")+` AS f, `+m("answered_at")+` AS g FROM engine_answers ORDER BY ip, eye_id`, want...)
	}
	outbox := w.query(t, `SELECT count(*) AS a FROM outbox`)

	w.one(t, i, run("east", 10, "gear", "lan", "192.0.2.0", 24, true, answer{"192.0.2.2", "core", 3, 300}, answer{"192.0.2.9", "attic", 1, 60},
		answer{"198.51.100.7", "elsewhere", 1, 60}, answer{"192.0.2.2", "again", 9, 9}))
	is("at first", "192.0.2.2 east core 3 5.0 10.0 10.0", "192.0.2.9 east attic 1 9.0 10.0 10.0")
	w.one(t, i, run("east", 30, "gear", "lan", "192.0.2.0", 24, false, answer{"192.0.2.2", "core", 4, 60}))
	is("after a run that was cut short", "192.0.2.2 east core 4 29.0 10.0 30.0", "192.0.2.9 east attic 1 9.0 10.0 10.0")
	w.one(t, i, run("east", 20, "gear", "lan", "192.0.2.0", 24, true, answer{"192.0.2.2", "late", 3, 60}))
	is("one that comes late", "192.0.2.2 east core 4 29.0 10.0 30.0", "192.0.2.9 east attic 1 9.0 10.0 10.0")
	w.want(t, "how asking goes", `SELECT eye_id AS a, target AS b, last_ok AS c FROM collection_coverage WHERE method = 'engine_discovery'`, "east gear false")

	for what, env := range map[string]*envelopev1.Envelope{
		"another eye":           run("west", 40, "gear", "lan", "192.0.2.0", 24, true, answer{"192.0.2.3", "west", 1, 1}),
		"another address space": run("east", 40, "gear", "lab", "192.0.2.0", 24, true, answer{"192.0.2.3", "lab", 1, 1}),
		"a larger network":      run("east", 40, "gear", "lan", "192.0.0.0", 16, true, answer{"192.0.2.3", "large", 1, 1}),
		"one that nobody named": run("east", 40, "other", "lan", "192.0.2.0", 24, true, answer{"192.0.2.3", "other", 1, 1}),
	} {
		if got := w.deliver(t, i, env)[0].refused; reasonOf(got) != ReasonUnassigned {
			t.Errorf("%s: %v, want %s", what, got, ReasonUnassigned)
		}
	}
	is("what nobody asked for", "192.0.2.2 east core 4 29.0 10.0 30.0", "192.0.2.9 east attic 1 9.0 10.0 10.0")
	w.want(t, "devices", `SELECT count(*) AS a FROM devices`, "0")
	w.want(t, "addresses", `SELECT count(*) AS a FROM bindings`, "0")
	w.want(t, "news", `SELECT count(*) AS a FROM outbox`, outbox...)

	if err := i.tidySwitches(t.Context(), "acme", w.at(11).Add(answersKept)); err != nil {
		t.Fatal(err)
	}
	is("a month later", "192.0.2.2 east core 4 29.0 10.0 30.0")
}
