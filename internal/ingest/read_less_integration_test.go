//go:build integration

package ingest

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/snmp"
)

// Reading was too much for a switch, so the eye only reads what it is for two days. That's no silence: nobody behind it is gone, and
// neither are its ports, its neighbor or the switch. What has really changed meanwhile shows after that, once.
func TestIntegrationASwitchThatIsReadLess(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	w.start = w.start.Add(-48 * time.Hour)
	i := w.ingest(t, Config{})
	n.registerAt(t, w, w.at(-60), "core-1", "access-1")
	both := []string{"core-1", "access-1"}
	for _, at := range []float64{0, 30, 60} {
		w.one(t, i, n.read(t, w, w.at(at), both...)...)
	}
	const (
		ports = `SELECT infrastructure_device_id || ':' || name AS a, role AS b FROM infrastructure_interfaces ORDER BY 1`
		links = `SELECT infrastructure_device_id || ':' || port AS a, system_name AS b, current AS c FROM infrastructure_neighbors ORDER BY 1`
		all   = `SELECT device_id AS a, kind AS b, status AS c FROM devices ORDER BY 1`
	)
	stories := map[string]string{"who is where": whereEveryoneIs, "the ports": ports, "the links": links, "the devices": all, "the news": news}
	before := map[string][]string{}
	for what, sql := range stories {
		before[what] = w.query(t, sql)
	}
	if len(before["who is where"]) != 3 || len(before["the links"]) != 2 {
		t.Fatalf("at first: %v", before)
	}
	asBefore := func(when string, at float64) {
		t.Helper()
		if err := i.reviewSwitches(t.Context(), "acme", w.at(at)); err != nil {
			t.Fatal(err)
		}
		for what, sql := range stories {
			w.want(t, what+" "+when, sql, before[what]...)
		}
	}

	// A MAC table and a list of ports that were cut off, before the first line in them and after it.
	for k, at := range []float64{90, 120} {
		cut := only(n.read(t, w, w.at(at), "access-1"), fdb, envelopev1.Method_METHOD_SNMP_INTERFACES)
		if len(cut) != 2 {
			t.Fatalf("there are %d tables to cut off", len(cut))
		}
		for _, env := range cut {
			env = proto.CloneOf(env)
			c := env.GetSnapshot()
			c.Header.Complete = false
			c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, Message: snmp.ReadLess + "its CPU went from 20 to 88 % while it was read"}}
			if rows := c.GetSnmpFdb(); rows != nil {
				rows.Entries = rows.Entries[:min(k, len(rows.Entries))]
			}
			if rows := c.GetSnmpInterfaces(); rows != nil {
				rows.Interfaces, rows.BridgePorts, rows.Vlans = rows.Interfaces[:min(k, len(rows.Interfaces))], nil, nil
			}
			w.one(t, i, env)
		}
		asBefore("after a table that was cut off", at+1)
	}
	// Two days with nothing but what it is, while the other switch is read as ever.
	for hour := 3; hour <= 50; hour++ {
		at := w.at(float64(hour * 60))
		w.one(t, i, only(n.read(t, w, at, "access-1"), envelopev1.Method_METHOD_SNMP_SYSTEM)...)
		if hour%6 == 0 {
			w.one(t, i, n.read(t, w, at.Add(time.Minute), "core-1")...)
			if err := i.reviewSwitches(t.Context(), "acme", at.Add(2*time.Minute)); err != nil {
				t.Fatal(err)
			}
		}
	}
	for what, sql := range stories {
		w.want(t, what+" after two days", sql, before[what]...)
	}
	w.want(t, "it's in service, and has answered lately", `SELECT infrastructure_device_id AS a, d.out_of_service_at IS NULL AS b, t.answered_at > $x$`+w.at(49*60).Format(time.RFC3339)+`$x$::timestamptz AS c
		FROM infrastructure_devices d JOIN infrastructure_state t USING (org_id, infrastructure_device_id) WHERE infrastructure_device_id = 'access-1'`, "access-1 true true")

	// It's read again. One host has left meanwhile, and the other is still there: nobody is new.
	n.hosts[pc2].quiet = true
	for _, hour := range []float64{51, 51.5, 52, 52.5, 53} {
		w.one(t, i, n.read(t, w, w.at(hour*60), both...)...)
	}
	w.want(t, "who is where once it's read again", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 quiet", printer+" 30 core-1:0/1 here")
	w.want(t, "the news once it's read again", news, before["the news"]...)
	w.want(t, "the devices once it's read again", all, before["the devices"]...)
}
