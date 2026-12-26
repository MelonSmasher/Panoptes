//go:build integration

package ingest

import (
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestIntegrationDailyEvidence(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	w := c.w
	w.exec(t, `INSERT INTO infrastructure_snmp (org_id,infrastructure_device_id,credentials,version,username,auth_protocol,priv_protocol,engine_id)
 VALUES ('acme','access-1','x','v3','reader','sha256','aes128',$1) ON CONFLICT(org_id,infrastructure_device_id) DO UPDATE SET engine_id=$1`, []byte("\x80\x00\x7e\xd9\x04core"))
	w.exec(t, `UPDATE infrastructure_devices SET out_of_service_at=$1,retired_after=14 WHERE infrastructure_device_id='access-1'`, w.at(-1500))
	w.exec(t, `INSERT INTO gear_daily(org_id,infrastructure_device_id,eye_id,try_id,asked_at) VALUES('acme','access-1','east','daily',$1)`, w.at(0))
	ports := func(eye, engine string, m float64) *envelopev1.Envelope {
		return w.run(eye, w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, gearTarget("daily"), func(x *envelopev1.SnapshotChunk) {
			signedBy(x, engine, 1, uint32(600+60*m))
			x.Rows = portsOfUnit(1)
		})
	}
	if got := w.deliver(t, c.i, ports("west", "core", 1))[0].refused; reasonOf(got) != ReasonUnassigned {
		t.Fatal("wrong eye", got)
	}
	w.one(t, c.i, ports("east", "core", 2))
	w.want(t, "temporary ports", `SELECT cardinality(port_macs) AS a, conflict AS b FROM gear_daily`, "3 false")
	w.one(t, c.i, ports("east", "other", 3))
	w.want(t, "different engine", `SELECT conflict AS a FROM gear_daily`, "true")
	w.want(t, "nothing read", `SELECT count(*) AS a FROM infrastructure_state WHERE infrastructure_device_id='access-1'`, "0")
}

func TestIntegrationLastAssignment(t *testing.T) {
	t.Parallel()
	report := time.Unix(100, 0)
	retired := report.Add(time.Minute)
	n := network{tries: map[string]tryRow{"old": {ID: "old", Eye: "east", Daily: true, LastVersion: 17, Report: &report, Retired: &retired}}}
	for _, c := range []struct {
		eye     string
		version uint64
		at      time.Time
		want    bool
	}{
		{"east", 17, report.Add(time.Second), true},
		{"east", 17, report, false},
		{"east", 17, retired.Add(time.Microsecond), false},
		{"west", 17, report.Add(time.Second), false},
		{"east", 16, report.Add(time.Second), false},
		{"east", 18, report.Add(time.Second), false},
		{"east", 0, report.Add(time.Second), false},
	} {
		r := run{origin: origin{eye: c.eye}, header: &envelopev1.SnapshotHeader{Method: envelopev1.Method_METHOD_SNMP_SYSTEM, Target: gearTarget("old")}, received: c.at, configVersion: c.version}
		if err := r.checkAssignment(&n); (err == nil) != c.want {
			t.Errorf("eye %s version %d at %s: %v", c.eye, c.version, c.at, err)
		}
	}
}
