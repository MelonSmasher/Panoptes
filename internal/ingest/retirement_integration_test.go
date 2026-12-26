//go:build integration

package ingest

import (
	"testing"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func TestIntegrationRetirementSweep(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=0`)
	g.add("core", "192.0.2.10", "east", 0)
	g.take(0.5, g.sweep(g.at(0.5), pc+" 192.0.2.10"))
	g.want(t, "before the setting goes on", `SELECT eye_id AS a,probe AS b FROM infrastructure_sweep_replies WHERE infrastructure_device_id='core'`, "east -1")
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=2`)
	g.take(1, g.sweep(g.at(1), pc+" 192.0.2.15"))
	g.want(t, "fresh local check", `SELECT sweep_range_id AS a,sweep_eye_id AS b,sweep_answered AS c FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "office east false")
	g.take(2, g.sweep(g.at(2), pc+" 192.0.2.10", "00:00:5e:00:53:20 192.0.2.21"))
	g.want(t, "the address replies", `SELECT sweep_answered FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	g.take(3, g.sweep(g.at(3)))
	g.want(t, "an empty sweep doesn't prove absence", `SELECT sweep_since IS NULL FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	g.displaces("core", 4, true)
	g.take(5, g.sweep(g.at(5), pc+" 192.0.2.15"))
	g.want(t, "a displaced device can be checked without a poller", `SELECT sweep_answered FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "false")
	g.take(6, g.sweep(g.at(6), pc+" 192.0.2.15"))
	g.take(7, g.sweep(g.at(7), pc+" 192.0.2.15"))
	g.want(t, "minute sweeps keep the start", `SELECT swept_at-sweep_since=interval '2 minutes' FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	partial := g.sweep(g.at(8), pc+" 192.0.2.10")
	partial.GetSnapshot().Header.Complete = false
	g.take(8, partial)
	g.want(t, "a newer partial reply to a displaced address cancels the miss", `SELECT sweep_answered AND sweep_since IS NULL FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	g.take(10, g.sweep(g.at(10), pc+" 192.0.2.15"))
	g.want(t, "a new series", `SELECT swept_at=sweep_since FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	g.add("also", "192.0.2.15", "east", 0)
	lost := g.sweep(g.at(11), pc+" 192.0.2.15")
	lost.GetSnapshot().Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_INTERNAL, Message: "answers were left out"}}
	g.take(11, lost)
	g.want(t, "other replies survive discarded answers", `SELECT eye_id FROM infrastructure_sweep_replies WHERE infrastructure_device_id='also'`, "east")
	g.want(t, "discarding answers cancels a miss", `SELECT sweep_since IS NULL FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "true")
	g.add("far", "198.51.100.10", "east", 0)
	g.take(12, g.answers(g.at(12), "198.51.100.10", "198.51.100.20", "198.51.100.30"))
	g.want(t, "the answer used by absence", `SELECT p.answered_at=c.latest FROM address_probes p CROSS JOIN infrastructure_sweep_replies c WHERE c.infrastructure_device_id='far' AND p.ip='198.51.100.10'`, "true")
	g.take(14, g.answers(g.at(14), "198.51.100.20", "198.51.100.30"))
	blanket := g.answers(g.at(15), "198.51.100.20", "198.51.100.30")
	blanket.GetSnapshot().Header.GetIpSweepRun().BlanketResponder = true
	g.take(15, blanket)
	g.want(t, "a blanket responder cancels the miss", `SELECT sweep_since IS NULL FROM infrastructure_contact WHERE infrastructure_device_id='far'`, "true")
}

func TestIntegrationRetirementEarlierReplies(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("near", "192.0.2.10", "east", 0)
	g.add("far", "198.51.100.10", "west", 0)
	g.take(1, g.read("near", "east", 1, "near", chassis{1})...)
	g.take(2, g.sweep(g.at(2), pc+" 192.0.2.10"))
	g.take(3, g.answers(g.at(3), "198.51.100.10"))
	g.take(2*aDay, g.sweep(g.at(2*aDay), pc+" 192.0.2.10"))
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=2`)
	g.want(t, "early answers survive a failed login and come from the eye that swept",
		`SELECT infrastructure_device_id AS a,eye_id AS b,probe AS c,coalesce(latest>while_read+interval '1 day',false) AS d FROM infrastructure_sweep_replies ORDER BY 1`, "far east 0 false", "near east -1 true")
}

func TestIntegrationRetirementReplyInterval(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("near", "192.0.2.10", "east", 0)
	g.take(1, g.read("near", "east", 1, "near", chassis{1})...)
	g.take(2, g.sweep(g.at(2), pc+" 192.0.2.10"))
	g.take(29, g.sweep(g.at(29), pc+" 192.0.2.10"))
	g.want(t, "keep the reply for half an hour", `SELECT latest=while_read AND latest<(SELECT answered_at+interval '5 minutes' FROM infrastructure_state WHERE infrastructure_device_id='near') FROM infrastructure_sweep_replies WHERE infrastructure_device_id='near'`, "true")
	g.take(32, g.sweep(g.at(32), pc+" 192.0.2.10"))
	g.want(t, "update at half an hour", `SELECT latest>(SELECT answered_at+interval '25 minutes' FROM infrastructure_state WHERE infrastructure_device_id='near') FROM infrastructure_sweep_replies WHERE infrastructure_device_id='near'`, "true")
}

func TestIntegrationRetirementIndependentMiss(t *testing.T) {
	t.Parallel()
	g := newGear(t)
	g.add("near", "192.0.2.10", "east", 0)
	g.take(1, g.read("near", "east", 1, "near", chassis{1})...)
	g.take(2, g.sweep(g.at(2), pc+" 192.0.2.10"))
	g.exec(t, `UPDATE organizations SET gear_silent_weeks=2`)
	g.exec(t, `INSERT INTO ranges(org_id,range_id,site_id,address_space_id,eye_id,kind,cidr,interface) VALUES('acme','second','hq','lan','west','attached','192.0.2.0/24','vlan30')`)
	west := func(m float64, ip string) *envelopev1.Envelope {
		x := g.sweep(g.at(m), pc+" "+ip)
		x.Producer.ProducerId = "west"
		x.GetSnapshot().GetHeader().GetTarget().GetRange().RangeId = "second"
		return x
	}
	check := func(what, want string) {
		t.Helper()
		g.want(t, what, `SELECT sweep_eye_id AS a, sweep_answered AS b FROM infrastructure_contact WHERE infrastructure_device_id='near'`, want)
	}
	g.take(35, g.sweep(g.at(34), pc+" 192.0.2.15"), west(35, "192.0.2.16"))
	check("same batch", "east false")
	g.take(36, west(36, "192.0.2.16"))
	check("later batch", "east false")
	g.take(37, west(37, "192.0.2.10"))
	check("a reply always counts", "west true")
}
