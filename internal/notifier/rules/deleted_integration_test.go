//go:build integration

package rules

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// The search index still has a device that has just been deleted. A rule that finds it there says nothing about it, and remembers
// nothing.
func TestIntegrationARuleFindsADeletedDevice(t *testing.T) {
	t.Parallel()
	g := newRig(t)
	app := dbtest.AppOf(g.pool)
	deletiontest.Allow(t, app, "acme")
	for _, id := range []string{"deleted-nas", "other"} {
		g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', $1, 1, 'mac', 'active', now(), false, now(), now(), now())`, id)
	}
	g.search("ssh", "port:22")
	g.rule("ssh", "ssh", New)
	g.check() // what's there at first is no news
	g.now = g.now.Add(24 * time.Hour)
	g.store(g.dev("deleted-nas", "", "192.0.2.7:22"), g.dev("other", "", "192.0.2.8:22"))
	deletiontest.InTheMiddleOf(t, app, "acme", "deleted-nas", func() error { return g.r.Check(t.Context()) })
	g.want("who's remembered", `SELECT device_id FROM alert_rule_matches`, "other")
	deletiontest.NothingLeft(t, app, g.db.OwnerURL, "acme", "deleted-nas")

	// If the rule was first, the deletion waits for it, and takes along what it remembers.
	g.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'nas-2', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	g.now = g.now.Add(24 * time.Hour)
	g.store(g.dev("other", "", "192.0.2.8:22"), g.dev("nas-2", "", "192.0.2.9:22"))
	deletiontest.WhileWriting(t, app, g.db.OwnerURL, "acme", "nas-2", "alert_rule_matches", func() error { return g.r.Check(t.Context()) })
	g.want("who's remembered after that", `SELECT device_id FROM alert_rule_matches`, "other")
	deletiontest.NothingLeft(t, app, g.db.OwnerURL, "acme", "nas-2")
}
