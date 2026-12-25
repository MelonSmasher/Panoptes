//go:build integration

package ingest

import (
	"testing"
	"time"
)

// What it takes to undo a change to many devices goes once nobody can undo it any more. That there was one stays, for
// the timelines.
func TestIntegrationHowLongManyCanBeUndone(t *testing.T) {
	t.Parallel()
	w := newWorldBeside(t)
	i := w.ingest(t, Config{})
	now := time.Now().UTC().Truncate(time.Second)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'sam', 'sam', 'member', '$argon2id$x')`)
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'd', 1, 'mac', 'active', $1, false, $1, $1, $1)`, now)
	for id, ago := range map[string]time.Duration{"old": 32, "new": 30} {
		w.exec(t, `INSERT INTO device_batches (org_id, batch_id, user_id, made_at, what, tag, devices) VALUES ('acme', $1, 'sam', $2, 'tagged', 'voip', 1)`, id, now.Add(-ago*24*time.Hour))
		w.exec(t, `INSERT INTO device_batch_changes (org_id, batch_id, device_id, tags, parts, decisions) VALUES ('acme', $1, 'd', '{voip}', '{}', 0)`, id)
	}
	if err := i.tidy(t.Context(), "acme", now); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what can be undone", `SELECT batch_id AS a FROM device_batch_changes`, "new")
	w.want(t, "what's known to have been", `SELECT batch_id AS a FROM device_batches ORDER BY 1`, "new", "old")
}
