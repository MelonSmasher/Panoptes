//go:build integration

package notifier

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// Nobody gets an alert about "a device without a name" because the device that it was about is deleted by then.
func TestIntegrationNoAlertAboutADeletedDevice(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	app := dbtest.AppOf(w.pool)
	deletiontest.Allow(t, app, "acme")
	n := w.notifier(t, nil)
	w.subscribe(t, to(w.hook(t, "Hook")))
	const alerts = `SELECT content -> 'event' -> 'device' ->> 'id' AS a FROM alerts ORDER BY 1`

	// It comes at the same moment, so it waits, and then there's no such device any more.
	ev := w.newDevice("phone")
	deletiontest.InTheMiddleOf(t, app, "acme", "phone", func() error { return n.event(t.Context(), ev) })
	w.want(t, "alerts about it", alerts)
	// It was on its way for a while.
	handle(t, n, w.newDevice("phone"), w.newDevice("bare"))
	w.want(t, "alerts", alerts, "bare")
	deletiontest.NothingLeft(t, app, w.ownerURL, "acme", "phone")

	// If the alert is first, the deletion waits for it, and takes it along.
	ev = w.newDevice("gone")
	deletiontest.WhileWriting(t, app, w.ownerURL, "acme", "gone", "alerts", func() error { return n.event(t.Context(), ev) })
	w.want(t, "alerts after that", alerts, "bare")
}
