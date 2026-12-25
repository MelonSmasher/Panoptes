//go:build integration

package devices

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// A device is deleted while its type is being worked out. That waits, and then writes nothing.
func TestIntegrationWorkingItOutWhileTheDeviceIsDeleted(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	deletiontest.Allow(t, w.pool, "acme")
	w.device("deleted-printer", 7, "Example Systems")
	w.says(7, "mdns", "Printer", Said{})
	deletiontest.InTheMiddleOf(t, w.pool, "acme", "deleted-printer", func() error {
		_, err := w.e.Step(w.ctx, 100)
		return err
	})
	if n := w.count(`SELECT count(*) FROM device_types`) + w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Errorf("%d rows are left of it", n)
	}

	// If this was first, the deletion waits for it, and takes along what it writes.
	w.device("printer-2", 8, "Example Systems")
	w.says(8, "mdns", "Printer", Said{})
	deletiontest.WhileWriting(t, w.pool, w.ownerURL, "acme", "printer-2", "device_types", func() error {
		_, err := w.e.Step(w.ctx, 100)
		return err
	})
	if n := w.count(`SELECT count(*) FROM device_types`) + w.count(`SELECT count(*) FROM classify_queue`); n != 0 {
		t.Errorf("%d rows are left of the second one", n)
	}
}
