//go:build integration

package vulns

import (
	"testing"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// A device is deleted while its vulnerabilities are being looked up. That waits, and then writes nothing: nobody could find a match
// without its service again.
func TestIntegrationLookingUpWhileTheDeviceIsDeleted(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := worldOn(t, d)
	deletiontest.Allow(t, d.App, "acme")
	w.device("deleted-nas")
	w.bind("deleted-nas", "192.0.2.1")
	w.load(w.record("CVE-2024-0001", "server", "2.0", "high"))
	w.serve("192.0.2.1", 80, w.long(), "", "server:1.4")
	deletiontest.InTheMiddleOf(t, d.App, "acme", "deleted-nas", func() error {
		_, err := w.e.Step(w.ctx, 3)
		return err
	})
	w.want("the matches", w.lines(`SELECT cve_id FROM vuln_matches`))
	deletiontest.NothingLeft(t, d.App, d.OwnerURL, "acme", "deleted-nas")

	// If the lookup was first, the deletion waits for it, and takes along what it writes.
	w.device("nas-2")
	w.bind("nas-2", "192.0.2.2")
	w.serve("192.0.2.2", 80, w.long(), "", "server:1.4")
	deletiontest.WhileWriting(t, d.App, d.OwnerURL, "acme", "nas-2", "vuln_device_products", func() error {
		_, err := w.e.Step(w.ctx, 3)
		return err
	})
	w.want("the matches after that", w.lines(`SELECT cve_id FROM vuln_matches`))
	deletiontest.NothingLeft(t, d.App, d.OwnerURL, "acme", "nas-2")
}
