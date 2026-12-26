//go:build integration

package results

import (
	"errors"
	"testing"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
)

// A scan's result comes while its device is being deleted. It waits, finds that there's no such scan any more, and leaves nothing
// behind: what it had written could only be found again through the scan.
func TestIntegrationAResultWhileTheDeviceIsDeleted(t *testing.T) {
	t.Parallel()
	w := newWorld(t, Config{})
	app := dbtest.AppOf(w.pool)
	deletiontest.Allow(t, app, "acme")
	w.device("deleted-nas")
	w.bind("deleted-nas", "lan", "192.0.2.10")
	j := w.ask("deleted-nas", "lan")
	res := w.found(j, 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.0")}, []uint16{80}, nil)
	deletiontest.InTheMiddleOf(t, app, "acme", "deleted-nas", func() error {
		err := w.r.apply(t.Context(), res, w.now)
		var no *refusal
		if !errors.As(err, &no) {
			t.Errorf("it's refused with %v", err)
		}
		return nil
	})
	for _, table := range []string{"enrichment_runs", "enrichment_jobs", "active_services", "tried_ports", "device_last_scans", "device_last_services"} {
		w.want(table, `SELECT count(*) FROM `+table, "0")
	}
	deletiontest.NothingLeft(t, app, w.ownerURL, "acme", "deleted-nas")

	// If the result was first, the deletion waits for it, and takes along what it writes.
	w.device("nas-2")
	w.bind("nas-2", "lan", "192.0.2.12")
	res = w.found(w.ask("nas-2", "lan"), 0, complete, map[uint16]*enrichv1.Service{22: ssh("9.0")}, []uint16{80}, nil)
	deletiontest.WhileWriting(t, app, w.ownerURL, "acme", "nas-2", "enrichment_runs", func() error { return w.r.apply(t.Context(), res, w.now) })
	for _, table := range []string{"enrichment_runs", "enrichment_jobs", "active_services", "tried_ports", "device_last_scans", "device_last_services"} {
		w.want(table+" after that", `SELECT count(*) FROM `+table, "0")
	}
	deletiontest.NothingLeft(t, app, w.ownerURL, "acme", "nas-2")
}

// The pictures of a deleted device go, and not only their rows: whoever removes old uploads needs the row to know of the file. So
// they don't go with the scan that they're from.
func TestIntegrationPicturesOfADeletedDevice(t *testing.T) {
	t.Parallel()
	w := newGallery(t)
	app := dbtest.AppOf(w.pool)
	deletiontest.Allow(t, app, "acme")
	w.device("other")
	w.bind("other", "lan", "192.0.2.11")
	picture := func(device string) string {
		j := w.ask(device, "lan")
		id, file := j.GetUploads()[0].GetUploadId(), photo(t, 1280, 800)
		w.upload(id, file)
		w.receive(w.page(j, "1.0", id, file))
		if w.kept(w.r.cfg.Blobs, id) == "" {
			t.Fatalf("there's no picture of %s", device)
		}
		return id
	}
	gone, stays := picture("nas"), picture("other")
	// And one that has arrived and that no result has taken yet.
	j := w.ask("nas", "lan")
	waiting := j.GetUploads()[0].GetUploadId()
	w.upload(waiting, photo(t, 640, 480))

	deletiontest.Delete(t, app, "acme", "nas")
	w.want("the uploads are still known", `SELECT count(*) FROM enrichment_uploads WHERE upload_id IN ('`+gone+`', '`+waiting+`')`, "2")
	if err := w.r.forgetUploads(t.Context(), w.now); err != nil {
		t.Fatal(err)
	}
	if w.kept(w.r.cfg.Blobs, gone) != "" || w.kept(w.r.cfg.Inbox, waiting) != "" {
		t.Error("a picture of the deleted device is still on the disk")
	}
	if w.kept(w.r.cfg.Blobs, stays) == "" {
		t.Error("the other device's picture is gone too")
	}
	w.want("their rows", `SELECT count(*) FROM enrichment_uploads WHERE upload_id IN ('`+gone+`', '`+waiting+`')`, "0")
}
