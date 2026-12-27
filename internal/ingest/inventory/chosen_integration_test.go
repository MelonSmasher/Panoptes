//go:build integration

package inventory

import (
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Two absent devices last used the same address. Finding just one elsewhere
// does not settle whether the device at the address is the other one.
func TestIntegrationTwoDevicesWaitAtOneAddress(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})
	const address = `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, last_observed, source_interval)
		VALUES ('acme', 'b-' || $1::text, 'lan', $2::text::inet, $1, 1, now(), now(), '5 minutes')`
	must(t, pool, insertDevice, "acme", "pending", "provisional", "active", "hq", nil)
	must(t, pool, address, "pending", "192.0.2.12")
	for _, n := range []string{"1", "2"} {
		must(t, pool, `INSERT INTO waiting_choices (org_id, device_id, off, profile, camera, macs, places)
			VALUES ('acme', 'old-' || $1::text, true, 'default', '{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"}',
			ARRAY[('00:00:5e:00:53:a' || $1)::macaddr], '[{"space":"lan","ip":"192.0.2.12"}]')`, n)
	}
	check := func(found string, want bool) {
		t.Helper()
		if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
			var ch identity.Changes
			if found == "" {
				ch.Devices = []identity.DeviceChange{{Device: identity.Device{ID: "pending", Kind: identity.KindProvisional}}}
			} else {
				tx.newMACs = []string{found}
			}
			return tx.choicesThatWait(ctx, &ch)
		}); err != nil {
			t.Fatal(err)
		}
		var off, camera bool
		if err := pool.QueryRow(t.Context(), `SELECT
			EXISTS (SELECT FROM enrichment_settings WHERE org_id = 'acme' AND device_id = 'pending' AND off),
			EXISTS (SELECT FROM picture_choices WHERE org_id = 'acme' AND device_id = 'pending' AND kind = 'camera' AND NOT allowed)`).Scan(&off, &camera); err != nil {
			t.Fatal(err)
		}
		if off != want || camera != want {
			t.Fatalf("found %q: scans off %v, camera denied %v, want both %v", found, off, camera, want)
		}
	}
	check("", true)
	for _, n := range []string{"1", "2"} {
		id := "found-" + n
		must(t, pool, insertDevice, "acme", id, "mac", "active", "hq", nil)
		must(t, pool, `INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1::text::macaddr, $2)`, "00:00:5e:00:53:a"+n, id)
		must(t, pool, address, id, "192.0.2."+n)
		check(id, n == "1")
	}
}

// A provisional record can already have pictures when its MAC becomes
// known. A refusal has to invalidate both the reference and the service.
func TestIntegrationKnownDeviceLosesRefusedPictures(t *testing.T) {
	t.Parallel()
	pool := dbtest.NewBeside(t, dbtest.Usual).Seen
	seed(t, pool)
	store := New(dbtest.AppOf(pool), Config{})
	must(t, pool, insertDevice, "acme", "recent", "mac", "active", "hq", nil)
	must(t, pool, `INSERT INTO device_macs (org_id,mac,device_id) VALUES ('acme','00:00:5e:00:53:a1','recent')`)
	encoded, err := proto.Marshal(&enrichv1.Service{Screenshot: &enrichv1.Screenshot{UploadId: "shot", OcrText: "not for display"}})
	if err != nil {
		t.Fatal(err)
	}
	must(t, pool, `INSERT INTO active_services (org_id,address_space_id,ip,transport,port,generation,device_id,protocol,service,screenshot_id,worker_id,first_seen,since,last_seen)
		VALUES ('acme','lan','192.0.2.10','tcp',554,1,'recent','rtsp',$1,'shot','w',now(),now(),now())`, encoded)
	must(t, pool, `INSERT INTO waiting_choices (org_id, device_id, off, profile, camera, macs, places)
		VALUES ('acme', 'past', false, 'default', '{"allowed":false,"by":"u","at":"2026-02-01T00:00:00Z"}', '{00:00:5e:00:53:a1}', '[]')`)
	if err := store.Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		tx.newMACs = []string{"recent"}
		return tx.choicesThatWait(ctx, &identity.Changes{})
	}); err != nil {
		t.Fatal(err)
	}
	var cleared bool
	if err := pool.QueryRow(t.Context(), `SELECT screenshot_id IS NULL AND octet_length(service) = 0 FROM active_services WHERE device_id = 'recent'`).Scan(&cleared); err != nil {
		t.Fatal(err)
	}
	if !cleared {
		t.Fatal("the camera picture is still available")
	}
}
