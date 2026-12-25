//go:build integration

package results

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Nothing has expired. The minute's housekeeping should barely touch these rows.
func TestIntegrationIdlePictureCleanup(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d, Config{})
	w.device("one")
	w.exec(`INSERT INTO web_pages (org_id, address_space_id, ip, port, device_id, page, since, last_seen, other_at)
		SELECT 'acme', 'lan', '192.0.2.1', p, 'one', '{}', now(), now(), CASE WHEN p % 10 = 0 THEN now() END FROM generate_series(1, 3000) p`)
	w.exec(`INSERT INTO screen_looks (org_id, device_id, address_space_id, port, ip, outcome, viewed, looked_at, job_id)
		SELECT 'acme', 'one', 'lan', p, '192.0.2.1', 'seen', true, now(), 'job' FROM generate_series(1, 3000) p`)
	w.exec(`INSERT INTO camera_looks (org_id, device_id, address_space_id, port, outcome, looked_at)
		SELECT 'acme', 'one', 'lan', p, 'seen', now() FROM generate_series(1, 3000) p`)
	w.exec(`INSERT INTO stand_ins (org_id, address_space_id, ip, transport, port, worker_id, answer, first_at, last_at)
		SELECT 'acme', 'lan', '192.0.2.1', 'tcp', p, 'w1', decode(repeat('00', 32), 'hex'), now(), now() FROM generate_series(1, 3000) p`)
	d.Analyze(t)
	for _, q := range []string{forgetUnconfirmed, forgetScreens, forgetCameras, forgetOldStandIns} {
		if n := dbtest.Work(t, d.App, q, time.Now().Add(-samePageFor)); n > 10 {
			t.Errorf("looked at %d rows with nothing to forget: %s", n, q)
		}
	}
}
