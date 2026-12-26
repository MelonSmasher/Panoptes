//go:build integration

package ingest

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// Hourly tidy prunes network_watches older than twice kept_days (or twice deletion.DefaultKept
// when deletion_settings has no row) while keeping newer rows intact.
func TestIntegrationTidyPrunesOldNetworkWatches(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	now := time.Now().UTC().Truncate(time.Second)
	today := now.Format("2006-01-02")

	window := 2 * int(deletion.DefaultKept/daily)
	w.exec(t, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) VALUES
		('acme', 'hq', $1::date - $2::integer, 'lan', '192.0.2.0/24'),
		('acme', 'hq', $1::date - $3::integer, 'lan', '192.0.2.0/24')`, today, window+5, window-5)
	if err := i.tidy(t.Context(), "acme", now); err != nil {
		t.Fatalf("tidy with default kept_days: %v", err)
	}
	w.want(t, "network_watches after default tidy",
		fmt.Sprintf(`SELECT ('%s'::date - day)::text AS a FROM network_watches WHERE org_id = 'acme' ORDER BY 1`, today),
		strconv.Itoa(window-5),
	)

	// Custom kept_days = 180 -> window = 360 days.
	w.exec(t, `INSERT INTO deletion_settings (org_id, kept_days, randomized_days, set_at) VALUES ('acme', 180, 90, now())`)
	w.exec(t, `INSERT INTO network_watches (org_id, site_id, day, address_space_id, network) VALUES
		('acme', 'hq', $1::date - 365, 'lan', '198.51.100.0/24'),
		('acme', 'hq', $1::date - 350, 'lan', '198.51.100.0/24')`, today)
	if err := i.tidy(t.Context(), "acme", now); err != nil {
		t.Fatalf("tidy with custom kept_days: %v", err)
	}
	w.want(t, "network_watches after 180d tidy",
		fmt.Sprintf(`SELECT ('%s'::date - day)::text AS a FROM network_watches WHERE org_id = 'acme' ORDER BY 1`, today),
		"350",
	)
}
