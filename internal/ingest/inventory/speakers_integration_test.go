//go:build integration

package inventory

import (
	"context"
	"maps"
	"testing"

	"github.com/melonsmasher/panoptes/internal/absence"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Who answers ARP for others is known for as long as there's the range where that was seen.
func TestIntegrationWhoAnswersForOthers(t *testing.T) {
	t.Parallel()
	pool := dbtest.New(t).App
	seed(t, pool)
	must(t, pool, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'swept', 'hq', 'lan', 'east', 'attached', '203.0.113.0/25', 'vlan31')`)
	for n, r := range [][3]string{{"proxy_arp", "swept", "lan"}, {"proxy_arp", "gone", "lan"}, {"proxy_arp", "swept", "lab"}, {"reflector", "vlan31", "lan"}, {"proxy_arp", "swept", "lan"}} {
		must(t, pool, `INSERT INTO responders (org_id, address_space_id, kind, mac, eye_id, target, addresses, since, last_seen)
			VALUES ('acme', $1, $2, $3::text::macaddr, 'east', $4, 20, $5, $5)`, r[2], r[0], macs[n].String(), r[1], start)
	}
	if err := New(pool, Config{}).Update(t.Context(), org, func(ctx context.Context, tx *Tx) error {
		got, err := tx.Absence(start).(absence.SpeakerLoader).SpeakForOthers(ctx, org, []identity.MAC{macs[0], macs[1], macs[2], macs[3]})
		if want := map[absence.Speaker]bool{{Space: "lan", MAC: macs[0]}: true}; err != nil || !maps.Equal(got, want) {
			t.Errorf("%v, %v answer for others, want %v", got, err, want)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
