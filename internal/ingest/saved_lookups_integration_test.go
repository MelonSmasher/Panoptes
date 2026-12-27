//go:build integration

package ingest

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

func TestIntegrationSavedLookups(t *testing.T) {
	for _, which := range []string{"existing", "new", "arriving claim", "failed lookup", "abandoned"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
    SELECT 'acme',id,1,'infrastructure','active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two']) id`, w.at(1))
			w.exec(t, `INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id,device_id)
    VALUES ('acme','a','first','192.0.2.1','hq','lan','east','one'),('acme','b','second','192.0.2.2','hq','lan','east','two')`)
			if which != "new" {
				w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip,router_device_id)
    VALUES ('acme','lan','192.0.2.1','one'),('acme','lan','192.0.2.2','two')`)
			}
			due := func() {
				w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip,claim_since,claim_last,claim_hold_until)
      VALUES ('acme','lan','192.0.2.40',$1,$1,$2)`, w.at(2), w.at(4))
			}
			if which == "existing" {
				w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip) VALUES ('acme','lan','192.0.2.70')`)
				due()
			}
			// A due claim is loaded even if the lookup itself failed.
			arrives := which == "arriving claim" || which == "failed lookup"
			beforeDeviceLock(t, w, func() {
				if arrives {
					due()
				}
				if which == "existing" {
					for _, ip := range []string{"192.0.2.40", "192.0.2.70"} {
						_, err := w.seen.Exec(t.Context(), `SELECT 1 FROM addresses WHERE org_id='acme' AND ip=$1::inet FOR KEY SHARE NOWAIT`, ip)
						var pe *pgconn.PgError
						if !errors.As(err, &pe) || pe.Code != "55P03" {
							t.Errorf("%s wasn't reserved before the first device: %v", ip, err)
						}
					}
				}
			})
			i := w.ingest(t, Config{})
			tries := 0
			err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				tries++
				if err := lockSwitches(ctx, tx, "acme"); err != nil {
					return err
				}
				n, err := loadNetwork(ctx, tx, "acme")
				if err != nil {
					return err
				}
				e := newEvidence("acme", w.at(10), n, &i.cfg, nil)
				outcome := identity.LookupNoName
				if which == "failed lookup" {
					outcome = identity.LookupFailed
				}
				e.batch.Lookups = []identity.LookupObservation{{Space: "lan", IP: netip.MustParseAddr("192.0.2.70"), Reporter: "east", LookedUpAt: w.at(8), Outcome: outcome}}
				s := newSwitches(tx, "acme", n, i.engineFor(n), e)
				for _, id := range []string{"a", "b"} {
					p, err := s.device(ctx, id)
					if err != nil {
						return err
					}
					p.answered = w.at(8)
				}
				if err := s.settle(ctx); err != nil {
					return err
				}
				if tries == 1 && which == "abandoned" {
					return nil
				}
				return i.correlate(ctx, tx, e, nil)
			})
			if err != nil {
				t.Fatal(err)
			}
			want := 1
			if arrives || which == "abandoned" {
				want = 2
			}
			if tries != want {
				t.Errorf("got %d attempts, want %d", tries, want)
			}
			expected := []string{"192.0.2.1=one", "192.0.2.2=two"}
			if which == "existing" || arrives {
				w.want(t, "claim without matching answers has expired", `SELECT count(*) FROM addresses WHERE org_id='acme' AND ip='192.0.2.40' AND claim_since IS NULL AND provisional_device_id IS NULL`, "1")
				expected = append(expected, "192.0.2.40=-")
			}
			if which != "failed lookup" {
				w.want(t, "lookup waiting for a binding", `SELECT jsonb_array_length(waiting_lookups) AS waiting, jsonb_array_length(applied_lookups) AS applied FROM addresses WHERE org_id='acme' AND ip='192.0.2.70'`, "1 1")
				expected = append(expected, "192.0.2.70=-")
			}
			w.want(t, "owners after correlation", `SELECT host(ip)||'='||coalesce(router_device_id,'-') FROM addresses WHERE org_id='acme' ORDER BY ip`, expected...)
		})
	}
}
