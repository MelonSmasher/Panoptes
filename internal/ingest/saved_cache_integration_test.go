//go:build integration

package ingest

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A concurrent range update holds the address, then needs the device
// identified by its MAC. Wait for the real PostgreSQL dependency and
// check that the device is free before letting the cache update proceed.
func TestIntegrationSavedCacheReservations(t *testing.T) {
	for _, which := range []string{"existing", "new", "repeat"} {
		t.Run(which, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
    SELECT 'acme',id,1,'infrastructure','active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two']) id`, w.at(1))
			w.exec(t, `INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id,device_id)
    VALUES ('acme','a','first','192.0.2.1','hq','lan','east','one'),('acme','b','second','192.0.2.2','hq','lan','east','two')`)
			i := w.ingest(t, Config{})
			if which == "repeat" {
				w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
    VALUES ('acme','host',1,'mac','active',$1,false,'hq',$1,$1,$1)`, w.at(4))
				w.exec(t, `INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES ('acme',$1::text::macaddr,'','host')`, pc)
				w.exec(t, `INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval)
    VALUES ('acme','prior','lan','192.0.2.70',$1::text::macaddr,'host',1,$2,$2,$2,'5 minutes')`, pc, w.at(4))
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			hold, err := w.seen.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = hold.Rollback(t.Context()) }()
			const insert = `INSERT INTO addresses (org_id,address_space_id,ip) VALUES ('acme','lan','192.0.2.70')`
			lock := insert
			if which != "new" {
				w.exec(t, insert)
				lock = `SELECT 1 FROM addresses WHERE org_id='acme' AND ip='192.0.2.70' FOR UPDATE`
			}
			if _, err := hold.Exec(ctx, lock); err != nil {
				t.Fatal(err)
			}

			var attempts int
			done := make(chan error, 1)
			go func() {
				done <- i.store.Try(ctx, "acme", func(ctx context.Context, tx *inventory.Tx) error {
					attempts++
					if err := lockSwitches(ctx, tx, "acme"); err != nil {
						return err
					}
					n, err := loadNetwork(ctx, tx, "acme")
					if err != nil {
						return err
					}
					e := newEvidence("acme", w.at(10), n, &i.cfg, nil)
					e.batch.CachePolls = []identity.CachePoll{{
						Table: identity.Table{Router: "a"}, StartedAt: w.at(8), ReceivedAt: w.at(9), Interval: 5 * time.Minute, Baseline: which != "repeat",
						Entries: []identity.CacheEntry{{Space: "lan", Site: "hq", IP: netip.MustParseAddr("192.0.2.70"), MAC: identity.MustParseMAC(pc)}},
					}}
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
					// Stop after correlation's address read. No changes need
					// to be committed to prove the ordering.
					_, err = s.engine.Load(ctx, loader{tx, e.addressKeys(), map[openedBy]int{}}, e.batch)
					return err
				})
			}()
			pid := hold.Conn().PgConn().PID()
			for {
				select {
				case err := <-done:
					t.Fatalf("cache update ended before the address lock: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(5 * time.Millisecond):
				}
				var blocked bool
				if err := w.seen.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
			}
			tag, lockErr := hold.Exec(ctx, `SELECT 1 FROM devices WHERE org_id='acme' AND device_id='one' FOR NO KEY UPDATE NOWAIT`)
			if err := hold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if lockErr != nil || tag.RowsAffected() != 1 {
				t.Errorf("device locked before the cache address: %v", lockErr)
			}
			if attempts != 1 {
				t.Errorf("cache update needed %d attempts", attempts)
			}
		})
	}
}

// Only the LAN address exists. Admission still has to see the lab
// address as new, even though the numerical IP is the same.
func TestIntegrationRepeatCacheAdmission(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	const ip = "2001:db8:30::70"
	w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip) VALUES ('acme','lan',$1::text::inet)`, ip)
	w.exec(t, `INSERT INTO newcomer_budgets (org_id,kind,eye_id,target,devices,addresses,capacity,filled_at)
    VALUES ('acme','switch','','a',1,0,1,$1)`, w.at(10))
	i := w.ingest(t, Config{NewDevices: 1})
	err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		n, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		e := newEvidence("acme", w.at(10), n, &i.cfg, nil)
		entry := identity.CacheEntry{Space: "lan", Site: "hq", IP: netip.MustParseAddr(ip), MAC: identity.MustParseMAC(pc)}
		other := entry
		other.Space = "lab"
		e.batch.CachePolls = []identity.CachePoll{{
			Table: identity.Table{Router: "a"}, StartedAt: w.at(8), ReceivedAt: w.at(9), Interval: 5 * time.Minute,
			Entries: []identity.CacheEntry{entry, other},
		}}
		s := newSwitches(tx, "acme", n, i.engineFor(n), e)
		keys, planned, err := s.savedLookups(ctx)
		if err != nil {
			return err
		}
		if planned || len(keys) > 0 {
			t.Fatalf("planned an address still subject to admission: %v", keys)
		}
		if err := e.admitNew(ctx, tx); err != nil {
			return err
		}
		if got := e.batch.CachePolls[0].Entries; len(got) != 1 || got[0].Space != "lan" {
			t.Fatalf("wanted the one known address, got %v", got)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
