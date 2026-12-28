//go:build integration

package ingest

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

type beforeSplitOwners func()

func (c beforeSplitOwners) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "SELECT DISTINCT device_id COLLATE") && strings.Contains(q.SQL, "FROM device_macs") {
		c()
	}
	return ctx
}

func (beforeSplitOwners) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func moveBeforeOwnerPass(t *testing.T, w *world, fn func()) {
	cfg := w.pool.Config()
	cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, beforeSplitOwners(sync.OnceFunc(fn)))
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.pool = pool
}

// One lists .10 and a different host has the binding. Two answers
// there. It wins only if letGo drops the original, sticky owner.
// The ordinary release of .9 must be reserved with .10, before either
// device. Without a second change, .10 should stay unlocked.
func TestIntegrationSplitClaims(t *testing.T) {
	for _, tc := range []struct {
		name             string
		reserve, release bool
		tries            int
	}{
		{"stale", true, true, 1},
		{"clean", false, false, 1},
		{"only sibling changes", false, false, 1},
		{"name added", false, true, 2},
		{"name removed", true, false, 2},
		{"binding appears", false, true, 2},
		{"binding closes", true, false, 2},
		{"last MAC moves", false, false, 2},
		{"second clean", false, false, 1},
		{"second stale", true, true, 1},
		{"second name added", true, true, 2},
		{"second name removed", true, true, 2},
		{"second common", true, true, 1},
		{"second direct", true, true, 1},
		{"second common removed", true, false, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
			SELECT 'acme',id,1,CASE WHEN id IN ('one','two') THEN 'infrastructure' ELSE 'mac' END,'active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two','sibling','other','third']) id`, w.at(1))
			w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
			VALUES ('acme','a','first','192.0.2.1','hq','lan','east','one'),('acme','b','second','192.0.1.10','hq','lan','east','two')`)
			w.exec(t, `INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES
			('acme','00:00:5e:00:53:01','','one'),('acme','00:00:5e:00:53:02','','other'),('acme','00:00:5e:00:53:01','lab','sibling')`)
			w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip,generation,router_device_id)
			VALUES ('acme','lan','192.0.1.10',1,'one'), ('acme','lan','192.0.2.1',1,'one'), ('acme','lan','192.0.1.9',1,'two')`)
			addBinding := func() {
				w.exec(t, `INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval)
			VALUES ('acme','foreign','lan','192.0.1.10','00:00:5e:00:53:02','other',1,$1,$1,$1,'30 minutes')`, w.at(1))
			}
			if tc.name != "binding appears" {
				addBinding()
			}
			w.exec(t, `INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index) VALUES ('acme','a','lan','192.0.1.10',1)`)
			stale := func() {
				w.exec(t, `INSERT INTO device_names (org_id,device_id,source,name,reporter,first_seen,last_seen)
			VALUES('acme','sibling','rdns','prior.example','east',$1,$1)`, w.at(1))
			}

			// Two also shares a MAC. Its own sticky .9 can only be
			// released by its own poll, even if One just released .10.
			second := strings.HasPrefix(tc.name, "second ")
			staleSecond := func() {
				w.exec(t, `INSERT INTO device_names(org_id,device_id,source,name,reporter,first_seen,last_seen)
				VALUES('acme','third','rdns','earlier.example','east',$1,$1)`, w.at(1))
			}
			if second {
				// With a shared sibling, the first poll removes its
				// obsolete name. The second must then leave .9 alone.
				switch tc.name {
				case "second common", "second common removed":
					w.exec(t, `INSERT INTO device_macs(org_id,mac,address_space_id,device_id)
					VALUES ('acme','00:00:5e:00:53:03','','two'),('acme','00:00:5e:00:53:03','lab','sibling')`)
				case "second direct":
					w.exec(t, `UPDATE device_macs SET device_id='two' WHERE org_id='acme' AND device_id='sibling'`)
				default:
					w.exec(t, `INSERT INTO device_macs(org_id,mac,address_space_id,device_id)
					VALUES ('acme','00:00:5e:00:53:03','','two'),('acme','00:00:5e:00:53:03','lab','third')`)
				}
				w.exec(t, `INSERT INTO bindings(org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval)
				SELECT org_id,'host','lan','192.0.1.9',mac,device_id,generation,opened_at,last_bound,last_observed,source_interval FROM bindings WHERE binding_id='foreign';
				INSERT INTO infrastructure_addresses(org_id,infrastructure_device_id,address_space_id,ip,if_index) VALUES ('acme','b','lan','192.0.1.9',1)`)
				if tc.name == "second stale" || tc.name == "second name removed" {
					staleSecond()
				}
			}
			switch tc.name {
			case "last MAC moves":
				// The first, unlocked read still knows one by this MAC.
				// A second read must not leave two owners in the same space.
				moveBeforeOwnerPass(t, w, func() {
					w.exec(t, `UPDATE device_macs SET device_id='third' WHERE org_id='acme' AND device_id='one' AND address_space_id=''`)
				})
			case "second direct":
				w.exec(t, `INSERT INTO device_names (org_id,device_id,source,name,reporter,first_seen,last_seen)
				SELECT 'acme',id,'rdns',id||'.example','east',$1,$1 FROM unnest(ARRAY['one','two']) id`, w.at(1))
			case "clean", "only sibling changes", "name added", "second clean":
			default:
				stale()
			}

			tries := 0
			settle := func() error {
				i := w.ingest(t, Config{})
				return i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
					tries++
					if err := lockSwitches(ctx, tx, "acme"); err != nil {
						return err
					}
					n, err := loadNetwork(ctx, tx, "acme")
					if err != nil {
						return err
					}
					sw := newSwitches(tx, "acme", n, i.engineFor(n), newEvidence("acme", w.at(10), n, &i.cfg, nil))
					for _, id := range []string{"a", "b"} {
						p, err := sw.device(ctx, id)
						if err != nil {
							return err
						}
						p.answered = w.at(8)
					}
					return sw.settle(ctx)
				})
			}
			if tc.name == "only sibling changes" {
				if err := settle(); err != nil {
					t.Fatal(err)
				}
				// Replay an identical answer. Its own record no longer
				// changes, so the sibling's obsolete name alone isn't
				// enough to release .10. Put .9 back as the lower lock.
				tries = 0
				stale()
				w.exec(t, `UPDATE addresses SET router_device_id='two' WHERE org_id='acme' AND ip='192.0.1.9'`)
			}

			checked := false
			beforeDeviceLock(t, w, func() {
				checked = true
				check := func(ip string, locked bool) {
					_, err := w.seen.Exec(t.Context(), `SELECT 1 FROM addresses WHERE org_id='acme' AND ip=$1::text::inet FOR KEY SHARE NOWAIT`, ip)
					var pe *pgconn.PgError
					if locked && (!errors.As(err, &pe) || pe.Code != "55P03") || !locked && err != nil {
						t.Errorf("before device lock, %s reserved=%t, got %v", ip, locked, err)
					}
				}
				check("192.0.1.9", !second || tc.name == "second stale" || tc.name == "second name removed")
				check("192.0.1.10", tc.reserve)
				check("192.0.2.1", false)
				switch tc.name {
				case "second name added":
					staleSecond()
				case "second name removed":
					w.exec(t, `DELETE FROM device_names WHERE org_id='acme' AND device_id='third'`)
				case "name added":
					stale()
				case "name removed", "second common removed":
					w.exec(t, `DELETE FROM device_names WHERE org_id='acme' AND device_id='sibling'`)
				case "binding appears":
					addBinding()
				case "binding closes":
					w.exec(t, `UPDATE bindings SET closed_at=$1, close_reason='absent',relevant_until=$2 WHERE org_id='acme' AND binding_id='foreign'`, w.at(3), w.at(6))
				}
			})
			if err := settle(); err != nil {
				t.Fatal(err)
			}

			if !checked || tries != tc.tries {
				t.Errorf("checked locks %v, %d attempts, want %d", checked, tries, tc.tries)
			}
			if tc.name == "last MAC moves" {
				w.want(t, "new MAC owner", `SELECT device_id FROM device_macs WHERE org_id='acme' AND mac='00:00:5e:00:53:01' AND address_space_id=''`, "third")
			}
			owner := "one"
			if tc.release {
				owner = "two"
			}
			lower := "-"
			if second && tc.name != "second stale" && tc.name != "second name added" {
				lower = "two"
			}
			w.want(t, "all owners", `SELECT router_device_id FROM addresses WHERE org_id='acme' ORDER BY ip`, lower, owner, "one")
			if second {
				w.want(t, "obsolete names", `SELECT name FROM device_names WHERE org_id='acme' AND source='rdns'`)
			}
			want := []string{"other"}
			if second {
				want = append(want, "other")
			}
			w.want(t, "bindings", `SELECT device_id FROM bindings WHERE org_id='acme'`, want...)
			w.want(t, "obsolete name", `SELECT name FROM device_names WHERE org_id='acme' AND device_id='sibling'`)
		})
	}
}

// Keep overlapping alias chains and repeated owners on the original path.
func TestIntegrationDependentSplitClaims(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		SELECT 'acme',id,1,CASE WHEN id='sibling' THEN 'mac' ELSE 'infrastructure' END,'active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two','sibling']) id`, w.at(1))
	w.exec(t, `INSERT INTO device_macs(org_id,mac,address_space_id,device_id) VALUES
		('acme','00:00:5e:00:53:01','','one'),('acme','00:00:5e:00:53:01','lab','sibling'),
		('acme','00:00:5e:00:53:02','','two'),('acme','00:00:5e:00:53:02','lab','sibling')`)
	w.exec(t, `UPDATE devices SET status='merged',merged_into='two' WHERE org_id='acme' AND device_id='sibling'`)
	i := w.ingest(t, Config{})
	err := i.store.Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
		n, err := loadNetwork(ctx, tx, "acme")
		if err != nil {
			return err
		}
		sw := newSwitches(tx, "acme", n, i.engineFor(n), newEvidence("acme", w.at(10), n, &i.cfg, nil))
		sw.devices["a"] = &polled{deviceRow: deviceRow{ID: "a", Device: "one", Site: "hq", Space: "lan"}, answered: w.at(8)}
		for _, other := range []string{"two", "one"} {
			sw.devices["b"] = &polled{deviceRow: deviceRow{ID: "b", Device: other, Site: "hq", Space: "lan"}, answered: w.at(8)}
			plan, err := sw.previewClaims(ctx)
			if err != nil {
				return err
			}
			if plan != nil {
				t.Errorf("dependent polls one and %s planned together", other)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
