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

// Change the inputs on a second connection after the address plan is
// reserved, just before the first saved device is locked.
// A separate pgx listener keeps the lock checker's full call stack.
type changeClaims func()

func (change changeClaims) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	if strings.Contains(q.SQL, "FROM devices") && strings.Contains(q.SQL, "FOR NO KEY UPDATE") {
		change()
	}
	return ctx
}

func (changeClaims) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func beforeDeviceLock(t *testing.T, w *world, change func()) {
	t.Helper()
	cfg := w.pool.Config()
	cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, changeClaims(sync.OnceFunc(change)))
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.pool = pool
}

func TestIntegrationSavedClaimChanges(t *testing.T) {
	const listA = `INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index)
		VALUES ('acme','a','lan','192.0.1.10',1)`
	const listB = `INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index)
		VALUES ('acme','b','lan','192.0.1.10',1)`
	const removeA = `DELETE FROM infrastructure_addresses WHERE org_id='acme' AND infrastructure_device_id='a'`
	const stale = `INSERT INTO addresses (org_id,address_space_id,ip,router_device_id) VALUES ('acme','lan','192.0.1.10','one')`
	const correct = `INSERT INTO addresses (org_id,address_space_id,ip,router_device_id)
		VALUES ('acme','lan','192.0.2.1','one'),('acme','lan','192.0.2.2','two')`
	// Even a poll with no interface MACs can touch two devices.
	// The other owner of a split MAC loses its old reverse name and
	// enroll calls letGo. This releases its binding from the first
	// device before the normal address checks.
	const sibling = `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		SELECT org_id,'sibling',1,'mac','active',status_at,false,'hq',first_seen,last_seen,indexed_last_seen
		FROM devices WHERE org_id='acme' AND device_id='one';
		INSERT INTO device_names (org_id,device_id,source,name,reporter,first_seen,last_seen)
		SELECT org_id,device_id,'rdns','prior.example','east',first_seen,last_seen FROM devices WHERE org_id='acme' AND device_id='sibling';
		INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES ('acme','00:00:5e:00:53:01','','one');
		INSERT INTO addresses (org_id,address_space_id,ip,generation,router_device_id) VALUES ('acme','lab','192.0.1.10',1,'one');
		INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval)
		SELECT org_id,'other','lab','192.0.1.10','00:00:5e:00:53:01',device_id,1,first_seen,first_seen,first_seen,'30 minutes'
		FROM devices WHERE org_id='acme' AND device_id='sibling'`
	const split = `INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES ('acme','00:00:5e:00:53:01','lab','sibling')`
	// Here the saved owner lists the address, so neither planned set
	// changes when letGo clears it. Another host holds the binding.
	// The sibling has no binding that would force LoadDevices to retry.
	const retained = `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
		SELECT org_id,'host',1,'mac','active',status_at,false,'hq',first_seen,last_seen,indexed_last_seen
		FROM devices WHERE org_id='acme' AND device_id='one';
		INSERT INTO device_macs (org_id,mac,address_space_id,device_id) VALUES ('acme','00:00:5e:00:53:02','','host');
		UPDATE bindings SET device_id='host',mac='00:00:5e:00:53:02' WHERE org_id='acme' AND binding_id='other';
		INSERT INTO infrastructure_addresses (org_id,infrastructure_device_id,address_space_id,ip,if_index)
		VALUES ('acme','a','lab','192.0.1.10',1);
		INSERT INTO bindings (org_id,binding_id,address_space_id,ip,mac,device_id,generation,opened_at,last_bound,last_observed,source_interval)
		SELECT org_id,'first','lan','192.0.2.1','00:00:5e:00:53:01',device_id,1,first_seen,first_seen,first_seen,'30 minutes'
		FROM devices WHERE org_id='acme' AND device_id='one'`
	for _, tc := range []struct {
		name          string
		initial       []string
		change, owner string
	}{
		{"new assignment", nil, listA, "one"},
		{"empty plan grows", []string{correct}, listB, "two"},
		{"empty plan gains a release", []string{correct}, stale, "-"},
		{"no longer claimed", []string{listA}, removeA, ""},
		{"same address, new winner", []string{listA, listB}, removeA, "two"},
		{"release and reassign", []string{stale, listB, correct}, "", "two"},
		{"cancel release", []string{stale, listB}, listA, "one"},
		{"existing split owner", []string{sibling, split, correct}, "", "-"},
		{"new split owner", []string{sibling, correct}, split, "-"},
		{"new split with retained claim", []string{sibling, correct, retained}, split, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w := newWorld(t)
			w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
				SELECT 'acme',id,1,'infrastructure','active',$1,false,'hq',$1,$1,$1 FROM unnest(ARRAY['one','two']) id`, w.at(1))
			w.exec(t, `INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id,device_id,created_at)
				VALUES ('acme','a','first','192.0.2.1','hq','lan','east','one',$1),('acme','b','second','192.0.2.2','hq','lan','east','two',$2)`, w.at(1), w.at(2))
			for _, sql := range tc.initial {
				w.exec(t, sql)
			}
			tries := 0
			checked := false
			beforeDeviceLock(t, w, func() {
				checked = true
				if tc.change != "" {
					w.exec(t, tc.change)
					return
				}
				// A stale row must be reserved before the first device.
				// The two correctly assigned rows must still be free.
				_, err := w.seen.Exec(t.Context(), `SELECT 1 FROM addresses WHERE org_id='acme' AND ip='192.0.1.10' FOR KEY SHARE NOWAIT`)
				var pe *pgconn.PgError
				if !errors.As(err, &pe) || pe.Code != "55P03" {
					t.Fatalf("expected an address lock before locking devices, got %v", err)
				}
				w.exec(t, `SELECT 1 FROM addresses WHERE org_id='acme' AND ip IN ('192.0.2.1','192.0.2.2') FOR UPDATE NOWAIT`)
			})
			i := w.ingest(t, Config{})
			err := i.store.Update(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				tries++
				if err := lockSwitches(ctx, tx, "acme"); err != nil {
					return err
				}
				n, err := loadNetwork(ctx, tx, "acme")
				if err != nil {
					return err
				}
				s := newSwitches(tx, "acme", n, i.engineFor(n), newEvidence("acme", w.at(10), n, &i.cfg, nil))
				for _, id := range []string{"a", "b"} {
					p, err := s.device(ctx, id)
					if err != nil {
						return err
					}
					p.answered = w.at(8)
				}
				return s.settle(ctx)
			})
			if err != nil {
				t.Fatal(err)
			}
			if !checked {
				t.Fatal("never reached the device lock")
			}
			wantTries := 1
			if tc.change != "" {
				wantTries = 2
			}
			if tries != wantTries {
				t.Errorf("settlement took %d attempts, want %d", tries, wantTries)
			}
			want := []string{"192.0.2.1=one", "192.0.2.2=two"}
			if tc.owner != "" {
				want = append([]string{"192.0.1.10=" + tc.owner}, want...)
			}
			w.want(t, "obsolete reverse name", `SELECT name FROM device_names WHERE org_id='acme' AND device_id='sibling'`)
			w.want(t, "owners including unused reservations", `SELECT host(ip)||'='||coalesce(router_device_id,'-') FROM addresses WHERE org_id='acme' ORDER BY ip`, want...)
		})
	}
}
