//go:build integration

package ingest

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// Somebody deletes devices while ingest is working on the same ones, which keep changing their addresses. Neither gets in the
// other's way: no message fails, and nothing points to a device that's gone.
func TestIntegrationDeletingWhileTheyreSeen(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	// The story takes place in the past, so without this, everybody would stay away once deleted.
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE FUNCTION long_ago() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN NEW.deleted_at := now() - interval '13 hours'; RETURN NEW; END $$;
		CREATE TRIGGER long_ago BEFORE INSERT OR UPDATE ON deleted_macs FOR EACH ROW EXECUTE FUNCTION long_ago()`); err != nil {
		t.Fatal(err)
	}
	const hosts, rounds = 12, 60
	sweep := func(round int) *envelopev1.Envelope {
		var pairs []string
		for h := range hosts {
			pairs = append(pairs, fmt.Sprintf("00:00:5e:00:53:%02x 192.0.2.%d", h, 10+(h+round)%hosts))
		}
		return w.sweep(w.at(float64(round)*10), pairs...)
	}
	w.deliver(t, i, sweep(0))

	envs := make([]*envelopev1.Envelope, rounds)
	for n := range envs {
		envs[n] = sweep(n + 1)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	deleted, deadlocks := 0, 0
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
			}
			var id string
			if err := w.pool.QueryRow(t.Context(), `SELECT device_id FROM devices WHERE status <> 'merged' ORDER BY random() LIMIT 1`).Scan(&id); errors.Is(err, pgx.ErrNoRows) {
				continue
			} else if err != nil {
				t.Error(err)
				return
			}
			var err error
			for range deletion.Attempts {
				if err = pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
					why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id, How: deletion.ByHand, By: "u1"})
					if err == nil && why != "" && why != deletion.Unknown {
						t.Errorf("%s: %s", id, why)
					}
					return err
				}); !deletion.Retry(err) {
					break
				}
				deadlocks++
			}
			if err != nil {
				t.Errorf("deleting %s: %v", id, err)
				return
			}
			deleted++
		}
	}()
	for _, env := range envs {
		w.deliver(t, i, env)
	}
	close(done)
	wg.Wait()
	t.Logf("%d devices were deleted in %d rounds, with %d deadlocks", deleted, rounds, deadlocks)
	if deleted < 30 {
		t.Errorf("only %d devices were deleted, so this says little", deleted)
	}
	w.want(t, "what points to nobody", `SELECT t.what, t.id FROM (SELECT 'binding' AS what, device_id AS id FROM bindings UNION SELECT 'name', device_id FROM device_names UNION SELECT 'MAC', device_id FROM device_macs
		UNION SELECT 'address', provisional_device_id FROM addresses UNION SELECT 'router', router_device_id FROM addresses) t WHERE t.id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM devices d WHERE d.device_id = t.id)`)
}
