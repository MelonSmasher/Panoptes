//go:build integration

package deletion

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/ingest/whose"
)

// Two devices are one computer, by its account. While the hourly run writes down that it has signed in again, which has both of them looked at
// again, somebody deletes one of the two. Nobody tries a deletion a second time here, so none may end because the two wait for each other.
func TestIntegrationDeletingBesideTheHourlyRun(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'boss', 'boss', 'admin', '$argon2id$x')`)
	f.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'one', 'One', 'one')`)
	const pairs = 40
	var going []string
	for i := range pairs {
		// Half of them come before the other one in every order, and half after it.
		gone, stays := fmt.Sprintf("%c-going-%02d", "az"[i%2], i), fmt.Sprintf("m-staying-%02d", i)
		going = append(going, gone)
		for k, id := range []string{gone, stays} {
			f.device("acme", id, "active", false, time.Hour, nil)
			f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', $1::text::macaddr, '', $2)`, fmt.Sprintf("02:00:5e:00:%02x:%02x", k, i), id)
			f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', $1, 'dhcp', $1, now(), now())`, id)
		}
	}
	at := now.Add(-300 * day)
	run := func() error {
		at = at.Add(day)
		if _, err := f.app.Exec(f.Context(), `INSERT INTO signin_days (org_id, server_id, mac, kind, identity_key, policy, day, first_at, last_at, total, number, ticks, account, nas, nas_address, port, authentication, provider, proven_at)
			SELECT 'acme', 'one', mac, 'computer', 'S-1-5-21-1-2-3-' || right(device_id, 2), '', ($1::timestamptz AT TIME ZONE 'UTC')::date, $1, $1, 1, 1, 1, 'PC$', '', '', '', 'PEAP', '', $1 FROM device_macs`, at); err != nil {
			return err
		}
		_, err := whose.Run(f.Context(), f.app, "acme", at)
		return err
	}
	if err := run(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	over := make(chan struct{})
	runs := 0
	wg.Go(func() {
		for {
			select {
			case <-over:
				return
			default:
			}
			if err := run(); err != nil {
				t.Errorf("the hourly run: %v", err)
				return
			}
			runs++
		}
	})
	for _, id := range going {
		var why Refusal
		if err := pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) (err error) {
			why, err = Delete(f.Context(), tx, Order{Org: "acme", Device: id, How: ByHand, By: "boss"})
			return err
		}); err != nil || why != "" {
			t.Errorf("%s isn't deleted: %q, %v", id, why, err)
		}
	}
	close(over)
	wg.Wait()
	if runs < 3 {
		t.Errorf("there were only %d runs meanwhile", runs)
	}
	var left int
	if err := f.app.QueryRow(f.Context(), `SELECT count(*) FROM devices WHERE device_id LIKE '%-going-%'`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d are left, %v", left, err)
	}
}
