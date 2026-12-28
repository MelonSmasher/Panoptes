//go:build integration

package ingest

import (
	"context"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A saved cache writer has the device and next needs the address.
// Another writer finds that device through its MAC after locking the
// address. Only the next attempt may wait for the device.
func TestIntegrationSweepYieldsToDevice(t *testing.T) {
	for _, source := range []string{"sweep", "partial", "passive"} {
		t.Run(source, func(t *testing.T) {
			t.Parallel()
			yieldAfterAddress(t, source)
		})
	}
}

func yieldAfterAddress(t *testing.T, source string) {
	w := newWorld(t)
	w.exec(t, `INSERT INTO devices (org_id,device_id,version,kind,status,status_at,randomized,site_id,first_seen,last_seen,indexed_last_seen)
    VALUES ('acme','one',1,'infrastructure','active',$1,false,'hq',$1,$1,$1)`, w.at(1))
	// The management address is outside the sweep. Only the MAC links the two.
	w.exec(t, `INSERT INTO infrastructure_devices (org_id,infrastructure_device_id,name,address,site_id,address_space_id,poller_eye_id,device_id)
    VALUES ('acme','core','first','198.51.100.80','hq','lan','east','one')`)
	w.exec(t, `INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme',$1::text::macaddr,'','one')`, macA)
	w.exec(t, `INSERT INTO addresses (org_id,address_space_id,ip) VALUES ('acme','lan','192.0.2.40')`)
	i := w.ingest(t, Config{Now: func() time.Time { return w.at(10) }})
	env := w.sweep(w.at(6), macA+" 192.0.2.40", macB+" 203.0.113.99")
	switch source {
	case "partial":
		env = w.failed(env, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_CANCELED)
	case "passive":
		env = w.arp(w.at(6), macA, "192.0.2.40")
	}
	m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	hold, err := w.seen.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(t.Context()) }()
	if _, err := hold.Exec(ctx, `SELECT 1 FROM devices WHERE org_id='acme' AND device_id='one' FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}
	d := &delivery{message: m}
	done := make(chan error, 1)
	go func() { done <- i.apply(ctx, "acme", []*delivery{d}) }()
	for {
		select {
		case err := <-done:
			t.Fatalf("sweep ended before waiting: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(5 * time.Millisecond):
		}
		var waiting bool
		if err := w.seen.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid)))`, hold.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
	}
	tag, lockErr := hold.Exec(ctx, `SELECT 1 FROM addresses WHERE org_id='acme' AND address_space_id='lan' AND ip='192.0.2.40' FOR UPDATE NOWAIT`)
	if err := hold.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if d.refused != nil {
		t.Fatal(d.refused)
	}
	if lockErr != nil || tag.RowsAffected() != 1 {
		t.Errorf("sweep retained the address while waiting for the device: %v", lockErr)
	}
	if source == "passive" {
		w.want(t, "passive coverage", "SELECT count(*) FROM collection_coverage WHERE method='passive'", "1")
		return
	}
	if n := i.Counts()["outside_range"]; n != 1 {
		t.Errorf("ignored %d rows, want one", n)
	}
	w.want(t, "one accepted history", "SELECT count(*) FROM collection_runs", "1")
}
