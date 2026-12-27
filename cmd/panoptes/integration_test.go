//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestIntegrationPanoptes installs into an empty database, serves, relays an index trigger
// and shuts down, with nothing but the command line and its settings.
func TestIntegrationPanoptes(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	login := "app_" + strings.ToLower(db.NewID())
	vulndata := "vulndata_" + strings.ToLower(db.NewID())
	enrollment := "enrollment_" + strings.ToLower(db.NewID())
	natsAuth := "nats_auth_" + strings.ToLower(db.NewID())
	t.Cleanup(func() {
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, d.SuperURL)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "DROP ROLE IF EXISTS "+strings.Join([]string{login, vulndata, enrollment, natsAuth}, ", ")); err != nil {
			t.Errorf("dropping the logins: %v", err)
		}
	})
	appURL, err := url.Parse(d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	appURL.User = url.UserPassword(login, "a password")
	as := func(user string) string {
		u := *appURL
		u.User = url.UserPassword(user, "another password")
		return u.String()
	}

	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT,
		JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}

	env := map[string]string{
		"PANOPTES_DB_OWNER_URL": d.SuperURL,
		"PANOPTES_DB_URL":       appURL.String(),
		"PANOPTES_NATS_URL":     "nats://" + srv.Addr().String(),
		"PANOPTES_HEALTH_ADDR":  "127.0.0.1:0",
		"PANOPTES_ROLES":        "relay",

		"PANOPTES_INGEST_STREAM_BYTES": "1000000",
		"PANOPTES_VULNDATA_DB_URL":     as(vulndata),
		"PANOPTES_ENROLLMENT_DB_URL":   as(enrollment),
		"PANOPTES_NATS_AUTH_DB_URL":    as(natsAuth),
	}
	for range 2 { // installing, then upgrading to the same version
		if code, _, errs := panoptes(t, env, "migrate"); code != 0 {
			t.Fatalf("migrate exits with %d:\n%s", code, errs)
		}
	}
	// One login can't have the privileges of both.
	for _, setting := range []string{"PANOPTES_VULNDATA_DB_URL", "PANOPTES_ENROLLMENT_DB_URL", "PANOPTES_NATS_AUTH_DB_URL"} {
		same := maps.Clone(env)
		same[setting] = appURL.String()
		if code, _, errs := panoptes(t, same, "migrate"); code != 1 || !strings.Contains(errs, setting+" has the same login as PANOPTES_DB_URL") {
			t.Errorf("migrate with one login for %s and the application exits with %d:\n%s", setting, code, errs)
		}
	}
	// The roles' own logins are good enough to start with, and for nothing in the tables.
	for user, group := range map[string]string{enrollment: db.EnrollmentRole, natsAuth: db.NATSAuthRole} {
		conn, err := pgx.Connect(t.Context(), as(user))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(context.Background()) }()
		if err := db.Check(t.Context(), conn); err != nil {
			t.Errorf("the login for %s: %v", group, err)
		}
		if _, err := conn.Exec(t.Context(), `SELECT FROM organizations`); err == nil {
			t.Errorf("the login for %s can read the organizations", group)
		}
	}

	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	stderr := &syncBuffer{}
	exit := make(chan int, 1)
	go func() { exit <- run(ctx, nil, lookupIn(env), strings.NewReader(""), stderr, stderr) }()

	var addr string
	eventually(t, "the health endpoint listens", func() bool {
		for raw := range strings.Lines(stderr.String()) {
			var line struct{ Msg, Addr string }
			if json.Unmarshal([]byte(raw), &line) == nil && line.Msg == "health endpoint listening" {
				addr = line.Addr
				return true
			}
		}
		return false
	})
	eventually(t, "healthcheck finds it ready", func() bool {
		code, _, _ := panoptes(t, map[string]string{"PANOPTES_HEALTH_ADDR": addr}, "healthcheck")
		return code == 0
	})

	// As the application's own login, the way another role would.
	pool, err := db.Open(t.Context(), db.Config{URL: appURL.String(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	err = pgx.BeginFunc(t.Context(), pool, func(tx pgx.Tx) error {
		var b outbox.Batch
		b.IndexDevice("acme", "dev1")
		return b.Write(t.Context(), tx)
	})
	if err != nil {
		t.Fatal(err)
	}

	nc, err := nats.Connect("nats://" + srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	triggers, err := wire.NewConsumer(wire.IndexTriggers, "acme", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "the trigger reaches its stream", func() bool {
		stream, err := js.Stream(t.Context(), relay.StreamIndex)
		if err != nil {
			return false // the relay hasn't made it yet
		}
		msg, err := stream.GetLastMsgForSubject(t.Context(), "idx.acme.dev1")
		if err != nil {
			return false
		}
		if _, err := triggers.Decode(msg.Subject, msg.Header, msg.Data); err != nil {
			t.Fatalf("the trigger can't be read: %v", err)
		}
		return true
	})
	observations, err := js.Stream(t.Context(), relay.StreamObservations)
	if err != nil {
		t.Fatal(err)
	}
	if size := observations.CachedInfo().Config.MaxBytes; size != 1_000_000 {
		t.Errorf("the stream of observations holds %d bytes, want what the setting says", size)
	}

	stop()
	select {
	case code := <-exit:
		if code != 0 {
			t.Errorf("panoptes exits with %d after a shutdown, want 0:\n%s", code, stderr)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("panoptes didn't stop:\n%s", stderr)
	}
}

// What somebody has excluded since the backup is there again before anything has started. If the version that has restored the database doesn't know
// about that, the next start of this one brings it back.
func TestIntegrationMigrateBringsExclusionsBack(t *testing.T) {
	dir := t.TempDir()
	installed := func() *dbtest.DB {
		d := dbtest.New(t)
		if _, err := d.Owner(t).Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`); err != nil {
			t.Fatal(err)
		}
		return d
	}
	live, back, older := installed(), installed(), installed()
	made := time.Now().UTC().Add(-time.Hour)
	if _, err := live.App.Exec(t.Context(), `INSERT INTO exclusions (org_id, exclusion_id, cidr, reason) VALUES ('acme', 'x', '192.0.2.7/32', 'a fragile controller')`); err != nil {
		t.Fatal(err)
	}
	if err := (keepaway.File{Dir: dir}).Sync(t.Context(), live.App, "acme"); err != nil {
		t.Fatal(err)
	}
	excluded := func(d *dbtest.DB) (n int) {
		t.Helper()
		if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM exclusions WHERE cidr = '192.0.2.7'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const id = "00000000-0000-4000-9000-000000000322"
	env := map[string]string{"PANOPTES_DB_OWNER_URL": back.OwnerURL, "PANOPTES_DELETIONS_DIR": dir, "PANOPTES_RESTORE_PENDING": keepaway.RestoreStaging + "-" + id, "PANOPTES_REPLAY_ID": id, "PANOPTES_RESTORE_FROM": made.Format("20060102T150405Z")}
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || excluded(back) != 1 {
		t.Errorf("after a restore, migrate exits with %d, and the exclusion is there %d times:\n%s", code, excluded(back), said)
	}

	// Only a normal start after restore.sh clears its pending token
	// acknowledges the published limits.
	start := func(d *dbtest.DB, dir string) int {
		t.Helper()
		code, _, _ := panoptes(t, map[string]string{"PANOPTES_DB_OWNER_URL": d.OwnerURL, "PANOPTES_DELETIONS_DIR": dir}, "migrate")
		return code
	}
	if code := start(back, dir); code != 0 {
		t.Fatalf("starting after a confirmed restore: %d", code)
	}

	// A compatible migrator also reads the exact file staged from a newer backup.
	staged, fresh := t.TempDir(), installed()
	if err := (keepaway.File{Dir: staged}).Sync(t.Context(), live.App, "acme"); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(staged, "acme.limits")
	if err := os.Rename(name, name+".backup-"+id); err != nil {
		t.Fatal(err)
	}
	env["PANOPTES_DB_OWNER_URL"], env["PANOPTES_DELETIONS_DIR"] = fresh.OwnerURL, staged
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || excluded(fresh) != 1 {
		t.Errorf("after staging newer limits, migrate exits with %d and the exclusion is there %d times:\n%s", code, excluded(fresh), said)
	}

	// Suppose the script is interrupted at the final completion query on
	// a new host. A retry with a newer neighbor must still read that file.
	interrupted, retry, retryDir := installed(), installed(), t.TempDir()
	stage := func(d *dbtest.DB, kind, replay string) {
		t.Helper()
		tmp := t.TempDir()
		if err := (keepaway.File{Dir: tmp}).Sync(t.Context(), d.App, "acme"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(tmp, "acme.limits"), filepath.Join(retryDir, "acme.limits."+kind+"-"+replay)); err != nil {
			t.Fatal(err)
		}
	}
	stage(interrupted, "selected", id)
	env["PANOPTES_DB_OWNER_URL"], env["PANOPTES_DELETIONS_DIR"] = interrupted.OwnerURL, retryDir
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || excluded(interrupted) != 0 {
		t.Fatalf("first migration: %d %s", code, said)
	}
	const next = "00000000-0000-4000-9000-000000000323"
	stage(live, "backup", next)
	env["PANOPTES_DB_OWNER_URL"], env["PANOPTES_RESTORE_PENDING"], env["PANOPTES_REPLAY_ID"] = retry.OwnerURL, keepaway.RestoreStaging+"-"+next, next
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || excluded(retry) != 1 {
		t.Fatalf("retry lost the newer exclusion: %d %s", code, said)
	}
	if code := start(interrupted, retryDir); code == 0 {
		t.Error("a different database acknowledged the replay")
	}
	if code := start(retry, retryDir); code != 0 {
		t.Fatalf("acknowledging the correct replay: %d", code)
	}
	if _, err := os.Stat(filepath.Join(retryDir, ".limits-undo")); !os.IsNotExist(err) {
		t.Errorf("the completed replay still has an undo record: %v", err)
	}

	if _, err := older.Owner(t).Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) VALUES ('acme', clock_timestamp(), $1)`, made); err != nil {
		t.Fatal(err)
	}
	env = map[string]string{"PANOPTES_DB_OWNER_URL": older.OwnerURL, "PANOPTES_DELETIONS_DIR": dir}
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || excluded(older) != 1 {
		t.Errorf("after an older version has restored it, migrate exits with %d, and the exclusion is there %d times:\n%s", code, excluded(older), said)
	}
	// If the file is broken, it's put aside. If it can't be read, it's left where it is. Everything starts all the same.
	name = filepath.Join(dir, "acme.limits")
	if err := os.WriteFile(name, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || !strings.Contains(said, "was damaged") {
		t.Errorf("with a broken file, migrate exits with %d:\n%s", code, said)
	}
	if _, err := os.Stat(name + ".damaged"); err != nil {
		t.Errorf("nobody can look at the broken file any more: %v", err)
	}
	if err := os.Symlink(name, name); err != nil { // nobody gets to the end of this one
		t.Fatal(err)
	}
	if code, _, said := panoptes(t, env, "migrate"); code != 0 || !strings.Contains(said, "couldn't bring back what has kept eyes and workers away") {
		t.Errorf("with a file that can't be read, migrate exits with %d:\n%s", code, said)
	}
}

// Pause a real replay after the marker is committed but before deletion.
// Compose passes the pending token to the migrator and to the roles. A
// second startup cannot offer any ingress while the first one is paused.
func TestIntegrationRestoreBarrier(t *testing.T) {
	d := dbtest.New(t)
	owner := d.Owner(t)
	ctx := t.Context()
	if _, err := owner.Exec(ctx, `INSERT INTO organizations(org_id,name) VALUES ('acme','Acme');
 INSERT INTO devices(org_id,device_id,version,kind,status,status_at,randomized,first_seen,last_seen,indexed_last_seen)
 VALUES('acme','held',1,'mac','active',now(),false,now(),now(),now())`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "acme"), []byte("held "+time.Now().UTC().Format(time.RFC3339Nano)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT FROM devices WHERE device_id='held' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	id := "00000000-0000-4000-9000-000000000321"
	blocked := map[string]string{"PANOPTES_DB_OWNER_URL": d.OwnerURL, "PANOPTES_RESTORE_PENDING": keepaway.RestoreStaging + "-" + id, "PANOPTES_DELETIONS_DIR": dir}
	replay := maps.Clone(blocked)
	replay["PANOPTES_REPLAY_ID"] = id
	replay["PANOPTES_RESTORE_FROM"] = time.Now().UTC().Add(-time.Hour).Format("20060102T150405Z")
	done := make(chan string, 1)
	go func() {
		code, _, said := panoptes(t, replay, "migrate")
		if code == 0 {
			said = ""
		}
		done <- said
	}()
	eventually(t, "waiting for the replay to begin", func() bool {
		select {
		case msg := <-done:
			t.Fatalf("replay ended while blocked: %s", msg)
		default:
		}
		var waiting bool
		return owner.QueryRow(ctx, `SELECT EXISTS(SELECT FROM restores WHERE replayed_at IS NULL)`).Scan(&waiting) == nil && waiting
	})
	for _, attempt := range []struct {
		what string
		args []string
	}{
		{"manual startup", []string{"migrate"}},
		{"API for notes and picture refusals", []string{"serve", "--roles", "api"}},
		{"eye delivery", []string{"serve", "--roles", "ingest"}},
	} {
		if code, _, said := panoptes(t, blocked, attempt.args...); code == 0 || !strings.Contains(said, "restore pending") {
			t.Errorf("%s admitted: %d %s", attempt.what, code, said)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if msg := <-done; msg != "" {
		t.Fatal(msg)
	}
	var complete bool
	if err := owner.QueryRow(ctx, `SELECT replayed_at IS NOT NULL AND NOT EXISTS (SELECT FROM devices) FROM restores WHERE replay_id=$1::text::uuid`, id).Scan(&complete); err != nil || !complete {
		t.Fatalf("complete: %t %v", complete, err)
	}
}
