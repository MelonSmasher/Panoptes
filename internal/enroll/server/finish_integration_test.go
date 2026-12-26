//go:build integration

package server_test

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/keeper"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// incomplete is whether an eye is waiting for a whole config.
func incomplete(t *testing.T, i *enrolltest.Installation, eyeID string) (waits bool) {
	t.Helper()
	if err := i.DB.App.QueryRow(t.Context(), `SELECT config_incomplete_since IS NOT NULL FROM eyes WHERE eye_id = $1`, eyeID).Scan(&waits); err != nil {
		t.Fatal(err)
	}
	return waits
}

func configsWritten(t *testing.T, i *enrolltest.Installation, eyeID string) (n int) {
	t.Helper()
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM eye_configs WHERE eye_id = $1`, eyeID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// lockedLog is a log that can be read while it's written.
type lockedLog struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *lockedLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(b)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// startAPI runs what the api does about incomplete configs, until stop is called.
func startAPI(t *testing.T, i *enrolltest.Installation, every time.Duration) (log *lockedLog, stop func()) {
	t.Helper()
	log = &lockedLog{}
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.NewTextHandler(log, nil)), Every: every}
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() { f.Run(ctx) })
	stop = func() { cancel(); running.Wait() }
	t.Cleanup(stop)
	return log, stop
}

// An eye that polls switches enrolls again. The process that lets it in can't write a config, so it
// has none for its new keys until the api gets round to it, however long it was away.
func TestIntegrationConfigsFollowAnEnrollment(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	first := newKeys(t)
	eye, err := enrollWith(t, c, first.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false) // this test has one of its own
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	i.Tx(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
			VALUES ('acme', 'r1', 'hq', 'home', $1, 'attached', '192.0.2.0/24', 'vlan30')`, id); err != nil {
			return err
		}
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	})

	again := func() keys {
		t.Helper()
		k := newKeys(t)
		if _, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{EyeID: id}), "")); err != nil {
			t.Fatal(err)
		}
		return k
	}
	// waits checks that nobody has written anything for the new keys.
	waits := func(what string, k keys, written int) {
		t.Helper()
		if n := configsWritten(t, i, id); n != written || !incomplete(t, i, id) {
			t.Errorf("%s: there are %d configs, want %d, and whether the api is told is %v", what, n, written, incomplete(t, i, id))
		}
		if _, err := config(t, i, id, k, eye.GetApiCurveKey()); !errors.Is(err, enroll.ErrNotOurs) {
			t.Errorf("%s: the new keys open a config from before: %v", what, err)
		}
	}
	// whole waits for the config that has everything.
	whole := func(what string, k keys) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); incomplete(t, i, id); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the config doesn't come", what)
			}
		}
		got, err := config(t, i, id, k, eye.GetApiCurveKey())
		if err != nil {
			t.Fatal(err)
		}
		if len(got.GetRanges()) != 1 || len(got.GetExclusions()) != 1 || len(got.GetInfrastructureDevices()) != 2 {
			t.Errorf("%s: it has %d ranges, %d exclusions and %d devices", what, len(got.GetRanges()), len(got.GetExclusions()), len(got.GetInfrastructureDevices()))
		}
		for _, d := range got.GetInfrastructureDevices() {
			if d.GetCredentialsPending() || d.GetCredentialsWithheld() || !proto.Equal(d.GetCredentials(), user(d.GetInfrastructureDeviceId())) {
				t.Errorf("%s: %s doesn't have its credentials", what, d.GetInfrastructureDeviceId())
			}
		}
	}

	// The api is down, and the eye enrolls twice. Only the newest key counts.
	before := configsWritten(t, i, id)
	second := again()
	waits("after enrolling again", second, before)
	third := again()
	waits("after enrolling once more", third, before)
	log, stop := startAPI(t, i, time.Hour)
	whole("once the api is back", third)
	if n := configsWritten(t, i, id) - before; n != 1 {
		t.Errorf("the api wrote %d configs for the two enrollments, want 1", n)
	}

	// While it runs, it's told, and doesn't have to look.
	started := time.Now()
	whole("with the api running", again())
	if took := time.Since(started); took > 10*time.Second {
		t.Errorf("that took %v, so nobody told the api", took)
	}
	// It may be in the middle of the first one's config when the second one comes.
	for range 5 {
		_, last := again(), again()
		whole("after two in a row", last)
	}
	if strings.Contains(log.String(), "WARN") {
		t.Errorf("something went wrong:\n%s", log)
	}
	stop()

	// If the notification gets lost, it looks by itself.
	last := again()
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET config_incomplete_since = NULL WHERE eye_id = $1`, id); err != nil {
		t.Fatal(err)
	}
	log, stop = startAPI(t, i, 50*time.Millisecond)
	time.Sleep(300 * time.Millisecond) // it has looked a few times
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET config_incomplete_since = now() WHERE eye_id = $1`, id); err != nil {
		t.Fatal(err)
	}
	whole("without being told", last)
	if strings.Contains(log.String(), "WARN") {
		t.Errorf("something went wrong while it looked:\n%s", log)
	}
	stop()
}

// Configs that were sealed the old way are gone after the migration, and the api writes others.
func TestIntegrationOldConfigsAreRewritten(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c, k := dial(t, i), newKeys(t)
	eye, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	gone, err := enrollWith(t, c, newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "West"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", gone.GetEyeId()) })
	owner := i.DB.Owner(t)
	old, err := i.Configs.Key.Seal([]byte("panoptes eye config v1\nmade-up-community"), k.curvePublic)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(t.Context(), `UPDATE eye_configs SET payload = $1`, old); err != nil {
		t.Fatal(err)
	}

	names, err := fs.Glob(db.Migrations(), "*_enrollment_configs_sealed_twice.sql")
	if err != nil || len(names) != 1 {
		t.Fatalf("the migration is %q, %v", names, err)
	}
	text, err := fs.ReadFile(db.Migrations(), names[0])
	if err != nil {
		t.Fatal(err)
	}
	up, _, _ := strings.Cut(string(text), "-- +goose Down")
	// It only changes what's in the tables, so it can run once more.
	conn, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	if _, err := conn.Conn().PgConn().Exec(t.Context(), up).ReadAll(); err != nil {
		t.Fatal(err)
	}
	var left, waiting int
	if err := owner.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM eye_configs WHERE payload <> '') + (SELECT count(*) FROM outbox WHERE subject LIKE '%eye-config%'),
		(SELECT count(*) FROM eyes WHERE config_incomplete_since IS NOT NULL)`).Scan(&left, &waiting); err != nil {
		t.Fatal(err)
	}
	if left != 0 || waiting != 1 || !incomplete(t, i, eye.GetEyeId()) {
		t.Errorf("%d old configs are left, and %d eyes wait for another one, want none and one", left, waiting)
	}

	// This takes no key for credentials, because the eye polls nothing.
	f := &server.Finisher{Configs: server.Configs{Key: i.Configs.Key}, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler)}
	if err := f.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := config(t, i, eye.GetEyeId(), k, eye.GetApiCurveKey())
	if err != nil || got.GetVersion() != 2 || incomplete(t, i, eye.GetEyeId()) {
		t.Errorf("the eye gets %v, %v, want version 2", got, err)
	}
}

func TestIntegrationIncompleteConfigsThatCannotBeFinished(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	eye, err := enrollWith(t, c, newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false)
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), id)
	k := newKeys(t)
	if _, err := enrollWith(t, c, k.request(t, i.Token(t, server.TokenRequest{EyeID: id}), "")); err != nil {
		t.Fatal(err)
	}

	// An api without the key for credentials writes a config that has everything else. It doesn't
	// write the same one again and again.
	f := &server.Finisher{Configs: server.Configs{Key: i.Configs.Key}, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler)}
	if err := f.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	got, err := config(t, i, id, k, eye.GetApiCurveKey())
	if err != nil || len(got.GetInfrastructureDevices()) != 2 || len(got.GetExclusions()) != 1 {
		t.Fatalf("the eye gets %v, %v", got, err)
	}
	for _, d := range got.GetInfrastructureDevices() {
		if !d.GetCredentialsPending() || d.GetCredentialsWithheld() || d.Credentials != nil {
			t.Errorf("%s doesn't wait for its credentials", d.GetInfrastructureDeviceId())
		}
	}
	before := configsWritten(t, i, id)
	if err := f.Finish(t.Context()); !errors.Is(err, secrets.ErrNoKey) || !incomplete(t, i, id) || configsWritten(t, i, id) != before {
		t.Errorf("without a key: %v, and there are %d configs, want %d", err, configsWritten(t, i, id), before)
	}

	// Once the eye is shut out, there's nobody to send one to.
	i.Tx(t, func(tx pgx.Tx) error { return server.RevokeEye(t.Context(), tx, "acme", id) })
	f.Configs = i.Configs
	if err := f.Finish(t.Context()); err != nil || incomplete(t, i, id) || configsWritten(t, i, id) != before {
		t.Errorf("for an eye that's shut out: %v, and there are %d configs, want %d", err, configsWritten(t, i, id), before)
	}
}

// Whoever writes an eye's config also sees to it that the eye can read it.
func TestIntegrationFinisherMakesTheConsumer(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	i.SetAPI(false)
	// A server that has the bucket, and where nobody else makes consumers.
	bus := natstest.Start(t)
	owner, err := jetstream.New(bus.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureEyeConfigBucket(t.Context(), owner, 1); err != nil {
		t.Fatal(err)
	}
	api, err := jetstream.New(bus.Service(t, permissions.API))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.App.Exec(t.Context(), `UPDATE eyes SET config_incomplete_since = now()`); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: log, Consumers: &server.Consumers{JS: api, Pool: i.DB.App, Log: log}}
	if err := f.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	admin, err := jetstream.New(bus.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Consumer(t.Context(), natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", eye.GetEyeId())); err != nil {
		t.Errorf("the eye can't read its config: %v", err)
	}
}

// A setting change that writes a newly enrolled eye's first config before Finisher runs must not
// prevent Finisher from creating the eye's NATS config consumer.
func TestIntegrationSettingChangeBeforeFinishStillMakesConsumer(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	i.SetAPI(false)
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	eyeID := eye.GetEyeId()

	// Setting changes (with or without Secrets) running Configs.Write before Finisher must not
	// clear the enrollment mark, even when several happen back to back.
	addDevices(t, i, server.NewDeviceSecrets(enrolltest.Secrets(t)), eyeID)
	for _, cfg := range []server.Configs{i.Configs, {Key: i.Configs.Key}, i.Configs} {
		i.Tx(t, func(tx pgx.Tx) error {
			_, err := cfg.Write(t.Context(), tx, "acme", eyeID, 0)
			return err
		})
		if !incomplete(t, i, eyeID) {
			t.Fatal("Configs.Write cleared enrollment incompleteness before Finisher ran")
		}
	}

	bus := natstest.Start(t)
	owner, err := jetstream.New(bus.Service(t, permissions.Relay))
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureEyeConfigBucket(t.Context(), owner, 1); err != nil {
		t.Fatal(err)
	}
	api, err := jetstream.New(bus.Service(t, permissions.API))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: log, Consumers: &server.Consumers{JS: api, Pool: i.DB.App, Log: log}}
	if err := f.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if incomplete(t, i, eyeID) {
		t.Errorf("eye still marked incomplete after Finisher.Finish")
	}
	admin, err := jetstream.New(bus.Admin(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Consumer(t.Context(), natsauth.EyeConfigStream, natsauth.EyeConfigConsumer("acme", eyeID)); err != nil {
		t.Errorf("the eye can't read its config after a setting change raced Finisher: %v", err)
	}
}

// People are told once about whoever is shut out for flooding the bus.
func TestIntegrationSuspensionsAreTold(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	east := newKeys(t)
	eye, err := enrollWith(t, c, east.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.DB.NATSAuth(t).Exec(t.Context(), `SELECT suspend_from_bus($1, 60000, 7500000)`, east.nkey); err != nil {
		t.Fatal(err)
	}
	events := func() (all []*eventsv1.Event) {
		t.Helper()
		rows, err := i.DB.App.Query(t.Context(), `SELECT event FROM events WHERE type = 'bus.suspended'`)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range raw {
			ev := &eventsv1.Event{}
			if err := proto.Unmarshal(b, ev); err != nil {
				t.Fatal(err)
			}
			all = append(all, ev)
		}
		return all
	}
	// The api listens, so this doesn't take its usual minute.
	eventually(t, "the suspension is in the log", func() bool { return len(events()) > 0 })
	f := &server.Finisher{Configs: i.Configs, Pool: i.DB.App, Log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	f.Run(ctx) // another process that looks
	all := events()
	if len(all) != 1 {
		t.Fatalf("it was told %d times", len(all))
	}
	s := all[0].GetBusSuspended()
	if s.GetEyeId() != eye.GetEyeId() || s.GetName() != "East" || s.GetSiteId() != "hq" || s.GetMessagesPerSecond() != 60000 || s.GetBytesPerSecond() != 7500000 || time.Until(s.GetUntil().AsTime()) > 15*time.Minute {
		t.Errorf("people are told %v", s)
	}
}

// It's the same for somebody who logged in there under another name, however often they do it.
func TestIntegrationAnotherNameIsToldOnce(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	c := dial(t, i)
	east := newKeys(t)
	eye, err := enrollWith(t, c, east.request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	suspend := keeper.Suspend(i.DB.NATSAuth(t))
	var all sync.WaitGroup
	for range 10 {
		all.Go(func() {
			if err := suspend(t.Context(), east.nkey, keeper.Reason{OtherName: true}); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	var times int
	var length time.Duration
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*), max(until - since) FROM bus_suspensions`).Scan(&times, &length); err != nil || times != 1 || (length-15*time.Minute).Abs() > time.Second {
		t.Errorf("it's shut out %d times, for %s, %v", times, length, err)
	}
	var raw []byte
	eventually(t, "people are told", func() bool {
		return i.DB.App.QueryRow(t.Context(), `SELECT event FROM events WHERE type = 'bus.suspended'`).Scan(&raw) == nil
	})
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(raw, ev); err != nil {
		t.Fatal(err)
	}
	if s := ev.GetBusSuspended(); s.GetEyeId() != eye.GetEyeId() || !s.GetOtherName() || s.GetHeartbeats() || s.GetMessagesPerSecond() != 0 {
		t.Errorf("people are told %v", s)
	}
	// Nobody has that key, so there's nobody to tell people about.
	if err := suspend(t.Context(), newKeys(t).nkey, keeper.Reason{OtherName: true}); err == nil {
		t.Error("somebody whom nobody knows is shut out without an error")
	}
	// Once the time is up, it counts anew.
	if _, err := i.DB.Owner(t).Exec(t.Context(), `UPDATE bus_suspensions SET since = since - interval '20 minutes', until = until - interval '20 minutes'`); err != nil {
		t.Fatal(err)
	}
	if err := suspend(t.Context(), east.nkey, keeper.Reason{OtherName: true}); err != nil {
		t.Fatal(err)
	}
	if err := i.DB.App.QueryRow(t.Context(), `SELECT count(*) FROM bus_suspensions WHERE other_name AND messages_per_second = 1`).Scan(&times); err != nil || times != 2 {
		t.Errorf("after that, it's been shut out %d times, %v", times, err)
	}
}

// lookTwice runs a process that has people told, until it has looked at everything at least twice. How long
// that takes depends on what else the machine does. Each look takes four connections or more from the pool, and
// the process a few more when it starts.
func lookTwice(t *testing.T, pool *pgxpool.Pool, log *slog.Logger) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	before := pool.Stat().AcquireCount()
	done := make(chan struct{})
	go func() {
		defer close(done)
		(&server.Finisher{Pool: pool, Log: log, Every: 10 * time.Millisecond}).Run(ctx)
	}()
	for start := time.Now(); pool.Stat().AcquireCount() < before+20; time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > time.Minute {
			t.Fatal("the process hasn't looked at everything twice within a minute")
		}
	}
	cancel()
	<-done
}

// People hear of it when nobody looks for floods on the bus any more, and when somebody does again. Each
// is told once, by a process that isn't the guard's.
func TestIntegrationNobodyGuardsTheBus(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	if _, err := d.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`); err != nil {
		t.Fatal(err)
	}
	look := func() (types []string) {
		t.Helper()
		for range 2 { // two processes
			lookTwice(t, d.App, slog.New(slog.DiscardHandler))
		}
		if err := d.App.QueryRow(t.Context(), `SELECT coalesce(array_agg(type ORDER BY occurred_at), '{}') FROM events`).Scan(&types); err != nil {
			t.Fatal(err)
		}
		return types
	}
	later := func(minutes int) {
		t.Helper()
		if _, err := d.Owner(t).Exec(t.Context(), `UPDATE bus_guard SET looked_at = looked_at - $1 * interval '1 minute', expected_since = expected_since - $1 * interval '1 minute'`, minutes); err != nil {
			t.Fatal(err)
		}
	}
	guard := func() {
		t.Helper()
		if _, err := d.NATSAuth(t).Exec(t.Context(), `SELECT bus_is_guarded()`); err != nil {
			t.Fatal(err)
		}
	}
	const gone, back = "bus.unguarded", "bus.guarded"
	want := func(when string, want ...string) {
		t.Helper()
		if got := look(); !slices.Equal(got, want) {
			t.Errorf("%s, people have been told %q, want %q", when, got, want)
		}
	}
	want("in a new installation, before the guard has started")
	later(4)
	want("4 minutes later")
	later(2)
	want("after 6 minutes without a guard", gone)
	guard()
	want("once it works", gone, back)
	later(4)
	want("4 minutes after its last look", gone, back)
	later(2)
	want("after 6 minutes", gone, back, gone)
	later(600)
	want("much later", gone, back, gone)
	guard()
	want("once it works again", gone, back, gone, back)

	var raw []byte
	if err := d.App.QueryRow(t.Context(), `SELECT event FROM events WHERE type = $1 ORDER BY occurred_at DESC LIMIT 1`, gone).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(raw, ev); err != nil || time.Since(ev.GetBusUnguarded().GetLastLookedAt().AsTime()) < 5*time.Minute {
		t.Errorf("the event says %v, %v", ev, err)
	}
}

// People hear of it when hostguard's rules haven't held a worker back for a while, and when they do again.
func TestIntegrationNobodyGuardsAWorker(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	owner := d.Owner(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	one, two := newKeys(t).nkey, newKeys(t).nkey
	exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`)
	exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w1', 'Scanner'), ('acme', 'w2', 'Other')`)
	exec(`INSERT INTO worker_keys (org_id, worker_id, nkey) VALUES ('acme', 'w1', $1), ('acme', 'w2', $2)`, one, two)
	says := func(nkey, problem string) {
		t.Helper()
		if _, err := d.Enrollment(t).Exec(t.Context(), `SELECT note_guard_problem($1, $2)`, nkey, problem); err != nil {
			t.Fatal(err)
		}
	}
	later := func(minutes int) {
		t.Helper()
		exec(`UPDATE workers SET guard_problem_since = guard_problem_since - $1 * interval '1 minute'`, minutes)
	}
	var last *eventsv1.Event
	want := func(when string, want ...string) {
		t.Helper()
		for range 2 { // two processes
			lookTwice(t, d.App, slog.New(slog.NewTextHandler(t.Output(), nil)))
		}
		var got []string
		rows, _ := d.App.Query(t.Context(), `SELECT event FROM events WHERE type LIKE 'worker.%' ORDER BY occurred_at, event_id`)
		var raw []byte
		if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
			last = &eventsv1.Event{}
			err := proto.Unmarshal(raw, last)
			got = append(got, wire.EventType(last))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s, people have been told %q, want %q", when, got, want)
		}
	}
	const gone, back = "worker.unguarded", "worker.guarded"
	want("with nothing wrong")
	says(one, "the table is gone")
	later(4)
	want("after 4 minutes")
	says(one, "")
	want("once it's over, without anybody having heard of it")
	says(one, "the table is gone")
	later(4)
	want("4 minutes after it began again")
	later(2)
	want("after 6 minutes", gone)
	if w := last.GetWorkerUnguarded(); w.GetWorkerId() != "w1" || w.GetName() != "Scanner" || w.GetProblem() != "the table is gone" || time.Since(w.GetSince().AsTime()) < 6*time.Minute {
		t.Errorf("people are told %v", w)
	}
	later(600)
	want("much later", gone)
	says(one, "")
	want("once it holds again", gone, back)
	if w := last.GetWorkerGuarded(); w.GetWorkerId() != "w1" || w.GetName() != "Scanner" {
		t.Errorf("people are told %v", w)
	}
	// Other words are still the same trouble.
	says(two, "the table is gone")
	later(4)
	says(two, "hostguard has stopped")
	later(2)
	want("6 minutes after the first words", gone, back, gone)
	says(two, "")
	want("once that's over", gone, back, gone, back)
	// One that's been revoked reaches nothing.
	says(two, "the table is gone")
	later(10)
	exec(`UPDATE worker_keys SET revoked_at = now() WHERE worker_id = 'w2'`)
	want("about a revoked worker", gone, back, gone, back)
}

// A config whose only pending credentials belong to a single device must still mark the eye
// incomplete until the encryption key is available to seal that login.
func TestIntegrationSinglePendingKeepsEyeIncomplete(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	eye, err := enrollWith(t, dial(t, i), newKeys(t).request(t, i.Token(t, server.TokenRequest{SiteID: "hq"}), "East"))
	if err != nil {
		t.Fatal(err)
	}
	id := eye.GetEyeId()
	i.SetAPI(false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := i.DB.App.Exec(t.Context(), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`UPDATE eyes SET config_incomplete_since = NULL WHERE org_id = 'acme' AND eye_id = $1`, id)
	sg := server.NewSingleSecrets(enrolltest.Secrets(t))
	blob, err := sg.SealLogin(&enrollv1.SnmpCredentials{Kind: &enrollv1.SnmpCredentials_User{User: &enrollv1.SnmpUser{
		Name: "printer-ro", AuthProtocol: enrollv1.SnmpAuthProtocol_SNMP_AUTH_PROTOCOL_SHA256, AuthPassphrase: "auth-password",
		PrivProtocol: enrollv1.SnmpPrivProtocol_SNMP_PRIV_PROTOCOL_AES128, PrivPassphrase: "priv-password",
	}}}, "acme", "login-prn")
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen)
		VALUES ('acme', 'prn-pending', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	exec(`INSERT INTO single_snmp_logins (org_id, login_id, name, credentials, version, username, auth_protocol, priv_protocol)
		VALUES ('acme', 'login-prn', 'Printers', $1, 'v3', 'printer-ro', 'sha256', 'aes128')`, blob)
	exec(`INSERT INTO single_approvals (org_id, device_id, generation, address_space_id, ip, port, eye_id, login_id, kind, v3)
		VALUES ('acme', 'prn-pending', 'gen-1', 'home', '192.0.2.71', 161, $1, 'login-prn', 1, true)`, id)

	// Without Secrets, addSingleDevices cannot seal the login and must mark the eye incomplete.
	withoutKey := server.Configs{Key: i.Configs.Key}
	if err := pgx.BeginFunc(t.Context(), i.DB.App, func(tx pgx.Tx) error {
		_, err := withoutKey.Write(t.Context(), tx, "acme", id, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !incomplete(t, i, id) {
		t.Fatal("eye with a single device waiting for its login was marked complete")
	}

	// Once Secrets is available again, writing the config seals the login and clears incomplete.
	if err := pgx.BeginFunc(t.Context(), i.DB.App, func(tx pgx.Tx) error {
		_, err := i.Configs.Write(t.Context(), tx, "acme", id, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if incomplete(t, i, id) {
		t.Fatal("eye stayed incomplete after its single-device login was sealed")
	}
}
