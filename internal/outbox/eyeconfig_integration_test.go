//go:build integration

package outbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// config is an eye config for tests: a Struct with a version and the number of ranges.
type config struct{ *structpb.Struct }

func newConfig(version uint64, ranges int) config {
	return config{&structpb.Struct{Fields: map[string]*structpb.Value{
		"version": structpb.NewNumberValue(float64(version)),
		"ranges":  structpb.NewNumberValue(float64(ranges)),
	}}}
}

func (c config) GetVersion() uint64 { return uint64(c.Fields["version"].GetNumberValue()) }

func readConfig(t *testing.T, payload []byte) config {
	t.Helper()
	c := config{new(structpb.Struct)}
	if err := proto.Unmarshal(payload, c.Struct); err != nil {
		t.Fatal(err)
	}
	return c
}

// fromRanges builds a config from what's in the database.
func fromRanges(ctx context.Context, tx pgx.Tx, version uint64) (EyeConfig, error) {
	var n int
	err := tx.QueryRow(ctx, "SELECT count(*) FROM ranges WHERE org_id = 'acme' AND eye_id = 'east'").Scan(&n)
	return newConfig(version, n), err
}

// withEye returns a database with the eye "east" of the organization "acme" in it.
func withEye(t *testing.T) *dbtest.DB {
	t.Helper()
	d := dbtest.New(t)
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func inTx(ctx context.Context, d *dbtest.DB, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, d.App, fn)
}

// writeConfig writes a version in a transaction of its own.
func writeConfig(ctx context.Context, d *dbtest.DB, above uint64) (version uint64, err error) {
	err = inTx(ctx, d, func(tx pgx.Tx) error {
		version, err = WriteEyeConfig(ctx, tx, "acme", "east", above, fromRanges)
		return err
	})
	return version, err
}

func requeue(ctx context.Context, d *dbtest.DB) (version uint64, err error) {
	err = inTx(ctx, d, func(tx pgx.Tx) error {
		version, err = RequeueEyeConfig(ctx, tx, "acme", "east")
		return err
	})
	return version, err
}

func TestIntegrationWriteEyeConfig(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	for want := range uint64(3) {
		got, err := writeConfig(t.Context(), d, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got != want+1 {
			t.Errorf("version %d, want %d", got, want+1)
		}
	}
	rows := contents(t, d)
	if len(rows) != 3 {
		t.Fatalf("the outbox has %d messages, want one for each of the 3 versions", len(rows))
	}
	for i, r := range rows {
		var stored, hash []byte
		var typ string
		if err := d.App.QueryRow(t.Context(), `
			SELECT payload, payload_sha256, message_type FROM eye_configs
			WHERE org_id = 'acme' AND eye_id = 'east' AND version = $1`, i+1).Scan(&stored, &hash, &typ); err != nil {
			t.Fatal(err)
		}
		if r.Subject != "$KV.eye-config.acme.east" || !r.LatestOnly || r.OrgID != "acme" ||
			r.Type != "google.protobuf.Struct" || typ != r.Type {
			t.Errorf("version %d is queued as %+v, and stored as a %s", i+1, r, typ)
		}
		if got := readConfig(t, r.Payload).GetVersion(); got != uint64(i+1) {
			t.Errorf("message %d has version %d", i+1, got)
		}
		// The eye hashes what it gets, and the api compares that with what's stored.
		if want := sha256.Sum256(r.Payload); !bytes.Equal(r.Payload, stored) || !bytes.Equal(hash, want[:]) {
			t.Errorf("version %d isn't stored exactly as it's published", i+1)
		}
	}
}

func TestIntegrationEyeConfigVersionIsAboveWhatTheEyeHas(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	report := func(version int64) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), `
			INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state, applied_config_version)
			VALUES ('acme', 'east', now(), now(), 'ok', $1)
			ON CONFLICT (org_id, eye_id) DO UPDATE SET applied_config_version = EXCLUDED.applied_config_version`, version); err != nil {
			t.Fatal(err)
		}
	}
	want := func(above, version uint64) {
		t.Helper()
		got, err := writeConfig(t.Context(), d, above)
		if err != nil || got != version {
			t.Errorf("version %d, %v; want %d", got, err, version)
		}
	}
	want(0, 1)
	report(41) // the database was restored from a backup, and the eye is ahead of it
	want(0, 42)
	report(7) // the eye is behind, which is normal
	want(0, 43)
	want(99, 100) // the version an enrollment request came with
	want(5, 101)

	// An eye that claims to have the highest version there is only hurts itself, and nothing
	// wraps around to a low one.
	for _, above := range []uint64{math.MaxInt64, math.MaxUint64} {
		if got, err := writeConfig(t.Context(), d, above); err == nil {
			t.Errorf("above %d comes version %d, want an error", above, got)
		}
	}
	report(math.MaxInt64)
	if got, err := writeConfig(t.Context(), d, 0); err == nil {
		t.Errorf("an eye reports the highest version, and the next one is %d, want an error", got)
	}
	if got := len(contents(t, d)); got != 5 {
		t.Errorf("the outbox has %d messages, want just the 5 that worked", got)
	}
}

func TestIntegrationABadEyeConfigIsNotWritten(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	boom := errors.New("boom")
	returns := func(c EyeConfig, err error) func(context.Context, pgx.Tx, uint64) (EyeConfig, error) {
		return func(context.Context, pgx.Tx, uint64) (EyeConfig, error) { return c, err }
	}
	huge := newConfig(1, 0)
	huge.Fields["pad"] = structpb.NewStringValue(strings.Repeat("x", MaxPayload))
	for what, build := range map[string]func(context.Context, pgx.Tx, uint64) (EyeConfig, error){
		"building failed":            returns(nil, boom),
		"nothing was built":          returns(nil, nil),
		"it has another version":     returns(newConfig(2, 0), nil),
		"it's another type":          returns(wrongType{wrapperspb.Bool(true)}, nil),
		"it's an older type":         returns(oldType{wrapperspb.UInt64(1)}, nil),
		"it's more than NATS takes":  returns(huge, nil),
		"the message has no version": returns(config{new(structpb.Struct)}, nil),
	} {
		// The transaction goes on to commit, as if the caller had missed the error.
		err := inTx(t.Context(), d, func(tx pgx.Tx) error {
			if _, err := WriteEyeConfig(t.Context(), tx, "acme", "east", 0, build); err == nil {
				t.Errorf("%s: WriteEyeConfig succeeded", what)
			} else if what == "building failed" && !errors.Is(err, boom) {
				t.Errorf("%s: %v, want the builder's own error", what, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var stored int
	if err := d.App.QueryRow(t.Context(), "SELECT count(*) FROM eye_configs").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if queued := len(contents(t, d)); stored != 0 || queued != 0 {
		t.Errorf("%d versions are stored and %d queued, want none", stored, queued)
	}
}

type wrongType struct{ *wrapperspb.BoolValue }

func (wrongType) GetVersion() uint64 { return 1 }

type oldType struct{ *wrapperspb.UInt64Value }

func (c oldType) GetVersion() uint64 { return c.GetValue() }

func TestIntegrationEyeConfigNeedsAnEye(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	for _, who := range [][2]string{{"acme", "west"}, {"other", "east"}, {"acme", "*"}} {
		err := inTx(t.Context(), d, func(tx pgx.Tx) error {
			_, err := WriteEyeConfig(t.Context(), tx, who[0], who[1], 0, fromRanges)
			return err
		})
		if !errors.Is(err, ErrNoEye) {
			t.Errorf("writing a config for %v: %v, want ErrNoEye", who, err)
		}
		err = inTx(t.Context(), d, func(tx pgx.Tx) error {
			_, err := RequeueEyeConfig(t.Context(), tx, who[0], who[1])
			return err
		})
		if !errors.Is(err, ErrNoEye) {
			t.Errorf("requeueing the config of %v: %v, want ErrNoEye", who, err)
		}
	}
}

// In REPEATABLE READ, a writer that waited for the lock would build its config from what the
// database held before it waited.
func TestIntegrationEyeConfigNeedsReadCommitted(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	for _, level := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		for what, fn := range map[string]func(pgx.Tx) error{
			"writing": func(tx pgx.Tx) error {
				_, err := WriteEyeConfig(t.Context(), tx, "acme", "east", 0, fromRanges)
				return err
			},
			"requeueing": func(tx pgx.Tx) error { _, err := RequeueEyeConfig(t.Context(), tx, "acme", "east"); return err },
		} {
			if err := pgx.BeginTxFunc(t.Context(), d.App, pgx.TxOptions{IsoLevel: level}, fn); !errors.Is(err, ErrIsolation) {
				t.Errorf("%s in a %s transaction: %v, want ErrIsolation", what, level, err)
			}
		}
	}
}

// Every writer adds a range and writes the config in one transaction. With the lock, version
// n is built from exactly n ranges: its own, and those of every version before it. Without
// it, two writers would each miss the other's.
func TestIntegrationConcurrentEyeConfigWriters(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	const writers = 24
	g, ctx := errgroup.WithContext(t.Context())
	g.SetLimit(4) // the pool's size
	for range writers {
		g.Go(func() error {
			return inTx(ctx, d, func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `
					INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface)
					SELECT 'acme', $1, 'hq', 'lan', 'east', 'attached', set_masklen(('2001:db8::'::inet + (random() * 1e15)::bigint), 128)::cidr, 'vlan30'`,
					db.NewID()); err != nil {
					return err
				}
				_, err := WriteEyeConfig(ctx, tx, "acme", "east", 0, fromRanges)
				return err
			})
		})
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	rows := contents(t, d) // in the order the relay takes them
	if len(rows) != writers {
		t.Fatalf("the outbox has %d messages, want %d", len(rows), writers)
	}
	for i, r := range rows {
		c := readConfig(t, r.Payload)
		if ranges := int(c.Fields["ranges"].GetNumberValue()); c.GetVersion() != uint64(i+1) || ranges != i+1 {
			t.Errorf("message %d is version %d, built from %d ranges; want %d and %d", i+1, c.GetVersion(), ranges, i+1, i+1)
		}
	}
}

func TestIntegrationRequeueEyeConfig(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	if _, err := requeue(t.Context(), d); !errors.Is(err, ErrNoEyeConfig) {
		t.Errorf("requeueing before there's a config: %v, want ErrNoEyeConfig", err)
	}
	for range 2 {
		if _, err := writeConfig(t.Context(), d, 0); err != nil {
			t.Fatal(err)
		}
	}
	version, err := requeue(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	if version != 2 {
		t.Errorf("version %d was requeued, want the newest, 2", version)
	}
	rows := contents(t, d)
	newest, again := rows[1], rows[2]
	if newest.ID == again.ID {
		t.Error("the message has the ID of the one before, so NATS would drop it as a repeat")
	}
	again.ID = newest.ID
	if !bytes.Equal(newest.Payload, again.Payload) || newest.Type != again.Type || newest.Subject != again.Subject ||
		!again.LatestOnly || newest.Shard != again.Shard {
		t.Errorf("the message is %+v, want the same as before, %+v", again, newest)
	}

	// After an upgrade, configs of the type before are still published as they are, for as
	// long as eyes read it.
	insert := func(version int, typ string) {
		t.Helper()
		if _, err := d.App.Exec(t.Context(), `INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload)
			VALUES ('acme', 'east', $1, $2, 'as it was')`, version, typ); err != nil {
			t.Fatal(err)
		}
	}
	insert(3, "google.protobuf.UInt64Value")
	if _, err := requeue(t.Context(), d); err != nil {
		t.Errorf("requeueing a config of an older type: %v", err)
	}
	if last := contents(t, d)[3]; last.Type != "google.protobuf.UInt64Value" || string(last.Payload) != "as it was" {
		t.Errorf("the older config was queued as %+v", last)
	}
	insert(4, "test.Forgotten")
	if _, err := requeue(t.Context(), d); !errors.Is(err, ErrOldConfigType) {
		t.Errorf("requeueing a config that no eye can read: %v, want ErrOldConfigType", err)
	}
}

// If a requeue didn't wait for a writer, it could put the version before into the outbox
// behind the new one, and that would be the one eyes get.
func TestIntegrationRequeueWaitsForAWriter(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	if _, err := writeConfig(t.Context(), d, 0); err != nil {
		t.Fatal(err)
	}
	super, err := pgx.Connect(t.Context(), d.SuperURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = super.Close(context.Background()) }()

	type result struct {
		version uint64
		err     error
	}
	done := make(chan result, 1)
	err = inTx(t.Context(), d, func(tx pgx.Tx) error {
		if _, err := WriteEyeConfig(t.Context(), tx, "acme", "east", 0, fromRanges); err != nil {
			return err
		}
		go func() {
			version, err := requeue(t.Context(), d)
			done <- result{version, err}
		}()
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			var waiting int
			if err := super.QueryRow(t.Context(), `
				SELECT count(*) FROM pg_stat_activity
				WHERE datname = current_database() AND wait_event_type = 'Lock'`).Scan(&waiting); err != nil {
				return err
			}
			if waiting > 0 {
				return nil // commit, which lets it go on
			}
			if time.Now().After(deadline) {
				return errors.New("the requeue never waited for the writer")
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil || r.version != 2 {
		t.Errorf("version %d was requeued (%v), want 2, which was being written", r.version, r.err)
	}
	for i, row := range contents(t, d) {
		if got, want := readConfig(t, row.Payload).GetVersion(), min(uint64(i+1), 2); got != want {
			t.Errorf("message %d is version %d, want %d", i+1, got, want)
		}
	}
}

func TestIntegrationDeleteOldEyeConfigs(t *testing.T) {
	t.Parallel()
	d := withEye(t)
	for _, stmt := range []string{
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`,
		`INSERT INTO eye_configs (org_id, eye_id, version, message_type, payload) VALUES ('acme', 'west', 1, 'x', 'y')`,
	} {
		if _, err := d.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
	last := uint64(0)
	for range EyeConfigsKept + 3 {
		v, err := writeConfig(t.Context(), d, 0)
		if err != nil {
			t.Fatal(err)
		}
		last = v
	}
	for _, want := range []int64{3, 0} {
		if n, err := DeleteOldEyeConfigs(t.Context(), d.App); err != nil || n != want {
			t.Errorf("deleted %d configs, %v; want %d", n, err, want)
		}
	}
	var east, west int
	var oldest uint64
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FILTER (WHERE eye_id = 'east'), count(*) FILTER (WHERE eye_id = 'west'),
		min(version) FILTER (WHERE eye_id = 'east') FROM eye_configs`).Scan(&east, &west, &oldest); err != nil {
		t.Fatal(err)
	}
	if east != EyeConfigsKept || west != 1 || oldest != last-EyeConfigsKept+1 {
		t.Errorf("%d configs of one eye are left, from version %d, and %d of the other", east, oldest, west)
	}
	// The next one is still above them all.
	if v, err := writeConfig(t.Context(), d, 0); err != nil || v != last+1 {
		t.Errorf("the next version is %d, %v; want %d", v, err, last+1)
	}
}
