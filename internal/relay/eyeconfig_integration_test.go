//go:build integration

package relay

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const eyeSubject = "$KV.eye-config.acme.east"

// config is an eye config for tests: nothing but its version.
type config struct{ *wrapperspb.UInt64Value }

func (c config) GetVersion() uint64 { return c.GetValue() }

// seedEye adds the eye "east" of the organization "acme".
func (e *env) seedEye(t *testing.T) {
	t.Helper()
	for _, stmt := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'east', 'hq', 'East', 'lan')`,
	} {
		if _, err := e.db.App.Exec(t.Context(), stmt); err != nil {
			t.Fatal(err)
		}
	}
}

func (e *env) tryWriteConfig(ctx context.Context) error {
	return pgx.BeginFunc(ctx, e.db.App, func(tx pgx.Tx) error {
		_, err := outbox.WriteEyeConfig(ctx, tx, "acme", "east", 0,
			func(_ context.Context, _ pgx.Tx, version uint64) (outbox.EyeConfig, error) {
				return config{wrapperspb.UInt64(version)}, nil
			})
		return err
	})
}

// writeConfig writes the next version of the eye's config.
func (e *env) writeConfig(t *testing.T) {
	t.Helper()
	if err := e.tryWriteConfig(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func (e *env) requeueConfig(t *testing.T) {
	t.Helper()
	if err := pgx.BeginFunc(t.Context(), e.db.App, func(tx pgx.Tx) error {
		_, err := outbox.RequeueEyeConfig(t.Context(), tx, "acme", "east")
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// bucket returns the version of the eye's config in the bucket, and the bucket's own
// revision of it, which goes up each time a value is stored.
func (e *env) bucket(t *testing.T) (version, revision uint64) {
	t.Helper()
	kv, err := e.js.KeyValue(t.Context(), wire.EyeConfigBucket)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := kv.Get(t.Context(), "acme.east")
	if err != nil {
		t.Fatal(err)
	}
	v := new(wrapperspb.UInt64Value)
	if err := proto.Unmarshal(entry.Value(), v); err != nil {
		t.Fatal(err)
	}
	return v.GetValue(), entry.Revision()
}

// published collects the versions that the bucket stores, in that order. The bucket only shows the last one.
type published struct {
	mu       sync.Mutex
	versions []uint64
}

// watch reads them from the bucket's stream. Somebody who just subscribes to the eye's subject can get two
// messages the wrong way round, if they come from two connections: NATS stores the first one, and may pass on the
// second one before it.
func (e *env) watch(t *testing.T) *published {
	t.Helper()
	if err := EnsureStreams(t.Context(), e.js, 1); err != nil {
		t.Fatal(err)
	}
	p := &published{}
	c, err := e.js.OrderedConsumer(t.Context(), "KV_"+wire.EyeConfigBucket, jetstream.OrderedConsumerConfig{FilterSubjects: []string{eyeSubject}})
	if err != nil {
		t.Fatal(err)
	}
	reading, err := c.Consume(func(m jetstream.Msg) {
		v := new(wrapperspb.UInt64Value)
		if err := proto.Unmarshal(m.Data(), v); err != nil {
			t.Errorf("a config that can't be read: %v", err)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		p.versions = append(p.versions, v.GetValue())
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(reading.Stop)
	return p
}

func (p *published) all() []uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]uint64(nil), p.versions...)
}

func (p *published) wantRising(t *testing.T, last uint64) {
	t.Helper()
	eventually(t, "the last version is published", func() bool {
		all := p.all()
		return len(all) > 0 && all[len(all)-1] == last
	})
	before := uint64(0)
	for _, v := range p.all() {
		if v <= before {
			t.Fatalf("the versions went out as %v, want each one newer than the one before", p.all())
		}
		before = v
	}
}

func TestIntegrationEyeConfigReachesTheEye(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.seedEye(t)
	r := e.relay(t, "relay", quick)
	pass(t, r, 0) // creates the bucket

	// The kind of consumer the server makes for an eye: durable, on its own key only, starting
	// from the latest version.
	eye, err := e.js.CreateOrUpdateConsumer(t.Context(), "KV_"+wire.EyeConfigBucket, jetstream.ConsumerConfig{
		Durable: "eye-east", FilterSubject: eyeSubject,
		DeliverPolicy: jetstream.DeliverLastPerSubjectPolicy, AckPolicy: jetstream.AckExplicitPolicy,
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := wire.NewConsumer(wire.EyeConfigs, "acme", r.log)
	if err != nil {
		t.Fatal(err)
	}
	receive := func(want uint64) {
		t.Helper()
		msg := next(t, eye, 10*time.Second)
		if msg == nil {
			t.Fatalf("the eye got nothing, want version %d", want)
		}
		m, ok := c.Open(msg)
		if !ok {
			t.Fatal("the eye can't read its config")
		}
		if got := m.Body.(*wrapperspb.UInt64Value).GetValue(); got != want || m.Rest[0] != "east" {
			t.Errorf("the eye %s got version %d, want %d", m.Rest[0], got, want)
		}
		if err := msg.Ack(); err != nil {
			t.Fatal(err)
		}
	}

	e.writeConfig(t)
	pass(t, r, 1)
	receive(1)

	// Three versions, and one message.
	for range 3 {
		e.writeConfig(t)
	}
	pass(t, r, 1)
	e.wantLeft(t, 0)
	receive(4)

	// The same version again, well inside the time NATS remembers message IDs.
	_, before := e.bucket(t)
	e.requeueConfig(t)
	pass(t, r, 1)
	version, after := e.bucket(t)
	if version != 4 || after <= before {
		t.Errorf("after requeueing, the bucket has version %d at revision %d (it was %d); want 4, stored again", version, after, before)
	}
	receive(4)
}

// Nothing stops an old copy from landing in the bucket late, for example from a relay that
// lost its lock while its message was on the way. Requeueing repairs that.
func TestIntegrationRequeueingReplacesAnOldCopy(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.seedEye(t)
	r := e.relay(t, "relay", quick)
	e.writeConfig(t)
	e.writeConfig(t)
	pass(t, r, 1)

	old, err := proto.Marshal(wrapperspb.UInt64(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.js.Publish(t.Context(), eyeSubject, old); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.bucket(t); got != 1 {
		t.Fatalf("the bucket has version %d, want the old copy, 1", got)
	}
	e.requeueConfig(t)
	pass(t, r, 1)
	if got, _ := e.bucket(t); got != 2 {
		t.Errorf("the bucket has version %d, want 2", got)
	}
}

// One relay is publishing version 1 while version 2 is written and a second relay looks
// for work. The second one must not get ahead.
func TestIntegrationTwoRelaysOnOneEyesConfig(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.seedEye(t)
	out := e.watch(t)
	first, second := e.relay(t, "first", quick), e.relay(t, "second", quick)
	e.writeConfig(t)
	first.step = func(stage string) {
		if stage == "claimed" {
			e.writeConfig(t)
		}
		pass(t, second, 0) // neither before the first one has published, nor before it's done
	}
	pass(t, first, 1)
	if got, _ := e.bucket(t); got != 1 {
		t.Errorf("the bucket has version %d, want 1 for now", got)
	}
	pass(t, second, 1)
	e.wantLeft(t, 0)
	if got, _ := e.bucket(t); got != 2 {
		t.Errorf("the bucket has version %d, want 2", got)
	}
	out.wantRising(t, 2)
}

// The same race, but the first relay dies after it has published version 1. Its row is still
// there, and publishing it again now would replace version 2.
func TestIntegrationARelayDiesWithAnEyesConfig(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.seedEye(t)
	out := e.watch(t)
	dying := e.relay(t, "dying", quick)
	e.writeConfig(t)
	dying.step = func(stage string) {
		if stage == "published" {
			e.writeConfig(t)
			e.kill(t, "dying")
		}
	}
	if _, err := dying.pass(t.Context()); err == nil {
		t.Fatal("the relay lost its database connection before marking, and reported success")
	}
	e.wantLeft(t, 2)
	pass(t, e.relay(t, "relay", quick), 1)
	e.wantLeft(t, 0)
	if got, _ := e.bucket(t); got != 2 {
		t.Errorf("the bucket has version %d, want 2", got)
	}
	out.wantRising(t, 2)
}

// Several relays and several writers, all on one eye, as fast as they can.
func TestIntegrationManyRelaysOnOneEyesConfig(t *testing.T) {
	t.Parallel()
	e := setup(t)
	e.seedEye(t)
	if err := EnsureStreams(t.Context(), e.js, 1); err != nil {
		t.Fatal(err)
	}
	out := e.watch(t)
	for _, name := range []string{"one", "two", "three"} {
		run(t, e.relay(t, name, Config{Poll: time.Millisecond}))
	}
	const versions = 60
	g, ctx := errgroup.WithContext(t.Context())
	g.SetLimit(3) // the test's pool has 4 connections
	for range versions {
		g.Go(func() error { return e.tryWriteConfig(ctx) })
	}
	if err := g.Wait(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the outbox is empty", func() bool { rows, _ := e.left(t); return rows == 0 })
	if got, _ := e.bucket(t); got != versions {
		t.Errorf("the bucket has version %d, want the newest, %d", got, versions)
	}
	out.wantRising(t, versions)
}
