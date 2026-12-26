//go:build integration

package api

import (
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/enroll/enrolltest"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/natsauth"
)

// beat is what an eye sends when all is well. It listens for neighbor discovery on eth0, and
// sweeps one range.
func beat(applied *enrollv1.AppliedEyeConfig, change ...func(*eyev1.Heartbeat)) *eyev1.Heartbeat {
	h := &eyev1.Heartbeat{
		Version: "1.2.3", StartedAt: at(time.Hour), AppliedConfig: applied, Activity: eyev1.Activity_ACTIVITY_COLLECTING, BusNames: bus.Names, AsksForOwnMacs: true,
		Guard:  &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK, CheckedAt: at(0), RuleSet: "abc", VlanInterfaces: []string{"eth0.30"}},
		Outbox: &eyev1.OutboxStatus{Messages: 3, Bytes: 4000, MaxBytes: 1 << 30},
		Collectors: []*eyev1.CollectorStatus{
			{
				Collector: &eyev1.CollectorStatus_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Target: "r", OnRange: true,
				State: eyev1.CollectorState_COLLECTOR_STATE_OK, Since: at(10 * time.Minute), Interval: durationpb.New(30 * time.Minute), LastStartedAt: at(time.Minute),
			},
			{
				Collector: &eyev1.CollectorStatus_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_NDP}, Target: "eth0",
				State: eyev1.CollectorState_COLLECTOR_STATE_ERROR, Message: "no such interface", Since: at(5 * time.Minute),
			},
			{Collector: &eyev1.CollectorStatus_Method{Method: 9999}, Target: "r", State: eyev1.CollectorState_COLLECTOR_STATE_OK, Since: at(0)},
		},
	}
	for _, c := range change {
		c(h)
	}
	return h
}

// envelope is how a heartbeat travels.
func envelope(t *testing.T, eye bus.Eye, h *eyev1.Heartbeat, sent time.Time) []byte {
	t.Helper()
	body, err := anypb.New(h)
	if err != nil {
		t.Fatal(err)
	}
	env := eye.Envelope(h.GetAppliedConfig().GetVersion())
	env.CreatedAt = timestamppb.New(sent)
	env.Kind, env.Payload = envelopev1.Kind_KIND_AREA_MESSAGE, &envelopev1.Envelope_AreaMessage{AreaMessage: body}
	raw, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// hear has the API take in a heartbeat, as if it came now.
func (f *fixture) hear(org, eye string, h *eyev1.Heartbeat) error {
	f.t.Helper()
	now := f.clock.now()
	raw := envelope(f.t, bus.Eye{OrgID: org, SiteID: "hq", EyeID: eye}, h, now.Add(3*time.Second))
	return newHeartbeats(f.srv).take(f.t.Context(), bus.HeartbeatSubject(org, eye), heard{raw, now})
}

func (f *fixture) mustHear(org, eye string, h *eyev1.Heartbeat) {
	f.t.Helper()
	if err := f.hear(org, eye, h); err != nil {
		f.t.Fatal(err)
	}
}

func (b *browser) eye(id string) *apiv1.Eye {
	b.f.t.Helper()
	return call(b.f.t, b.eyes().GetEye, &apiv1.GetEyeRequest{EyeId: id}).GetEye()
}

func TestIntegrationHeartbeats(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r', 'hq', 'lan', 'east', 'attached', '192.0.2.0/24', 'eth0')`)
	b := f.as("acme-admin")
	if e := b.eye("east"); e.GetState() != apiv1.EyeState_EYE_STATE_REVOKED {
		t.Errorf("an eye without a key is %v", e.GetState())
	}
	eye := f.enrolled("acme", "east")
	if e := b.eye("east"); e.GetState() != apiv1.EyeState_EYE_STATE_WAITING || e.GetStatus() != nil {
		t.Errorf("an eye that has never been heard from is %v, with the status %v", e.GetState(), e.GetStatus())
	}
	// Any change gives it a config.
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"})
	applied := eye.applied()
	started := f.clock.now()
	f.mustHear("acme", "east", beat(applied))

	e := b.eye("east")
	want := &apiv1.Eye{
		EyeId: "east", Name: "acme East", Site: &apiv1.Named{Id: "hq", Name: "acme HQ"}, RoutedAddressSpace: &apiv1.Named{Id: "lan", Name: "acme LAN"},
		RoutedPacketsPerSecond: 1000, CreatedAt: e.GetCreatedAt(), State: apiv1.EyeState_EYE_STATE_DEGRADED, Problems: []string{"ndp fails: no such interface"},
		LastHeardAt: timestamppb.New(started), EnrolledAt: timestamppb.New(started), Ranges: 1, SoftwareVersion: "1.2.3", StartedAt: at(time.Hour), ClockAheadSeconds: 3,
		NewestConfigVersion: applied.GetVersion(), AppliedConfigVersion: applied.GetVersion(),
		Status: &apiv1.EyeStatus{
			Guard:   &apiv1.EyeStatus_Guard{State: "ok", CheckedAt: at(0), VlanInterfaces: []string{"eth0.30"}},
			Backlog: &apiv1.EyeStatus_Backlog{Messages: 3, Bytes: 4000, MaxBytes: 1 << 30},
			Collectors: []*apiv1.EyeStatus_Collector{
				{Method: "arp_sweep", Range: &apiv1.Named{Id: "r", Name: "192.0.2.0/24"}, State: "ok", Since: at(10 * time.Minute), LastStartedAt: at(time.Minute), IntervalMinutes: 30},
				{Method: "ndp", Interface: "eth0", State: "error", Message: "no such interface", Since: at(5 * time.Minute)},
			},
		},
	}
	if diff := cmp.Diff(want, e, protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Eye{}, "revision")); diff != "" {
		t.Errorf("wrong eye (-want +got):\n%s", diff)
	}
	// Ingest looks these up by its own names.
	var failing string
	if err := f.pool.QueryRow(t.Context(), `SELECT collector FROM eye_collector_status WHERE state = 'error'`).Scan(&failing); err != nil || failing != "nd" {
		t.Errorf("%q is failing, %v, want nd", failing, err)
	}

	// After a restart, the eye doesn't know how long things have been so. One collector is gone,
	// and another has changed.
	f.clock.advance(30 * time.Second)
	later := timestamppb.New(f.clock.now())
	f.mustHear("acme", "east", beat(applied, func(h *eyev1.Heartbeat) {
		h.Collectors[0].Since = later
		h.Collectors[1] = &eyev1.CollectorStatus{
			Collector: &eyev1.CollectorStatus_Protocol{Protocol: envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_MDNS}, Target: "eth0",
			State: eyev1.CollectorState_COLLECTOR_STATE_OK, Since: later,
		}
	}))
	e = b.eye("east")
	if e.GetState() != apiv1.EyeState_EYE_STATE_ONLINE || len(e.GetProblems()) != 0 {
		t.Errorf("then it's %v, with %q", e.GetState(), e.GetProblems())
	}
	if c := e.GetStatus().GetCollectors(); len(c) != 2 || !c[0].GetSince().AsTime().Equal(at(10*time.Minute).AsTime()) || !c[1].GetSince().AsTime().Equal(later.AsTime()) {
		t.Errorf("the collectors are %v, want the first one to be as old as before", c)
	}
	var stored int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_collector_status`).Scan(&stored); err != nil || stored != 2 {
		t.Errorf("%d collectors are stored, %v, want 2", stored, err)
	}

	// One that was held up on the way doesn't replace a newer one.
	raw := envelope(t, bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}, beat(applied, func(h *eyev1.Heartbeat) { h.Version = "old" }), started)
	if err := newHeartbeats(f.srv).take(t.Context(), "hb.acme.east", heard{raw, started}); err != nil {
		t.Error(err)
	}
	if v := b.eye("east").GetSoftwareVersion(); v != "1.2.3" {
		t.Errorf("an old heartbeat replaced a newer one: version %s", v)
	}

	f.clock.advance(3 * time.Minute)
	if list := call(t, b.eyes().ListEyes, &apiv1.ListEyesRequest{}).GetEyes(); len(list) != 1 || list[0].GetState() != apiv1.EyeState_EYE_STATE_OFFLINE || list[0].GetStatus() != nil {
		t.Errorf("after some silence, the eyes are %v", list)
	}
}

// applied is what the eye says once it has its newest config.
func (e *keyedEye) applied() *enrollv1.AppliedEyeConfig {
	e.f.t.Helper()
	c, payload := e.newest()
	return enroll.Applied(c.GetVersion(), payload)
}

// An eye with keys that no administrator let in says so on its page, whatever state it's in.
func TestIntegrationEyesThatNobodyLetIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	f.exec(`UPDATE enrollment_tokens SET used_at = used_at - interval '1 second'`) // so it was for other keys
	b := f.as("acme-admin")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"}) // which gives it a config
	says := func(what string, state apiv1.EyeState, more int) {
		t.Helper()
		e := b.eye("east")
		if p := e.GetProblems(); e.GetState() != state || len(p) != 1+more || !strings.Contains(p[0], "enrolled again without permission") {
			t.Errorf("%s, it's %v, and the problems are %q", what, e.GetState(), p)
		}
	}
	says("before it's heard from", apiv1.EyeState_EYE_STATE_WAITING, 0)
	f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) { h.Collectors = nil }))
	says("while it says that it's fine", apiv1.EyeState_EYE_STATE_DEGRADED, 0)
	f.clock.advance(3 * time.Minute)
	says("after some silence", apiv1.EyeState_EYE_STATE_OFFLINE, 1)
	call(t, b.eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: "east"})
	if e := b.eye("east"); e.GetState() != apiv1.EyeState_EYE_STATE_REVOKED || len(e.GetProblems()) != 0 {
		t.Errorf("once it's revoked, it's %v, with %q", e.GetState(), e.GetProblems())
	}
	// With a token, it's an eye like any other.
	f.clock.advance(time.Minute)
	f.enrolled("acme", "east")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.2"})
	if e := b.eye("east"); len(e.GetProblems()) != 0 {
		t.Errorf("with a token, the problems are %q", e.GetProblems())
	}
}

// Whoever revokes an eye hears how many logins it had. One that's kept back, or that another eye has, isn't one of them.
func TestIntegrationHowManyLoginsAnEyeHas(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	for i, s := range []struct{ id, eye, withheld string }{{"a", "east", ""}, {"b", "east", ""}, {"c", "east", "eye"}, {"d", "west", ""}} {
		f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id) VALUES ('acme', $1, $1, inet '198.51.100.10' + $2::integer, 'hq', 'lan', $3)`, s.id, i, s.eye)
		f.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, withheld) VALUES ('acme', $1, 'x', 'v2c', $2)`, s.id, s.withheld)
	}
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'none', 'hq', 'None', 'lan')`)
	b := f.as("acme-admin")
	for eye, want := range map[string]uint32{"east": 2, "west": 1, "none": 0} {
		if n := b.eye(eye).GetSwitchLogins(); n != want {
			t.Errorf("%s has %d logins, want %d", eye, n, want)
		}
	}
}

func TestIntegrationHeartbeatsThatDontCount(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.enrolled("acme", "east")
	count := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_heartbeats`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := f.hear("acme", "nobody", beat(nil)); err != nil {
		t.Errorf("an eye that doesn't exist: %v", err)
	}
	if err := f.hear("other", "east", beat(nil)); err != nil {
		t.Errorf("an eye without a key: %v", err)
	}
	h := newHeartbeats(f.srv)
	if err := h.take(t.Context(), "hb.acme.east", heard{[]byte("x"), f.clock.now()}); err == nil {
		t.Error("nonsense was taken for a heartbeat")
	}
	raw := envelope(t, bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "west"}, beat(nil), f.clock.now())
	if err := h.take(t.Context(), "hb.acme.east", heard{raw, f.clock.now()}); err == nil {
		t.Error("another eye's heartbeat was taken for this one's")
	}
	if n := count(); n != 0 {
		t.Errorf("%d heartbeats were stored", n)
	}

	// Text that Postgres doesn't take, more than anyone needs, and no state at all.
	f.mustHear("acme", "east", &eyev1.Heartbeat{Collectors: []*eyev1.CollectorStatus{
		{Collector: &eyev1.CollectorStatus_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Target: "a\x00b", Message: strings.Repeat("é", 5000)},
		{Collector: &eyev1.CollectorStatus_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Target: "ab"},
		{},
	}})
	var guard, state string
	var length int
	if err := f.pool.QueryRow(t.Context(), `SELECT h.guard_state, s.state, length(s.message) FROM eye_heartbeats h JOIN eye_collector_status s USING (org_id, eye_id)`).Scan(&guard, &state, &length); err != nil {
		t.Fatal(err)
	}
	if guard != "failed" || state != "error" || length > maxStatusText+1 {
		t.Errorf("what isn't known counts as %s and %s, and %d characters were kept", guard, state, length)
	}
}

func TestIntegrationReconcile(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	exclude := func(ip string) {
		t.Helper()
		call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: ip})
	}
	// published returns the versions that are waiting for the relay, the oldest first, and takes
	// them out.
	published := func() (versions []uint64) {
		t.Helper()
		rows, err := f.pool.Query(t.Context(), `WITH gone AS (DELETE FROM outbox WHERE subject LIKE '%eye-config%' RETURNING seq, payload) SELECT payload FROM gone ORDER BY seq`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var raw []byte
			sealed := &enrollv1.SealedEyeConfig{}
			if err := rows.Scan(&raw); err != nil {
				t.Fatal(err)
			}
			if err := proto.Unmarshal(raw, sealed); err != nil {
				t.Fatal(err)
			}
			versions = append(versions, sealed.GetVersion())
		}
		return versions
	}
	check := func(what string, applied *enrollv1.AppliedEyeConfig, want ...uint64) {
		t.Helper()
		f.clock.advance(time.Millisecond) // no two come at the same time
		f.mustHear("acme", "east", beat(applied))
		if got := published(); !cmp.Equal(got, want) {
			t.Errorf("%s: the configs %v were published, want %v", what, got, want)
		}
	}
	exclude("198.51.100.1")
	first := eye.applied()
	exclude("198.51.100.2")
	second := eye.applied()
	published()
	if first.GetVersion() != 1 || second.GetVersion() != 2 {
		t.Fatalf("the versions are %d and %d", first.GetVersion(), second.GetVersion())
	}

	check("the newest one", second)
	check("behind, since now", first)
	f.clock.advance(4 * time.Minute)
	check("behind for 4 minutes", first)
	f.clock.advance(time.Minute)
	check("behind for 5 minutes", first, 2)
	f.clock.advance(time.Minute)
	check("a minute after that", first)
	f.clock.advance(4 * time.Minute)
	check("still behind, 5 minutes later", first, 2)
	f.clock.advance(time.Second)
	check("it got there", second)
	f.clock.advance(time.Hour)
	check("behind again, but since now", first)

	// The database was restored: the eye has something that isn't in there.
	restored := proto.Clone(second).(*enrollv1.AppliedEyeConfig)
	sum := sha256.Sum256([]byte("another one"))
	restored.Sha256 = sum[:]
	f.clock.advance(time.Second)
	check("the same version, but another config", restored, 3)
	third := eye.applied()
	f.clock.advance(time.Second)
	check("the new one", third)
	f.clock.advance(time.Second)
	ahead := &enrollv1.AppliedEyeConfig{Version: 40, Sha256: sum[:]}
	check("far ahead, right after", ahead)
	f.clock.advance(5 * time.Minute)
	check("far ahead, 5 minutes later", ahead, 41)
	if c, _ := eye.newest(); c.GetVersion() != 41 || len(c.GetExclusions()) != 2 {
		t.Errorf("the new config is %v", c)
	}
}

// While the server's clock was ahead, everything got a time from the future. Once the clock is right, none
// of that may hold up anything until it gets there.
func TestIntegrationHeartbeatsAfterAWrongClock(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"})
	old := eye.applied()
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.2"})
	sent := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `WITH gone AS (DELETE FROM outbox WHERE subject LIKE '%eye-config%' RETURNING 1) SELECT count(*) FROM gone`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	sent()

	const wrong = 300 * 24 * time.Hour
	f.clock.advance(wrong)
	f.mustHear("acme", "east", beat(old))
	f.clock.advance(6 * time.Minute)
	f.mustHear("acme", "east", beat(old))
	if n := sent(); n != 1 {
		t.Fatalf("while the clock is wrong, the lost config is sent %d times", n)
	}
	f.clock.advance(-wrong)
	if e := b.eye("east"); e.GetState() != apiv1.EyeState_EYE_STATE_OFFLINE || !strings.Contains(strings.Join(e.GetProblems(), " "), "clock was wrong") {
		t.Errorf("with a heartbeat from the future, it's %v, %q", e.GetState(), e.GetProblems())
	}
	f.mustHear("acme", "east", beat(old, func(h *eyev1.Heartbeat) { h.Version, h.Collectors = "1.2.4", h.Collectors[:1] }))
	e := b.eye("east")
	if e.GetSoftwareVersion() != "1.2.4" || !e.GetLastHeardAt().AsTime().Equal(f.clock.now()) || e.GetState() != apiv1.EyeState_EYE_STATE_ONLINE {
		t.Errorf("once the clock is right, the eye is %v", e)
	}
	var collectors int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM eye_collector_status`).Scan(&collectors); err != nil || collectors != 1 {
		t.Errorf("%d collectors are stored, %v, want 1", collectors, err)
	}
	f.clock.advance(6 * time.Minute)
	f.mustHear("acme", "east", beat(old))
	if n := sent(); n != 1 {
		t.Errorf("once the clock is right, the lost config is sent %d times", n)
	}
}

// Somebody copies the machine of an eye, and both run. Each hears of only some of the changes.
func TestIntegrationTwoMachinesWithTheSameKeys(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	call(t, b.settings().CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "198.51.100.1"})
	told := func() (all []*eventsv1.EyeCopied) {
		t.Helper()
		rows, err := f.pool.Query(t.Context(), `SELECT event FROM events e WHERE type = 'eye.copied' AND EXISTS (SELECT 1 FROM outbox WHERE id = event_id) ORDER BY occurred_at`)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if _, err := pgx.ForEachRow(rows, []any{&raw}, func() error {
			var ev eventsv1.Event
			defer func() { all = append(all, ev.GetEyeCopied()) }()
			return proto.Unmarshal(raw, &ev)
		}); err != nil {
			t.Fatal(err)
		}
		return all
	}
	hears := func(what string, started time.Duration, want bool, events int) {
		t.Helper()
		f.clock.advance(30 * time.Second)
		f.mustHear("acme", "east", beat(eye.applied(), func(h *eyev1.Heartbeat) {
			h.StartedAt, h.Collectors = timestamppb.New(at(started).AsTime().Add(123*time.Nanosecond)), nil
		}))
		e := b.eye("east")
		if is := strings.Contains(strings.Join(e.GetProblems(), " "), "Two machines use this eye's keys"); is != want || (e.GetState() == apiv1.EyeState_EYE_STATE_DEGRADED) != want {
			t.Errorf("%s: it's %v, with %q", what, e.GetState(), e.GetProblems())
		}
		if n := len(told()); n != events {
			t.Errorf("%s: people have been told %d times, want %d", what, n, events)
		}
	}
	hears("at first", 3*time.Hour, false, 0)
	hears("going on", 3*time.Hour, false, 0)
	hears("after a restart", 2*time.Hour, false, 0)
	hears("going on", 2*time.Hour, false, 0)
	hears("after another one", time.Hour, false, 0)
	// The clock was wrong, and is right now.
	hears("after one that seems to be earlier", 4*time.Hour, false, 0)
	hears("going on", 4*time.Hour, false, 0)

	const first, second = 4 * time.Hour, 5 * time.Minute
	hears("the copy", second, false, 0) // so far, that's a restart
	hears("the first machine again", first, true, 0)
	hears("the first machine again", first, true, 0)
	hears("the copy again", second, true, 1)
	if ev := told()[0]; ev.GetEyeId() != "east" || ev.GetSiteId() != "hq" || ev.GetName() != "acme East" || len(ev.GetStartedAt()) != 2 ||
		!ev.GetStartedAt()[0].AsTime().Equal(at(second).AsTime()) || !ev.GetStartedAt()[1].AsTime().Equal(at(first).AsTime()) {
		t.Errorf("people are told %v", ev)
	}
	for n := range 10 {
		hears("and so on", []time.Duration{first, second}[n%2], true, 1)
	}
	for range 19 {
		hears("the copy goes on alone", second, true, 1)
	}
	hears("the copy goes on alone", second, false, 1)

	// The next day, it's the same again.
	f.clock.advance(24 * time.Hour)
	hears("the first machine is back", first, true, 1)
	hears("the copy", second, true, 1)
	hears("the first machine again", first, true, 2)
}

// A new eye that has never had a config gets one.
func TestIntegrationReconcileWithoutAnyConfig(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	eye := f.enrolled("acme", "east")
	f.mustHear("acme", "east", beat(nil))
	if eye.config() != nil {
		t.Error("it got a config right away")
	}
	f.clock.advance(6 * time.Minute)
	f.mustHear("acme", "east", beat(nil))
	if c := eye.config(); c.GetVersion() != 1 {
		t.Errorf("after a while, its config is %v", c)
	}
}

func TestIntegrationUpdateEye(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t))
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lab')`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'west', 'hq', 'West', 'lan')`)
	eye := f.enrolled("acme", "east")
	b := f.as("acme-admin")
	big := behindRouter("east", "10.0.0.0/16", "10.0.0.1")
	call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: big})
	request := func(change func(*apiv1.UpdateEyeRequest)) *apiv1.UpdateEyeRequest {
		r := &apiv1.UpdateEyeRequest{EyeId: "east", Name: "East", SiteId: "hq", RoutedAddressSpaceId: "lan"}
		change(r)
		return r
	}
	update := b.eyes().UpdateEye
	refused(t, "another routing table", update, request(func(r *apiv1.UpdateEyeRequest) { r.RoutedAddressSpaceId = "lab" }), connect.CodeFailedPrecondition, "has routed ranges in acme LAN")
	refused(t, "too slow for its ranges", update, request(func(r *apiv1.UpdateEyeRequest) { r.RoutedPacketsPerSecond = 100 }), connect.CodeInvalidArgument, "10.0.0.0/16")
	refused(t, "too fast", update, request(func(r *apiv1.UpdateEyeRequest) { r.RoutedPacketsPerSecond = 1_000_000 }), connect.CodeInvalidArgument, "at most")
	refused(t, "another's name", update, request(func(r *apiv1.UpdateEyeRequest) { r.Name = "West" }), connect.CodeAlreadyExists, "West")
	refused(t, "no site", update, request(func(r *apiv1.UpdateEyeRequest) { r.SiteId = "" }), connect.CodeNotFound, "no such site")
	refused(t, "nobody", update, request(func(r *apiv1.UpdateEyeRequest) { r.EyeId = "" }), connect.CodeNotFound, "no such eye")
	refused(t, "another organization's", f.as("other-admin").eyes().UpdateEye, &apiv1.UpdateEyeRequest{EyeId: "west", Name: "x", SiteId: "hq", RoutedAddressSpaceId: "lan"}, connect.CodeNotFound, "")

	before := eye.config().GetVersion()
	got := call(t, update, request(func(r *apiv1.UpdateEyeRequest) { r.SiteId, r.RoutedPacketsPerSecond = "annex", 2000 })).GetEye()
	if got.GetSite().GetName() != "Annex" || got.GetRoutedPacketsPerSecond() != 2000 || got.GetName() != "East" {
		t.Errorf("the eye is %v", got)
	}
	if c := eye.config(); c.GetVersion() != before+1 || c.GetSiteId() != "annex" || c.GetRoutedPacketsPerSecond() != 2000 {
		t.Errorf("it's told %v", c)
	}
}

// An eye joins an installation through the API's token, gets what the API has configured, and
// is seen by it, over a message bus with the permissions of a real one.
func TestIntegrationEyeLifecycle(t *testing.T) {
	t.Parallel()
	i := enrolltest.Start(t, enrolltest.Options{})
	js, err := jetstream.New(i.API)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	f := newFixtureOn(t, i.DB.App, func(c *Config) {
		c.NATS, c.Configs, c.Consumers = i.API, &i.Configs, &server.Consumers{JS: js, Pool: i.DB.App, Log: log}
		c.now = time.Now
	}, withCA(i.CA.Cert))
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'admin', 'acme-admin', 'admin', $1)`, hash)
	ctx, stop := context.WithCancel(context.Background())
	listening := make(chan error, 1)
	go func() { listening <- newHeartbeats(f.srv).run(ctx, i.API) }()
	t.Cleanup(func() {
		stop()
		if err := <-listening; err != nil {
			t.Error(err)
		}
	})
	b := f.as("acme-admin")

	// Nobody can use a token that was taken back.
	forSite := &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}, Minutes: 30}
	lost := call(t, b.eyes().CreateEnrollmentToken, forSite)
	call(t, b.eyes().RevokeEnrollmentToken, &apiv1.RevokeEnrollmentTokenRequest{TokenId: lost.GetToken().GetTokenId()})
	refused(t, "taking it back twice", b.eyes().RevokeEnrollmentToken, &apiv1.RevokeEnrollmentTokenRequest{TokenId: lost.GetToken().GetTokenId()}, connect.CodeNotFound, "")
	dir := t.TempDir()
	if _, err := client.Enroll(t.Context(), client.EnrollRequest{Dir: dir, Server: i.URL, Token: lost.GetSecret(), Name: "Attic"}); err == nil {
		t.Fatal("a revoked token let an eye in")
	}
	made := call(t, b.eyes().CreateEnrollmentToken, forSite)
	if made.GetServerUrl() != "https://panoptes.example:8444" || made.GetToken().GetSite().GetName() != "HQ" || made.GetToken().GetEye() != nil {
		t.Errorf("the token is %v at %s", made.GetToken(), made.GetServerUrl())
	}
	if d := time.Until(made.GetToken().GetExpiresAt().AsTime()); d < 25*time.Minute || d > 31*time.Minute {
		t.Errorf("it's good for %s, want half an hour", d)
	}
	if list := call(t, b.eyes().ListEnrollmentTokens, &apiv1.ListEnrollmentTokensRequest{}).GetTokens(); len(list) != 1 || list[0].GetTokenId() != made.GetToken().GetTokenId() {
		t.Errorf("the tokens are %v, want only the new one", list)
	}
	dir = t.TempDir()
	id, err := client.Enroll(t.Context(), client.EnrollRequest{Dir: dir, Server: i.URL, Token: made.GetSecret(), Name: "Attic"})
	if err != nil {
		t.Fatal(err)
	}
	if list := call(t, b.eyes().ListEnrollmentTokens, &apiv1.ListEnrollmentTokensRequest{}).GetTokens(); len(list) != 0 {
		t.Errorf("the used token is still listed: %v", list)
	}

	eye, err := client.Open(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := eye.Connect(nats.ReconnectWait(10 * time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	configs := make(chan *enrollv1.EyeConfig, 10)
	watching := make(chan error, 1)
	watch, stopWatching := context.WithCancel(context.Background())
	go func() { watching <- eye.WatchConfigs(watch, nc, func(c *enrollv1.EyeConfig) { configs <- c }) }()
	t.Cleanup(func() {
		stopWatching()
		if err := <-watching; err != nil {
			t.Error(err)
		}
	})
	next := func(what string, ok func(*enrollv1.EyeConfig) bool) {
		t.Helper()
		for {
			select {
			case c := <-configs:
				if ok(c) {
					return
				}
			case <-time.After(30 * time.Second):
				t.Fatalf("the eye didn't get %s", what)
			}
		}
	}
	next("its first config", func(*enrollv1.EyeConfig) bool { return true })
	r := call(t, b.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN(id.EyeID, "eth0.30", "192.0.2.0/24")}).GetRange()
	next("its first range", func(c *enrollv1.EyeConfig) bool {
		return len(c.GetRanges()) == 1 && c.GetRanges()[0].GetRangeId() == r.GetRangeId()
	})

	me := bus.Eye{OrgID: id.OrgID, SiteID: id.SiteID, EyeID: id.EyeID}
	say := func() {
		t.Helper()
		if err := nc.Publish(natsauth.EyeSubject(bus.HeartbeatSubject(id.OrgID, id.EyeID)), envelope(t, me, beat(eye.Applied(), func(h *eyev1.Heartbeat) { h.Collectors = nil }), time.Now())); err != nil {
			t.Fatal(err)
		}
	}
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting: %s", what)
			}
		}
	}
	eventually("the eye is online with its newest config", func() bool {
		say()
		e := b.eye(id.EyeID)
		return e.GetState() == apiv1.EyeState_EYE_STATE_ONLINE && e.GetAppliedConfigVersion() == e.GetNewestConfigVersion()
	})

	// Commands reach it, and so do its answers.
	now := &apiv1.CollectNowRequest{EyeId: id.EyeID, RangeId: r.GetRangeId()}
	refused(t, "an eye that doesn't listen", b.eyes().CollectNow, now, connect.CodeUnavailable, "Attic doesn't answer")
	// The range is new, and the eye only has it the third time.
	var asked atomic.Int32
	sub, err := nc.Subscribe(natsauth.EyeSubject(bus.CommandSubject(id.OrgID, id.EyeID)), func(m *nats.Msg) {
		command := &eyev1.Command{}
		if err := proto.Unmarshal(m.Data, command); err != nil || len(command.GetCollectNow().GetRangeIds()) != 1 {
			t.Errorf("the command is %v, %v", command, err)
		}
		outcome := eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED
		if asked.Add(1) < 3 {
			outcome = eyev1.CommandOutcome_COMMAND_OUTCOME_NOT_IN_CONFIG
		}
		body, err := anypb.New(&eyev1.CommandReply{Outcome: outcome, Started: 2, AlreadyRunning: 1, Message: "the guard is missing"})
		if err != nil {
			t.Error(err)
		}
		env := me.Envelope(0)
		env.Kind, env.Payload = envelopev1.Kind_KIND_AREA_MESSAGE, &envelopev1.Envelope_AreaMessage{AreaMessage: body}
		raw, err := proto.Marshal(env)
		if err != nil {
			t.Error(err)
		}
		if err := m.Respond(raw); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := nc.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := call(t, b.eyes().CollectNow, now); got.GetStarted() != 2 || got.GetAlreadyRunning() != 1 {
		t.Errorf("the eye said %v", got)
	}
	if n := asked.Load(); n != 3 {
		t.Errorf("the eye was asked %d times, want 3", n)
	}
	asked.Store(-1000) // it never gets it
	refused(t, "a range that the eye never gets", b.eyes().CollectNow, now, connect.CodeFailedPrecondition, "doesn't have this in its config yet")
	if err := sub.Drain(); err != nil {
		t.Fatal(err)
	}
	refused(t, "a range that isn't there", b.eyes().CollectNow, &apiv1.CollectNowRequest{EyeId: id.EyeID, RangeId: "x"}, connect.CodeNotFound, "")

	// Shut out, with a token for it that's still open.
	again := &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: id.EyeID}}
	if got := call(t, b.eyes().CreateEnrollmentToken, again).GetToken(); got.GetEye().GetName() != "Attic" || got.GetSite().GetName() != "HQ" {
		t.Errorf("the token for the eye is %v", got)
	}
	call(t, b.eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: id.EyeID})
	refused(t, "shutting it out twice", b.eyes().RevokeEye, &apiv1.RevokeEyeRequest{EyeId: id.EyeID}, connect.CodeFailedPrecondition, "already")
	if e := b.eye(id.EyeID); e.GetState() != apiv1.EyeState_EYE_STATE_REVOKED || e.GetRevokedAt() == nil {
		t.Errorf("then it's %v", e)
	}
	if list := call(t, b.eyes().ListEnrollmentTokens, &apiv1.ListEnrollmentTokensRequest{}).GetTokens(); len(list) != 0 {
		t.Errorf("a token would let it back in: %v", list)
	}
	eventually("the message bus throws it out", func() bool { return !nc.IsConnected() })
	// Its settings can still change.
	call(t, b.settings().DeleteRange, &apiv1.DeleteRangeRequest{RangeId: r.GetRangeId()})
}

func TestIntegrationTokenRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	forSite := func(id string) *apiv1.CreateEnrollmentTokenRequest {
		return &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: id}}
	}
	refused(t, "without a certificate", f.as("acme-admin").eyes().CreateEnrollmentToken, forSite("hq"), connect.CodeFailedPrecondition, "PANOPTES_ENROLL_CA")

	f = newFixture(t, withCA(enrolltest.NewCA(t).Cert))
	f.networks()
	create := f.as("acme-admin").eyes().CreateEnrollmentToken
	long := forSite("hq")
	long.Minutes = maxTokenMinutes + 1
	refused(t, "for nothing", create, &apiv1.CreateEnrollmentTokenRequest{}, connect.CodeInvalidArgument, "")
	refused(t, "for too long", create, long, connect.CodeInvalidArgument, "7 days")
	refused(t, "for no site", create, forSite("x"), connect.CodeNotFound, "no such site")
	refused(t, "for no eye", create, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: "x"}}, connect.CodeNotFound, "no such eye")
	token := call(t, create, forSite("hq"))
	if _, err := enroll.ParseToken(token.GetSecret()); err != nil {
		t.Errorf("the secret isn't a token: %v", err)
	}
	if strings.Contains(f.log.String(), token.GetSecret()) {
		t.Error("the token is in the log")
	}
}

// ---------------------------------------------------------------- events

func (b *browser) events() apiv1connect.EventServiceClient {
	return apiv1connect.NewEventServiceClient(b, b.f.web.URL)
}

func TestIntegrationEvents(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lab')`)
	f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'annex', 'North', 'lab')`)
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES ('acme', 'r', 'annex', 'lab', 'north', 'attached', '198.51.100.0/24', 'eth0')`)
	for _, org := range []string{"acme", "other"} {
		f.device(org, "dev", "active")
		f.device(org, "elsewhere", "stale")
		f.merged(org, "ghost", "dev")
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ($1, 'dev', 'mdns', $2, 'east', $3, $3)`, org, org+"-printer", noon)
	}
	f.exec(`UPDATE devices SET site_id = 'annex' WHERE org_id = 'acme' AND device_id = 'elsewhere'`)
	event := func(org, id, device string, ago time.Duration, detail func(*eventsv1.Event)) {
		t.Helper()
		ev := &eventsv1.Event{EventId: id, OrgId: org, OccurredAt: at(ago)}
		if device != "" {
			ev.DeviceId = &device
		}
		detail(ev)
		raw, err := proto.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		typ := strings.Replace(string(ev.ProtoReflect().WhichOneof(ev.ProtoReflect().Descriptor().Oneofs().ByName("detail")).Name()), "_", ".", 1)
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
			org, id, at(ago).AsTime(), typ, ev.DeviceId, ev.GetBaseline(), raw)
	}
	isNew := func(baseline bool) func(*eventsv1.Event) {
		return func(ev *eventsv1.Event) {
			ev.Baseline, ev.Detail = baseline, &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}
		}
	}
	event("acme", "e1", "ghost", 5*time.Hour, isNew(true))
	event("acme", "e2", "dev", 4*time.Hour, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceIpChanged{DeviceIpChanged: &eventsv1.DeviceIpChanged{AddressSpaceId: "lan", OldIp: []byte{192, 0, 2, 1}, NewIp: []byte{192, 0, 2, 2}}}
	})
	event("acme", "e3", "", 3*time.Hour, func(ev *eventsv1.Event) {
		id := "r"
		ev.Detail = &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: &eventsv1.DhcpRogueServer{
			EyeId: "north", Interface: "eth0", RangeId: &id, Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: []byte{198, 51, 100, 66}},
		}}
	})
	// Two at the same moment.
	event("acme", "e4", "elsewhere", 2*time.Hour, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: at(3 * time.Hour)}}
	})
	event("acme", "e5", "dev", 2*time.Hour, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceUpdated{DeviceUpdated: &eventsv1.DeviceUpdated{Reason: eventsv1.DeviceUpdated_REASON_USER_EDIT, Fields: []string{"tags"}}}
	})
	f.exec(`INSERT INTO device_edits (org_id, event_id, device_id, user_id, edited_at, fields) VALUES ('acme', 'e5', 'dev', 'acme-member', $1, '{tags}')`, noon)
	event("acme", "e6", "", time.Hour, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_NotificationFailed{NotificationFailed: &eventsv1.NotificationFailed{
			ChannelId: "c1", ChannelName: "On call", AlertId: "e4", Error: "the server answered with status 404",
		}}
	})
	event("acme", "e7", "", 50*time.Minute, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_EyeOffline{EyeOffline: &eventsv1.EyeOffline{SiteId: "annex", WholeSite: true, Eyes: []*eventsv1.SilentEye{
			{EyeId: "north", Name: "North pole", LastHeardAt: at(60 * time.Minute)}, {EyeId: "gone", Name: "Gone", LastHeardAt: at(61 * time.Minute)},
		}}}
	})
	event("acme", "e8", "", 40*time.Minute, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_EyeOnline{EyeOnline: &eventsv1.EyeOnline{SiteId: "annex", StillOfflineEyeIds: []string{"north"}, Eyes: []*eventsv1.SilentEye{
			{EyeId: "gone", Name: "Gone", LastHeardAt: at(61 * time.Minute)},
		}}}
	})
	event("acme", "e9", "", 30*time.Minute, func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_EyeUnapproved{EyeUnapproved: &eventsv1.EyeUnapproved{SiteId: "annex", EyeId: "north", Name: "North pole", EnrolledAt: at(31 * time.Minute)}}
	})
	event("other", "o1", "dev", time.Hour, isNew(false))

	hq, annex := &apiv1.Named{Id: "hq", Name: "acme HQ"}, &apiv1.Named{Id: "annex", Name: "Annex"}
	dev := &apiv1.Named{Id: "dev", Name: "acme-printer"}
	want := map[string]*apiv1.Event{
		"e1": {EventId: "e1", Type: "device.new", OccurredAt: at(5 * time.Hour), Baseline: true, QuietBecause: apiv1.EventReason_EVENT_REASON_FIRST_LOOK, Device: dev, Site: hq},
		"e2": {EventId: "e2", Type: "device.ip_changed", OccurredAt: at(4 * time.Hour), Device: dev, Site: hq, Detail: &apiv1.Event_IpChanged_{IpChanged: &apiv1.Event_IpChanged{
			OldIp: "192.0.2.1", NewIp: "192.0.2.2", AddressSpace: &apiv1.Named{Id: "lan", Name: "acme LAN"},
		}}},
		"e3": {EventId: "e3", Type: "dhcp.rogue_server", OccurredAt: at(3 * time.Hour), Site: annex, Detail: &apiv1.Event_RogueDhcp_{RogueDhcp: &apiv1.Event_RogueDhcp{
			Server: "198.51.100.66", Eye: &apiv1.Named{Id: "north", Name: "North"}, Interface: "eth0", Cidr: "198.51.100.0/24",
		}}},
		"e4": {EventId: "e4", Type: "device.stale", OccurredAt: at(2 * time.Hour), Device: &apiv1.Named{Id: "elsewhere"}, Site: annex, Detail: &apiv1.Event_Stale{
			Stale: &apiv1.Event_LastSeen{LastSeenAt: at(3 * time.Hour)},
		}},
		"e5": {EventId: "e5", Type: "device.updated", OccurredAt: at(2 * time.Hour), Device: dev, Site: hq, Detail: &apiv1.Event_Edited{
			Edited: &apiv1.TimelineEntry_Edited{By: "acme-member", Fields: []string{"tags"}},
		}},
		"e6": {EventId: "e6", Type: "notification.failed", OccurredAt: at(time.Hour), Detail: &apiv1.Event_NotificationFailed_{
			NotificationFailed: &apiv1.Event_NotificationFailed{Channel: &apiv1.Named{Id: "c1", Name: "On call"}, Error: "the server answered with status 404"},
		}},
		"e7": {EventId: "e7", Type: "eye.offline", OccurredAt: at(50 * time.Minute), Site: annex, Detail: &apiv1.Event_Eyes_{Eyes: &apiv1.Event_Eyes{
			Eyes: []*apiv1.Named{{Id: "north", Name: "North pole"}, {Id: "gone", Name: "Gone"}}, LastHeardAt: at(61 * time.Minute), WholeSite: true,
		}}},
		"e8": {EventId: "e8", Type: "eye.online", OccurredAt: at(40 * time.Minute), Site: annex, Detail: &apiv1.Event_Eyes_{Eyes: &apiv1.Event_Eyes{
			Eyes: []*apiv1.Named{{Id: "gone", Name: "Gone"}}, LastHeardAt: at(61 * time.Minute), StillOffline: []*apiv1.Named{{Id: "north", Name: "North"}},
		}}},
		"e9": {EventId: "e9", Type: "eye.unapproved", OccurredAt: at(30 * time.Minute), Site: annex, Detail: &apiv1.Event_Eyes_{Eyes: &apiv1.Event_Eyes{
			Eyes: []*apiv1.Named{{Id: "north", Name: "North pole"}},
		}}},
	}
	b := f.as("acme-member")
	for what, tt := range map[string]struct {
		request *apiv1.ListEventsRequest
		want    string
	}{
		"everything":          {&apiv1.ListEventsRequest{}, "e9 e8 e7 e6 e5 e4 e3 e2 e1"},
		"one at a time":       {&apiv1.ListEventsRequest{PageSize: 1}, "e9 e8 e7 e6 e5 e4 e3 e2 e1"},
		"two at a time":       {&apiv1.ListEventsRequest{PageSize: 2}, "e9 e8 e7 e6 e5 e4 e3 e2 e1"},
		"two types":           {&apiv1.ListEventsRequest{Types: []string{"device.new", "dhcp.rogue_server"}}, "e3 e1"},
		"a type nobody knows": {&apiv1.ListEventsRequest{Types: []string{"x"}}, ""},
		"one site":            {&apiv1.ListEventsRequest{SiteIds: []string{"hq"}}, "e5 e2 e1"},
		"the other":           {&apiv1.ListEventsRequest{SiteIds: []string{"annex"}}, "e9 e8 e7 e4 e3"},
		"both":                {&apiv1.ListEventsRequest{SiteIds: []string{"annex", "hq"}}, "e9 e8 e7 e5 e4 e3 e2 e1"},
		"a device":            {&apiv1.ListEventsRequest{DeviceId: "dev"}, "e5 e2 e1"},
		"its old ID":          {&apiv1.ListEventsRequest{DeviceId: "ghost"}, "e5 e2 e1"},
		"a stretch of time":   {&apiv1.ListEventsRequest{From: at(4 * time.Hour), Until: at(2 * time.Hour)}, "e3 e2"},
		"only news":           {&apiv1.ListEventsRequest{HideBaseline: true}, "e9 e8 e7 e6 e5 e4 e3 e2"},
	} {
		var got []string
		for {
			page := call(t, b.events().ListEvents, tt.request)
			for _, e := range page.GetEvents() {
				got = append(got, e.GetEventId())
				if diff := cmp.Diff(want[e.GetEventId()], e, protocmp.Transform()); diff != "" {
					t.Errorf("%s: event %s (-want +got):\n%s", what, e.GetEventId(), diff)
				}
			}
			if tt.request.Cursor = page.GetNextCursor(); tt.request.GetCursor() == "" || len(got) > 10 {
				break
			}
		}
		if strings.Join(got, " ") != tt.want {
			t.Errorf("%s: %v, want %s", what, got, tt.want)
		}
	}
	refused(t, "a cursor that isn't one", b.events().ListEvents, &apiv1.ListEventsRequest{Cursor: "x"}, connect.CodeInvalidArgument, "cursor")
	refused(t, "a device that isn't there", b.events().ListEvents, &apiv1.ListEventsRequest{DeviceId: "x"}, connect.CodeNotFound, "")
	refused(t, "nobody", f.browser().events().ListEvents, &apiv1.ListEventsRequest{}, connect.CodeUnauthenticated, "")
}
