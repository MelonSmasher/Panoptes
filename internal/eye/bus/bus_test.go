package bus

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/natsauth"
	"github.com/melonsmasher/panoptes/internal/natsauth/natstest"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

var east = Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}

func TestAHeartbeatArrivesAsItWasSent(t *testing.T) {
	t.Parallel()
	sent := &eyev1.Heartbeat{
		Version: "1.2.3", StartedAt: timestamppb.Now(), Activity: eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD,
		Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_STALE, Problem: "it stopped"},
	}
	before := time.Now()
	data, err := east.Wrap(sent, 7)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenHeartbeat(HeartbeatSubject("acme", "east"), data)
	if err != nil {
		t.Fatal(err)
	}
	if got.Eye != east || !proto.Equal(got.Heartbeat, sent) {
		t.Errorf("got %+v", got)
	}
	if got.SentAt.Before(before.Add(-time.Second)) || got.SentAt.After(time.Now().Add(time.Second)) {
		t.Errorf("it says it was sent at %v", got.SentAt)
	}
}

func TestBadHeartbeatsAreRefused(t *testing.T) {
	t.Parallel()
	wrap := func(m proto.Message, change func(*envelopev1.Envelope)) []byte {
		data, err := east.Wrap(m, 0)
		if err != nil {
			t.Fatal(err)
		}
		env := &envelopev1.Envelope{}
		if err := proto.Unmarshal(data, env); err != nil {
			t.Fatal(err)
		}
		if change != nil {
			change(env)
		}
		if data, err = proto.Marshal(env); err != nil {
			t.Fatal(err)
		}
		return data
	}
	hb := &eyev1.Heartbeat{Version: "1"}
	for name, c := range map[string]struct {
		subject string
		data    []byte
		want    error
	}{
		"another eye's subject": {"hb.acme.west", wrap(hb, nil), ErrNotFromEye},
		"another organization":  {"hb.other.east", wrap(hb, nil), ErrNotFromEye},
		"no heartbeat subject":  {"obs.acme.hq.east.gap", wrap(hb, nil), ErrMalformed},
		"garbage":               {"hb.acme.east", []byte("alive"), ErrMalformed},
		"nothing":               {"hb.acme.east", nil, ErrMalformed},
		"another type":          {"hb.acme.east", wrap(&eyev1.CommandReply{}, nil), ErrNewer},
		"a worker's": {"hb.acme.east", wrap(hb, func(e *envelopev1.Envelope) {
			e.Producer.Type = envelopev1.ProducerType_PRODUCER_TYPE_WORKER
		}), ErrNotFromEye},
		"a newer version": {"hb.acme.east", wrap(hb, func(e *envelopev1.Envelope) { e.SchemaVersion = 2 }), ErrNewer},
		"no time":         {"hb.acme.east", wrap(hb, func(e *envelopev1.Envelope) { e.CreatedAt = nil }), ErrMalformed},
		"an observation": {"hb.acme.east", wrap(hb, func(e *envelopev1.Envelope) {
			e.Kind, e.Payload = envelopev1.Kind_KIND_GAP, &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{}}
		}), ErrMalformed},
	} {
		if h, err := OpenHeartbeat(c.subject, c.data); !errors.Is(err, c.want) {
			t.Errorf("%s: %v and the error %v, want %v", name, h, err, c.want)
		}
	}
}

// The permissions are the real ones: the api asks, and the eye may answer.
func TestCommandsAreAnswered(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	api, eye := srv.Service(t, permissions.API), srv.Eye(t, "acme", "hq", "east")
	command := &eyev1.Command{Command: &eyev1.Command_CollectNow{CollectNow: &eyev1.CollectNow{RangeIds: []string{"r1"}}}}

	if _, err := Send(t.Context(), api, "acme", "east", command); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a command to an eye that isn't there: %v", err)
	}

	reader, err := wire.NewConsumer(wire.Commands, "acme", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	answer := func(m *nats.Msg) []byte {
		got, err := reader.Decode(CommandSubject("acme", "east"), m.Header, m.Data)
		if err != nil {
			t.Errorf("the eye can't read it: %v", err)
			return nil
		}
		if !proto.Equal(got.Body, command) {
			t.Errorf("the eye got %v", got.Body)
		}
		data, err := east.Wrap(&eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED, Started: 2}, 3)
		if err != nil {
			t.Error(err)
		}
		return data
	}
	sub, err := eye.Subscribe(natsauth.EyeSubject(CommandSubject("acme", "east")), func(m *nats.Msg) {
		if err := m.Respond(answer(m)); err != nil {
			t.Error(err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eye.Flush(); err != nil {
		t.Fatal(err)
	}
	reply, err := Send(t.Context(), api, "acme", "east", command)
	if err != nil || reply.GetStarted() != 2 {
		t.Errorf("the reply is %v, and the error %v", reply, err)
	}

	// An eye that never answers doesn't hold anyone up for longer than they want.
	if err := sub.Unsubscribe(); err != nil {
		t.Fatal(err)
	}
	if _, err := eye.Subscribe(natsauth.EyeSubject(CommandSubject("acme", "east")), func(*nats.Msg) {}); err != nil {
		t.Fatal(err)
	}
	if err := eye.Flush(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := Send(ctx, api, "acme", "east", command); !errors.Is(err, ErrNoAnswer) {
		t.Errorf("a command that's never answered: %v", err)
	}
}

// Nobody waits for an answer, and the eye can tell.
func TestTell(t *testing.T) {
	t.Parallel()
	srv := natstest.Start(t)
	ingest, eye := srv.Service(t, permissions.Ingest), srv.Eye(t, "acme", "hq", "east")
	command := &eyev1.Command{Command: &eyev1.Command_AfterSweep{AfterSweep: &eyev1.AfterSweep{InfrastructureDeviceIds: []string{"sw1"}}}}
	if err := Tell(ingest, "acme", "east", command); err != nil {
		t.Errorf("without an eye: %v", err)
	}
	if err := ingest.Flush(); err != nil { // so that this one isn't the one that arrives
		t.Fatal(err)
	}
	reader, err := wire.NewConsumer(wire.Commands, "acme", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := eye.SubscribeSync(natsauth.EyeSubject(CommandSubject("acme", "east")))
	if err != nil {
		t.Fatal(err)
	}
	if err := eye.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := Tell(ingest, "acme", "east", command); err != nil {
		t.Fatal(err)
	}
	m, err := sub.NextMsg(30 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Decode(CommandSubject("acme", "east"), m.Header, m.Data)
	if err != nil || !proto.Equal(got.Body, command) || m.Reply != "" {
		t.Errorf("the eye got %+v, with the reply subject %q and the error %v", got, m.Reply, err)
	}
	ingest.Close()
	if err := Tell(ingest, "acme", "east", command); err == nil {
		t.Error("without a connection, nobody is told")
	}
}

func FuzzOpenHeartbeat(f *testing.F) {
	good, err := east.Wrap(&eyev1.Heartbeat{
		Version: "1.2.3", StartedAt: timestamppb.Now(), Activity: eyev1.Activity_ACTIVITY_WAITING_FOR_GUARD,
		Guard: &eyev1.GuardStatus{State: eyev1.GuardState_GUARD_STATE_OK},
	}, 7)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(HeartbeatSubject("acme", "east"), good)
	f.Add("hb.acme.west", good)
	f.Add("obs.acme.hq.east.gap", good)
	f.Add("hb.acme.east", []byte{})
	f.Add("hb.acme.east", []byte("garbage"))
	f.Fuzz(func(t *testing.T, subject string, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		h1, err1 := OpenHeartbeat(subject, data)
		h2, err2 := OpenHeartbeat(subject, data)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic OpenHeartbeat: %v vs %v", err1, err2)
		}
		if (err1 == nil) != (h1 != nil) {
			t.Fatalf("inconsistent return: %v, %v", h1, err1)
		}
		if err1 != nil {
			return
		}
		if h1.Eye != h2.Eye || !h1.SentAt.Equal(h2.SentAt) || !proto.Equal(h1.Heartbeat, h2.Heartbeat) {
			t.Fatal("nondeterministic heartbeat")
		}
		if want := HeartbeatSubject(h1.OrgID, h1.EyeID); want != subject {
			t.Fatalf("subject %q != expected %q", subject, want)
		}
		// Round-trip via Eye.Wrap -> OpenHeartbeat.
		rewrapped, err := h1.Wrap(h1.Heartbeat, 0)
		if err != nil {
			t.Fatalf("Wrap failed: %v", err)
		}
		back, err := OpenHeartbeat(subject, rewrapped)
		if err != nil || back.Eye != h1.Eye || !proto.Equal(back.Heartbeat, h1.Heartbeat) {
			t.Fatalf("round-trip failed: %v", err)
		}
	})
}
