package bus

import (
	"context"
	"testing"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
)

// A slow command can finish after the next one. Each caller must get its own
// answer, even when both use the same connection and ask the same eye.
func TestDelayedCommandReply(t *testing.T) {
	t.Parallel()
	srv, err := server.NewServer(&server.Options{DontListen: true, NoLog: true, NoSigs: true})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(srv.Shutdown)
	if !srv.ReadyForConnections(replyWait) {
		t.Fatal("the in-process bus didn't start")
	}
	connect := func() *nats.Conn {
		t.Helper()
		nc, err := nats.Connect("", nats.InProcessServer(srv), nats.NoReconnect())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		return nc
	}
	api, eye := connect(), connect()
	sub, err := eye.SubscribeSync(CommandSubject(east.OrgID, east.EyeID))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), replyWait)
	defer cancel()
	if err := eye.FlushWithContext(ctx); err != nil {
		t.Fatal(err)
	}

	type result struct {
		caller string
		reply  *eyev1.CommandReply
		err    error
	}
	done := make(chan result, 2)
	ask := func(caller string) *nats.Msg {
		t.Helper()
		go func() {
			cmd := &eyev1.Command{Command: &eyev1.Command_Reload{Reload: &eyev1.Reload{}}}
			reply, err := Send(ctx, api, east.OrgID, east.EyeID, cmd)
			done <- result{caller, reply, err}
		}()
		m, err := sub.NextMsgWithContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	answer := func(m *nats.Msg, who string) {
		t.Helper()
		data, err := east.Wrap(&eyev1.CommandReply{Outcome: eyev1.CommandOutcome_COMMAND_OUTCOME_ACCEPTED, Message: who}, 1)
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Respond(data); err != nil {
			t.Fatal(err)
		}
		select {
		case got := <-done:
			if got.err != nil || got.caller != who || got.reply.GetMessage() != who {
				t.Fatalf("answered %s, got %q for %s, error %v", who, got.reply.GetMessage(), got.caller, got.err)
			}
		case <-ctx.Done():
			t.Fatalf("%s reply: %v", who, ctx.Err())
		}
	}

	// Receipt, then completion of the second request, control the delay.
	first := ask("first")
	second := ask("second")
	answer(second, "second")
	answer(first, "first")
}
