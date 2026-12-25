//go:build integration

package notifier

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/relay"
)

const states = `SELECT state, attempts, coalesce(status_code, 0) AS code, last_error FROM alert_deliveries ORDER BY created_at, alert_id, target`

func TestIntegrationDelivering(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	hook, mail := w.hook(t, "hook"), w.mail(t, "mail", "a@example.com", "b@example.com")
	w.subscribe(t, to(hook), to(mail))
	handle(t, n, w.newDevice("printer"))
	w.step(t, n)
	got := o.got()
	slices.Sort(got)
	const title = "New device: Front Desk Printer at 192.0.2.7"
	if want := []string{"hook |  | " + title, "mail | a@example.com | " + title, "mail | b@example.com | " + title}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	w.want(t, "the deliveries", states, "delivered 1 200 ", "delivered 1 200 ", "delivered 1 200 ")
	w.want(t, "the channels", `SELECT last_delivered_at IS NOT NULL AS ok, failing_since, last_error FROM notification_channel_health`, "true - ", "true - ")
	w.step(t, n)
	if got := o.got(); len(got) != 0 {
		t.Errorf("sent again: %q", got)
	}
}

func TestIntegrationTryingAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	c := w.hook(t, "hook")
	w.subscribe(t, to(c))
	o.answers(func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		f := outbound.Answered(503, false)
		f.Err = errors.New("a stack trace")
		return 503, f
	})
	handle(t, n, w.newDevice("printer"))
	start, tried := w.clock(), 0
	var gaps []time.Duration
	for {
		w.step(t, n)
		tried += len(o.got())
		var next *time.Time
		if err := w.pool.QueryRow(t.Context(), `SELECT next_at FROM alert_deliveries`).Scan(&next); err != nil {
			t.Fatal(err)
		}
		if next == nil {
			break
		}
		gaps = append(gaps, next.Sub(w.clock()))
		w.pass(next.Sub(w.clock()))
	}
	// 15 s, 30 s, 1 min and so on up to an hour, each give or take a fifth, for a day.
	if tried != len(gaps)+1 || tried < 26 || tried > 40 || w.clock().Sub(start) < 22*time.Hour {
		t.Errorf("it was tried %d times in %v", tried, w.clock().Sub(start))
	}
	for i, want := range []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute} {
		if gaps[i] < want*8/10 || gaps[i] > want*12/10 {
			t.Errorf("after attempt %d, it waits for %v, want about %v", i+1, gaps[i], want)
		}
	}
	w.want(t, "the delivery", `SELECT state, status_code, last_error FROM alert_deliveries`, "failed 503 the server answered with status 503")
	w.want(t, "the channel", `SELECT failing_since IS NOT NULL AS failing, last_error FROM notification_channel_health`, "true the server answered with status 503")
	w.want(t, "the log of events", `SELECT type, position('hook'::bytea IN event) > 0 AS named, position('stack trace'::bytea IN event) > 0 AS leaked FROM events`, "notification.failed true false")
	w.want(t, "the outbox", `SELECT subject FROM outbox`, "evt.acme.notification.failed")

	// Somebody has it tried again, and now it works.
	o.answers(nil)
	if k, err := w.store.Retry(t.Context(), "acme", c.ID, "", ""); err != nil || k != 1 {
		t.Fatalf("Retry = %d, %v", k, err)
	}
	w.step(t, n)
	w.want(t, "the delivery after that", `SELECT state, status_code, last_error FROM alert_deliveries`, "delivered 200 ")
	w.want(t, "the channel after that", `SELECT failing_since IS NOT NULL AS failing FROM notification_channel_health`, "false")
}

func TestIntegrationNoUseTryingAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	c := w.hook(t, "hook")
	w.subscribe(t, to(c))
	o.answers(func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		return 404, outbound.Answered(404, true)
	})
	handle(t, n, w.newDevice("printer"), w.newDevice("gone"))
	w.step(t, n)
	w.want(t, "the deliveries", states, "failed 1 404 the server answered with status 404", "failed 1 404 the server answered with status 404")
	if got := o.got(); len(got) != 2 {
		t.Errorf("it was tried %d times, want each once", len(got))
	}
	w.want(t, "the log of events", `SELECT type FROM events`, "notification.failed", "notification.failed")
}

func TestIntegrationRetryAfter(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	for asked, waits := range map[time.Duration]time.Duration{10 * time.Minute: 10 * time.Minute, 300 * time.Hour: time.Hour} {
		o.answers(func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
			f := outbound.Answered(429, false)
			f.RetryAfter = asked
			return 429, f
		})
		w.exec(t, `DELETE FROM alerts`)
		handle(t, n, w.newDevice("printer"))
		w.step(t, n)
		var next time.Time
		if err := w.pool.QueryRow(t.Context(), `SELECT next_at FROM alert_deliveries`).Scan(&next); err != nil {
			t.Fatal(err)
		}
		if got := next.Sub(w.clock()); got != waits {
			t.Errorf("asked to wait for %v, it waits for %v, want %v", asked, got, waits)
		}
	}
}

// When a channel can't be reached, its alerts wait together, and another one's don't.
func TestIntegrationAChannelThatIsDown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	down, up := w.hook(t, "down"), w.hook(t, "up")
	w.subscribe(t, to(down), to(up))
	o.answers(func(_ context.Context, c *channel.Channel, _ string, _ *alert.Alert) (int, error) {
		if c.Name == "down" {
			return 0, &outbound.Failure{Reason: "the server refused the connection", Down: true}
		}
		return 200, nil
	})
	for _, id := range w.more(t, 12) {
		handle(t, n, w.newDevice(id))
	}
	w.step(t, n)
	var tries, fine int
	for _, s := range o.got() {
		if strings.HasPrefix(s, "down") {
			tries++
		} else {
			fine++
		}
	}
	if tries != 1 || fine != 12 {
		t.Errorf("the one that's down was tried %d times, and the other got %d alerts; want 1 and 12", tries, fine)
	}
	const waiting = `SELECT state, sum(attempts) AS attempts, count(DISTINCT next_at) AS times, count(*) FROM alert_deliveries d WHERE channel_id = '`
	w.want(t, "what waits", waiting+down.ID+`' GROUP BY state`, "waiting 1 1 12")

	// A test message doesn't wait. It fails right away, and the others stay where they are.
	if _, err := w.store.Test(t.Context(), "acme", down.ID); err != nil {
		t.Fatal(err)
	}
	w.step(t, n)
	if got := o.got(); !slices.Equal(got, []string{"down |  | Test message for the channel down"}) {
		t.Errorf("after a test: %q", got)
	}
	w.want(t, "the test", `SELECT state, attempts FROM alert_deliveries d JOIN alerts a USING (org_id, alert_id) WHERE type = 'test'`, "failed 1")
	w.want(t, "the log of events", `SELECT type FROM events`)

	o.answers(nil)
	w.pass(time.Minute)
	w.step(t, n)
	w.want(t, "what waits after it's back", waiting+down.ID+`' AND state = 'waiting' GROUP BY state`)
	if got := o.got(); len(got) != 12 || !slices.IsSortedFunc(got, func(a, b string) int { return len(a) - len(b) }) {
		t.Errorf("once it's back, it gets %q, want the 12 in order", got)
	}
}

func TestIntegrationTwoNotifiers(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	a, b := w.notifier(t, o), w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	for _, id := range w.more(t, 3) {
		handle(t, a, w.newDevice(id))
	}

	jobs, err := a.claim(t.Context(), nil)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("claimed %v, %v", jobs, err)
	}
	if again, err := b.claim(t.Context(), nil); err != nil || len(again) != 0 {
		t.Errorf("the other notifier claims them too: %v, %v", again, err)
	}
	// The first one takes so long that the second one takes over. What it says after that
	// doesn't count.
	w.pass(lease)
	taken, err := b.claim(t.Context(), nil)
	if err != nil || len(taken) != 1 {
		t.Fatalf("once the lease is up, the other notifier claims %v, %v", taken, err)
	}
	o.answers(func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		return 404, outbound.Answered(404, true)
	})
	for _, list := range jobs {
		a.work(t.Context(), list)
	}
	w.want(t, "after the late one", states, "waiting 2 0 ", "waiting 2 0 ", "waiting 2 0 ")
	w.want(t, "the log of events", `SELECT type FROM events`)
	o.answers(nil)
	for _, list := range taken {
		b.work(t.Context(), list)
	}
	w.want(t, "after the other one", states, "delivered 2 200 ", "delivered 2 200 ", "delivered 2 200 ")
}

func TestIntegrationShuttingDown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	for _, id := range w.more(t, 3) {
		handle(t, n, w.newDevice(id))
	}
	ctx, stop := context.WithCancel(t.Context())
	sending := make(chan struct{})
	o.answers(func(ctx context.Context, _ *channel.Channel, _ string, _ *alert.Alert) (int, error) {
		close(sending)
		<-ctx.Done()
		return 0, &outbound.Failure{Reason: "the connection failed", Err: ctx.Err()}
	})
	done := make(chan struct{})
	go func() { n.deliver(ctx); close(done) }()
	<-sending
	stop()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("it doesn't stop")
	}
	// Nothing was tried as far as anybody can tell, and it's all due again.
	w.want(t, "the deliveries", states, "waiting 0 0 ", "waiting 0 0 ", "waiting 0 0 ")
	o.answers(nil)
	w.step(t, n)
	w.want(t, "after a restart", states, "delivered 1 200 ", "delivered 1 200 ", "delivered 1 200 ")
}

func TestIntegrationNobodyThereAnyMore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	c, off := w.mail(t, "mail", "old@example.com", "new@example.com"), w.hook(t, "off")
	w.subscribe(t, to(c), to(off))
	handle(t, n, w.newDevice("printer"))
	s := c.Settings
	s.Email.Recipients = []string{"new@example.com"}
	if _, err := w.store.Update(t.Context(), "acme", c.ID, s, nil); err != nil {
		t.Fatal(err)
	}
	o2 := off.Settings
	o2.Enabled = false
	if _, err := w.store.Update(t.Context(), "acme", off.ID, o2, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := w.store.Test(t.Context(), "acme", off.ID); err != nil {
		t.Fatal(err)
	}
	w.step(t, n)
	got := o.got()
	slices.Sort(got)
	if want := []string{"mail | new@example.com | New device: Front Desk Printer at 192.0.2.7", "off |  | Test message for the channel off"}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}
	w.want(t, "the deliveries", `SELECT state FROM alert_deliveries ORDER BY 1`, "cancelled", "cancelled", "delivered", "delivered")
}

func TestIntegrationASecretThatCantBeOpened(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	c := w.hook(t, "hook")
	w.subscribe(t, to(c))
	n := w.notifier(t, o)
	n.channels = channel.NewStore(dbtest.AppOf(w.pool), nil, w.clock)
	handle(t, n, w.newDevice("printer"))
	w.step(t, n)
	w.want(t, "the delivery", states, "failed 1 0 the channel's secret can't be opened, because PANOPTES_SECRETS_KEY is missing or has changed")
	if len(o.got()) != 0 {
		t.Error("it was sent without its secret")
	}
}

func TestIntegrationTidyingUp(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t)) // it tidies up for everybody
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	old, waiting := w.newDevice("printer"), w.newDevice("gone")
	handle(t, n, old, w.newDevice("phone"))
	w.pass(24 * time.Hour)
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.step(t, n)
	handle(t, n, waiting)
	w.pass(91 * 24 * time.Hour)
	fresh := w.newDevice("printer")
	handle(t, n, fresh)
	if err := n.tidy(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "the alerts", `SELECT alert_id FROM alerts ORDER BY created_at`, waiting.GetEventId(), fresh.GetEventId())
	w.want(t, "what was in the digest", `SELECT event_id FROM alert_digest_items`)
}

// However short alerts are kept, it's known for as long as anyone looks back when an eye was offline.
func TestIntegrationOutagesStay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east")
	n := w.notifier(t, &outside{})
	n.cfg.Kept = 30 * 24 * time.Hour // PANOPTES_ALERTS_KEPT_DAYS
	w.subscribe(t, to(w.hook(t, "hook")))
	old := w.newDevice("printer")
	handle(t, n, old)
	w.step(t, n)
	w.pass(31 * 24 * time.Hour)
	fresh := w.newDevice("printer")
	handle(t, n, fresh)
	w.step(t, n)
	for what, ago := range map[string]time.Duration{
		"60 days ago": 60 * 24 * time.Hour, "on the first day that anyone sees": inventory.DaysKept, "told late": inventory.DaysKept + 6*24*time.Hour, "long ago": inventory.MissedKept + time.Hour,
	} {
		w.exec(t, `INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at, ended_at) VALUES ('acme', 'east', $1::timestamptz - interval '2 hours', $1::timestamptz - interval '1 hour', $1)`, w.clock().Add(-ago))
		if err := n.tidy(t.Context()); err != nil {
			t.Fatal(err)
		}
		want := []string{"east"}
		if what == "long ago" {
			want = nil
		}
		w.want(t, "an outage "+what, `SELECT eye_id FROM eye_outages`, want...)
		w.exec(t, `DELETE FROM eye_outages`)
	}
	w.exec(t, `INSERT INTO eye_outages (org_id, eye_id, last_heard_at, declared_at) VALUES ('acme', 'east', $1, $1)`, w.clock().Add(-300*24*time.Hour))
	if err := n.tidy(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "one that isn't over", `SELECT eye_id FROM eye_outages`, "east")
	w.want(t, "the alerts", `SELECT alert_id FROM alerts`, fresh.GetEventId())
}

// startNATS returns a connection to a server that's only there for the test.
func startNATS(t *testing.T) *nats.Conn {
	t.Helper()
	srv, err := server.NewServer(&server.Options{
		ServerName: "test", Host: "127.0.0.1", Port: server.RANDOM_PORT, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	if !srv.ReadyForConnections(20 * time.Second) {
		t.Fatal("the embedded NATS server didn't start")
	}
	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// From the outbox to a webhook, with nothing left out.
func TestIntegrationFromEventToWebhook(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	nc := startNATS(t)
	bodies := make(chan webhook.Body, 10)
	receiver := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var b webhook.Body
		if err := json.Unmarshal(raw, &b); err != nil {
			t.Error(err)
		}
		bodies <- b
	}))
	t.Cleanup(receiver.Close)
	dest, err := outbound.ParseDestination(receiver.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	guard, err := outbound.New(outbound.Config{Allow: []outbound.Destination{dest}})
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.DiscardHandler)
	n, err := New(dbtest.AppOf(w.pool), nc, guard, Config{Keys: w.keys, Poll: 10 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	r, err := relay.New(dbtest.AppOf(w.pool), nc, relay.Config{Poll: 10 * time.Millisecond}, log)
	if err != nil {
		t.Fatal(err)
	}
	c := w.channel(t, channel.Settings{Name: "hook", Webhook: &webhook.Config{URL: receiver.URL, PlainHTTP: true}})
	w.subscribe(t, to(c))

	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan error, 2)
	go func() { stopped <- n.Run(ctx) }() // it starts before there's a stream
	go func() { stopped <- r.Run(ctx) }()

	ev := w.newDevice("printer")
	if err := pgx.BeginFunc(t.Context(), dbtest.AppOf(w.pool), func(tx pgx.Tx) error {
		var out outbox.Batch
		out.Event(ev)
		return out.Write(t.Context(), tx)
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-bodies:
		if b.ID != ev.GetEventId() || b.Event == nil || b.Event.Device.Name != "Front Desk Printer" {
			t.Errorf("the webhook got %+v", b)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the webhook got nothing")
	}

	// The event was acknowledged, so it doesn't come again.
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		consumer, err := js.Consumer(t.Context(), relay.StreamEvents, ConsumerName)
		if err != nil {
			t.Fatal(err)
		}
		if info, err := consumer.Info(t.Context()); err == nil && info.NumPending == 0 && info.NumAckPending == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the event was never acknowledged")
		}
		time.Sleep(20 * time.Millisecond)
	}
	stop()
	for range 2 {
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}
	if len(bodies) != 0 {
		t.Errorf("the webhook got %d more", len(bodies))
	}
}
