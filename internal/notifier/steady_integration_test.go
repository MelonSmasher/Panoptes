//go:build integration

package notifier

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// If the database is away just when an alert has got through, it isn't sent again.
func TestIntegrationADeliveryIsWrittenDown(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(t.Context())) }()
	do := func(sql string) {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Error(err)
		}
	}
	handle(t, n, w.newDevice("printer"))
	back := make(chan struct{})
	o.answer = func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		do(`CREATE FUNCTION public.fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'a test' USING ERRCODE = '57P01'; END $$`)
		do(`CREATE TRIGGER fail BEFORE UPDATE ON alert_deliveries FOR EACH ROW EXECUTE FUNCTION public.fail()`)
		go func() {
			defer close(back)
			time.Sleep(700 * time.Millisecond)
			do(`DROP TRIGGER fail ON alert_deliveries`)
		}()
		return 200, nil
	}
	w.step(t, n)
	<-back
	w.want(t, "the delivery", `SELECT state, attempts::text FROM alert_deliveries`, "delivered 1")
}

// A mistake of ours in sending one alert costs that alert, and not everything else that runs here.
func TestIntegrationAPanicWhileSending(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{answer: func(_ context.Context, _ *channel.Channel, _ string, a *alert.Alert) (int, error) {
		if a.Event.Device.ID == "printer" {
			var none []int
			_ = none[len(a.ID)]
		}
		return 200, nil
	}}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	handle(t, n, w.newDevice("printer"), w.newDevice("bare"))
	w.step(t, n)
	w.want(t, "the deliveries", `SELECT state, last_error FROM alert_deliveries ORDER BY state`, "delivered ", "failed Panoptes made a mistake with this alert, and the log says which")
	w.want(t, "the log of events", `SELECT type FROM events`, "notification.failed")
}

// Once a channel works again, what waits for it doesn't wait for the next hour.
func TestIntegrationAChannelThatWorksAgain(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	down := true
	o := &outside{answer: func(_ context.Context, c *channel.Channel, target string, _ *alert.Alert) (int, error) {
		switch {
		case target == "slow@example.com":
			return 429, &outbound.Failure{Reason: "slow down", Code: 429, RetryAfter: 30 * time.Minute}
		case down:
			return 0, &outbound.Failure{Reason: "the server refused the connection", Down: true}
		}
		return 200, nil
	}}
	n := w.notifier(t, o)
	hook, mail := w.hook(t, "hook"), w.mail(t, "mail", "ok@example.com", "slow@example.com")
	w.subscribe(t, to(hook), to(mail))
	handle(t, n, w.newDevice("printer"))
	for range 12 { // until the waits are as long as they get
		w.step(t, n)
		w.pass(70 * time.Minute)
	}
	w.step(t, n)
	down = false
	w.pass(time.Minute)
	handle(t, n, w.newDevice("nas"))
	w.step(t, n)
	const states = `SELECT c.name, d.target, d.state, count(*)::text FROM alert_deliveries d JOIN notification_channels c USING (org_id, channel_id) GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`
	w.want(t, "a minute after it works again", states, "hook  delivered 2", "mail ok@example.com delivered 2", "mail slow@example.com waiting 2")
}

// Channels take turns by who has waited the longest, or else some would never have one while many others
// are slow.
func TestIntegrationWhoseTurnItIs(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	var subs []channel.Subscription
	for i := range 40 {
		c := w.hook(t, fmt.Sprintf("hook %02d", i))
		subs = append(subs, to(c))
	}
	w.subscribe(t, subs...)
	handle(t, n, w.newDevice("printer"))
	last := subs[39].ChannelID
	w.exec(t, `UPDATE alert_deliveries SET next_at = next_at - interval '1 hour' WHERE channel_id = $1`, last)
	w.exec(t, `UPDATE alert_deliveries SET next_at = next_at - interval '1 minute' WHERE channel_id = $1`, subs[38].ChannelID)
	jobs, err := n.claim(t.Context(), map[string]bool{"x": true, "y": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != atOnce-2 || jobs[last] == nil || jobs[subs[38].ChannelID] == nil {
		t.Errorf("%d channels have a turn, and those that have waited the longest aren't among them", len(jobs))
	}
}

// Whatever was written while the clock was wrong doesn't wait until that time.
func TestIntegrationAClockThatWasAhead(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{answer: func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		return 0, &outbound.Failure{Reason: "the server refused the connection", Down: true}
	}}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "hook")))
	const year = 365 * 24 * time.Hour
	w.pass(year)
	handle(t, n, w.newDevice("printer"))
	w.pass(-year)
	w.step(t, n)
	w.want(t, "the delivery", `SELECT attempts > 0 AS tried, next_at < '`+w.clock().Add(2*time.Hour).Format(time.RFC3339)+`' AS soon FROM alert_deliveries`, "true true")
	w.pass(25 * time.Hour)
	w.step(t, n)
	w.want(t, "a day later", `SELECT state FROM alert_deliveries`, "failed")
}

// The same for an eye that was last heard then. If it's quiet now, people hear of it.
func TestIntegrationAnEyeFromTheFuture(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east")
	w.subscribe(t, to(w.hook(t, "hook")))
	l := w.lookout(t)
	w.exec(t, `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', 'east', $1, $1, 'ok')`, w.clock().Add(365*24*time.Hour))
	got := l.pass(t, 9*time.Minute)
	if len(got) != 0 {
		t.Errorf("right after the start: %q", got)
	}
	if got = l.pass(t, 3*time.Minute); !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "Eye offline: East") }) {
		t.Errorf("after 12 minutes: %q", got)
	}
}

// After the clock was ahead, eyes that stop are still told about, also by a notifier that has run all the time.
func TestIntegrationEyesAfterTheClockWasAhead(t *testing.T) {
	t.Parallel()
	const year = 365 * 24 * time.Hour
	w := newWorld(t)
	w.eyes(t, "hq", "east")
	w.eyes(t, "lab", "solo")
	w.pass(year)
	w.eyes(t, "hq", "late")
	w.pass(-year)
	w.subscribe(t, to(w.hook(t, "a")))
	l := w.lookout(t, "east", "solo", "late")
	l.pass(t, 5*time.Minute)

	// One stops while the clock is ahead.
	w.pass(year)
	wantSent(t, "while all are running then", l.pass(t, 5*time.Minute))
	l.stop("solo")
	wantSent(t, "while the clock is ahead", l.pass(t, 15*time.Minute), "a |  | Eye offline: Solo")
	w.pass(-year)
	l.stop("late")
	wantSent(t, "when another one stops after that", l.pass(t, 12*time.Minute), "a |  | Eye offline: Late")
	l.start("solo")
	wantSent(t, "once the first one is back", l.pass(t, 5*time.Minute), "a |  | Eye back online: Solo")
	w.want(t, "who's offline", `SELECT eye_id FROM eye_outages WHERE ended_at IS NULL`, "late")
	l.stop("solo")
	wantSent(t, "when it stops again", l.pass(t, 12*time.Minute), "a |  | Eye offline: Solo")
}

// The same for a channel that was found to be broken then.
func TestIntegrationABrokenChannelAfterTheClockWasAhead(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	bad, good := w.hook(t, "bad"), w.hook(t, "good")
	w.subscribe(t, to(good))
	w.exec(t, `INSERT INTO notification_channel_health (org_id, channel_id, told_at) VALUES ('acme', $1, $2)`, bad.ID, w.clock().Add(365*24*time.Hour))
	failed := func() *eventsv1.Event {
		return w.event("", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_NotificationFailed{NotificationFailed: &eventsv1.NotificationFailed{ChannelId: bad.ID, ChannelName: "bad", AlertId: "x", Error: "a test"}}
		})
	}
	handle(t, n, failed(), failed())
	w.want(t, "what the other one hears", `SELECT count(*) FROM alerts WHERE org_id = 'acme'`, "1")
}
