//go:build integration

package notifier

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// lookout is a notifier that listens to eyes, some of which are running.
type lookout struct {
	w       *world
	o       *outside
	n       *Notifier
	running map[string]bool
	// cut is whether the notifier has no connection to NATS.
	cut  bool
	seen map[string]bool // events
}

func (w *world) lookout(t testing.TB, running ...string) *lookout {
	t.Helper()
	o := &outside{}
	l := &lookout{w: w, o: o, n: w.notifier(t, o), running: map[string]bool{}, seen: map[string]bool{}}
	l.start(running...)
	return l
}

func (l *lookout) start(eyes ...string) {
	for _, id := range eyes {
		l.running[id] = true
	}
}

func (l *lookout) stop(eyes ...string) {
	for _, id := range eyes {
		delete(l.running, id)
	}
}

// pass lets time go by, and returns what was sent.
func (l *lookout) pass(t testing.TB, d time.Duration) []string {
	t.Helper()
	const step = 30 * time.Second
	for ; d > 0; d -= step {
		l.w.pass(step)
		for id := range l.running {
			if !l.cut {
				l.n.ears.hear("hb.acme."+id, l.w.clock())
			}
		}
		if err := l.n.checkEyes(t.Context(), !l.cut); err != nil {
			t.Fatal(err)
		}
		l.relay(t)
	}
	return l.o.got()
}

// relay has the notifier handle its own new events, and deliver what comes of them.
func (l *lookout) relay(t testing.TB) {
	t.Helper()
	rows, err := l.w.pool.Query(t.Context(), `SELECT event FROM events WHERE type LIKE 'eye.%' ORDER BY occurred_at, event_id`)
	if err != nil {
		t.Fatal(err)
	}
	var events []*eventsv1.Event
	for rows.Next() {
		var raw []byte
		ev := &eventsv1.Event{}
		if err := errors.Join(rows.Scan(&raw), proto.Unmarshal(raw, ev)); err != nil {
			t.Fatal(err)
		}
		if !l.seen[ev.GetEventId()] {
			l.seen[ev.GetEventId()] = true
			events = append(events, ev)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	handle(t, l.n, events...)
	l.w.step(t, l.n)
}

// eyes adds some at a site that enrolled an hour ago.
func (w *world) eyes(t testing.TB, site string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		w.exec(t, `INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', $1, $2, initcap($1), 'lan') ON CONFLICT DO NOTHING`, id, site)
		w.exec(t, `INSERT INTO eye_keys (org_id, eye_id, nkey, curve_key, enrolled_at)
			VALUES ('acme', $1, 'U' || rpad(upper($1), 55, 'A'), 'X' || rpad(upper($1), 55, 'A'), $2)`, id, w.clock().Add(-time.Hour))
	}
}

func (w *world) revoke(t testing.TB, id string) {
	t.Helper()
	w.exec(t, `UPDATE eye_keys SET revoked_at = $2 WHERE org_id = 'acme' AND eye_id = $1`, id, w.clock())
}

// says returns the lines of the newest alert, without the last one, which is the time.
func (w *world) says(t testing.TB, n *Notifier, typ string) []string {
	t.Helper()
	var raw []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT event FROM events WHERE type = $1 ORDER BY occurred_at DESC, event_id DESC LIMIT 1`, typ).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	ev := &eventsv1.Event{}
	if err := proto.Unmarshal(raw, ev); err != nil {
		t.Fatal(err)
	}
	what, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), ev, triggerOf(ev))
	if err != nil {
		t.Fatal(err)
	}
	a := &alert.Alert{Type: alert.Single, Title: what.Title, Event: what}
	text, _, _ := strings.Cut(a.Plain(0), "\nWhen: ")
	return append(slices.DeleteFunc(strings.Split(text, "\n"), func(s string) bool { return s == "" }), a.URL())
}

func wantSent(t testing.TB, what string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q was sent, want %q", what, got, want)
	}
}

// The api is down in here: nothing ever gets into eye_heartbeats.
func TestIntegrationEyesGoOffline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east", "west", "north")
	w.eyes(t, "lab", "solo", "new", "shut")
	w.revoke(t, "shut")
	w.subscribe(t, to(w.hook(t, "a")))
	l := w.lookout(t, "east", "west", "north", "solo", "shut")
	wantSent(t, "while they're all running", l.pass(t, 15*time.Minute))

	l.stop("solo", "shut")
	wantSent(t, "after almost 10 minutes", l.pass(t, 9*time.Minute+30*time.Second))
	wantSent(t, "after 10", l.pass(t, 30*time.Second), "a |  | Eye offline: Solo")
	if got, want := w.says(t, l.n, "eye.offline"), []string{
		"Eye offline: Solo", "Eye: Solo, last heard 2027-01-15 08:45 UTC", "Other eyes there: none is running", "Site: Lab",
		"https://panoptes.example.com/settings/eyes/solo",
	}; !slices.Equal(got, want) {
		t.Errorf("the alert says %q, want %q", got, want)
	}
	w.want(t, "what others hear about it", `SELECT subject FROM outbox`, "evt.acme.eye.offline")
	wantSent(t, "in the hour after that", l.pass(t, time.Hour))
	l.start("solo")
	wantSent(t, "once it's back", l.pass(t, 5*time.Minute), "a |  | Eye back online: Solo")

	// Three go one after another.
	for _, id := range []string{"west", "north", "east"} {
		l.stop(id)
		l.pass(t, time.Minute)
	}
	wantSent(t, "when three are gone", l.pass(t, 15*time.Minute), "a |  | 3 eyes offline at Main Office")
	l.start("west")
	l.pass(t, time.Minute)
	l.start("east")
	wantSent(t, "when two of them are back", l.pass(t, 5*time.Minute), "a |  | 2 eyes back online at Main Office")
	if got, want := w.says(t, l.n, "eye.online"), []string{
		"2 eyes back online at Main Office", "Eye: East, offline since 2027-01-15 10:02 UTC", "Eye: West, offline since 2027-01-15 10:00 UTC",
		"Still offline: North", "Site: Main Office", "https://panoptes.example.com/settings/eyes",
	}; !slices.Equal(got, want) {
		t.Errorf("the alert says %q, want %q", got, want)
	}

	// One after another, but not together.
	l.stop("west")
	l.pass(t, 5*time.Minute)
	l.stop("east")
	wantSent(t, "when they go at different times", l.pass(t, 15*time.Minute), "a |  | Eye offline: West", "a |  | Eye offline: East")

	for _, id := range []string{"north", "east", "west"} {
		w.revoke(t, id)
	}
	wantSent(t, "when they're shut out", l.pass(t, 15*time.Minute))
	l.start("north")
	wantSent(t, "when one that was shut out goes on sending", l.pass(t, 5*time.Minute))
	w.want(t, "outages that are still open", `SELECT eye_id FROM eye_outages WHERE ended_at IS NULL`)
}

func TestIntegrationSilenceThatIsNotTheEyesFault(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east", "west")
	w.subscribe(t, to(w.hook(t, "a")))
	l := w.lookout(t, "east", "west")
	l.pass(t, 5*time.Minute)

	l.cut = true
	l.stop("east", "west") // they've lost NATS too
	wantSent(t, "while NATS is down", l.pass(t, time.Hour))
	l.cut = false
	wantSent(t, "while the eyes find their way back", l.pass(t, 9*time.Minute))
	l.start("east", "west")
	wantSent(t, "once they're back", l.pass(t, 15*time.Minute))

	// The process stands still, as when its host is suspended.
	w.pass(8 * time.Hour)
	l.stop("east", "west")
	wantSent(t, "after standing still", l.pass(t, 9*time.Minute))
	l.start("east", "west")
	l.pass(t, time.Minute)

	// One stops while no notifier is running. The next one gives it the full time.
	stored := `INSERT INTO eye_heartbeats (org_id, eye_id, received_at, eye_clock, guard_state) VALUES ('acme', $1, $2, $2, 'ok')
		ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = excluded.received_at`
	w.exec(t, stored, "east", w.clock())
	w.pass(20 * time.Minute)
	seen := l.seen
	l = w.lookout(t, "west")
	l.seen = seen
	wantSent(t, "right after a start", l.pass(t, 10*time.Minute))
	wantSent(t, "later", l.pass(t, time.Minute), "a |  | Eye offline: East")
	if got := w.says(t, l.n, "eye.offline"); got[1] != "Eye: East, last heard 2027-01-15 18:09 UTC" {
		t.Errorf("the alert says %q, want when the api heard it last", got)
	}

	// Two notifiers notice that it's back, and that the other one is gone, but that's told once.
	other := w.notifier(t, l.o)
	for range 30 {
		w.pass(30 * time.Second)
		w.exec(t, stored, "east", w.clock()) // only the api hears it
		errs := make(chan error, 2)
		for _, n := range []*Notifier{l.n, other} {
			go func() { errs <- n.checkEyes(t.Context(), true) }()
		}
		if err := errors.Join(<-errs, <-errs); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "all events", `SELECT type FROM events ORDER BY occurred_at, event_id`, "eye.offline", "eye.online", "eye.offline")
	w.want(t, "open outages", `SELECT eye_id FROM eye_outages WHERE ended_at IS NULL`, "west")
}

// Devices that seem to go while their eye is offline aren't worth an alert of their own.
func TestIntegrationDevicesOfAnEyeThatIsOffline(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east", "west")
	w.exec(t, `UPDATE bindings SET sources = '[{"method": "arp_sweep", "reporter": "east"}]' WHERE device_id = 'gone'`)
	both, plain := w.hook(t, "both"), w.hook(t, "plain")
	w.subscribe(t, to(both), to(plain))
	if err := w.store.Subscribe(t.Context(), "acme", alert.EyeOffline, []channel.Subscription{to(both)}); err != nil {
		t.Fatal(err)
	}
	l := w.lookout(t, "east", "west")
	l.pass(t, 5*time.Minute)
	gone := func(device string) *eventsv1.Event {
		t.Helper()
		ev := w.event(device, func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: timestamppb.New(w.clock())}}
		})
		w.exec(t, `INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ('acme', $1, $2, 'device.stale', $3, '')`,
			ev.GetEventId(), w.clock(), device)
		return ev
	}
	sent := func(ev *eventsv1.Event) []string {
		t.Helper()
		handle(t, l.n, ev)
		w.step(t, l.n)
		got := l.o.got()
		slices.Sort(got)
		return got
	}
	nas := func(channels ...string) (list []string) {
		for _, c := range channels {
			list = append(list, c+" |  | Device gone: old-nas, last at 192.0.2.9")
		}
		return list
	}
	wantSent(t, "while its eye is running", sent(gone("gone")), nas("both", "plain")...)

	l.stop("east")
	l.pass(t, 3*time.Minute)
	early := gone("gone")
	if err := l.n.event(t.Context(), early); !errors.Is(err, errHeld) {
		t.Errorf("while its eye is quiet, the event isn't held: %v", err)
	}
	// This one has no eye of its own, and there's still another one there.
	if got := sent(gone("printer")); len(got) != 2 {
		t.Errorf("a device that the other eye sees: %q", got)
	}
	l.start("east")
	l.pass(t, time.Minute)
	wantSent(t, "once the eye is heard again", sent(early), nas("both", "plain")...)

	l.stop("east")
	wantSent(t, "when the eye goes", l.pass(t, 11*time.Minute), "both |  | Eye offline: East")
	wantSent(t, "after that", sent(gone("gone")), nas("plain")...)
	l.stop("west")
	l.pass(t, 11*time.Minute)
	if got := sent(gone("printer")); len(got) != 1 || !strings.HasPrefix(got[0], "plain") {
		t.Errorf("a device at a site without a running eye: %q", got)
	}
	l.start("east", "west")
	wantSent(t, "once they're back", l.pass(t, 5*time.Minute), "both |  | 2 eyes back online at Main Office")
	if got := w.says(t, l.n, "eye.online"); !slices.Contains(got, "Devices gone meanwhile: 2") {
		t.Errorf("the alert says %q, want that two devices went", got)
	}
	wantSent(t, "and then", sent(gone("gone")), nas("both", "plain")...)

	// If an eye never gets declared offline for some reason, nothing waits for it forever.
	l.stop("east", "west")
	for range 40 {
		w.pass(30 * time.Second)
		l.n.ears.check(true, w.clock())
	}
	wantSent(t, fmt.Sprintf("%s after they went quiet", 20*time.Minute), sent(gone("gone")), nas("both", "plain")...)
}

// With real heartbeats, on a real server.
func TestIntegrationListeningToEyes(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	w.eyes(t, "hq", "east")
	n := w.notifier(t, nil)
	n.nc = startNATS(t)
	js, err := jetstream.New(n.nc)
	if err != nil {
		t.Fatal(err)
	}
	if err := relay.EnsureStreams(t.Context(), js, 1); err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() { n.watchEyes(ctx); close(stopped) }()
	defer func() { stop(); <-stopped }()

	until := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(30 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("it never happens: %s", what)
			}
		}
	}
	beat, err := bus.Eye{OrgID: "acme", SiteID: "hq", EyeID: "east"}.Wrap(&eyev1.Heartbeat{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	until("a heartbeat is heard", func() bool {
		if err := n.nc.Publish(bus.HeartbeatSubject("acme", "east"), beat); err != nil {
			t.Fatal(err)
		}
		heard, _ := n.ears.quiet(eyeKey{"acme", "east"}, nil)
		return heard.Equal(w.clock())
	})
	minute := func() {
		t.Helper()
		w.pass(time.Minute)
		until("the notifier looks at the clock", func() bool {
			n.ears.mu.Lock()
			defer n.ears.mu.Unlock()
			return n.ears.last.Equal(w.clock())
		})
	}
	for range 10 {
		w.want(t, "events", `SELECT type FROM events`)
		minute()
	}
	// More heartbeats were sent than it took, and the last one may have been heard after the clock moved.
	minute()
	minute()
	until("the eye goes offline", func() bool { return len(w.query(t, `SELECT event_id FROM events WHERE type = 'eye.offline'`)) == 1 })
}
