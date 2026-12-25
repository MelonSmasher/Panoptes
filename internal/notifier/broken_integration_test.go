//go:build integration

package notifier

import (
	"context"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// If alerts don't get through a channel, the others say so, once a day, and never about themselves.
func TestIntegrationBrokenChannels(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	broken := map[string]bool{"bad": true}
	o := &outside{answer: func(_ context.Context, c *channel.Channel, _ string, _ *alert.Alert) (int, error) {
		if broken[c.Name] {
			return 404, &outbound.Failure{Reason: "the server answered with status 404", Code: 404, Permanent: true}
		}
		return 200, nil
	}}
	n := w.notifier(t, o)
	bad, good, quiet := w.hook(t, "bad"), w.hook(t, "good"), w.hook(t, "quiet")
	w.subscribe(t, to(bad), to(good))
	// One that only hears of new devices hears nothing of this.
	if err := w.store.Subscribe(t.Context(), "acme", alert.NewDevice, []channel.Subscription{to(bad), to(quiet)}); err != nil {
		t.Fatal(err)
	}
	// round sends everything, and has the notifier read what it logged about that.
	read := map[string]bool{}
	round := func() (about []string) {
		t.Helper()
		for {
			w.step(t, n)
			events := w.query(t, `SELECT encode(event, 'hex') FROM events WHERE type = 'notification.failed' ORDER BY occurred_at, event_id`)
			before := len(read)
			for _, text := range events {
				if read[text] {
					continue
				}
				read[text] = true
				raw, err := hex.DecodeString(text)
				if err != nil {
					t.Fatal(err)
				}
				ev := &eventsv1.Event{}
				if err := proto.Unmarshal(raw, ev); err != nil {
					t.Fatal(err)
				}
				handle(t, n, ev, ev) // it can come twice
			}
			if len(read) == before {
				break
			}
		}
		o.mu.Lock()
		defer o.mu.Unlock()
		for _, s := range o.sent {
			if name, title, _ := strings.Cut(s, " |  | "); strings.Contains(title, "get through") {
				about = append(about, name+": "+title)
			}
		}
		o.sent = nil
		return about
	}
	fails := func() {
		t.Helper()
		handle(t, n, w.newDevice("printer"))
	}
	fails()
	fails()
	if got := round(); !slices.Equal(got, []string{"good: Alerts don't get through: bad"}) {
		t.Errorf("after two that failed: %q", got)
	}
	w.pass(23 * time.Hour)
	fails()
	if got := round(); len(got) != 0 {
		t.Errorf("on the same day: %q", got)
	}
	w.pass(2 * time.Hour)
	fails()
	if got := round(); !slices.Equal(got, []string{"good: Alerts don't get through: bad"}) {
		t.Errorf("a day later: %q", got)
	}
	text := strings.Join(w.query(t, `SELECT DISTINCT content::text FROM alerts WHERE content::text LIKE '%get through%' LIMIT 1`), "")
	for _, want := range []string{"the server answered with status 404", "/monitor/channels", `"state": "channel_failing"`, bad.ID} {
		if !strings.Contains(strings.ReplaceAll(text, `":"`, `": "`), want) {
			t.Errorf("it doesn't say %s: %s", want, text)
		}
	}

	// If all of them are broken, they don't go on telling each other.
	w.pass(25 * time.Hour)
	broken["good"] = true
	fails()
	round()
	// The bad one's alert about the printer, and what each was to hear about the other. That's all.
	w.want(t, "how many were given up on that day", `SELECT count(*)::text AS n FROM events WHERE type = 'notification.failed' AND occurred_at = '`+w.clock().Format(time.RFC3339)+`'`, "3")
	w.want(t, "what hears only of new devices", `SELECT DISTINCT a.trigger FROM alert_deliveries JOIN alerts a USING (org_id, alert_id) WHERE channel_id = '`+quiet.ID+`'`, "new_device")
}
