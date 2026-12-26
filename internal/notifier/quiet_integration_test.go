//go:build integration

package notifier

import (
	"testing"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/outbox"
)

// Another site goes into a digest of its own. Whoever has only signed in so far is nobody's news, and isn't in a digest either.
func TestIntegrationQuietReasons(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	all := w.hook(t, "all")
	w.subscribe(t, channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored})
	opened := func(port uint32, because eventsv1.QuietReason) *eventsv1.Event {
		return w.event("printer", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_ServiceOpened{ServiceOpened: &eventsv1.ServiceOpened{AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Transport: eventsv1.Transport_TRANSPORT_TCP, Port: port}}
			outbox.Quieten(ev, because)
		})
	}
	handle(t, n, opened(8080, eventsv1.QuietReason_QUIET_REASON_OTHER_SITE), opened(8081, eventsv1.QuietReason_QUIET_REASON_ONLY_SIGNED_IN))
	w.step(t, n)
	if got := o.got(); len(got) != 0 {
		t.Errorf("people hear at once: %q", got)
	}
	w.want(t, "what waits for a digest", `SELECT reason, trigger FROM alert_digest_items`, "other_site new_service")
}
