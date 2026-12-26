//go:build integration

package notifier

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// Whoever gets a rule's alerts hears that it doesn't work, at whatever sites. If nobody does, those hear who hear of Panoptes itself.
func TestIntegrationWhoHearsOfARuleThatStopsWorking(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	telnet := w.addRule(t, "R1", "Telnet", "port:23")
	ftp := w.addRule(t, "R2", "FTP", "port:21")
	hq, system := w.hook(t, "hq"), w.hook(t, "system")
	for trigger, sub := range map[alert.Trigger]channel.Subscription{telnet: {ChannelID: hq.ID, Sites: []string{"hq"}}, alert.EyeOffline: to(system)} {
		if err := w.store.Subscribe(t.Context(), "acme", trigger, []channel.Subscription{sub}); err != nil {
			t.Fatal(err)
		}
	}
	at := time.Date(2027, 1, 15, 7, 0, 0, 0, time.UTC)
	rule := func(id, name string) *eventsv1.TroubledRule {
		return &eventsv1.TroubledRule{RuleId: id, RuleName: name, Problem: "the search takes too long", Help: "narrow the search", Since: timestamppb.New(at), LastWorked: timestamppb.New(at.Add(-time.Minute))}
	}
	failing := func(rules ...*eventsv1.TroubledRule) *eventsv1.Event {
		return w.event("", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_RuleFailing{RuleFailing: &eventsv1.RuleFailing{Rules: rules}}
		})
	}
	works := func(rules ...*eventsv1.TroubledRule) *eventsv1.Event {
		return w.event("", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_RuleWorksAgain{RuleWorksAgain: &eventsv1.RuleWorksAgain{Rules: rules}}
		})
	}
	sends := func(what string, evs []*eventsv1.Event, want ...string) {
		t.Helper()
		before := len(o.got())
		handle(t, n, evs...)
		w.step(t, n)
		got := slices.Clone(o.got()[before:])
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: sent %q, want %q", what, got, want)
		}
	}
	one, both := failing(rule("R1", "Telnet")), failing(rule("R1", "Telnet"), rule("R2", "FTP"))
	sends("one rule, twice", []*eventsv1.Event{one, one}, "hq |  | An alert rule has stopped working: Telnet")
	sends("two with other channels", []*eventsv1.Event{both, both}, "hq |  | An alert rule has stopped working: Telnet", "system |  | An alert rule has stopped working: FTP")

	// The same event comes back after the channel has subscribed to the other rule too.
	if err := w.store.Subscribe(t.Context(), "acme", ftp, []channel.Subscription{to(hq)}); err != nil {
		t.Fatal(err)
	}
	sends("both rules now go to hq", []*eventsv1.Event{both})

	// One cause makes one message, however many rules there are.
	var many []*eventsv1.TroubledRule
	for i := range 30 {
		id := fmt.Sprintf("M%02d", i)
		trigger := w.addRule(t, id, "Rule "+id, "port:"+strconv.Itoa(1000+i))
		if err := w.store.Subscribe(t.Context(), "acme", trigger, []channel.Subscription{to(hq)}); err != nil {
			t.Fatal(err)
		}
		many = append(many, rule(id, "Rule "+id))
	}
	sends("many at once", []*eventsv1.Event{failing(many...)}, "hq |  | 30 alert rules have stopped working")
	sends("many work again", []*eventsv1.Event{works(many...)}, "hq |  | 30 alert rules work again")

	says := func(ev *eventsv1.Event, want ...string) {
		t.Helper()
		what, _, err := n.describe(t.Context(), w.pool, ev, triggerOf(ev))
		if err != nil {
			t.Fatal(err)
		}
		text := (&alert.Alert{Type: alert.Single, Title: what.Title, Event: what}).Plain(0)
		for _, line := range want {
			if !strings.Contains(text, line) {
				t.Errorf("it doesn't say %q:\n%s", line, text)
			}
		}
	}
	says(one, "Rule: Telnet, last worked 2027-01-15 06:59 UTC", "Why: the search takes too long", "What to do: narrow the search", "https://panoptes.example.com/monitor/rules#R1")
	says(failing(many...), "Rule: Rule M04, last worked", "And others: 25 more", "Why: the search takes too long")
	says(works(rule("R1", "Telnet")), "Rule: Telnet, had failed at least since 2027-01-15 07:00 UTC", "whatever began to match in the meantime is told now")
}
