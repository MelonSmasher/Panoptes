//go:build integration

package notifier

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// addRule makes a rule with a search of its own.
func (w *world) addRule(t testing.TB, id, name, query string) alert.Trigger {
	t.Helper()
	w.exec(t, `INSERT INTO saved_searches (org_id, search_id, name, query, normalized, shared) VALUES ('acme', $1, $1, $2, $2, true)`, id, query)
	w.exec(t, `INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) VALUES ('acme', $1, $2, $1, 'new', true)`, id, name)
	return alert.ForRule(id)
}

func matchedEvent(rule, name, site string, total uint32, matches ...*eventsv1.RuleMatched_Match) func(*eventsv1.Event) {
	return func(ev *eventsv1.Event) {
		d := &eventsv1.RuleMatched{RuleId: rule, RuleName: name, Matches: matches, Total: total}
		if site != "" {
			d.SiteId = &site
		}
		ev.Detail = &eventsv1.Event_RuleMatched{RuleMatched: d}
	}
}

func TestIntegrationWhatRulesSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, nil)
	w.addRule(t, "R1", "Telnet", `port:23 vendor:"Example Systems"`)
	const tcp, udp = eventsv1.Transport_TRANSPORT_TCP, eventsv1.Transport_TRANSPORT_UDP
	telnet := &eventsv1.RuleMatched_Match{DeviceId: "printer", Ip: ip("192.0.2.7"), Transport: tcp, Port: 23, Protocol: "telnet"}
	var many []*eventsv1.RuleMatched_Match
	var lines []string
	for range 20 {
		many = append(many, telnet)
	}
	for range maxHosts {
		lines = append(lines, "Match: Front Desk Printer, 192.0.2.7:23/tcp (telnet)")
	}
	const search = "https://panoptes.example.com/?q=port%3A23+vendor%3A%22Example+Systems%22"
	for _, tt := range []struct {
		what  string
		event *eventsv1.Event
		says  []string // up to the time
		url   string
	}{
		{
			"a service", w.event("printer", matchedEvent("R1", "Telnet", "hq", 1, telnet)),
			[]string{"Telnet: Front Desk Printer, 192.0.2.7:23/tcp (telnet)", "Match: Front Desk Printer, 192.0.2.7:23/tcp (telnet)", "Site: Main Office"},
			"https://panoptes.example.com/device/printer",
		},
		{
			"several", w.event("", matchedEvent("R1", "Telnet", "lab", 4,
				&eventsv1.RuleMatched_Match{DeviceId: "phone", Ip: ip("192.0.2.8"), Transport: tcp, Port: 23},
				&eventsv1.RuleMatched_Match{DeviceId: "bare", Transport: udp, Port: 5353, Protocol: "mdns"},
				&eventsv1.RuleMatched_Match{DeviceId: "merged"}, &eventsv1.RuleMatched_Match{DeviceId: "nobody"})),
			[]string{
				"Telnet: 4 matches", "Match: 192.0.2.8:23/tcp", "Match: 00:00:5e:00:53:0a, port 5353/udp (mdns)", "Match: Front Desk Printer at 192.0.2.7",
				"Match: a device without a name", "Site: Lab",
			},
			search,
		},
		{
			"more than fit", w.event("", matchedEvent("R1", "Telnet", "", 123, many...)),
			append(append([]string{"Telnet: 123 matches"}, lines...), "And: 113 more"), search,
		},
		{
			"a rule that's gone, with an odd name", w.event("", matchedEvent("R2", "See evil.example.com\n", "gone", 2, telnet, telnet)),
			append([]string{`See evil[.]example[.]com\n: 2 matches`}, lines[0], lines[1], "Site: gone"), "",
		},
	} {
		got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		a := &alert.Alert{ID: got.ID, Type: alert.Single, Title: got.Title, Event: got}
		says, _, _ := strings.Cut(a.Plain(0), "\nWhen: ")
		if lines := slices.DeleteFunc(strings.Split(says, "\n"), func(s string) bool { return s == "" }); !slices.Equal(lines, tt.says) {
			t.Errorf("%s says\n  %s\nwant\n  %s", tt.what, strings.Join(lines, "\n  "), strings.Join(tt.says, "\n  "))
		}
		if a.URL() != tt.url {
			t.Errorf("%s leads to %q, want %q", tt.what, a.URL(), tt.url)
		}
		if matches := got.Details["matches"].([]map[string]any); len(matches) != len(tt.event.GetRuleMatched().GetMatches()) {
			t.Errorf("%s has %d matches in the details", tt.what, len(matches))
		}
	}

	ev := w.event("printer", matchedEvent("R1", "Telnet", "hq", 1, telnet))
	got, _, err := n.describe(t.Context(), dbtest.AppOf(w.pool), ev, triggerOf(ev))
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"matches":[{"device_id":"printer","ip":"192.0.2.7","name":"Front Desk Printer","port":23,"protocol":"telnet","transport":"tcp"}],` +
		`"rule":{"id":"R1","name":"Telnet"},"total":1}`
	if raw, err := json.Marshal(got.Details); err != nil || string(raw) != want {
		t.Errorf("the details are %s, %v\nwant %s", raw, err, want)
	}
}

func TestIntegrationSubscribingToRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	n.cfg.StormAlerts = 1
	telnet, ftp := w.addRule(t, "R1", "Telnet", "port:23"), w.addRule(t, "R2", "FTP", "port:21")
	hq, all := w.hook(t, "hq"), w.hook(t, "all")
	for _, trigger := range []alert.Trigger{telnet, ftp} {
		if err := w.store.Subscribe(t.Context(), "acme", trigger, []channel.Subscription{{ChannelID: hq.ID, Sites: []string{"hq"}}, {ChannelID: all.ID, AllSites: true}}); err != nil {
			t.Fatal(err)
		}
	}
	var invalid *channel.InvalidError
	if err := w.store.Subscribe(t.Context(), "acme", alert.ForRule("R3"), nil); !errors.As(err, &invalid) {
		t.Errorf("subscribing to a rule that isn't there: %v", err)
	}
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	if err := w.store.Subscribe(t.Context(), "other", telnet, nil); !errors.As(err, &invalid) {
		t.Errorf("subscribing to another organization's rule: %v", err)
	}

	// What's found where, by which rule. Each one has a limit of its own.
	match := &eventsv1.RuleMatched_Match{DeviceId: "bare"}
	handle(t, n, w.event("", matchedEvent("R1", "Telnet", "lab", 1, match)), w.event("", matchedEvent("R2", "FTP", "hq", 1, match)),
		w.event("", matchedEvent("R3", "Gone", "hq", 1, match)))
	w.step(t, n)
	got := o.got()
	slices.Sort(got)
	if want := []string{"all |  | FTP: 00:00:5e:00:53:0a", "all |  | Telnet: 00:00:5e:00:53:0a", "hq |  | FTP: 00:00:5e:00:53:0a"}; !slices.Equal(got, want) {
		t.Errorf("sent %q, want %q", got, want)
	}

	// Summaries call a rule by its name.
	summary := func() string {
		t.Helper()
		w.pass(time.Minute)
		if err := n.sendDigests(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.step(t, n)
		sent := o.got()
		if len(sent) != 1 {
			t.Fatalf("sent %q, want one summary", sent)
		}
		var raw []byte
		if err := w.pool.QueryRow(t.Context(), `SELECT content FROM alerts WHERE type = 'digest' ORDER BY created_at DESC LIMIT 1`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var d alert.Alert
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		return d.Plain(0)
	}
	handle(t, n, w.event("", matchedEvent("R1", "Telnet", "lab", 1, match)))
	if says := summary(); !strings.HasPrefix(says, "1 more alert: Telnet\n\nTelnet: 1 at Lab\n") {
		t.Errorf("a summary of one rule says\n%s", says)
	}
	handle(t, n, w.event("", matchedEvent("R1", "Telnet", "lab", 1, match)), w.event("", matchedEvent("R2", "FTP", "", 1, match)), w.event("", matchedEvent("R2", "FTP", "", 1, match)))
	w.exec(t, `UPDATE alert_rules SET name = 'Old FTP' WHERE rule_id = 'R2'`)
	if says := summary(); !strings.HasPrefix(says, "3 more alerts\n\nOld FTP: 2\nTelnet: 1 at Lab\n") {
		t.Errorf("a summary of two rules says\n%s", says)
	}
	handle(t, n, w.event("", matchedEvent("R1", "Telnet", "lab", 1, match)))
	w.exec(t, `DELETE FROM alert_rules WHERE rule_id = 'R1'`)
	if says := summary(); !strings.HasPrefix(says, "1 more alert: Alert rule\n\nAlert rule: 1 at Lab\n") {
		t.Errorf("a summary of a rule that's gone says\n%s", says)
	}
}
