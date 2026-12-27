package alert_test

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s has changed. Got:\n%s\nwant:\n%s", name, got, want)
	}
}

func TestGoldenAlerts(t *testing.T) {
	t.Parallel()
	for name, a := range map[string]*alert.Alert{
		"new_device": alerttest.NewDevice(1, "Front Desk Printer"),
		"digest":     alerttest.Digest(1, []string{"Front Desk Printer", "nas-2"}, 30),
		"hostile":    alerttest.Digest(1, alerttest.Hostile, len(alerttest.Hostile)),
	} {
		golden(t, name+".txt", a.Plain(0))
		golden(t, name+".html", a.HTML(0)+"\n")
	}
}

// Whatever a device calls itself, the structure of an alert stays the same.
func TestNamesCantChangeTheStructure(t *testing.T) {
	t.Parallel()
	tags := func(s string) (all []string) {
		z := html.NewTokenizer(strings.NewReader(s))
		for z.Next() != html.ErrorToken {
			if tok := z.Token(); tok.Type != html.TextToken {
				all = append(all, tok.String())
			}
		}
		return all
	}
	harmless := alerttest.NewDevice(1, "printer")
	for _, name := range alerttest.Hostile {
		a := alerttest.NewDevice(1, name)
		if got, want := strings.Count(a.Plain(0), "\n"), strings.Count(harmless.Plain(0), "\n"); got != want {
			t.Errorf("%q: the text has %d lines, want %d:\n%s", name, got, want, a.Plain(0))
		}
		if strings.ContainsAny(a.Subject(), "\r\n\x00\x1b") {
			t.Errorf("%q: the subject is %q", name, a.Subject())
		}
		if got, want := tags(a.HTML(0)), tags(harmless.HTML(0)); !slices.Equal(got, want) {
			t.Errorf("%q: the HTML has the tags %q, want %q", name, got, want)
		}
	}
}

func TestLimit(t *testing.T) {
	t.Parallel()
	names := slices.Repeat([]string{"printer"}, 100)
	a := alerttest.Digest(1, names, 250)
	const limit = 2000
	text, page := a.Plain(limit), a.HTML(limit)
	for what, s := range map[string]string{"text": text, "HTML": page} {
		if len(s) > limit+200 || len(s) < limit/2 {
			t.Errorf("the %s has %d bytes, with a limit of %d", what, len(s), limit)
		}
		if shown := strings.Count(s, "New device: "+map[string]string{"text": "printer", "HTML": "<code>printer"}[what]); !strings.Contains(s, "and "+itoa(250-shown)+" more") {
			t.Errorf("the %s shows %d of 250 events, and doesn't say how many are missing:\n%s", what, shown, s)
		}
	}
	if s := a.Plain(0); !strings.Contains(s, "and 150 more") {
		t.Errorf("without a limit, the text doesn't say that 150 events are missing:\n%s", s)
	}
}

func itoa(n int) string { return alert.Say(n).Plain() }

// A digest has a line for each kind of event at each site. With very many of them, it still says how many
// there are, and when it was.
func TestLimitWithManySites(t *testing.T) {
	t.Parallel()
	a := alerttest.Digest(1, []string{"nas"}, 5000)
	for range 3000 {
		a.Summary.Counts = append(a.Summary.Counts, alert.Count{Trigger: alert.NewDevice, Site: &alert.Ref{ID: "s", Name: strings.Repeat("s", 100)}, Count: 1})
	}
	for _, limit := range []int{1000, 10000} {
		for what, s := range map[string]string{"plain": a.Plain(limit), "html": a.HTML(limit)} {
			if len(s) > 3*limit || !strings.Contains(s, "more lines") || !strings.Contains(s, "When") {
				t.Errorf("%s with a limit of %d has %d bytes: %.3000s", what, limit, len(s), s)
			}
		}
	}
	if s := a.Plain(0); strings.Contains(s, "more lines") {
		t.Error("without a limit, lines are missing")
	}
}

func TestTriggersHaveNames(t *testing.T) {
	t.Parallel()
	seen := map[string]alert.Trigger{}
	for _, trigger := range alert.Triggers() {
		name := trigger.Name()
		if name == "" || name == string(trigger) {
			t.Errorf("trigger %s has no name", trigger)
		}
		if other, ok := seen[name]; ok {
			t.Errorf("triggers %s and %s are both called %q", other, trigger, name)
		}
		seen[name] = trigger
	}
}

func TestRulesAreTriggers(t *testing.T) {
	t.Parallel()
	rule := alert.ForRule("01JFXYZ")
	if rule != "rule_01jfxyz" || !rule.IsRule() {
		t.Errorf("the rule's trigger is %s", rule)
	}
	for _, trigger := range alert.Triggers() {
		if trigger.IsRule() {
			t.Errorf("%s passes for a rule", trigger)
		}
	}
	for want, c := range map[string]alert.Count{
		"New device":                {Trigger: alert.NewDevice},
		"Alert rule":                {Trigger: rule},
		`evil[.]example[.]com\n<b>`: {Trigger: rule, Rule: "evil.example.com\n<b>"},
	} {
		if got := c.Name(); got != want {
			t.Errorf("%+v is called %q, want %q", c, got, want)
		}
	}
}

func TestLinks(t *testing.T) {
	t.Parallel()
	for want, a := range map[string]*alert.Alert{
		"":                                      {Type: alert.Test},
		"https://panoptes.example.com/device/x": {Event: &alert.Event{Device: &alert.Device{URL: "https://panoptes.example.com/device/x"}}},
		"https://panoptes.example.com/eyes":     {Event: &alert.Event{URL: "https://panoptes.example.com/eyes"}},
		"https://panoptes.example.com/events":   {Summary: &alert.Summary{URL: "https://panoptes.example.com/events"}},
	} {
		if got := a.URL(); got != want {
			t.Errorf("the alert leads to %q, want %q", got, want)
		}
	}
}

func TestFewerLines(t *testing.T) {
	t.Parallel()
	a := alerttest.Digest(1, slices.Repeat([]string{"printer"}, 5), 20)
	for i := range 6 {
		a.Summary.Counts = append(a.Summary.Counts, alert.Count{Trigger: alert.IPChanged, Count: i})
	}
	all, events, more := a.Lines(0, 0)
	if len(all) != 9 || len(events) != 5 || more != 15 {
		t.Fatalf("in all, there are %d lines, %d events and %d more", len(all), len(events), more)
	}
	few, events, more := a.Lines(4, 2)
	var says []string
	for _, f := range few {
		says = append(says, f.Label+" "+f.Value.Plain())
	}
	want := []string{"New device 19 at Main Office", "Unknown DHCP server 1", "Not shown 6 more lines", "When " + all[8].Value.Plain()}
	if !slices.Equal(says, want) || len(events) != 2 || more != 18 {
		t.Errorf("shortened, there's %q, %d events and %d more; want %q, 2 and 18", says, len(events), more, want)
	}
}

// Whoever adds a trigger says what people call it, or they'd see its ID.
func TestEveryTriggerHasAName(t *testing.T) {
	t.Parallel()
	seen := map[string]alert.Trigger{}
	for _, trigger := range alert.Triggers() {
		name := trigger.Name()
		if name == string(trigger) || seen[name] != "" {
			t.Errorf("%s is called %q, and so is %q", trigger, name, seen[name])
		}
		seen[name] = trigger
	}
}

// Recoveries are counted under the trigger for outages, so a count can't be called one.
func TestCountOfRecoveriesIsNoOutage(t *testing.T) {
	t.Parallel()
	if got := (alert.Count{Trigger: alert.EyeOffline, Count: 1}).Name(); got != "Panoptes health" {
		t.Errorf("the count is called %q", got)
	}
	if got := (alert.Count{Trigger: alert.NewDevice, Count: 1}).Name(); got != alert.NewDevice.Name() {
		t.Errorf("the count of new devices is called %q", got)
	}
}

// The digest of what's only possible has a line for each vulnerability, so its counts are of devices, and say so.
func TestDevicesOfPossibleVulnerabilities(t *testing.T) {
	t.Parallel()
	a := &alert.Alert{Summary: &alert.Summary{
		Reason: alert.OnlyPossible, Total: 2, Events: make([]alert.Event, 2),
		Counts: []alert.Count{{Trigger: alert.KEVNamed, Site: &alert.Ref{ID: "hq", Name: "Main Office"}, Count: 200}, {Trigger: alert.KEVNamed, Count: 1}},
	}}
	facts, events, more := a.Lines(0, 0)
	if len(facts) != 3 || facts[0].Label != "Devices" || facts[0].Value.Plain() != "200 at Main Office" || facts[1].Label != "Devices" || facts[1].Value.Plain() != "1" {
		t.Errorf("the counts are %v", facts)
	}
	if len(events) != 2 || more != 0 {
		t.Errorf("there are %d lines, and %d more", len(events), more)
	}
	a.Summary.Reason = alert.Baseline
	if facts, _, _ := a.Lines(0, 0); facts[0].Label != alert.KEVNamed.Name() {
		t.Errorf("in another digest, it's %q", facts[0].Label)
	}
}
