//go:build integration

package api

import (
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

func (b *browser) rules() apiv1connect.AlertRuleServiceClient {
	return apiv1connect.NewAlertRuleServiceClient(b, b.f.web.URL)
}

// save makes a saved search, and returns its ID.
func (b *browser) save(name, query string, shared bool) string {
	b.f.t.Helper()
	return call(b.f.t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: name, Query: query, Shared: shared}}).GetSearch().GetSavedSearchId()
}

func TestIntegrationAlertRules(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.networks()
	admin, other := f.as("acme-admin"), f.as("other-admin")
	telnet, web := admin.save("Telnet", "port:23", true), admin.save("Web", "port:80", true)
	private, foreign := admin.save("Mine", "port:22", false), other.save("Telnet", "port:23", true)

	settings := func(change func(*apiv1.AlertRuleSettings)) *apiv1.AlertRuleSettings {
		s := &apiv1.AlertRuleSettings{
			Name: "Telnet is open", SavedSearchId: telnet, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_EVERY_TIME, RepeatHours: 12, Enabled: true,
			Ignored: []*apiv1.IgnoredService{{Ip: "192.0.2.7", Port: 23, Note: "the old switch"}, {Ip: "2001:db8::7"}},
		}
		if change != nil {
			change(s)
		}
		return s
	}
	made := call(t, admin.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: settings(nil)}).GetRule()
	id := made.GetAlertRuleId()
	want := &apiv1.AlertRule{
		AlertRuleId: id, Settings: settings(nil), SavedSearch: &apiv1.Named{Id: telnet, Name: "Telnet"}, Trigger: "rule_" + strings.ToLower(id), CreatedAt: made.GetCreatedAt(),
	}
	if diff := cmp.Diff(want, made, protocmp.Transform(), protocmp.IgnoreFields(&apiv1.AlertRule{}, "revision")); diff != "" || made.GetCreatedAt() == nil {
		t.Errorf("the rule isn't as it was asked for (-want +got):\n%s", diff)
	}
	if list := call(t, other.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules(); len(list) != 0 {
		t.Errorf("another organization sees %v", list)
	}

	in := func(space *apiv1.Named) func(*apiv1.AlertRuleSettings) {
		return func(s *apiv1.AlertRuleSettings) { s.Name, s.Ignored[0].AddressSpace = "x", space }
	}
	for what, tt := range map[string]struct {
		change func(*apiv1.AlertRuleSettings)
		code   connect.Code
		says   string
	}{
		"an address space that isn't there": {in(&apiv1.Named{Id: "nope"}), connect.CodeNotFound, "address space"},
		"one without an ID":                 {in(&apiv1.Named{Name: "LAN"}), connect.CodeInvalidArgument, "address space without an ID"},
		"its name again":                    {func(s *apiv1.AlertRuleSettings) { s.Name = "TELNET IS OPEN" }, connect.CodeAlreadyExists, "TELNET IS OPEN"},
		"a private search":                  {func(s *apiv1.AlertRuleSettings) { s.Name, s.SavedSearchId = "x", private }, connect.CodeNotFound, "shared search"},
		"another organization's":            {func(s *apiv1.AlertRuleSettings) { s.Name, s.SavedSearchId = "x", foreign }, connect.CodeNotFound, "shared search"},
		"no search":                         {func(s *apiv1.AlertRuleSettings) { s.Name, s.SavedSearchId = "x", "" }, connect.CodeNotFound, "shared search"},
		"no mode":                           {func(s *apiv1.AlertRuleSettings) { s.Name, s.Mode = "x", 0 }, connect.CodeInvalidArgument, "every time"},
	} {
		refused(t, what, admin.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: settings(tt.change)}, tt.code, tt.says)
	}

	// One address can be ignored everywhere, or at some sites, each for a reason of its own.
	apart := settings(func(s *apiv1.AlertRuleSettings) {
		s.Name, s.Ignored = "Apart", []*apiv1.IgnoredService{
			{Ip: "192.0.2.7", Port: 23, Note: "everywhere"},
			{Ip: "192.0.2.7", Port: 23, Note: "in the lab", AddressSpace: &apiv1.Named{Id: "lab"}},
			{Ip: "192.0.2.7", Port: 23, Note: "at home", AddressSpace: &apiv1.Named{Id: "lan"}},
		}
	})
	second := call(t, admin.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: apart}).GetRule()
	var places []string
	for _, i := range second.GetSettings().GetIgnored() {
		places = append(places, i.GetAddressSpace().GetName()+": "+i.GetNote())
	}
	if want := []string{": everywhere", "acme Lab: in the lab", "acme LAN: at home"}; !slices.Equal(places, want) {
		t.Errorf("it ignores %q, want %q", places, want)
	}
	// What the web UI gets, it can send back.
	call(t, admin.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: second.GetAlertRuleId(), Settings: second.GetSettings()})
	call(t, admin.rules().DeleteAlertRule, &apiv1.DeleteAlertRuleRequest{AlertRuleId: second.GetAlertRuleId()})

	// As long as there's a rule, its search stays what it is.
	refused(t, "deleting its search", admin.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: telnet}, connect.CodeFailedPrecondition, "an alert rule still uses this search")
	refused(t, "taking its search back", admin.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: telnet, Settings: &apiv1.SavedSearchSettings{Name: "Telnet", Query: "port:23"}},
		connect.CodeFailedPrecondition, "has to stay shared")
	for _, s := range call(t, admin.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches() {
		if used := s.GetSavedSearchId() == telnet; (s.GetAlertRules() == 1) != used {
			t.Errorf("%s has %d alert rules", s.GetSettings().GetName(), s.GetAlertRules())
		}
	}

	// It's a trigger.
	n := admin.notifications()
	channel := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("x"), Secret: hookSecret}).GetChannel().GetChannelId()
	subs := []*apiv1.Subscription{{ChannelId: channel, AllSites: true}}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: made.GetTrigger(), Subscriptions: subs})
	trigger := func() *apiv1.Trigger {
		t.Helper()
		all := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers()
		if last := all[len(all)-1]; last.GetAlertRuleId() != "" {
			return last
		}
		return nil
	}
	if diff := cmp.Diff(&apiv1.Trigger{Trigger: made.GetTrigger(), Name: "Telnet is open", AlertRuleId: id, Subscriptions: subs}, trigger(), protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Trigger{}, "revision")); diff != "" {
		t.Errorf("the trigger (-want +got):\n%s", diff)
	}

	// What it knows stays, unless it's about something else now, or nobody has looked for a while.
	ran := func() {
		f.exec(`UPDATE alert_rules SET tried_at = now(), checked_at = $1, checked_query = 'port:23', matches = 3, problem = 'x'`, noon)
	}
	update := func(what string, starts bool, change func(*apiv1.AlertRuleSettings)) {
		t.Helper()
		var before, after time.Time
		get := func(at *time.Time) {
			if err := f.pool.QueryRow(t.Context(), `SELECT updated_at FROM alert_rules`).Scan(at); err != nil {
				t.Fatal(err)
			}
		}
		get(&before)
		s := settings(change)
		got := call(t, admin.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: id, Settings: s}).GetRule()
		get(&after)
		if diff := cmp.Diff(s, got.GetSettings(), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
		var kept, due bool
		if err := f.pool.QueryRow(t.Context(), `SELECT checked_query IS NOT NULL, tried_at IS NULL FROM alert_rules`).Scan(&kept, &due); err != nil {
			t.Fatal(err)
		}
		if kept == starts || !due || !after.After(before) || got.GetProblem() != "" || (got.GetMatches() == 0) != starts || (got.GetCheckedAt() == nil) != starts {
			t.Errorf("%s: it kept what it knew: %v, it's due: %v, updated at %s after %s, and it's %v", what, kept, due, after, before, got)
		}
	}
	ran()
	update("another name", false, func(s *apiv1.AlertRuleSettings) { s.Name = "Telnet" })
	ran()
	update("nothing ignored", false, func(s *apiv1.AlertRuleSettings) { s.Ignored = nil })
	ran()
	update("turned off", false, func(s *apiv1.AlertRuleSettings) { s.Enabled = false })
	update("turned on again", true, nil)
	ran()
	update("another search", true, func(s *apiv1.AlertRuleSettings) { s.SavedSearchId = web })
	refused(t, "changing one that isn't there", admin.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: "x", Settings: settings(nil)}, connect.CodeNotFound, "alert rule")
	refused(t, "changing somebody else's", other.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: id, Settings: settings(func(s *apiv1.AlertRuleSettings) { s.SavedSearchId = foreign })},
		connect.CodeNotFound, "alert rule")
	refused(t, "deleting somebody else's", other.rules().DeleteAlertRule, &apiv1.DeleteAlertRuleRequest{AlertRuleId: id}, connect.CodeNotFound, "alert rule")

	call(t, admin.rules().DeleteAlertRule, &apiv1.DeleteAlertRuleRequest{AlertRuleId: id})
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM notification_subscriptions WHERE trigger NOT IN ('password_guessing', 'dhcp_full')) + (SELECT count(*) FROM alert_rule_ignored)`).Scan(&left); err != nil || left != 0 || trigger() != nil {
		t.Errorf("%d rows of the rule are left, %v, and the trigger %v", left, err, trigger())
	}
	refused(t, "deleting it again", admin.rules().DeleteAlertRule, &apiv1.DeleteAlertRuleRequest{AlertRuleId: id}, connect.CodeNotFound, "alert rule")
	refused(t, "subscribing to it", n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: made.GetTrigger(), Subscriptions: subs}, connect.CodeNotFound, "no such alert rule")
	call(t, admin.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: telnet})

	f.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled) SELECT 'acme', 'r' || i, 'Rule ' || i, $1, 'new', false FROM generate_series(1, $2::integer) i`, web, maxRules)
	refused(t, "one too many", admin.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: settings(func(s *apiv1.AlertRuleSettings) { s.SavedSearchId = web })}, connect.CodeResourceExhausted, "100")
}

func TestIntegrationPreviewOfAnAlertRule(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.organizations()
	admin := f.as("acme-admin")
	ssh := func(ip string, ago time.Duration) indexer.Service {
		return indexer.Service{Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", IP: ip, SpaceID: "lan", FirstSeen: noon.Add(-100 * time.Hour), LastSeen: noon.Add(-ago)}
	}
	devices := []indexer.Device{
		searchable("other", "foreign", 0, func(d *indexer.Device) { d.Services = []indexer.Service{ssh("192.0.2.200", 0)} }),
		searchable("acme", "tv", 0, func(d *indexer.Device) { d.Bindings = []indexer.Binding{has(lan, "192.0.2.100", true)} }),
	}
	for i := range maxExamples + 5 {
		devices = append(devices, searchable("acme", fmt.Sprintf("d%02d", i), 0, func(d *indexer.Device) {
			d.Names = []indexer.Name{{Name: fmt.Sprintf("host%02d", i), Source: "dhcp"}}
			d.Bindings = []indexer.Binding{has(lan, fmt.Sprintf("192.0.2.%d", i+1), true)}
			d.Services = []indexer.Service{ssh(fmt.Sprintf("192.0.2.%d", i+1), time.Duration(i)*time.Minute)}
		}))
	}
	x.store(devices...)
	search := admin.save("SSH", "port:22", true)

	got := call(t, admin.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: search, Ignored: []*apiv1.IgnoredService{{Ip: "192.0.2.1", Port: 22, AddressSpace: &apiv1.Named{Id: "lan"}}, {Ip: "192.0.2.2", Port: 23}, {Ip: "192.0.2.3", AddressSpace: &apiv1.Named{Id: "lab"}}}})
	if !got.GetServices() || got.GetMatches() != maxExamples+4 || got.GetIgnored() != 1 || len(got.GetExamples()) != maxExamples {
		t.Fatalf("the preview has %d matches, %d ignored, %d examples", got.GetMatches(), got.GetIgnored(), len(got.GetExamples()))
	}
	want := &apiv1.RuleMatch{Device: &apiv1.Named{Id: "d01", Name: "host01"}, Ip: "192.0.2.2", Port: 22, Transport: "tcp", Protocol: "ssh", AddressSpace: &apiv1.Named{Id: "lan", Name: "LAN"}}
	if diff := cmp.Diff(want, got.GetExamples()[0], protocmp.Transform()); diff != "" {
		t.Errorf("the last seen one (-want +got):\n%s", diff)
	}
	got = call(t, admin.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: admin.save("TV", "ip:192.0.2.100 -port:22", true)})
	if diff := cmp.Diff(&apiv1.PreviewAlertRuleResponse{Matches: 1, Examples: []*apiv1.RuleMatch{{Device: &apiv1.Named{Id: "tv"}, Ip: "192.0.2.100", AddressSpace: &apiv1.Named{Id: "lan", Name: "LAN"}}}}, got, protocmp.Transform()); diff != "" {
		t.Errorf("a preview of devices (-want +got):\n%s", diff)
	}
	refused(t, "an address that isn't one", admin.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: search, Ignored: []*apiv1.IgnoredService{{Ip: "x"}}}, connect.CodeInvalidArgument, "")
	refused(t, "a search that isn't there", admin.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: "x"}, connect.CodeNotFound, "shared search")

	// What the notifier makes of the same rule shows up here.
	rule := call(t, admin.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{
		Name: "SSH", SavedSearchId: search, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: true, Ignored: []*apiv1.IgnoredService{{Ip: "192.0.2.1"}},
	}}).GetRule()
	runner := &rules.Runner{Pool: f.pool, Index: rules.Index{Client: x.os, Name: x.name}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: f.clock.now}
	if err := runner.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := call(t, admin.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0]
	wanted := proto.Clone(rule).(*apiv1.AlertRule)
	wanted.CheckedAt, wanted.Matches = after.GetCheckedAt(), maxExamples+4
	if diff := cmp.Diff(wanted, after, protocmp.Transform()); diff != "" || after.GetCheckedAt() == nil || rule.GetSettings().GetRepeatHours() != defaultRepeat {
		t.Errorf("after the first look (-want +got):\n%s", diff)
	}

	// A device with more services than the index holds: nobody can tell whether that's all of them.
	x.store(searchable("acme", "busy", 0, func(d *indexer.Device) {
		for port := range 4001 {
			s := ssh("192.0.2.201", 0)
			s.Port = port + 1
			d.Services = append(d.Services, s)
		}
	}))
	if got := call(t, admin.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: admin.save("Open", "source:active", true)}); got.GetIncompleteDevices() != 1 || got.GetMatches() != 4000+maxExamples+5 {
		t.Errorf("with a crowded device, the preview has %d matches, and %d devices are incomplete", got.GetMatches(), got.GetIncompleteDevices())
	}
	call(t, admin.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: rule.GetAlertRuleId(), Settings: &apiv1.AlertRuleSettings{
		Name: "SSH", SavedSearchId: admin.save("Everything", "transport:tcp", true), Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: true,
	}})
	if err := runner.Check(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after := call(t, admin.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0]; after.GetIncompleteDevices() != 1 || after.GetProblem() != "" {
		t.Errorf("the rule says %v", after)
	}

	without := newFixture(t)
	without.organizations()
	b := without.as("acme-admin")
	refused(t, "without an index", b.rules().PreviewAlertRule, &apiv1.PreviewAlertRuleRequest{SavedSearchId: b.save("SSH", "port:22", true)}, connect.CodeUnavailable, "no search index")
}
