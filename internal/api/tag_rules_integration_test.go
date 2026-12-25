//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/notifier/autotags"
	"github.com/melonsmasher/panoptes/internal/notifier/rules"
)

func (b *browser) tagRules() apiv1connect.TagRuleServiceClient {
	return apiv1connect.NewTagRuleServiceClient(b, b.f.web.URL)
}

func gives(tag, search string) *apiv1.TagRuleSettings {
	return &apiv1.TagRuleSettings{Tag: tag, Query: search, Enabled: true}
}

// plant is an organization with devices that have ports open, and the loop that gives them tags.
type plant struct {
	*fixture
	x    *index
	loop *autotags.Runner
}

func newPlant(t *testing.T) *plant {
	t.Helper()
	x := newIndex(t)
	f := newFixture(t, func(c *Config) { c.Search, c.Index = x.os, x.name })
	f.networks()
	p := &plant{f, x, &autotags.Runner{Pool: f.pool, Index: rules.Index{Client: x.os, Name: x.name}, Log: slog.New(slog.DiscardHandler), Now: f.clock.now}}
	return p
}

// open has a device with a port, in the database and the index.
func (p *plant) open(port int, ids ...string) {
	p.t.Helper()
	for _, id := range ids {
		p.device("acme", id, "active")
	}
	p.listens(port, ids...)
}

// listens has the index hear that devices have a port open.
func (p *plant) listens(port int, ids ...string) {
	p.t.Helper()
	var devices []indexer.Device
	for _, id := range ids {
		devices = append(devices, indexer.Device{State: indexer.State{Key: indexer.Key{OrgID: "acme", DeviceID: id}, Version: 1}, FirstSeen: noon, LastSeen: noon,
			Services: []indexer.Service{{Port: port, Transport: "tcp", Source: "active", FirstSeen: noon, LastSeen: noon}}})
	}
	p.x.store(devices...)
}

func (p *plant) check() {
	p.t.Helper()
	p.clock.advance(time.Minute)
	if err := p.loop.Check(context.Background()); err != nil {
		p.t.Fatal(err)
	}
}

func few(d *apiv1.PreviewTagRuleResponse_Devices) string {
	var ids []string
	for _, n := range d.GetDevices() {
		ids = append(ids, n.GetId())
	}
	return fmt.Sprintf("%d %s", d.GetTotal(), strings.Join(ids, ","))
}

func (p *plant) wantPreview(what string, r *apiv1.PreviewTagRuleRequest, finds uint32, gain, lose string) {
	p.t.Helper()
	got := call(p.t, p.as("acme-admin").tagRules().PreviewTagRule, r)
	if got.GetFinds() != finds || few(got.GetGain()) != gain || few(got.GetLose()) != lose {
		p.t.Errorf("%s: finds %d, gain %s, lose %s, want %d, %s, %s", what, got.GetFinds(), few(got.GetGain()), few(got.GetLose()), finds, gain, lose)
	}
}

// tags are the tags that a device's page has, with the rules that they're from.
func (p *plant) tags(id string) string {
	p.t.Helper()
	d := call(p.t, p.as("acme-member").devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: id}).GetDevice()
	out := strings.Join(d.GetRuleTags(), ",")
	for _, t := range d.GetAutomaticTags() {
		out += fmt.Sprintf(" [%s %s %v]", t.GetTag(), t.GetQuery(), t.GetDeclined())
	}
	return out
}

func TestIntegrationAutomaticTags(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.open(502, "a", "b")
	p.open(102, "c")
	admin, editor := p.as("acme-admin"), p.as("acme-member")

	p.wantPreview("a new one", &apiv1.PreviewTagRuleRequest{Settings: gives("industrial", "port:502")}, 2, "2 a,b", "0 ")
	rule := call(t, admin.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives(" industrial ", "port:502")}).GetRule()
	if !rule.GetUnderway() || rule.GetSettings().GetTag() != "industrial" || rule.CheckedAt != nil {
		t.Errorf("the new one is %v", rule)
	}
	p.check()
	if got, want := p.tags("a"), "industrial [industrial port:502 false]"; got != want {
		t.Errorf("its page says %q, want %q", got, want)
	}
	id := rule.GetTagRuleId()
	p.wantPreview("the same", &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: gives("Industrial", "port:502")}, 2, "0 ", "0 ")
	p.wantPreview("another search", &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: gives("industrial", "port:102")}, 1, "1 c", "2 a,b")
	p.wantPreview("another tag", &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: gives("plc", "port:502")}, 2, "2 a,b", "2 a,b")
	p.wantPreview("off", &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: &apiv1.TagRuleSettings{Tag: "industrial", Query: "port:502"}}, 0, "0 ", "2 a,b")

	// Not this one. That's said by an editor, and kept when the tag gets another name.
	call(t, editor.tagRules().SetTagRuleException, &apiv1.SetTagRuleExceptionRequest{TagRuleId: id, DeviceId: "a", Excepted: true})
	if got, want := p.tags("a"), " [industrial port:502 true]"; got != want {
		t.Errorf("its page says %q, want %q", got, want)
	}
	if v := call(t, editor.tagRules().ListTagRules, &apiv1.ListTagRulesRequest{}).GetRules()[0]; v.GetDevices() != 1 || v.GetExceptions() != 1 || v.GetUnderway() || v.CheckedAt == nil {
		t.Errorf("the list has %v", v)
	}
	p.wantPreview("without the exception", &apiv1.PreviewTagRuleRequest{Settings: gives("other", "port:502")}, 2, "2 a,b", "0 ")
	p.wantPreview("with it", &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: gives("other", "port:502")}, 1, "1 b", "1 b")

	// Another rule gives the same tag, so whoever has it from both doesn't lose it.
	second := call(t, admin.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("INDUSTRIAL", "port:502 OR port:102")}).GetRule().GetTagRuleId()
	p.check()
	p.wantPreview("deleting the first", &apiv1.PreviewTagRuleRequest{TagRuleId: id}, 0, "0 ", "0 ")
	p.wantPreview("deleting the second", &apiv1.PreviewTagRuleRequest{TagRuleId: second}, 0, "0 ", "2 a,c")
	call(t, admin.tagRules().DeleteTagRule, &apiv1.DeleteTagRuleRequest{TagRuleId: second})
	refused(t, "deleting it twice", admin.tagRules().DeleteTagRule, &apiv1.DeleteTagRuleRequest{TagRuleId: second}, connect.CodeNotFound, "no such")

	renamed := call(t, admin.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: id, Settings: gives("plc", "port:502")}).GetRule()
	if renamed.GetTagRuleId() == id || renamed.GetExceptions() != 1 {
		t.Errorf("with another name, it's %v", renamed)
	}
	p.check()
	if a, b, c := p.tags("a"), p.tags("b"), p.tags("c"); a != " [plc port:502 true]" || b != "plc [plc port:502 false]" || c != "" {
		t.Errorf("the pages say %q, %q and %q", a, b, c)
	}
	if n := len(call(t, admin.tagRules().ListTagRules, &apiv1.ListTagRulesRequest{}).GetRules()); n != 1 {
		t.Errorf("there are %d rules", n)
	}

	// A change that changes nothing starts nothing over.
	same := call(t, admin.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: renamed.GetTagRuleId(), Settings: gives("plc", " port:502 ")}).GetRule()
	if same.GetUnderway() {
		t.Error("it starts over, although nothing is different")
	}
	call(t, editor.tagRules().SetTagRuleException, &apiv1.SetTagRuleExceptionRequest{TagRuleId: renamed.GetTagRuleId(), DeviceId: "a"})
	p.check()
	if got := p.tags("a"); got != "plc [plc port:502 false]" {
		t.Errorf("once it can again: %q", got)
	}
	list := call(t, editor.tagRules().ListTagRuleDevices, &apiv1.ListTagRuleDevicesRequest{TagRuleId: renamed.GetTagRuleId()})
	if list.GetTotal() != 2 || list.GetDevices()[0].GetDevice().GetId() != "a" || list.GetDevices()[0].Since == nil {
		t.Errorf("the devices are %v", list)
	}
}

func TestIntegrationAutomaticTagsRefuse(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.viewer()
	b := p.as("acme-admin")
	for name, c := range map[string]struct {
		set  *apiv1.TagRuleSettings
		says string
	}{
		"no tag": {gives(" ", "port:1"), "characters"}, "Panoptes's own": {gives("Database", "port:1"), "itself"}, "no search": {gives("x", " "), "every device"},
		"a mistake": {gives("x", "port:x"), "mistake"}, "a tag": {gives("x", "port:1 OR tag:y"), "can't use tag:"}, "everything": {gives("x", "-all:y"), "can't use all:"},
		"a plain word": {gives("x", `port:1 OR -"big plant"`), `write name:"big plant" for what a device is called, or service.text:"big plant" for what a service says. A plain word`},
	} {
		refused(t, name, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: c.set}, connect.CodeInvalidArgument, c.says)
		refused(t, name, b.tagRules().PreviewTagRule, &apiv1.PreviewTagRuleRequest{Settings: c.set}, connect.CodeInvalidArgument, c.says)
	}
	refused(t, "an editor", p.as("acme-member").tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("x", "port:1")}, connect.CodePermissionDenied, "administrator")
	refused(t, "a viewer", p.as("acme-viewer").tagRules().SetTagRuleException, &apiv1.SetTagRuleExceptionRequest{}, connect.CodePermissionDenied, "editor")
	rule := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("x", "port:1")}).GetRule().GetTagRuleId()
	refused(t, "no such device", b.tagRules().SetTagRuleException, &apiv1.SetTagRuleExceptionRequest{TagRuleId: rule, DeviceId: "nobody", Excepted: true}, connect.CodeNotFound, "nobody")
	refused(t, "another organization", p.as("other-admin").tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: rule, Settings: gives("x", "port:1")}, connect.CodeNotFound, "no such")
	p.exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, meaning) SELECT 'acme', 'r' || n, 'x', 'port:1', 'port:1', true, 2 FROM generate_series(2, $1) n`, autotags.Most)
	refused(t, "too many", b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("x", "port:1")}, connect.CodeFailedPrecondition, "50")
}

// Neither an automatic tag nor an alert rule can come to leave out what the other one is about, whichever is first.
func TestIntegrationAutomaticTagsAndAlerts(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	b := p.as("acme-admin")
	search := func(name, text string) string {
		return call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: name, Query: text, Shared: true}}).GetSearch().GetSavedSearchId()
	}
	alert := func(search string, on bool) *apiv1.AlertRuleSettings {
		return &apiv1.AlertRuleSettings{Name: "Telnet", SavedSearchId: search, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: on}
	}
	telnet, all := search("Telnet", "port:23 -tag:approved"), search("All telnet", "port:23")
	rule := call(t, b.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: alert(telnet, true)}).GetRule().GetAlertRuleId()
	refused(t, "a tag that's left out", b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("Approved", "port:80")}, connect.CodeFailedPrecondition, "Telnet")
	refused(t, "a look at it", b.tagRules().PreviewTagRule, &apiv1.PreviewTagRuleRequest{Settings: gives("Approved", "port:80")}, connect.CodeFailedPrecondition, "Telnet")
	off := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: &apiv1.TagRuleSettings{Tag: "approved", Query: "port:80"}}).GetRule().GetTagRuleId()
	refused(t, "switching it on", b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: off, Settings: gives("approved", "port:80")}, connect.CodeFailedPrecondition, "Telnet")

	// Without the alert, it's all right, and then it's the other way round.
	call(t, b.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: rule, Settings: alert(telnet, false)})
	call(t, b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: off, Settings: gives("approved", "port:80")})
	refused(t, "switching the alert on", b.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: rule, Settings: alert(telnet, true)}, connect.CodeFailedPrecondition, "approved")
	other := alert(telnet, true)
	other.Name = "Another"
	refused(t, "another alert", b.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: other}, connect.CodeFailedPrecondition, "approved")
	call(t, b.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: rule, Settings: alert(all, true)})
	change := &apiv1.UpdateSavedSearchRequest{SavedSearchId: all, Settings: &apiv1.SavedSearchSettings{Name: "All telnet", Query: "port:23 -tag:approved", Shared: true}}
	refused(t, "the search of an alert", b.saved().UpdateSavedSearch, change, connect.CodeFailedPrecondition, "approved")
	call(t, b.rules().UpdateAlertRule, &apiv1.UpdateAlertRuleRequest{AlertRuleId: rule, Settings: alert(all, false)})
	call(t, b.saved().UpdateSavedSearch, change)
	if !slices.ContainsFunc(call(t, b.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches(), func(s *apiv1.SavedSearch) bool { return s.GetSettings().GetQuery() == "port:23 -tag:approved" }) {
		t.Error("the search wasn't changed")
	}
}

// The device's page says for how long the search hasn't found it. Rules that are on their way out don't count for who'd get a tag.
func TestIntegrationAutomaticTagsThatGo(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.open(502, "a", "b")
	b := p.as("acme-admin")
	id := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("plc", "port:502")}).GetRule().GetTagRuleId()
	p.check()
	p.exec(`UPDATE tag_rule_matches SET missed = 3 * 86400 WHERE device_id = 'a'`)
	missed := func(device string) time.Duration {
		tags := call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: device}).GetDevice().GetAutomaticTags()
		if len(tags) != 1 {
			t.Fatalf("%s has %v", device, tags)
		}
		if tags[0].Missed == nil {
			return 0
		}
		return tags[0].GetMissed().AsDuration()
	}
	if a, b := missed("a"), missed("b"); a != 72*time.Hour || b != 0 {
		t.Errorf("they weren't found for %v and %v", a, b)
	}
	// Only the capitals are different, and the pages show that too.
	id = call(t, b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: id, Settings: gives("PLC", "port:502")}).GetRule().GetTagRuleId()
	heard := func() (n int) {
		if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM outbox WHERE subject LIKE 'idx.acme.%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := heard()
	p.check()
	if got, n := p.tags("b"), heard()-before; got != "PLC [PLC port:502 false]" || n < 2 {
		t.Errorf("in capitals, the page says %q, and the index hears of %d changes", got, n)
	}
	// One with a problem isn't being changed. It stands still.
	p.exec(`UPDATE tag_rules SET problem = 'x', settled = false`)
	if r := call(t, b.tagRules().ListTagRules, &apiv1.ListTagRulesRequest{}).GetRules()[0]; r.GetUnderway() || r.GetProblem() != "x" {
		t.Errorf("with a problem, it's %v", r)
	}
	call(t, b.tagRules().DeleteTagRule, &apiv1.DeleteTagRuleRequest{TagRuleId: id})
	p.wantPreview("before the old one is gone", &apiv1.PreviewTagRuleRequest{Settings: gives("plc", "port:502")}, 2, "2 a,b", "0 ")
}

// Somebody says "not this one" while a rule gets another name. It goes for the new one as well.
func TestIntegrationNotThisOneDuringARename(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.open(502, "a", "b")
	b := p.as("acme-admin")
	id := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("industrial", "port:502")}).GetRule().GetTagRuleId()
	p.check()
	if err := p.meanwhile(`WITH rule AS (SELECT 1 FROM tag_rules WHERE rule_id = $1 FOR UPDATE)
		INSERT INTO tag_rule_exceptions (org_id, rule_id, device_id, excepted_by, excepted_at) SELECT 'acme', $1, 'a', (SELECT min(user_id) FROM users WHERE org_id = 'acme'), $2 FROM rule`, []any{id, noon}, func() error {
		_, err := b.tagRules().UpdateTagRule(t.Context(), connect.NewRequest(&apiv1.UpdateTagRuleRequest{TagRuleId: id, Settings: gives("plc", "port:502")}))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	p.check()
	if a, b := p.tags("a"), p.tags("b"); a != " [plc port:502 true]" || b != "plc [plc port:502 false]" {
		t.Errorf("the pages say %q and %q", a, b)
	}
}

// Whoever changes an alert rule locks the organization and then its search. Whoever changes the search has to do the same, or
// each waits for the other.
func TestIntegrationASearchAndItsAlertAtOnce(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	b := p.as("acme-admin")
	set := func(q string) *apiv1.SavedSearchSettings {
		return &apiv1.SavedSearchSettings{Name: "Telnet", Query: q, Shared: true}
	}
	id := call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: set("port:23")}).GetSearch().GetSavedSearchId()
	call(t, b.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{Name: "Telnet", SavedSearchId: id, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Enabled: true}})
	tx, err := p.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := takeTurns(t.Context(), tx, "acme"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: id, Settings: set("port:2323")}))
		done <- err
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var waits bool
		if err := p.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0)`).Scan(&waits); err != nil {
			t.Fatal(err)
		}
		if waits {
			break
		}
		if time.Since(start) > 20*time.Second {
			t.Fatal("the change of the search doesn't wait")
		}
	}
	if _, err := tx.Exec(t.Context(), `SET LOCAL lock_timeout = '2s'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sharedSearch(t.Context(), tx, "acme", id); err != nil {
		t.Errorf("the search is locked by somebody who waits for the organization: %v", err)
	}
	_ = tx.Rollback(t.Context())
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A key that can't search by something doesn't learn it from a tag either: not from the tag on a device, and not by asking
// who has it.
func TestIntegrationKeysDontLearnFromAutomaticTags(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.device("acme", "a", "active")
	p.bind("acme", "a", "lan", "192.0.2.7", noon.Add(-time.Hour), "", time.Time{})
	p.exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, settled, meaning) VALUES
		('acme', 'r1', 'web', 'port:80', 'port:80', true, true, 2), ('acme', 'r2', 'Urgent', 'vuln.kev:true', 'vuln.kev:true', true, true, 2),
		('acme', 'r3', 'mentioned', 'note:spare', 'note:spare', true, true, 2), ('acme', 'r4', 'shot', 'has_screenshot:true', 'has_screenshot:true', true, true, 2),
		('acme', 'r5', 'changed', 'port:80', 'port:80', true, false, 2), ('acme', 'r6', 'waiting', 'port:80', 'port:80', true, true, 2)`)
	p.exec(`INSERT INTO tag_rule_matches (org_id, rule_id, device_id, since, missed) SELECT org_id, rule_id, 'a', $1, CASE WHEN rule_id = 'r6' THEN $2 ELSE 0 END FROM tag_rules`, noon, int(autotags.KeepFor.Seconds()))
	devices, err := indexer.NewPostgres(p.pool).Devices(t.Context(), []indexer.Key{{OrgID: "acme", DeviceID: "a"}})
	if err != nil {
		t.Fatal(err)
	}
	// The index still has a tag whose rule is gone already.
	devices[0].GivenTags = append(devices[0].GivenTags, "gone")
	p.x.store(devices...)

	keys := p.as("acme-admin").keys()
	const services, vulnerabilities = apiv1.LookupGroup_LOOKUP_GROUP_SERVICES, apiv1.LookupGroup_LOOKUP_GROUP_VULNERABILITIES
	for _, c := range []struct{ vulns, notes bool }{{false, false}, {true, false}, {false, true}, {true, true}} {
		want := []string{"web"}
		if c.vulns {
			want = append(want, "Urgent")
		}
		if c.notes {
			want = append(want, "mentioned")
		}
		slices.Sort(want)
		what := fmt.Sprintf("a key (vulnerabilities %v, notes %v)", c.vulns, c.notes)
		_, secret := p.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: c.vulns, Notes: c.notes})
		if got := p.script(secret, "search", asking("")); len(got.body.Devices) != 1 || !slices.Equal(got.body.Devices[0].RuleTags, want) {
			t.Errorf("%s searches and gets %s, want %q", what, got.raw, want)
		}
		if got := p.script(secret, "devices/a", nil); !slices.Equal(got.body.Device.RuleTags, want) {
			t.Errorf("%s gets the device %s, want %q", what, got.raw, want)
		}
		export := p.script(secret, "search/export", asking("")).raw
		for _, tag := range []string{"web", "Urgent", "mentioned", "shot", "changed", "waiting", "gone"} {
			sees := slices.Contains(want, tag)
			if strings.Contains(export, tag) != sees {
				t.Errorf("%s exports %s, with %s: %v", what, export, tag, !sees)
			}
			if tag == "waiting" || tag == "gone" {
				continue // these rules could be asked for, or aren't there any more
			}
			for _, q := range []string{"tag:" + strings.ToUpper(tag), "port:80 OR -tag:x," + tag} {
				for _, path := range []string{"search", "count", "search/export"} {
					p.clock.advance(time.Second) // for the limit
					why := map[string]string{"Urgent": "vulnerabilities, which this key", "mentioned": "notes, which this key", "shot": "no key may see", "changed": "a moment ago"}[tag]
					if got := p.script(secret, path, asking(q)); (got.status == 200) != sees || !sees && (got.body.Error.Code != "filter_not_allowed" || !strings.Contains(got.body.Error.Message, why)) {
						t.Errorf("%s asks %s for %s: %d %s", what, path, q, got.status, got.raw)
					}
				}
			}
		}
		if c.notes {
			continue // lookups have none
		}
		groups := []apiv1.LookupGroup{services}
		if c.vulns {
			groups = append(groups, vulnerabilities)
		}
		made := call(t, keys.CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "siem", AddressSpaceIds: []string{"lan", "lab"}, Groups: groups})
		if got := p.ask(made.GetSecret(), "/192.0.2.7", "", nil); len(got.body.Results) != 1 || !slices.Equal(got.body.Results[0].RuleTags, want) {
			t.Errorf("%s looks an address up and gets %s, want %q", what, got.raw, want)
		}
	}
}

// A rule went by vulnerabilities, and goes by a port now. Whoever the index can't tell about still has the tag from before. Until
// that's over, a key that may not see vulnerabilities neither sees it there nor finds them by it.
func TestIntegrationKeysWaitForWhatARuleWasBefore(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	p.open(80, "b")
	p.device("acme", "a", "active") // the index doesn't have it
	p.exec(`INSERT INTO tag_rules (org_id, rule_id, tag, query, normalized, enabled, settled, meaning) VALUES ('acme', 'r1', 'urgent', 'vuln.kev:true', 'vuln.kev:true', true, true, 2)`)
	p.exec(`INSERT INTO tag_rule_matches (org_id, rule_id, device_id, since) VALUES ('acme', 'r1', 'a', $1)`, noon)
	_, secret := p.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	call(t, p.as("acme-admin").tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: "r1", Settings: gives("urgent", "port:80")})
	for range 2 {
		p.check()
		if got := p.tags("a"); got != "urgent [urgent port:80 false]" {
			t.Fatalf("for people, it has %q", got)
		}
		if got := p.script(secret, "count", asking("tag:urgent")); got.status != 403 || !strings.Contains(got.body.Error.Message, "isn't clear yet") {
			t.Errorf("a script asks for the tag: %d %s", got.status, got.raw)
		}
		if got := p.script(secret, "devices/a", nil); len(got.body.Device.RuleTags) != 0 {
			t.Errorf("a script sees %q", got.body.Device.RuleTags)
		}
		if got := p.script(secret, "devices/b", nil); !slices.Equal(got.body.Device.RuleTags, []string{"urgent"}) {
			t.Errorf("on one that has it for its port, a script sees %q", got.body.Device.RuleTags)
		}
		p.clock.advance(10 * time.Minute)
	}
	p.listens(22, "a")
	p.check()
	if got := p.script(secret, "count", asking("tag:urgent")); got.status != 200 {
		t.Errorf("once that's clear, a script gets %d %s", got.status, got.raw)
	}
	if got := p.tags("a"); got != "" {
		t.Errorf("once that's clear, it has %q", got)
	}
}

// Whoever makes a rule that some keys can't search by hears that they can't search for its tag any more.
func TestIntegrationAutomaticTagsShutOutKeys(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	b := p.as("acme-admin")
	wants := func(what, id string, set *apiv1.TagRuleSettings, want ...apiv1.ShutOut) {
		t.Helper()
		if got := call(t, b.tagRules().PreviewTagRule, &apiv1.PreviewTagRuleRequest{TagRuleId: id, Settings: set}).GetShutOut(); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", what, got, want)
		}
	}
	const vulns, notes, every = apiv1.ShutOut_SHUT_OUT_WITHOUT_VULNERABILITIES, apiv1.ShutOut_SHUT_OUT_WITHOUT_NOTES, apiv1.ShutOut_SHUT_OUT_EVERY_KEY
	wants("without any keys", "", gives("urgent", "vuln.kev:true"))
	p.device("acme", "a", "active")
	p.exec(`INSERT INTO device_tags (org_id, device_id, tag, created_at) VALUES ('acme', 'a', 'Approved', $1)`, noon)
	wants("a tag that people give", "", gives("approved", "vuln.kev:true"), vulns)
	wants("a tag that people give, and what every key can search by", "", gives("approved", "port:80"))

	_, secret := p.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Notes: true})
	wants("a key without vulnerabilities", "", gives("urgent", "port:80 OR has_vuln:true"), vulns)
	wants("it may see notes", "", gives("urgent", "note:spare"))
	wants("what no key can search by", "", gives("urgent", "has_screenshot:true"), every)
	off := gives("urgent", "vuln.kev:true")
	off.Enabled = false
	wants("one that's off", "", off)
	p.scriptKey("acme", &apiv1.CreateScriptKeyRequest{Vulnerabilities: true})
	wants("one key without each", "", gives("urgent", "has_vuln:true note:spare"), vulns, notes)
	p.scriptKey("other", &apiv1.CreateScriptKeyRequest{})

	id := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("urgent", "vuln.kev:true")}).GetRule().GetTagRuleId()
	wants("it's like that already", id, gives("urgent", "has_vuln:true"))
	wants("another rule does it already", "", gives("Urgent", "has_vuln:true"))
	wants("notes are new", id, gives("urgent", "has_vuln:true note:spare"), notes)
	wants("the tag is new", id, gives("patch now", "vuln.kev:true"), vulns)

	// While it's on, a script can't ask for the tag. Once it's off, and nobody has the tag any more, it can.
	asks := func() int { return p.script(secret, "count", asking("tag:urgent")).status }
	p.check()
	if got := asks(); got != 403 {
		t.Errorf("while it's on, a script gets %d", got)
	}
	call(t, b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: id, Settings: off})
	p.check()
	if got := asks(); got != 200 {
		t.Errorf("once it's off, a script gets %d", got)
	}
}

// The loop gives a tag, and takes it off again, while ingest works on the same devices. Each of the two takes many locks.
func TestIntegrationAutomaticTagsDuringIngest(t *testing.T) {
	t.Parallel()
	p := newPlant(t)
	const count = 200
	hosts, at := make([]host, count), p.clock.now().Add(-time.Hour)
	for n := range hosts {
		hosts[n] = host{mac: fmt.Sprintf("00:00:5e:00:53:%02x", n), ip: fmt.Sprintf("10.0.1.%d", n+1)}
	}
	p.sees("acme", at, hosts...)
	keys := make([]indexer.Key, count)
	for n, h := range hosts {
		keys[n] = indexer.Key{OrgID: "acme", DeviceID: p.having("acme", h.mac)}
	}
	devices, err := indexer.NewPostgres(p.pool).Devices(t.Context(), keys)
	if err != nil {
		t.Fatal(err)
	}
	p.x.store(devices...)
	stop := make(chan struct{})
	var ingest sync.WaitGroup
	for worker := range 2 {
		ingest.Go(func() {
			for n := 1; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				p.sees("acme", at.Add(time.Duration(2*n+worker)*time.Second), slices.Concat(hosts[n%count:], hosts[:n%count])...)
			}
		})
	}
	b := p.as("acme-admin")
	rule := call(t, b.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: gives("lab", "net:10.0.1.0/24")}).GetRule().GetTagRuleId()
	have := func() (n int) {
		if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM tag_rule_matches`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for round := range 5 {
		p.check()
		if n := have(); n != count {
			t.Fatalf("round %d: %d devices have the tag", round, n)
		}
		off := gives("lab", "net:10.0.1.0/24")
		off.Enabled = false
		call(t, b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: rule, Settings: off})
		p.check()
		if n := have(); n != 0 {
			t.Fatalf("round %d: %d devices still have the tag", round, n)
		}
		call(t, b.tagRules().UpdateTagRule, &apiv1.UpdateTagRuleRequest{TagRuleId: rule, Settings: gives("lab", "net:10.0.1.0/24")})
	}
	close(stop)
	ingest.Wait()
	// Each side tries again after a deadlock, so that alone wouldn't show. Postgres counts them, once every connection has told.
	for _, c := range p.pool.AcquireAllIdle(t.Context()) {
		_, err := c.Exec(t.Context(), `SELECT pg_stat_force_next_flush()`)
		c.Release()
		if err != nil {
			t.Fatal(err)
		}
	}
	var deadlocks int
	if err := p.pool.QueryRow(t.Context(), `SELECT deadlocks FROM pg_stat_database WHERE datname = current_database()`).Scan(&deadlocks); err != nil {
		t.Fatal(err)
	}
	if deadlocks != 0 {
		t.Errorf("there were %d deadlocks", deadlocks)
	}
	var behind int
	if err := p.pool.QueryRow(t.Context(), `SELECT count(*) FROM outbox o WHERE o.subject LIKE 'idx.acme.%'`).Scan(&behind); err != nil {
		t.Fatal(err)
	}
	if behind < 2*count {
		t.Errorf("the index hears of %d changes", behind)
	}
}

// If the index runs out of time, nobody gets to see half a list, and it says what helps.
func TestIntegrationHalfAListOfWhoGetsATag(t *testing.T) {
	t.Parallel()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"timed_out": true, "hits": {"total": {"value": 1}, "hits": [{"_source": {"device_id": "a"}, "sort": ["a"]}]}}`)
	}))
	t.Cleanup(fake.Close)
	client, err := opensearch.New(opensearch.Config{URLs: []string{fake.URL}})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(c *Config) { c.Search, c.Index = client, "x" })
	f.organizations()
	refused(t, "half a list", f.as("acme-admin").tagRules().PreviewTagRule, &apiv1.PreviewTagRuleRequest{Settings: gives("plc", "port:502")}, connect.CodeFailedPrecondition, "takes too long")
}
