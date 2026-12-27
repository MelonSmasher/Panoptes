//go:build integration

package api

import (
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Somebody opens some settings, somebody else changes them, and then the first one saves. That's refused, and leaves what's
// there. With the revision that it has by now, it's saved, and so it is for a page that knows of none.
func TestIntegrationSettingsChangedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.device("acme", "dev", "active")
	a := f.as("acme-admin")
	s := a.settings()
	telnet := a.save("Telnet", "port:23", true)
	rule := call(t, a.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{Name: "R", SavedSearchId: telnet, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW}}).GetRule().GetAlertRuleId()
	hook := call(t, a.notifications().CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("x"), Secret: hookSecret}).GetChannel().GetChannelId()
	site := call(t, s.CreateSite, &apiv1.CreateSiteRequest{Name: "Annex"}).GetSite().GetSiteId()
	space := call(t, s.CreateAddressSpace, &apiv1.CreateAddressSpaceRequest{Name: "Far"}).GetAddressSpace().GetAddressSpaceId()
	away := call(t, s.CreateExclusion, &apiv1.CreateExclusionRequest{Cidr: "192.0.2.9"}).GetExclusion().GetExclusionId()
	rng := call(t, s.CreateRange, &apiv1.CreateRangeRequest{Settings: onVLAN("east", "vlan7", "10.7.0.0/24")}).GetRange().GetRangeId()
	guests := call(t, s.MarkVisitorNetwork, &apiv1.MarkVisitorNetworkRequest{AddressSpaceId: "lan", Cidr: "10.7.0.0/24"}).GetNetwork().GetVisitorNetworkId()
	printers := call(t, a.infrastructure().CreateSingleSnmpLogin, &apiv1.CreateSingleSnmpLoginRequest{Name: "Printers", Access: v2c(hush, nil)}).GetLogin().GetLoginId()
	f.exec(`INSERT INTO workers (org_id, worker_id, name, checked_at, places) VALUES ('acme', 'scanner', 'Scanner', $1, 4)`, f.clock.now())
	f.exec(`INSERT INTO worker_address_spaces (org_id, worker_id, address_space_id) VALUES ('acme', 'scanner', 'lan')`)
	tags := call(t, a.tagRules().CreateTagRule, &apiv1.CreateTagRuleRequest{Settings: &apiv1.TagRuleSettings{Tag: "old", Query: "port:23", Enabled: true}}).GetRule().GetTagRuleId()
	v3 := func(secret string) *apiv1.SnmpAccess {
		return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: "reader", AuthProtocol: "sha256", AuthPassphrase: secret, PrivProtocol: "aes128", PrivPassphrase: secret}}}
	}
	login := call(t, a.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Core", Access: v3("first-passphrase-16")}).GetLogin().GetLoginId()
	mgmt := call(t, a.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: &apiv1.ManagementNetworkSettings{Cidr: "10.9.0.0/26", AddressSpaceId: "lan", SiteId: "hq", LoginIds: []string{login}, EyeIds: []string{"east"}}}).GetNetwork().GetManagementNetworkId()
	sw := call(t, a.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: &apiv1.InfrastructureSettings{Name: "sw-a", Address: "10.9.0.5", Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"},
		Access:   v3("own-passphrase-16"),
	}).GetDevice().GetInfrastructureDeviceId()

	settings := func() *apiv1.GetSettingsResponse { return call(t, s.GetSettings, &apiv1.GetSettingsRequest{}) }
	notes := func() *apiv1.GetNotificationsResponse {
		return call(t, a.notifications().GetNotifications, &apiv1.GetNotificationsRequest{})
	}
	trigger := notes().GetTriggers()[0].GetTrigger()
	names := [3]string{"one", "two", "three"}
	for what, c := range map[string]struct {
		revision func() string
		// save changes the settings to one of three.
		save func(n int, revision string) error
	}{
		"alert rule": {func() string {
			return call(t, a.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0].GetRevision()
		}, func(n int, r string) error {
			_, err := a.rules().UpdateAlertRule(t.Context(), connect.NewRequest(&apiv1.UpdateAlertRuleRequest{AlertRuleId: rule, Revision: r, Settings: &apiv1.AlertRuleSettings{
				Name: "R", SavedSearchId: telnet, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW, Ignored: []*apiv1.IgnoredService{{Ip: "192.0.2.7", Note: names[n], AddressSpace: &apiv1.Named{Id: "lan"}}}}}))
			return err
		}},
		"channel": {func() string { return notes().GetChannels()[0].GetRevision() }, func(n int, r string) error {
			_, err := a.notifications().UpdateChannel(t.Context(), connect.NewRequest(&apiv1.UpdateChannelRequest{ChannelId: hook, Revision: r, Settings: webhookSettings(names[n])}))
			return err
		}},
		"who gets alerts": {func() string { return notes().GetTriggers()[0].GetRevision() }, func(n int, r string) error {
			_, err := a.notifications().SetSubscriptions(t.Context(), connect.NewRequest(&apiv1.SetSubscriptionsRequest{Trigger: trigger, Revision: r,
				Subscriptions: []*apiv1.Subscription{{ChannelId: hook, SiteIds: [][]string{{"hq"}, {site}, {"hq", site}}[n]}}}))
			return err
		}},
		"saved search": {func() string {
			return call(t, a.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches()[0].GetRevision()
		}, func(n int, r string) error {
			_, err := a.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: telnet, Revision: r, Settings: &apiv1.SavedSearchSettings{Name: "Telnet", Query: "port:23", Shared: true, Description: names[n]}}))
			return err
		}},
		"site": {func() string {
			return theOne(settings().GetSites(), func(x *apiv1.Site) bool { return x.GetSiteId() == site }).GetRevision()
		}, func(n int, r string) error {
			_, err := s.UpdateSite(t.Context(), connect.NewRequest(&apiv1.UpdateSiteRequest{SiteId: site, Revision: r, Name: "Annex " + names[n], AddressSpaceId: "lan"}))
			return err
		}},
		"address space": {func() string {
			return theOne(settings().GetAddressSpaces(), func(x *apiv1.AddressSpace) bool { return x.GetAddressSpaceId() == space }).GetRevision()
		}, func(n int, r string) error {
			_, err := s.UpdateAddressSpace(t.Context(), connect.NewRequest(&apiv1.UpdateAddressSpaceRequest{AddressSpaceId: space, Revision: r, Name: "Far " + names[n]}))
			return err
		}},
		"exclusion": {func() string { return settings().GetExclusions()[0].GetRevision() }, func(n int, r string) error {
			_, err := s.UpdateExclusion(t.Context(), connect.NewRequest(&apiv1.UpdateExclusionRequest{ExclusionId: away, Revision: r, Cidr: "192.0.2.9", Reason: names[n]}))
			return err
		}},
		"range": {func() string { return settings().GetRanges()[0].GetRevision() }, func(n int, r string) error {
			set := onVLAN("east", "vlan7", "10.7.0.0/24")
			set.PacketsPerSecond = uint32(20 + n) //nolint:gosec // it's small
			_, err := s.UpdateRange(t.Context(), connect.NewRequest(&apiv1.UpdateRangeRequest{RangeId: rng, Revision: r, Settings: set}))
			return err
		}},
		"visitors": {func() string {
			return call(t, s.ListVisitorNetworks, &apiv1.ListVisitorNetworksRequest{}).GetNetworks()[0].GetRevision()
		}, func(n int, r string) error {
			_, err := s.UpdateVisitorNetwork(t.Context(), connect.NewRequest(&apiv1.UpdateVisitorNetworkRequest{VisitorNetworkId: guests, Revision: r, Vlans: []uint32{uint32(n + 1)}})) //nolint:gosec // it's small
			return err
		}},
		"common ports": {func() string {
			if p := theOne(settings().GetCommonPorts(), func(x *apiv1.CommonPorts) bool { return x.GetSite().GetId() == "hq" }); p != nil {
				return p.GetRevision()
			}
			return "none"
		}, func(n int, r string) error {
			_, err := s.SetCommonPorts(t.Context(), connect.NewRequest(&apiv1.SetCommonPortsRequest{SiteId: "hq", Revision: r, Tcp: []uint32{uint32(n + 1)}})) //nolint:gosec // it's small
			return err
		}},
		"worker sites": {func() string {
			return theOne(call(t, a.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers(), func(w *apiv1.Worker) bool { return w.GetWorkerId() == "scanner" }).GetRevision()
		}, func(n int, r string) error {
			_, err := a.workers().UpdateWorker(t.Context(), connect.NewRequest(&apiv1.UpdateWorkerRequest{WorkerId: "scanner", Name: "Scanner", AddressSpaceIds: []string{"lan"}, Sites: &apiv1.WorkerSites{SiteIds: [][]string{{"hq"}, {site}, {"hq", site}}[n]}, Revision: r}))
			return err
		}},
		"eye": {func() string { return a.eye("east").GetRevision() }, func(n int, r string) error {
			_, err := a.eyes().UpdateEye(t.Context(), connect.NewRequest(&apiv1.UpdateEyeRequest{EyeId: "east", Revision: r, Name: names[n], SiteId: "hq", RoutedAddressSpaceId: "lan"}))
			return err
		}},
		"automatic tag": {func() string {
			return call(t, a.tagRules().ListTagRules, &apiv1.ListTagRulesRequest{}).GetRules()[0].GetRevision()
		}, func(n int, r string) error {
			_, err := a.tagRules().UpdateTagRule(t.Context(), connect.NewRequest(&apiv1.UpdateTagRuleRequest{TagRuleId: tags, Revision: r, Settings: &apiv1.TagRuleSettings{Tag: "old", Query: []string{"port:24", "port:25", "port:26"}[n], Enabled: true}}))
			return err
		}},
		"DHCP": {func() string {
			return call(t, a.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: rng}).GetDhcpRevision()
		}, func(n int, r string) error {
			_, err := a.addresses().SetDhcpPart(t.Context(), connect.NewRequest(&apiv1.SetDhcpPartRequest{RangeId: rng, Revision: r, Spans: []*apiv1.AddressSpan{{First: "10.7.0.10", Last: []string{"10.7.0.20", "10.7.0.21", "10.7.0.22"}[n]}}}))
			return err
		}},
		"scans": {func() string {
			return call(t, a.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}).GetSettingsRevision()
		}, func(n int, r string) error {
			_, err := a.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "dev", Revision: r, Settings: &apiv1.ScanSettings{EveryHours: uint32(30 + n)}})) //nolint:gosec // it's small
			return err
		}},
		"notes": {func() string {
			return call(t, a.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"}).GetDevice().GetEdits().GetRevision()
		}, func(n int, r string) error {
			_, err := a.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Revision: r, Notes: &names[n]}))
			return err
		}},
		"whose it is": {func() string {
			return call(t, a.whose().GetDeviceWhose, &apiv1.GetDeviceWhoseRequest{DeviceId: "dev"}).GetRevision()
		}, func(n int, r string) error {
			_, err := a.whose().SetWhose(t.Context(), connect.NewRequest(&apiv1.SetWhoseRequest{DeviceIds: []string{"dev"}, Revision: r, Person: &names[n]}))
			return err
		}},
		"login of single devices": {func() string {
			return theOne(call(t, a.infrastructure().ListSingleSnmpLogins, &apiv1.ListSingleSnmpLoginsRequest{}).GetLogins(), func(x *apiv1.SingleSnmpLogin) bool { return x.GetLoginId() == printers }).GetRevision()
		}, func(n int, r string) error {
			_, err := a.infrastructure().UpdateSingleSnmpLogin(t.Context(), connect.NewRequest(&apiv1.UpdateSingleSnmpLoginRequest{LoginId: printers, Revision: r, Name: "Printers " + names[n]}))
			return err
		}},
		"SNMP login": {func() string {
			return theOne(call(t, a.infrastructure().ListSnmpLogins, &apiv1.ListSnmpLoginsRequest{}).GetLogins(), func(x *apiv1.SnmpLogin) bool { return x.GetLoginId() == login }).GetRevision()
		}, func(n int, r string) error {
			_, err := a.infrastructure().UpdateSnmpLogin(t.Context(), connect.NewRequest(&apiv1.UpdateSnmpLoginRequest{LoginId: login, Revision: r, Name: "Core " + names[n]}))
			return err
		}},
		"management network": {func() string {
			return theOne(call(t, a.infrastructure().ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks(), func(x *apiv1.ManagementNetwork) bool { return x.GetManagementNetworkId() == mgmt }).GetRevision()
		}, func(n int, r string) error {
			cidrs := [3]string{"10.9.0.0/27", "10.9.0.32/27", "10.9.0.64/27"}
			_, err := a.infrastructure().UpdateManagementNetwork(t.Context(), connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: mgmt, Revision: r,
				Settings: &apiv1.ManagementNetworkSettings{Cidr: cidrs[n], AddressSpaceId: "lan", SiteId: "hq", LoginIds: []string{login}, EyeIds: []string{"east"}}}))
			return err
		}},
		"network gear": {func() string {
			return theOne(call(t, a.infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices(), func(x *apiv1.InfrastructureDevice) bool { return x.GetInfrastructureDeviceId() == sw }).GetRevision()
		}, func(n int, r string) error {
			_, err := a.infrastructure().UpdateInfrastructureDevice(t.Context(), connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: sw, Revision: r,
				Settings: &apiv1.InfrastructureSettings{Name: "sw-" + names[n], Address: "10.9.0.5", Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"}}))
			return err
		}},
	} {
		seen := c.revision()
		if seen == "" {
			t.Errorf("%s has no revision", what)
			continue
		}
		if again := c.revision(); again != seen {
			t.Errorf("%s has another revision each time", what)
		}
		if err := c.save(0, seen); err != nil {
			t.Errorf("%s: saving what nobody has changed: %v", what, err)
			continue
		}
		is := c.revision()
		if is == seen {
			t.Errorf("%s has the same revision after a change", what)
		}
		if err := c.save(1, seen); connect.CodeOf(err) != connect.CodeAborted {
			t.Errorf("%s: saving over somebody else's change: %v", what, err)
		}
		if got := c.revision(); got != is {
			t.Errorf("%s was changed all the same", what)
		}
		if err := c.save(1, is); err != nil {
			t.Errorf("%s: saving it anyway: %v", what, err)
		}
		if err := c.save(2, ""); err != nil {
			t.Errorf("%s: saving as an older page does: %v", what, err)
		}
		// These settings don't have a single row that everybody locks before reading the revision.
		switch what {
		case "channel", "who gets alerts", "common ports":
			t.Run(what, func(t *testing.T) {
				twoSaves(t, f, c.revision(), c.save)
			})
		}
	}

	// Another name for a site or an address space isn't a change to what goes by it.
	before := call(t, a.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0].GetRevision()
	call(t, s.UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lan", Name: "Renamed"})
	if after := call(t, a.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0].GetRevision(); after != before {
		t.Error("the rule counts as changed, but only an address space has another name")
	}
}

func waitForWrites(t *testing.T, f *fixture, done <-chan error, want int) {
	t.Helper()
	ctx := t.Context()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var waiting int
		if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND cardinality(pg_blocking_pids(pid)) > 0`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == want {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("a write finished before the writes were let through: %v", err)
		default:
		}
		if time.Since(start) > 20*time.Second {
			t.Fatalf("%d writes waiting, want %d", waiting, want)
		}
	}
}

// Hold the writes back, but let both requests read. Without taking turns they both see the same revision
// and both try to write. With it, one waits for the other before even checking the revision.
func twoSaves(t *testing.T, f *fixture, seen string, save func(int, string) error) {
	t.Helper()
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		SELECT FROM notification_channels FOR NO KEY UPDATE;
		LOCK TABLE notification_subscriptions, site_common_ports IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for n := range 2 {
		go func() { done <- save(n, seen) }()
	}
	waitForWrites(t, f, done, 2)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	first, second := <-done, <-done
	if first != nil {
		first, second = second, first
	}
	if first != nil || connect.CodeOf(second) != connect.CodeAborted {
		t.Errorf("two saves of the same revision: %v and %v, want one saved and one refused as changed", first, second)
	}
}

func theOne[T any](list []*T, is func(*T) bool) *T {
	if i := slices.IndexFunc(list, is); i >= 0 {
		return list[i]
	}
	return nil
}

// On a device's page, only what somebody changes counts. And tags are added and removed, so nobody loses one.
func TestIntegrationDeviceChangedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	a := f.as("acme-member")
	page := func() *apiv1.Edits {
		return call(t, a.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"}).GetDevice().GetEdits()
	}
	update := func(r *apiv1.UpdateDeviceRequest) error {
		r.DeviceId = "dev"
		_, err := a.devices().UpdateDevice(t.Context(), connect.NewRequest(r))
		return err
	}
	seen := page().GetRevision()
	for _, r := range []*apiv1.UpdateDeviceRequest{
		{Notes: proto.String("mine")}, {Known: proto.Bool(true)}, {Name: proto.String("Till")}, {Type: proto.String("printer")}, {Maker: proto.String("Example")}, {Model: proto.String("X1")}, {System: proto.String("windows")}, {Virtual: proto.String("no")},
	} {
		r.Revision = seen
		if err := update(r); err != nil {
			t.Errorf("%v, which nobody else has changed: %v", r, err)
		}
	}
	for _, r := range []*apiv1.UpdateDeviceRequest{
		{Notes: proto.String("other")}, {Known: proto.Bool(false)}, {Name: proto.String("other")}, {Type: proto.String("")}, {Maker: proto.String("")}, {Model: proto.String("")}, {System: proto.String("")}, {Virtual: proto.String("")},
	} {
		r.Revision = seen
		if err := update(r); connect.CodeOf(err) != connect.CodeAborted {
			t.Errorf("%v, which has changed since: %v", r, err)
		}
	}
	change := func(add, remove []string) error {
		return update(&apiv1.UpdateDeviceRequest{Revision: seen, ChangeTags: &apiv1.UpdateDeviceRequest_ChangeTags{Add: add, Remove: remove}})
	}
	for _, err := range []error{change([]string{"shop", "a"}, nil), change([]string{"alarm"}, nil), change([]string{"till", "SHOP"}, []string{"A", "gone"})} {
		if err != nil {
			t.Error(err)
		}
	}
	if got := page(); !slices.Equal(got.GetTags(), []string{"alarm", "shop", "till"}) || got.GetNotes() != "mine" || !got.GetKnown() || got.GetName() != "Till" {
		t.Errorf("it's %v", got)
	}
	if err := update(&apiv1.UpdateDeviceRequest{Tags: &apiv1.UpdateDeviceRequest_Tags{}, ChangeTags: &apiv1.UpdateDeviceRequest_ChangeTags{}}); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("both at once: %v", err)
	}
	many := make([]string, maxTags)
	for i := range many {
		many[i] = "t" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	if err := change(many, nil); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("too many: %v", err)
	}
}

// Every call that replaces settings takes a revision, or says here why it doesn't.
func TestIntegrationEveryUpdateHasARevision(t *testing.T) {
	t.Parallel()
	without := map[string]string{
		"UpdateDevices": "adds or removes one thing", "UpdatePictureSettings": "one yes or no",
	}
	protoregistry.GlobalFiles.RangeFilesByPackage("panoptes.api.v1", func(file protoreflect.FileDescriptor) bool {
		for i := range file.Services().Len() {
			for j := range file.Services().Get(i).Methods().Len() {
				m := file.Services().Get(i).Methods().Get(j)
				name := string(m.Name())
				if len(name) < 6 || name[:6] != "Update" && name != "SetSubscriptions" && name != "SetCommonPorts" && name != "SetDhcpPart" && name != "SetWhose" {
					continue
				}
				if has := m.Input().Fields().ByName("revision") != nil; has == (without[name] != "") {
					t.Errorf("%s: it has a revision: %v", name, has)
				}
			}
		}
		return true
	})
}

// Whoever is told that somebody has changed something goes looking for them. So nothing else may look like a change: another name
// that changes an order, a switch that turns out to be another device, or somebody who saves what's there already.
func TestIntegrationNobodyHasChangedAnything(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	for _, id := range []string{"sw-a", "sw-b", "sw-new"} {
		f.device("acme", id, "active")
	}
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		('acme', 'one', 'A', '192.0.2.1', 'hq', 'lan', 'sw-a'), ('acme', 'two', 'B', '192.0.2.2', 'hq', 'lan', 'sw-b')`)
	a := f.as("acme-admin")
	n := a.notifications()
	first := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	second := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("B"), Secret: hookSecret}).GetChannel().GetChannelId()
	ports := []*apiv1.SubscriptionPort{{SwitchId: "sw-a"}, {SwitchId: "sw-b"}}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Subscriptions: []*apiv1.Subscription{{ChannelId: first, AllSites: true, Ports: ports}, {ChannelId: second, AllSites: true, Ports: ports}}})
	telnet := a.save("Telnet", "port:23", true)
	call(t, a.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{Name: "R", SavedSearchId: telnet, Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW,
		Ignored: []*apiv1.IgnoredService{{Ip: "192.0.2.7", AddressSpace: &apiv1.Named{Id: "lan"}}, {Ip: "192.0.2.7", AddressSpace: &apiv1.Named{Id: "lab"}}}}})

	revisions := func() map[string]string {
		t.Helper()
		all := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{})
		out := map[string]string{"the rule": call(t, a.rules().ListAlertRules, &apiv1.ListAlertRulesRequest{}).GetRules()[0].GetRevision()}
		for _, x := range all.GetTriggers() {
			if x.GetTrigger() == "new_on_port" {
				out["who gets alerts"] = x.GetRevision()
			}
		}
		out["the channel"] = theOne(all.GetChannels(), func(c *apiv1.Channel) bool { return c.GetChannelId() == second }).GetRevision()
		return out
	}
	before := revisions()
	same := func(what string) {
		t.Helper()
		for which, is := range revisions() {
			if is != before[which] {
				t.Errorf("after %s, %s counts as changed", what, which)
			}
		}
	}
	call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: first, Settings: webhookSettings("Z")})
	same("another name for a channel, which now comes last")
	f.exec(`UPDATE infrastructure_devices SET name = 'Z' WHERE infrastructure_device_id = 'one'`)
	same("another name for a switch")
	f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-new' WHERE infrastructure_device_id = 'one'`)
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'sw-a', 'sw-new', $1)`, noon)
	same("a switch has turned out to be another device")
	// Saving with the old device ID still works after a merge.
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Revision: before["who gets alerts"],
		Subscriptions: []*apiv1.Subscription{{ChannelId: first, AllSites: true, Ports: ports}, {ChannelId: second, AllSites: true, Ports: ports}}})
	same("saving subscriptions with a merged switch's old device ID")
	f.exec(`UPDATE infrastructure_devices SET device_id = NULL WHERE infrastructure_device_id = 'one'`)
	same("nobody knows any more which device a switch is")
	// The page gets both watches even without a device ID. It can drop one deliberately, but neither
	// losing nor regaining the link between opening and saving changes what it asked to keep.
	readWatches := func() *apiv1.SetSubscriptionsRequest {
		watched := theOne(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers(), func(x *apiv1.Trigger) bool { return x.GetTrigger() == "new_on_port" })
		return &apiv1.SetSubscriptionsRequest{Trigger: watched.GetTrigger(), Revision: watched.GetRevision(), Subscriptions: watched.GetSubscriptions()}
	}
	// Older pages omitted unlinked switches and sent no revision. One that was open during the update gets them, and sends them
	// back without either ID.
	legacy := readWatches()
	legacy.Revision = ""
	legacy.Subscriptions[0].Ports = []*apiv1.SubscriptionPort{{SwitchId: "sw-b"}}
	legacy.Subscriptions[1].Ports = []*apiv1.SubscriptionPort{{}, {SwitchId: "sw-b"}}
	call(t, n.SetSubscriptions, legacy)
	same("saving from a page that could not see the unlinked switch")
	unlinked := readWatches()
	f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-new' WHERE infrastructure_device_id = 'one'`)
	call(t, n.SetSubscriptions, unlinked)
	same("saving after a switch got its device back")
	linked := readWatches()
	f.exec(`UPDATE infrastructure_devices SET device_id = NULL WHERE infrastructure_device_id = 'one'`)
	call(t, n.SetSubscriptions, linked)
	var kept int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM notification_subscription_ports WHERE org_id = 'acme' AND trigger = 'new_on_port' AND infrastructure_device_id = 'one'`).Scan(&kept); err != nil || kept != 2 {
		t.Errorf("unlinked switch port watches kept = %d (%v), want 2", kept, err)
	}
	same("saving subscriptions while one watched switch has no device")
	// Panoptes moves a worker whose sites nobody has chosen. Somebody who gives it another name meanwhile can save that.
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'mill', 'Mill', 'lan')`)
	f.exec(`INSERT INTO workers (org_id, worker_id, name, site_choice) VALUES ('acme', 'scanner', 'Scanner', 'itself')`)
	f.exec(`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'scanner', 'hq')`)
	scanner := func() string {
		return theOne(call(t, a.workers().ListWorkers, &apiv1.ListWorkersRequest{}).GetWorkers(), func(w *apiv1.Worker) bool { return w.GetWorkerId() == "scanner" }).GetRevision()
	}
	opened := scanner()
	f.exec(`DELETE FROM worker_sites WHERE worker_id = 'scanner'`)
	f.exec(`INSERT INTO worker_sites (org_id, worker_id, site_id) VALUES ('acme', 'scanner', 'mill')`)
	call(t, a.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "scanner", Name: "Other", Revision: opened})
	opened = scanner()
	call(t, a.workers().UpdateWorker, &apiv1.UpdateWorkerRequest{WorkerId: "scanner", Name: "Other", Sites: &apiv1.WorkerSites{SiteIds: []string{"hq"}}})
	if scanner() == opened {
		t.Error("somebody has chosen a worker's sites, and that doesn't count as a change")
	}

	call(t, a.settings().UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lab", Name: "zzz"})
	call(t, a.settings().UpdateAddressSpace, &apiv1.UpdateAddressSpaceRequest{AddressSpaceId: "lan", Name: "aaa"})
	same("other names for address spaces")
	f.clock.advance(time.Minute)
	call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: second, Settings: webhookSettings("B")})
	same("saving a channel as it is")

	// But a new secret is a change, and it doesn't show anywhere else.
	call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: second, Settings: webhookSettings("B"), Secret: proto.String(hookSecret + "2")})
	if revisions()["the channel"] == before["the channel"] {
		t.Error("a new secret doesn't count as a change")
	}

	removed := readWatches()
	removed.Subscriptions[0].Ports = slices.DeleteFunc(removed.Subscriptions[0].Ports, func(p *apiv1.SubscriptionPort) bool { return p.GetInfrastructureDeviceId() == "one" })
	call(t, n.SetSubscriptions, removed)
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM notification_subscription_ports WHERE org_id = 'acme' AND infrastructure_device_id = 'one'`).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("watches left after removing one unlinked switch = %d (%v), want 1", kept, err)
	}

	// Changing a shared login's name, user, protocols or secret doesn't change the switches or networks that take it, while re-entering a switch's own secret does.
	v3 := func(user, auth, priv, secret string) *apiv1.SnmpAccess {
		return &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_User_{User: &apiv1.SnmpAccess_User{Name: user, AuthProtocol: auth, AuthPassphrase: secret, PrivProtocol: priv, PrivPassphrase: secret}}}
	}
	shared := call(t, a.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Shared", Access: v3("reader", "sha256", "aes128", "first-passphrase-16")}).GetLogin()
	onShared := call(t, a.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: &apiv1.InfrastructureSettings{Name: "sw-shared", Address: "10.9.0.31", Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"},
		Access:   &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: shared.GetLoginId()}},
	}).GetDevice()
	ownSw := call(t, a.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: &apiv1.InfrastructureSettings{Name: "sw-own", Address: "10.9.0.32", Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"},
		Access:   v3("reader", "sha256", "aes128", "own-passphrase-16"),
	}).GetDevice()
	swRev := func(id string) string {
		return theOne(call(t, a.infrastructure().ListInfrastructureDevices, &apiv1.ListInfrastructureDevicesRequest{}).GetDevices(), func(x *apiv1.InfrastructureDevice) bool { return x.GetInfrastructureDeviceId() == id }).GetRevision()
	}
	loginRev := call(t, a.infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: shared.GetLoginId(), Name: "Shared renamed", Access: v3("reader-two", "sha512", "aes256", "second-passphrase-16")}).GetLogin().GetRevision()
	if loginRev == shared.GetRevision() {
		t.Error("a new login user, protocols and passphrase didn't count as a change")
	}
	if swRev(onShared.GetInfrastructureDeviceId()) != onShared.GetRevision() {
		t.Error("changing a shared login's name, user, protocols or passphrase made a switch that takes it look changed")
	}
	// Saving a switch as it is without new credentials keeps its revision, while new own credentials change it.
	call(t, a.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: ownSw.GetInfrastructureDeviceId(), Settings: ownSw.GetSettings()})
	if swRev(ownSw.GetInfrastructureDeviceId()) != ownSw.GetRevision() {
		t.Error("saving a switch as it is made it look changed")
	}
	call(t, a.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: ownSw.GetInfrastructureDeviceId(), Settings: ownSw.GetSettings(), Access: v3("reader", "sha256", "aes128", "own-passphrase-16-2")})
	if swRev(ownSw.GetInfrastructureDeviceId()) == ownSw.GetRevision() {
		t.Error("a new own passphrase on a switch didn't count as a change")
	}

	// Changing careful_neighbors on a switch, or sending a network's community string by itself, counts as a change.
	beforeCareful := swRev(ownSw.GetInfrastructureDeviceId())
	carefulSet := proto.CloneOf(ownSw.GetSettings())
	carefulSet.CarefulNeighbors = "never"
	call(t, a.infrastructure().UpdateInfrastructureDevice, &apiv1.UpdateInfrastructureDeviceRequest{InfrastructureDeviceId: ownSw.GetInfrastructureDeviceId(), Settings: carefulSet, Revision: beforeCareful})
	afterCareful := swRev(ownSw.GetInfrastructureDeviceId())
	if afterCareful == beforeCareful {
		t.Error("changing careful_neighbors on a switch didn't count as a change")
	}
	if _, err := a.infrastructure().UpdateInfrastructureDevice(t.Context(), connect.NewRequest(&apiv1.UpdateInfrastructureDeviceRequest{
		InfrastructureDeviceId: ownSw.GetInfrastructureDeviceId(), Settings: ownSw.GetSettings(), Revision: beforeCareful,
	})); connect.CodeOf(err) != connect.CodeAborted {
		t.Errorf("stale switch update after careful_neighbors change: %v, want Aborted", err)
	}

	// Machine-side press withdrawals and try approvals must not make a switch look changed.
	f.exec(`UPDATE infrastructure_snmp SET approved_macs = '{00:00:5e:00:53:01}', pressed_address_at = $2, address_approved_at = $2, pressed_attached = true, first_look = true, sent_by_itself = true WHERE org_id = 'acme' AND infrastructure_device_id = $1`, ownSw.GetInfrastructureDeviceId(), noon)
	if swRev(ownSw.GetInfrastructureDeviceId()) != afterCareful {
		t.Error("a press or try approval made a switch look changed")
	}
	f.exec(`UPDATE infrastructure_snmp SET approved_macs = '{}', pressed_address_at = NULL, first_look = false, stopped_by_itself = 'no_gear' WHERE org_id = 'acme' AND infrastructure_device_id = $1`, ownSw.GetInfrastructureDeviceId())
	f.exec(`UPDATE infrastructure_devices SET other_at = $2 WHERE org_id = 'acme' AND infrastructure_device_id = $1`, ownSw.GetInfrastructureDeviceId(), noon)
	if swRev(ownSw.GetInfrastructureDeviceId()) != afterCareful {
		t.Error("taking back a press or settling a first look made a switch look changed")
	}

	v2cLogin := call(t, a.infrastructure().CreateSnmpLogin, &apiv1.CreateSnmpLoginRequest{Name: "Old gear", Access: v2c(hush, nil)}).GetLogin().GetLoginId()
	netSet := &apiv1.ManagementNetworkSettings{Cidr: "10.9.1.0/24", AddressSpaceId: "lan", SiteId: "hq", LoginIds: []string{v2cLogin}, EyeIds: []string{"east"}}
	netCreated := call(t, a.infrastructure().CreateManagementNetwork, &apiv1.CreateManagementNetworkRequest{Settings: netSet}).GetNetwork()
	gearRevBefore := call(t, a.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: netCreated.GetManagementNetworkId()}).GetNetworkRevision()
	netSetOn := proto.CloneOf(netSet)
	netSetOn.ReadV2CByItself = true
	netAfter := call(t, a.infrastructure().UpdateManagementNetwork, &apiv1.UpdateManagementNetworkRequest{ManagementNetworkId: netCreated.GetManagementNetworkId(), Settings: netSetOn, Revision: netCreated.GetRevision()}).GetNetwork()
	if netAfter.GetRevision() == netCreated.GetRevision() {
		t.Error("turning on read_v2c_by_itself on a network didn't count as a change")
	}
	if _, err := a.infrastructure().UpdateManagementNetwork(t.Context(), connect.NewRequest(&apiv1.UpdateManagementNetworkRequest{
		ManagementNetworkId: netCreated.GetManagementNetworkId(), Settings: netSet, Revision: netCreated.GetRevision(),
	})); connect.CodeOf(err) != connect.CodeAborted {
		t.Errorf("stale network update after read_v2c_by_itself change: %v, want Aborted", err)
	}
	if gearRevAfter := call(t, a.infrastructure().ListGear, &apiv1.ListGearRequest{ManagementNetworkId: netCreated.GetManagementNetworkId()}).GetNetworkRevision(); gearRevAfter == gearRevBefore {
		t.Error("turning on read_v2c_by_itself didn't change the gear list's network_revision")
	}
	// Rotating or renaming the shared SNMPv2c community login doesn't make switches or networks taking it look changed.
	onV2C := call(t, a.infrastructure().CreateInfrastructureDevice, &apiv1.CreateInfrastructureDeviceRequest{
		Settings: &apiv1.InfrastructureSettings{Name: "sw-v2c", Address: "10.9.1.10", Port: 161, SiteId: "hq", AddressSpaceId: "lan", PollerEyeId: "east", Profile: "auto"},
		Access:   &apiv1.SnmpAccess{Kind: &apiv1.SnmpAccess_LoginId{LoginId: v2cLogin}},
	}).GetDevice()
	call(t, a.infrastructure().UpdateSnmpLogin, &apiv1.UpdateSnmpLoginRequest{LoginId: v2cLogin, Name: "Old gear rotated", Access: v2c(hush+"-2", nil)})
	if swRev(onV2C.GetInfrastructureDeviceId()) != onV2C.GetRevision() {
		t.Error("rotating a shared SNMPv2c login made a switch that takes it look changed")
	}
	netNow := theOne(call(t, a.infrastructure().ListManagementNetworks, &apiv1.ListManagementNetworksRequest{}).GetNetworks(), func(x *apiv1.ManagementNetwork) bool {
		return x.GetManagementNetworkId() == netCreated.GetManagementNetworkId()
	})
	if netNow.GetRevision() != netAfter.GetRevision() {
		t.Error("rotating a shared SNMPv2c login made a management network that sends it by itself look changed")
	}
}

// Whoever chooses a switch means that one. By the time they save, its device can belong to a record that's out of service.
func TestIntegrationNewWatchIsOfTheSwitchThatWasChosen(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.device("acme", "sw-a", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		('acme', 'one', 'A', '192.0.2.1', 'hq', 'lan', 'sw-a')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, out_of_service_at, same_as) VALUES
		('acme', 'before', 'Before', '192.0.2.2', 'hq', 'lan', $1, 'one')`, noon)
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	set := func(p *apiv1.SubscriptionPort) *apiv1.SetSubscriptionsRequest {
		return &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, Ports: []*apiv1.SubscriptionPort{p}}}}
	}
	chosen := &apiv1.SubscriptionPort{SwitchId: "sw-a", InfrastructureDeviceId: "one"}
	watched := func() (all []string) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(infrastructure_device_id), '{}') FROM notification_subscription_ports WHERE org_id = 'acme'`).Scan(&all); err != nil {
			t.Fatal(err)
		}
		return all
	}

	// Somebody undoes the merge, and the device is that of the old record again.
	f.exec(`UPDATE infrastructure_devices SET device_id = NULL WHERE infrastructure_device_id = 'one'`)
	f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-a', same_as = NULL WHERE infrastructure_device_id = 'before'`)
	refused(t, "a switch whose device is another one's now", n.SetSubscriptions, set(chosen), connect.CodeInvalidArgument, "isn't the one that it was")
	refused(t, "a switch that's out of service", n.SetSubscriptions, set(&apiv1.SubscriptionPort{SwitchId: "sw-a", InfrastructureDeviceId: "before"}), connect.CodeInvalidArgument, "isn't read any more")
	refused(t, "a port that it doesn't have", n.SetSubscriptions, set(&apiv1.SubscriptionPort{InfrastructureDeviceId: "one", Port: "Gi9"}), connect.CodeInvalidArgument, "no port")
	if got := watched(); len(got) != 0 {
		t.Errorf("%v are watched after that, want none", got)
	}

	f.exec(`UPDATE infrastructure_devices SET device_id = NULL, same_as = 'one' WHERE infrastructure_device_id = 'before'`)
	f.exec(`UPDATE infrastructure_devices SET device_id = 'sw-a' WHERE infrastructure_device_id = 'one'`)
	call(t, n.SetSubscriptions, set(chosen))
	if got := watched(); !slices.Equal(got, []string{"one"}) {
		t.Errorf("%v are watched, want one", got)
	}

	// Somebody else takes the watch away. Whoever saves theirs anyway chooses it anew, also while the switch has no device.
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port"})
	f.exec(`UPDATE infrastructure_devices SET device_id = NULL WHERE infrastructure_device_id = 'one'`)
	call(t, n.SetSubscriptions, set(&apiv1.SubscriptionPort{InfrastructureDeviceId: "one"}))
	if got := watched(); !slices.Equal(got, []string{"one"}) {
		t.Errorf("%v are watched after choosing it anew, want one", got)
	}
}

// Somebody adds a recipient while somebody else's page is being read. A revision of nobody together with that recipient would let
// the page put them back later, after they've been taken away.
func TestIntegrationRecipientsAreThoseOfTheirRevision(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	var got *apiv1.Trigger
	read := func() error {
		resp, err := n.GetNotifications(t.Context(), connect.NewRequest(&apiv1.GetNotificationsRequest{}))
		if err == nil {
			got = theOne(resp.Msg.GetTriggers(), func(x *apiv1.Trigger) bool { return x.GetTrigger() == "device_gone" })
		}
		return err
	}
	// Only the recipients come with switches, and not their revision. So this is between the two.
	if err := f.meanwhile(`INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, randomized, roaming, created_at)
		SELECT 'acme', 'device_gone', channel_id, true, 'digest', false, now() FROM notification_channels WHERE org_id = 'acme';
		LOCK TABLE infrastructure_devices IN ACCESS EXCLUSIVE MODE`, nil, read); err != nil {
		t.Fatal(err)
	}
	if nobody := got.GetRevision() == nobodyYet; nobody != (len(got.GetSubscriptions()) == 0) {
		t.Errorf("the revision is of nobody: %v, and there are %d recipients", nobody, len(got.GetSubscriptions()))
	}
	if err := read(); err != nil || len(got.GetSubscriptions()) != 1 || got.GetSubscriptions()[0].GetChannelId() != id {
		t.Errorf("afterwards: %v (%v), want one recipient", got, err)
	}
}

// Somebody opens a form about a user's role, and somebody else gives them another one. The first one can't take that back unseen.
func TestIntegrationRoleChangedSince(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at) VALUES ('acme', 'kit', 'kit', 'viewer', 'https://login.example.com', 'kit', $1)`, noon)
	users := f.as("acme-admin").users()
	kit := func() *apiv1.User {
		return theOne(call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetUsers(), func(u *apiv1.User) bool { return u.GetUserId() == "kit" })
	}
	set := func(role apiv1.Role, revision string) *apiv1.SetUserRoleRequest {
		return &apiv1.SetUserRoleRequest{UserId: "kit", Role: role, Revision: revision}
	}
	const changed = "since you opened it"
	opened := kit().GetRevision()
	if opened == "" {
		t.Fatal("a user has no revision")
	}
	now := call(t, users.SetUserRole, set(apiv1.Role_ROLE_MEMBER, opened)).GetUser().GetRevision()
	refused(t, "a role over somebody else's", users.SetUserRole, set(apiv1.Role_ROLE_VIEWER, opened), connect.CodeAborted, changed)
	refused(t, "leaving it to groups", users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: "kit", ByGroup: true, Revision: opened}, connect.CodeAborted, changed)
	if u := kit(); u.GetRole() != apiv1.Role_ROLE_MEMBER || u.GetRevision() != now {
		t.Errorf("their role is %v, and somebody has just made them a member", u)
	}
	call(t, users.SetUserRole, set(apiv1.Role_ROLE_VIEWER, now))
	call(t, users.SetUserRole, set(apiv1.Role_ROLE_MEMBER, ""))

	// The same role by a group is another decision.
	f.exec(`UPDATE users SET role_by = 'group', role_group = 'staff' WHERE user_id = 'kit'`)
	refused(t, "a role that a group gives by now", users.SetUserRole, set(apiv1.Role_ROLE_VIEWER, now), connect.CodeAborted, changed)
	byGroup := kit().GetRevision()
	f.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'kit'`)
	refused(t, "a password with the role of before", users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "kit", NewPassword: "correct horse battery", Role: apiv1.Role_ROLE_MEMBER, Revision: byGroup}, connect.CodeAborted, changed)
	call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "kit", NewPassword: "correct horse battery", Role: apiv1.Role_ROLE_MEMBER, Revision: kit().GetRevision()})
}

// The ports of a switch that's no known device stay as they are when somebody saves who gets alerts. Unless the switch is deleted
// just then: its ports go with it, and the rest is saved.
func TestIntegrationSwitchDeletedWhileSubscribing(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.device("acme", "sw-a", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		('acme', 'one', 'A', '192.0.2.1', 'hq', 'lan', 'sw-a'), ('acme', 'two', 'B', '192.0.2.2', 'hq', 'lan', NULL)`)
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	set := &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, Ports: []*apiv1.SubscriptionPort{{SwitchId: "sw-a"}}}}}
	call(t, n.SetSubscriptions, set)
	f.exec(`INSERT INTO notification_subscription_ports (org_id, trigger, channel_id, infrastructure_device_id, port) VALUES ('acme', 'new_on_port', $1, 'two', '')`, id)
	if err := f.meanwhile(`DELETE FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = 'two'`, nil, func() error {
		_, err := n.SetSubscriptions(t.Context(), connect.NewRequest(set))
		return err
	}); err != nil {
		t.Errorf("saving who gets alerts while one of the switches is deleted: %v", err)
	}
	var left []string
	if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(infrastructure_device_id), '{}') FROM notification_subscription_ports WHERE org_id = 'acme'`).Scan(&left); err != nil || !slices.Equal(left, []string{"one"}) {
		t.Errorf("the ports of %v are left (%v), want one", left, err)
	}
	// A visible switch is deleted while the editor tries to save the watches it actually read.
	watched := theOne(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers(), func(x *apiv1.Trigger) bool { return x.GetTrigger() == set.GetTrigger() })
	set.Revision, set.Subscriptions = watched.GetRevision(), watched.GetSubscriptions()
	if set.Revision == "" || set.Subscriptions[0].GetPorts()[0].GetInfrastructureDeviceId() != "one" {
		t.Fatal("missing revision or switch ID")
	}
	err := f.meanwhile(`DELETE FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = 'one'`, nil, func() error {
		_, err := n.SetSubscriptions(t.Context(), connect.NewRequest(set))
		return err
	})
	wantCode(t, err, connect.CodeAborted, "saving after a watched switch was deleted")

	// Now let the save get as far as deleting the subscription before deleting the switch.
	// Hold the cascading delete of its ports, which happens before they can be put back.
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'one', 'A', '192.0.2.1', 'hq', 'lan', 'sw-a')`)
	set.Revision = ""
	set.Subscriptions[0].Ports[0].InfrastructureDeviceId = ""
	call(t, n.SetSubscriptions, set)
	watched = theOne(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers(), func(x *apiv1.Trigger) bool { return x.GetTrigger() == set.GetTrigger() })
	set.Revision, set.Subscriptions = watched.GetRevision(), watched.GetSubscriptions()
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `LOCK TABLE notification_subscription_ports IN SHARE MODE`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	go func() {
		_, err := n.SetSubscriptions(ctx, connect.NewRequest(set))
		done <- err
	}()
	waitForWrites(t, f, done, 1)
	go func() {
		_, err := f.pool.Exec(ctx, `DELETE FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = 'one'`)
		done <- err
	}()
	waitForWrites(t, f, done, 2)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Errorf("deleting a switch after the save started replacing its watches: %v", err)
		}
	}
	var leftCount int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM notification_subscription_ports WHERE org_id = 'acme'`).Scan(&leftCount); err != nil || leftCount != 0 {
		t.Errorf("%d watches left after deleting the switch (%v), want none", leftCount, err)
	}
}

// Without a clock that goes on, a second new secret is still another change.
func TestIntegrationTwoSecretsAtTheSameTime(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	n := f.as("acme-admin").notifications()
	// Advance past the sign-in confirmation time so stepping the clock back still stays within its window.
	f.clock.advance(2 * time.Minute)
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	seen := map[string]bool{}
	for _, end := range []string{"1", "2"} {
		seen[call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: id, Settings: webhookSettings("A"), Secret: proto.String(hookSecret + end)}).GetChannel().GetRevision()] = true
	}
	f.clock.advance(-time.Minute)
	seen[call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: id, Settings: webhookSettings("A"), Secret: proto.String(hookSecret + "3")}).GetChannel().GetRevision()] = true
	if len(seen) != 3 {
		t.Errorf("three new secrets have %d revisions", len(seen))
	}
}

// The same words about DHCP are about something else once the range is in another address space, also if nobody has said any yet.
func TestIntegrationDhcpOfAnotherAddressSpace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	a := f.as("acme-admin")
	set := onVLAN("east", "vlan7", "10.7.0.0/24")
	rng := call(t, a.settings().CreateRange, &apiv1.CreateRangeRequest{Settings: set}).GetRange().GetRangeId()
	seen := func() string {
		return call(t, a.addresses().ListRangeAddresses, &apiv1.ListRangeAddressesRequest{RangeId: rng}).GetDhcpRevision()
	}
	spans := []*apiv1.AddressSpan{{First: "10.7.0.10", Last: "10.7.0.20"}}
	opened := seen()
	moved := proto.CloneOf(set)
	moved.AddressSpaceId = "lab"
	call(t, a.settings().UpdateRange, &apiv1.UpdateRangeRequest{RangeId: rng, Settings: moved})
	refused(t, "what DHCP gives out, after the range has moved", a.addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: rng, Revision: opened, Spans: spans}, connect.CodeAborted, "since you opened it")
	call(t, a.addresses().SetDhcpPart, &apiv1.SetDhcpPartRequest{RangeId: rng, Revision: seen(), Spans: spans})
	var space string
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(address_space_id, ' ') FROM dhcp_parts WHERE org_id = 'acme'`).Scan(&space); err != nil || space != "lab" {
		t.Errorf("DHCP is said in %q (%v), want lab", space, err)
	}
}

// Somebody else chooses who hears of a new rule before its first recipients are set. A list of ports that somebody has changed isn't
// taken away by whoever saw another one.
func TestIntegrationNobodyIsReplacedUnseen(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	a := f.as("acme-admin")
	n := a.notifications()
	rule := call(t, a.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{Name: "R", SavedSearchId: a.save("Telnet", "port:23", true), Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW}}).GetRule().GetTrigger()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	first := &apiv1.SetSubscriptionsRequest{Trigger: rule, Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true}}, Revision: "none"}
	call(t, n.SetSubscriptions, first)
	refused(t, "first recipients once there are some", n.SetSubscriptions, first, connect.CodeAborted, "since you opened it")

	ports := func() string {
		return call(t, a.settings().GetSettings, &apiv1.GetSettingsRequest{}).GetCommonPorts()[0].GetRevision()
	}
	opened := ports()
	call(t, a.settings().SetCommonPorts, &apiv1.SetCommonPortsRequest{Tcp: []uint32{22, 443}})
	refused(t, "taking away a list that has changed", a.settings().SetCommonPorts, &apiv1.SetCommonPortsRequest{Reset_: true, Revision: opened}, connect.CodeAborted, "since you opened it")
	call(t, a.settings().SetCommonPorts, &apiv1.SetCommonPortsRequest{Reset_: true, Revision: ports()})
}

// A new watch is of a switch that sorts before one that's watched already. Whoever locks both in order meanwhile and whoever saves the
// watches must not wait for each other.
func TestIntegrationNewWatchesWaitInOrder(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	f.device("acme", "sw-a", "active")
	f.device("acme", "sw-z", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id) VALUES
		('acme', 'a', 'A', '192.0.2.1', 'hq', 'lan', 'sw-a'), ('acme', 'z', 'Z', '192.0.2.2', 'hq', 'lan', 'sw-z')`)
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	watch := func(switches ...string) error {
		var ports []*apiv1.SubscriptionPort
		for _, s := range switches {
			ports = append(ports, &apiv1.SubscriptionPort{SwitchId: "sw-" + s, InfrastructureDeviceId: s})
		}
		_, err := n.SetSubscriptions(t.Context(), connect.NewRequest(&apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, Ports: ports}}}))
		return err
	}
	if err := watch("z"); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	hold := func(id string) error {
		_, err := tx.Exec(ctx, `SELECT FROM infrastructure_devices WHERE org_id = 'acme' AND infrastructure_device_id = $1 FOR UPDATE`, id)
		return err
	}
	if err := hold("a"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- watch("a", "z") }()
	waitForWrites(t, f, done, 1)
	if err := hold("z"); err != nil {
		t.Errorf("locking the second switch while watches are saved: %v", err)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("saving the watches: %v", err)
	}
}

// What's gone is gone, and hasn't only changed. The page would offer to save it anyway.
func TestIntegrationGoneIsNotChanged(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withKey(t), keepsSecrets(t))
	f.networks()
	a := f.as("acme-admin")
	n := a.notifications()
	refused(t, "the ports of a site that's gone", a.settings().SetCommonPorts, &apiv1.SetCommonPortsRequest{SiteId: "gone", Tcp: []uint32{22}, Revision: "seen"}, connect.CodeNotFound, "no such site")

	rule := call(t, a.rules().CreateAlertRule, &apiv1.CreateAlertRuleRequest{Settings: &apiv1.AlertRuleSettings{Name: "R", SavedSearchId: a.save("Telnet", "port:23", true), Mode: apiv1.AlertRuleMode_ALERT_RULE_MODE_NEW}}).GetRule()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("A"), Secret: hookSecret}).GetChannel().GetChannelId()
	subs := []*apiv1.Subscription{{ChannelId: id, AllSites: true}}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: rule.GetTrigger(), Subscriptions: subs})
	call(t, a.rules().DeleteAlertRule, &apiv1.DeleteAlertRuleRequest{AlertRuleId: rule.GetAlertRuleId()})
	refused(t, "who hears of a rule that's gone", n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: rule.GetTrigger(), Subscriptions: subs, Revision: "seen"}, connect.CodeNotFound, "no such alert rule")
}

// Somebody merges a device while its scans are being set. They're set for what it's a part of then,
// and a stale revision is checked against the surviving device's settings.
func TestIntegrationScansSetDuringAMerge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("acme", "whole", "active")
	a := f.as("acme-admin")
	staleRev := call(t, a.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "dev"}).GetSettingsRevision()
	call(t, a.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "whole", Settings: &apiv1.ScanSettings{EveryHours: 24}})
	wholeRev := call(t, a.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "whole"}).GetSettingsRevision()

	// Merging dev into whole while UpdateScanSettings waits with dev's old revision refuses against whole's settings.
	err := f.meanwhile(`WITH gone AS (UPDATE devices SET status = 'merged', merged_into = 'whole' WHERE org_id = 'acme' AND device_id = 'dev')
		INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'dev', 'whole', $1)`, []any{noon}, func() error {
		_, err := a.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "dev", Revision: staleRev, Settings: &apiv1.ScanSettings{EveryHours: 48}}))
		return err
	})
	if connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("stale revision during merge: %v, want Aborted", err)
	}
	// Retrying with whole's revision succeeds on whole, even through the old merged ID.
	call(t, a.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "dev", Revision: wholeRev, Settings: &apiv1.ScanSettings{EveryHours: 48}})
	var on []string
	if err := f.pool.QueryRow(t.Context(), `SELECT coalesce(array_agg(device_id ORDER BY device_id), '{}') FROM enrichment_settings WHERE org_id = 'acme'`).Scan(&on); err != nil || !slices.Equal(on, []string{"whole"}) {
		t.Errorf("the settings are those of %v (%v), want whole", on, err)
	}
	if got := call(t, a.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "whole"}).GetSettings().GetEveryHours(); got != 48 {
		t.Errorf("every_hours on whole = %d, want 48", got)
	}
	// Out-of-order merge (higher ID into lower ID) also resolves cleanly after waiting on the lock.
	f.device("acme", "a-kept", "active")
	f.device("acme", "z-merged", "active")
	err = f.meanwhile(`WITH gone AS (UPDATE devices SET status = 'merged', merged_into = 'a-kept' WHERE org_id = 'acme' AND device_id = 'z-merged')
		INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'z-merged', 'a-kept', $1)`, []any{noon}, func() error {
		_, err := a.scans().UpdateScanSettings(t.Context(), connect.NewRequest(&apiv1.UpdateScanSettingsRequest{DeviceId: "z-merged", Settings: &apiv1.ScanSettings{EveryHours: 72}}))
		return err
	})
	if err != nil {
		t.Fatalf("out-of-order merge: %v", err)
	}
	if got := call(t, a.scans().GetDeviceScans, &apiv1.GetDeviceScansRequest{DeviceId: "a-kept"}).GetSettings().GetEveryHours(); got != 72 {
		t.Errorf("every_hours on a-kept = %d, want 72", got)
	}
	// A device that's gone can't have its scan settings changed either.
	refused(t, "setting scans on a gone device", a.scans().UpdateScanSettings, &apiv1.UpdateScanSettingsRequest{DeviceId: "gone", Settings: &apiv1.ScanSettings{}}, connect.CodeNotFound, "no device")
}
