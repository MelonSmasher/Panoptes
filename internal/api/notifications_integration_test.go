//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

func (b *browser) notifications() apiv1connect.NotificationServiceClient {
	return apiv1connect.NewNotificationServiceClient(b, b.f.web.URL)
}

// keepsSecrets gives the API a key for them.
func keepsSecrets(t *testing.T) func(*Config) {
	t.Helper()
	keys, err := secrets.Parse(strings.Repeat("a1", secrets.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) { c.Secrets = keys }
}

func webhookSettings(name string) *apiv1.ChannelSettings {
	return &apiv1.ChannelSettings{Name: name, Enabled: true, Kind: &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: "https://hooks.example.com/panoptes"}}}
}

func emailSettings(name string) *apiv1.ChannelSettings {
	return &apiv1.ChannelSettings{Name: name, Enabled: true, Kind: &apiv1.ChannelSettings_Email{Email: &apiv1.EmailSettings{
		Host: "mail.example.com", Port: 587, Security: apiv1.EmailSettings_SECURITY_STARTTLS, Username: "panoptes",
		From: "Panoptes <panoptes@example.com>", Recipients: []string{"ops@example.com", "lead@example.com"},
	}}}
}

func matrixSettings(name string) *apiv1.ChannelSettings {
	return &apiv1.ChannelSettings{Name: name, Enabled: true, Kind: &apiv1.ChannelSettings_Matrix{Matrix: &apiv1.MatrixSettings{
		RoomIds: []string{"!one:example.com"}, AllowedUserIds: []string{"@alice:example.com"},
	}}}
}

const hookSecret = "a secret for a webhook"

// asShown is what comes back of settings: of a webhook's URL, only the host.
func asShown(s *apiv1.ChannelSettings) *apiv1.ChannelSettings {
	s = proto.Clone(s).(*apiv1.ChannelSettings)
	if w := s.GetWebhook(); w != nil {
		w.Url = "https://hooks.example.com/…"
	}
	return s
}

func TestIntegrationNotificationChannels(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	n := f.as("acme-admin").notifications()

	var made []*apiv1.Channel
	for _, tt := range []struct {
		settings *apiv1.ChannelSettings
		secret   string
	}{{webhookSettings("On call"), hookSecret}, {emailSettings("mail"), "hunter2"}, {matrixSettings("Chat"), ""}} {
		c := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: tt.settings, Secret: tt.secret}).GetChannel()
		want := &apiv1.Channel{
			ChannelId: c.GetChannelId(), Settings: asShown(tt.settings), HasSecret: tt.secret != "", CreatedAt: at(0), UpdatedAt: at(0), Health: &apiv1.ChannelHealth{},
		}
		if diff := cmp.Diff(want, c, protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Channel{}, "revision")); diff != "" {
			t.Errorf("wrong channel (-want +got):\n%s", diff)
		}
		made = append(made, c)
	}
	got := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{})
	if diff := cmp.Diff([]*apiv1.Channel{made[2], made[1], made[0]}, got.GetChannels(), protocmp.Transform()); diff != "" {
		t.Errorf("wrong channels (-want +got):\n%s", diff)
	}

	// The secrets are nowhere in what's returned or logged.
	raw, err := protojson.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{hookSecret, "hunter2"} {
		if strings.Contains(string(raw), secret) || strings.Contains(f.log.String(), secret) {
			t.Errorf("the secret %q comes out again", secret)
		}
	}

	// An update without a secret keeps it, unless it would go to somebody else.
	hook, mail := made[0], made[1]
	s := webhookSettings("Pager")
	s.Enabled = false
	c := call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: hook.GetChannelId(), Settings: s}).GetChannel()
	if diff := cmp.Diff(asShown(s), c.GetSettings(), protocmp.Transform()); diff != "" || !c.GetHasSecret() {
		t.Errorf("after an update, it has a secret: %v, and the settings (-want +got):\n%s", c.GetHasSecret(), diff)
	}
	elsewhere := emailSettings("mail")
	elsewhere.GetEmail().Host = "mail.evil.example"
	refused(t, "sending the password elsewhere", n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: mail.GetChannelId(), Settings: elsewhere}, connect.CodeInvalidArgument, "password")
	call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: mail.GetChannelId(), Settings: elsewhere, Secret: proto.String("another")})

	unknown := emailSettings("x")
	unknown.GetEmail().Security = apiv1.EmailSettings_SECURITY_UNSPECIFIED
	plain := webhookSettings("x")
	plain.GetWebhook().Url = "http://hooks.example.com"
	for what, tt := range map[string]struct {
		request *apiv1.CreateChannelRequest
		code    connect.Code
		says    string
	}{
		"nothing at all":    {&apiv1.CreateChannelRequest{}, connect.CodeInvalidArgument, "name"},
		"no kind":           {&apiv1.CreateChannelRequest{Settings: &apiv1.ChannelSettings{Name: "x"}}, connect.CodeInvalidArgument, "kind"},
		"no secret":         {&apiv1.CreateChannelRequest{Settings: webhookSettings("x")}, connect.CodeInvalidArgument, "secret"},
		"a name twice":      {&apiv1.CreateChannelRequest{Settings: matrixSettings("CHAT")}, connect.CodeAlreadyExists, "name"},
		"plain HTTP":        {&apiv1.CreateChannelRequest{Settings: plain, Secret: hookSecret}, connect.CodeInvalidArgument, "https://"},
		"no word on TLS":    {&apiv1.CreateChannelRequest{Settings: unknown, Secret: "x"}, connect.CodeInvalidArgument, "TLS"},
		"a needless secret": {&apiv1.CreateChannelRequest{Settings: matrixSettings("x"), Secret: "x"}, connect.CodeInvalidArgument, "no secret"},
	} {
		refused(t, what, n.CreateChannel, tt.request, tt.code, tt.says)
	}

	// Another organization's administrator finds nothing.
	o := f.as("other-admin").notifications()
	if list := call(t, o.GetNotifications, &apiv1.GetNotificationsRequest{}).GetChannels(); len(list) != 0 {
		t.Errorf("another organization sees %v", list)
	}
	id := hook.GetChannelId()
	refused(t, "changing another organization's", o.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: id, Settings: webhookSettings("x")}, connect.CodeNotFound, "")
	refused(t, "deleting another organization's", o.DeleteChannel, &apiv1.DeleteChannelRequest{ChannelId: id}, connect.CodeNotFound, "")
	refused(t, "testing another organization's", o.TestChannel, &apiv1.TestChannelRequest{ChannelId: id}, connect.CodeNotFound, "")
	refused(t, "retrying another organization's", o.RetryDeliveries, &apiv1.RetryDeliveriesRequest{ChannelId: id, AlertId: "a"}, connect.CodeNotFound, "")
	refused(t, "subscribing another organization's", o.SetSubscriptions, &apiv1.SetSubscriptionsRequest{
		Trigger: "new_device", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true}},
	}, connect.CodeNotFound, "")

	call(t, n.DeleteChannel, &apiv1.DeleteChannelRequest{ChannelId: id})
	refused(t, "deleting it again", n.DeleteChannel, &apiv1.DeleteChannelRequest{ChannelId: id}, connect.CodeNotFound, "")
	if list := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetChannels(); len(list) != 2 {
		t.Errorf("after one of three was deleted, there are %d", len(list))
	}
}

func TestIntegrationChannelsWithoutAKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	n := f.as("acme-admin").notifications()
	refused(t, "a secret that can't be kept", n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("x"), Secret: hookSecret},
		connect.CodeFailedPrecondition, "PANOPTES_SECRETS_KEY")
	call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: matrixSettings("x")}) // this one has none
}

func TestIntegrationSubscriptions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.networks()
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("x"), Secret: hookSecret}).GetChannel().GetChannelId()

	some := []*apiv1.Subscription{{ChannelId: id, SiteIds: []string{"hq"}, RandomMacs: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_IGNORE}}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_device", Subscriptions: some})
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "device_gone", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true}}})
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "rogue_dhcp", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true}}})

	want := []*apiv1.Trigger{
		{Trigger: "new_device", Name: "New device", HasRandomMacPolicy: true, Subscriptions: some},
		{Trigger: "device_gone", Name: "Device gone", HasRandomMacPolicy: true, Subscriptions: []*apiv1.Subscription{
			{ChannelId: id, AllSites: true, RandomMacs: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_DIGEST},
		}},
		{Trigger: "ip_changed", Name: "IP address changed", HasRandomMacPolicy: true},
		{Trigger: "ip_conflict", Name: "IP address conflict"},
		{Trigger: "mac_conflict", Name: "MAC address in several networks"},
		{Trigger: "hostname_changed", Name: "Hostname changed", HasRandomMacPolicy: true},
		{Trigger: "rogue_dhcp", Name: "Unknown DHCP server", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true}}},
	}
	got := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers()
	var names []alert.Trigger
	for _, trigger := range got {
		names = append(names, alert.Trigger(trigger.GetTrigger()))
	}
	if !slices.Equal(names, alert.Triggers()) {
		t.Errorf("the triggers are %q, want %q", names, alert.Triggers())
	}
	got = got[:min(len(got), len(want))] // the later ones are no different
	if diff := cmp.Diff(want, got, protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Trigger{}, "revision")); diff != "" {
		t.Errorf("wrong triggers (-want +got):\n%s", diff)
	}

	for what, tt := range map[string]struct {
		request *apiv1.SetSubscriptionsRequest
		code    connect.Code
	}{
		"no such trigger": {&apiv1.SetSubscriptionsRequest{Trigger: "full_moon"}, connect.CodeInvalidArgument},
		"no such channel": {&apiv1.SetSubscriptionsRequest{Trigger: "new_device", Subscriptions: []*apiv1.Subscription{{ChannelId: "x", AllSites: true}}}, connect.CodeNotFound},
		"no such site":    {&apiv1.SetSubscriptionsRequest{Trigger: "new_device", Subscriptions: []*apiv1.Subscription{{ChannelId: id, SiteIds: []string{"x"}}}}, connect.CodeInvalidArgument},
		"no such policy":  {&apiv1.SetSubscriptionsRequest{Trigger: "new_device", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, RandomMacs: 99}}}, connect.CodeInvalidArgument},
		"for nobody":      {&apiv1.SetSubscriptionsRequest{Trigger: "new_device", Subscriptions: []*apiv1.Subscription{{ChannelId: id}}}, connect.CodeInvalidArgument},
	} {
		refused(t, what, n.SetSubscriptions, tt.request, tt.code, "")
	}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_device"})
	if left := call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers()[0].GetSubscriptions(); len(left) != 0 {
		t.Errorf("after everybody left, there's %v", left)
	}
}

func TestIntegrationTestMessage(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: emailSettings("mail"), Secret: "hunter2"}).GetChannel().GetChannelId()

	// The notifier isn't there, so this stands in for it.
	done := make(chan error, 1)
	go func() {
		for {
			tag, err := f.pool.Exec(t.Context(), `
				UPDATE alert_deliveries SET attempts = 1, next_at = NULL, finished_at = $1, state = CASE target WHEN 'ops@example.com' THEN 'delivered' ELSE 'failed' END,
					status_code = CASE target WHEN 'ops@example.com' THEN 250 ELSE 550 END, last_error = CASE target WHEN 'ops@example.com' THEN '' ELSE 'the server said no' END
				WHERE state = 'waiting'`, f.clock.now())
			if err != nil || tag.RowsAffected() > 0 {
				done <- err
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	resp := call(t, n.TestChannel, &apiv1.TestChannelRequest{ChannelId: id})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range resp.GetDeliveries() {
		got = append(got, fmt.Sprint(d.GetTarget(), " ", d.GetState(), " ", d.GetStatusCode(), " ", d.GetError()))
	}
	want := []string{"lead@example.com DELIVERY_STATE_FAILED 550 the server said no", "ops@example.com DELIVERY_STATE_DELIVERED 250 "}
	if !slices.Equal(got, want) {
		t.Errorf("the test went like this: %q, want %q", got, want)
	}
	if list := call(t, n.ListDeliveries, &apiv1.ListDeliveriesRequest{}).GetDeliveries(); len(list) != 0 {
		t.Errorf("the test is among the alerts: %v", list)
	}
}

func TestIntegrationListingDeliveries(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("hook"), Secret: hookSecret}).GetChannel().GetChannelId()
	c, err := f.srv.channels.Get(t.Context(), "acme", id)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		a := &alert.Alert{ID: fmt.Sprint("a", i), Type: alert.Single, CreatedAt: at(time.Duration(5-i) * time.Hour).AsTime(), Title: alert.Say("New device: ", alert.From("evil.example"))}
		if i == 4 {
			a.Type = alert.Digest
		}
		if err := channel.Queue(t.Context(), f.pool, "acme", a, c); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`UPDATE alert_deliveries SET state = 'failed', attempts = 9, status_code = 404, last_error = 'gone', next_at = NULL, finished_at = $1 WHERE alert_id IN ('a1', 'a3')`, at(0).AsTime())

	list := func(r *apiv1.ListDeliveriesRequest) (ids []string) {
		t.Helper()
		for {
			page := call(t, n.ListDeliveries, r)
			for _, d := range page.GetDeliveries() {
				ids = append(ids, d.GetAlertId())
			}
			if r.Cursor = page.GetNextCursor(); r.GetCursor() == "" || len(ids) > 10 {
				return ids
			}
		}
	}
	failed := []apiv1.DeliveryState{apiv1.DeliveryState_DELIVERY_STATE_FAILED}
	for what, tt := range map[string]struct {
		request *apiv1.ListDeliveriesRequest
		want    []string
	}{
		"everything":      {&apiv1.ListDeliveriesRequest{}, []string{"a4", "a3", "a2", "a1", "a0"}},
		"two at a time":   {&apiv1.ListDeliveriesRequest{PageSize: 2}, []string{"a4", "a3", "a2", "a1", "a0"}},
		"what failed":     {&apiv1.ListDeliveriesRequest{States: failed, PageSize: 1}, []string{"a3", "a1"}},
		"one channel":     {&apiv1.ListDeliveriesRequest{ChannelId: id, PageSize: 200}, []string{"a4", "a3", "a2", "a1", "a0"}},
		"another channel": {&apiv1.ListDeliveriesRequest{ChannelId: "x"}, nil},
	} {
		if got := list(tt.request); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", what, got, tt.want)
		}
	}
	first := call(t, n.ListDeliveries, &apiv1.ListDeliveriesRequest{States: failed}).GetDeliveries()[0]
	want := &apiv1.Delivery{
		AlertId: "a3", Channel: &apiv1.Named{Id: id, Name: "hook"}, Title: "New device: evil[.]example", State: failed[0],
		CreatedAt: at(2 * time.Hour), Attempts: 9, StatusCode: 404, Error: "gone", FinishedAt: at(0),
	}
	if diff := cmp.Diff(want, first, protocmp.Transform()); diff != "" {
		t.Errorf("wrong delivery (-want +got):\n%s", diff)
	}

	if n := call(t, n.RetryDeliveries, &apiv1.RetryDeliveriesRequest{ChannelId: id, AlertId: "a3"}).GetCount(); n != 1 {
		t.Errorf("retrying one: %d", n)
	}
	refused(t, "retrying it again", n.RetryDeliveries, &apiv1.RetryDeliveriesRequest{ChannelId: id, AlertId: "a3"}, connect.CodeNotFound, "")
	refused(t, "retrying a target of nothing", n.RetryDeliveries, &apiv1.RetryDeliveriesRequest{ChannelId: id, Target: "x"}, connect.CodeInvalidArgument, "")
	if n := call(t, n.RetryDeliveries, &apiv1.RetryDeliveriesRequest{ChannelId: id}).GetCount(); n != 1 {
		t.Errorf("retrying the rest: %d", n)
	}
	refused(t, "a cursor that isn't one", n.ListDeliveries, &apiv1.ListDeliveriesRequest{Cursor: "x"}, connect.CodeInvalidArgument, "cursor")
	refused(t, "a state that isn't one", n.ListDeliveries, &apiv1.ListDeliveriesRequest{States: []apiv1.DeliveryState{99}}, connect.CodeInvalidArgument, "state")
	if ids := call(t, f.as("other-admin").notifications().ListDeliveries, &apiv1.ListDeliveriesRequest{}).GetDeliveries(); len(ids) != 0 {
		t.Errorf("another organization sees %v", ids)
	}
}

// Many services have a secret in a webhook's path or query, so it goes in and doesn't come out.
func TestIntegrationAWebhooksAddress(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	n := f.as("acme-admin").notifications()
	settings := webhookSettings("Pager")
	settings.GetWebhook().Url = "https://hooks.example.com/v1/hunter2?token=hunter2"
	c := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: settings, Secret: hookSecret}).GetChannel()
	stored := func(want string) {
		t.Helper()
		if now, err := f.srv.channels.Get(t.Context(), "acme", c.GetChannelId()); err != nil || now.Webhook.URL != want {
			t.Errorf("alerts go to %+v, %v, want %s", now, err, want)
		}
	}
	update := func(name, url string) (*apiv1.Channel, error) {
		s := proto.Clone(settings).(*apiv1.ChannelSettings)
		s.Name, s.GetWebhook().Url = name, url
		resp, err := n.UpdateChannel(t.Context(), connect.NewRequest(&apiv1.UpdateChannelRequest{ChannelId: c.GetChannelId(), Settings: s}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetChannel(), nil
	}
	shown := c.GetSettings().GetWebhook().GetUrl()
	if shown != "https://hooks.example.com/…" {
		t.Errorf("the address is shown as %s", shown)
	}
	// The page sends back what it was shown.
	if got, err := update("Pager 2", shown); err != nil || got.GetSettings().GetWebhook().GetUrl() != shown || got.GetSettings().GetName() != "Pager 2" {
		t.Errorf("another name: %v, %v", got, err)
	}
	stored(settings.GetWebhook().GetUrl())
	if _, err := update("Pager 2", "https://attacker.example.com/…"); connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "only the beginning") {
		t.Errorf("another host with the same rest: %v", err)
	}
	stored(settings.GetWebhook().GetUrl())
	if _, err := update("Pager 2", "https://hooks.example.com/v2/hunter2"); err != nil {
		t.Errorf("another address: %v", err)
	}
	stored("https://hooks.example.com/v2/hunter2")

	raw, err := protojson.Marshal(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2") || strings.Contains(f.log.String(), "hunter2") {
		t.Errorf("the address comes out again: %s\n%s", raw, f.log.String())
	}
	// Whoever reads the log of changes sees that the address isn't the same any more, though the host is.
	rows, err := f.pool.Query(t.Context(), `SELECT details::text FROM audit_log WHERE action = 'channel.changed' ORDER BY at, entry_id`)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(changes, []string{`{"name": ["Pager", "Pager 2"]}`, `{"url": true}`}) {
		t.Errorf("the log of changes has %q, %v", changes, err)
	}
}

// Their webhooks' URLs are secrets, like a password is.
func TestIntegrationSlackAndTeamsChannels(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	n := f.as("acme-admin").notifications()
	slack := &apiv1.ChannelSettings{Name: "Slack", Enabled: true, Kind: &apiv1.ChannelSettings_Slack{Slack: &apiv1.SlackSettings{}}}
	teams := &apiv1.ChannelSettings{Name: "Teams", Enabled: true, Kind: &apiv1.ChannelSettings_Teams{Teams: &apiv1.TeamsSettings{}}}
	for _, tt := range []struct {
		settings  *apiv1.ChannelSettings
		url, bad  string
		saysToBad string
	}{
		{slack, "https://hooks.slack.com/services/T0/B0/hunter2", "https://hooks.slack.com/triggers/T0/1/hunter2", "incoming webhook"},
		{teams, "https://x.environment.api.powerplatform.com/workflows/x?sig=hunter2", "https://example.webhook.office.com/hunter2", "choose Workflows"},
	} {
		name := tt.settings.GetName()
		c := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: tt.settings, Secret: tt.url}).GetChannel()
		if diff := cmp.Diff(tt.settings, c.GetSettings(), protocmp.Transform()); diff != "" || !c.GetHasSecret() {
			t.Errorf("%s: it has a secret: %v, and the settings (-want +got):\n%s", name, c.GetHasSecret(), diff)
		}
		tt.settings.Enabled = false
		if c := call(t, n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: c.GetChannelId(), Settings: tt.settings}).GetChannel(); !c.GetHasSecret() || c.GetSettings().GetEnabled() {
			t.Errorf("%s: after an update without a URL, it's %v", name, c)
		}
		refused(t, name+" with a URL that won't do", n.UpdateChannel, &apiv1.UpdateChannelRequest{ChannelId: c.GetChannelId(), Settings: tt.settings, Secret: &tt.bad},
			connect.CodeInvalidArgument, tt.saysToBad)
		refused(t, name+" without a URL", n.CreateChannel, &apiv1.CreateChannelRequest{Settings: tt.settings}, connect.CodeInvalidArgument, "missing")
	}
	raw, err := protojson.Marshal(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2") || strings.Contains(f.log.String(), "hunter2") {
		t.Errorf("a URL comes out again: %s\n%s", raw, f.log.String())
	}
}

func TestIntegrationSubscriptionsToPlaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.networks()
	f.device("acme", "sw", "active")
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, device_id)
		VALUES ('acme', 'i', 'core', '192.0.2.251', 'hq', 'lan', 'sw')`)
	f.exec(`INSERT INTO infrastructure_interfaces (org_id, infrastructure_device_id, name, if_index, if_type, physical) VALUES ('acme', 'i', '0/1', 1, 6, true)`)
	n := f.as("acme-admin").notifications()
	id := call(t, n.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings("x"), Secret: hookSecret}).GetChannel().GetChannelId()

	port := []*apiv1.SubscriptionPort{{SwitchId: "sw", Port: "0/1"}}
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "new_on_port", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, Ports: port}}})
	call(t, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: "mac_moved", Subscriptions: []*apiv1.Subscription{{ChannelId: id, AllSites: true, IncludeRoaming: true}}})
	port[0].InfrastructureDeviceId = "i"
	want := []*apiv1.Trigger{
		{Trigger: "mac_moved", Name: "Device moved", HasRandomMacPolicy: true, HasRoaming: true, Subscriptions: []*apiv1.Subscription{
			{ChannelId: id, AllSites: true, RandomMacs: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_DIGEST, IncludeRoaming: true},
		}},
		{Trigger: "vlan_changed", Name: "VLAN changed", HasRandomMacPolicy: true},
		{Trigger: "new_on_port", Name: "New device on a port", HasRandomMacPolicy: true, HasPorts: true, Subscriptions: []*apiv1.Subscription{
			{ChannelId: id, AllSites: true, RandomMacs: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_ALERT, Ports: port},
		}},
	}
	got := slices.DeleteFunc(call(t, n.GetNotifications, &apiv1.GetNotificationsRequest{}).GetTriggers(), func(got *apiv1.Trigger) bool {
		return !slices.ContainsFunc(want, func(want *apiv1.Trigger) bool { return want.GetTrigger() == got.GetTrigger() })
	})
	if diff := cmp.Diff(want, got, protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Trigger{}, "revision")); diff != "" {
		t.Errorf("wrong triggers (-want +got):\n%s", diff)
	}

	for what, tt := range map[string]struct {
		trigger string
		sub     *apiv1.Subscription
		says    string
	}{
		"no ports":           {"new_on_port", &apiv1.Subscription{}, "at least one"},
		"no such port":       {"new_on_port", &apiv1.Subscription{Ports: []*apiv1.SubscriptionPort{{SwitchId: "sw", Port: "0/9"}}}, "0/9"},
		"not a switch":       {"new_on_port", &apiv1.Subscription{Ports: []*apiv1.SubscriptionPort{{SwitchId: "x"}}}, "switch"},
		"ports for a move":   {"mac_moved", &apiv1.Subscription{Ports: port}, "ports"},
		"roaming for a VLAN": {"vlan_changed", &apiv1.Subscription{IncludeRoaming: true}, "access points"},
	} {
		tt.sub.ChannelId, tt.sub.AllSites = id, true
		refused(t, what, n.SetSubscriptions, &apiv1.SetSubscriptionsRequest{Trigger: tt.trigger, Subscriptions: []*apiv1.Subscription{tt.sub}}, connect.CodeInvalidArgument, tt.says)
	}
}

// Everybody hears of it if no channel works, and nobody if one does.
func TestIntegrationAlertsState(t *testing.T) {
	t.Parallel()
	f := newFixture(t, keepsSecrets(t))
	f.organizations()
	f.viewer()
	admin, viewer := f.as("acme-admin").notifications(), f.as("acme-viewer").notifications()
	unheard := func(what string, want bool) {
		t.Helper()
		since := call(t, viewer.GetAlertsState, &apiv1.GetAlertsStateRequest{}).GetUnheardSince()
		if (since != nil) != want {
			t.Errorf("%s: %v", what, since)
		}
	}
	unheard("without a channel", false)
	var ids []string
	for _, name := range []string{"one", "two"} {
		ids = append(ids, call(t, admin.CreateChannel, &apiv1.CreateChannelRequest{Settings: webhookSettings(name), Secret: hookSecret}).GetChannel().GetChannelId())
	}
	fail := func(id string, ago time.Duration) {
		t.Helper()
		f.exec(`INSERT INTO notification_channel_health (org_id, channel_id, failing_since, last_failed_at, last_error) VALUES ('acme', $1, $2, $2, 'x')
			ON CONFLICT (org_id, channel_id) DO UPDATE SET failing_since = EXCLUDED.failing_since`, id, f.clock.now().Add(-ago))
	}
	fail(ids[0], time.Hour)
	unheard("without alerts to send", false)
	for _, id := range ids {
		f.exec(`INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, created_at) VALUES ('acme', 'new_device', $1, true, now())`, id)
	}
	unheard("while the other one works", false)
	fail(ids[1], time.Minute)
	unheard("if it has only just begun", false)
	fail(ids[1], 20*time.Minute)
	unheard("if both are broken", true)
	if got := call(t, viewer.GetAlertsState, &apiv1.GetAlertsStateRequest{}).GetUnheardSince().AsTime(); !got.Equal(f.clock.now().Add(-20 * time.Minute)) {
		t.Errorf("since %s", got)
	}
	if got := call(t, f.as("other-admin").notifications().GetAlertsState, &apiv1.GetAlertsStateRequest{}); got.GetUnheardSince() != nil {
		t.Error("another organization hears of it")
	}
	f.exec(`UPDATE notification_channels SET enabled = false WHERE channel_id = $1`, ids[1])
	unheard("if only the broken one is on", true)
	f.exec(`UPDATE notification_channel_health SET failing_since = NULL WHERE channel_id = $1`, ids[0])
	unheard("once it works again", false)
}
