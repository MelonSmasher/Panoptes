package api

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/chat"
	"github.com/melonsmasher/panoptes/internal/notifier/email"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

const (
	defaultDeliveries = 50
	maxDeliveries     = 200

	// testWait is how long to wait for a test message, and testPoll how often to look.
	testWait = 20 * time.Second
	testPoll = 250 * time.Millisecond

	// unheardAfter is how long nothing has to get through any channel before everybody hears of it. A
	// server that's started again is no reason.
	unheardAfter = 15 * time.Minute
)

type notificationService struct{ *Server }

// channelProblem turns what package channel says into what the user gets to see.
func channelProblem(err error) error {
	var bad *channel.InvalidError
	switch {
	case errors.As(err, &bad):
		return refuse(connect.CodeInvalidArgument, "%s", bad.Problem)
	case errors.Is(err, channel.ErrNotFound):
		return refuse(connect.CodeNotFound, "there's no such channel")
	case errors.Is(err, channel.ErrNoDelivery):
		return refuse(connect.CodeNotFound, "there's no such delivery to try again")
	case errors.Is(err, channel.ErrNameTaken):
		return refuse(connect.CodeAlreadyExists, "another channel has that name")
	case errors.Is(err, secrets.ErrNoKey):
		return refuse(connect.CodeFailedPrecondition, "this server can't keep secrets: its setting PANOPTES_SECRETS_KEY is missing")
	}
	return err
}

// GetNotifications implements the service.
func (s notificationService) GetNotifications(ctx context.Context, _ *connect.Request[apiv1.GetNotificationsRequest]) (*connect.Response[apiv1.GetNotificationsResponse], error) {
	orgID := caller(ctx).orgID
	var channels []*channel.Channel
	var revisions map[alert.Trigger]string
	var subs map[alert.Trigger][]channel.Subscription
	var all []*apiv1.AlertRule
	// All of one moment. Otherwise, somebody could get a revision with recipients that it isn't of, and save those.
	if err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		on := s.channels.On(tx)
		if channels, err = on.List(ctx, orgID); err != nil {
			return err
		}
		if revisions, err = subscriptionRevisions(ctx, tx, orgID); err != nil {
			return err
		}
		if subs, err = on.Subscriptions(ctx, orgID); err != nil {
			return err
		}
		all, err = listRules(ctx, tx, orgID, "")
		return err
	}); err != nil {
		return nil, err
	}
	resp := &apiv1.GetNotificationsResponse{}
	for _, c := range channels {
		resp.Channels = append(resp.Channels, describeChannel(c))
	}
	for _, trigger := range s.triggers() {
		resp.Triggers = append(resp.Triggers, &apiv1.Trigger{
			Trigger: string(trigger), Name: trigger.Name(),
			HasRandomMacPolicy: channel.HasRandomized(trigger), HasRoaming: channel.HasRoaming(trigger), HasPorts: channel.HasPorts(trigger),
		})
	}
	for _, r := range all {
		resp.Triggers = append(resp.Triggers, &apiv1.Trigger{Trigger: r.GetTrigger(), Name: r.GetSettings().GetName(), AlertRuleId: r.GetAlertRuleId()})
	}
	for _, t := range resp.GetTriggers() {
		t.Revision = cmp.Or(revisions[alert.Trigger(t.GetTrigger())], nobodyYet)
		for _, sub := range subs[alert.Trigger(t.GetTrigger())] {
			d := &apiv1.Subscription{ChannelId: sub.ChannelID, AllSites: sub.AllSites, SiteIds: sub.Sites, IncludeRoaming: sub.Roaming}
			for _, p := range sub.Ports {
				d.Ports = append(d.Ports, &apiv1.SubscriptionPort{SwitchId: p.SwitchID, InfrastructureDeviceId: p.InfrastructureID, Port: p.Name})
			}
			if t.GetHasRandomMacPolicy() {
				d.RandomMacs = policies[sub.Randomized]
			}
			t.Subscriptions = append(t.Subscriptions, d)
		}
	}
	return connect.NewResponse(resp), nil
}

var policies = map[channel.Randomized]apiv1.RandomMacPolicy{
	channel.InDigest: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_DIGEST,
	channel.AsOthers: apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_ALERT,
	channel.Ignored:  apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_IGNORE,
}

var securities = map[string]apiv1.EmailSettings_Security{
	email.TLS:      apiv1.EmailSettings_SECURITY_TLS,
	email.StartTLS: apiv1.EmailSettings_SECURITY_STARTTLS,
}

func describeChannel(c *channel.Channel) *apiv1.Channel {
	h := c.Health
	d := &apiv1.Channel{
		ChannelId: c.ID, HasSecret: c.HasSecret, CreatedAt: timestamp(&c.CreatedAt), UpdatedAt: timestamp(&c.UpdatedAt),
		Settings: &apiv1.ChannelSettings{Name: c.Name, Enabled: c.Enabled},
		Health: &apiv1.ChannelHealth{
			LastDeliveredAt: timestamp(&h.LastDeliveredAt), FailingSince: timestamp(&h.FailingSince), LastFailedAt: timestamp(&h.LastFailedAt),
			LastError: h.LastError, Warnings: h.Warnings,
		},
	}
	switch {
	case c.Webhook != nil:
		d.Settings.Kind = &apiv1.ChannelSettings_Webhook{Webhook: &apiv1.WebhookSettings{Url: c.Webhook.Shown(), AllowPlainHttp: c.Webhook.PlainHTTP}}
	case c.Email != nil:
		d.Settings.Kind = &apiv1.ChannelSettings_Email{Email: &apiv1.EmailSettings{
			Host: c.Email.Host, Port: uint32(c.Email.Port), Security: securities[c.Email.Security], //nolint:gosec // at most 65535
			Username: c.Email.Username, From: c.Email.From, Recipients: c.Email.Recipients,
		}}
	case c.Matrix != nil:
		d.Settings.Kind = &apiv1.ChannelSettings_Matrix{Matrix: &apiv1.MatrixSettings{RoomIds: c.Matrix.Rooms, AllowedUserIds: c.Matrix.AllowedUsers}}
	case c.Slack != nil:
		d.Settings.Kind = &apiv1.ChannelSettings_Slack{Slack: &apiv1.SlackSettings{}}
	case c.Teams != nil:
		d.Settings.Kind = &apiv1.ChannelSettings_Teams{Teams: &apiv1.TeamsSettings{}}
	}
	// A new secret, or another path behind the same host, isn't in the settings. Only people change what updated_at stands for.
	d.Revision = revisionOf(d.GetSettings(), c.UpdatedAt.UnixMicro())
	return d
}

// channelSettings reads what the user has sent. Package channel checks it.
func channelSettings(r *apiv1.ChannelSettings) channel.Settings {
	s := channel.Settings{Name: r.GetName(), Enabled: r.GetEnabled()}
	switch k := r.GetKind().(type) {
	case *apiv1.ChannelSettings_Webhook:
		s.Webhook = &webhook.Config{URL: k.Webhook.GetUrl(), PlainHTTP: k.Webhook.GetAllowPlainHttp()}
	case *apiv1.ChannelSettings_Email:
		s.Email = &email.Config{
			Host: k.Email.GetHost(), Port: int(k.Email.GetPort()), Username: k.Email.GetUsername(), From: k.Email.GetFrom(), Recipients: k.Email.GetRecipients(),
		}
		for name, number := range securities {
			if number == k.Email.GetSecurity() {
				s.Email.Security = name
			}
		}
	case *apiv1.ChannelSettings_Matrix:
		s.Matrix = &channel.MatrixConfig{Rooms: k.Matrix.GetRoomIds(), AllowedUsers: k.Matrix.GetAllowedUserIds()}
	case *apiv1.ChannelSettings_Slack:
		s.Slack = &chat.Slack{}
	case *apiv1.ChannelSettings_Teams:
		s.Teams = &chat.Teams{}
	}
	return s
}

// CreateChannel implements the service.
func (s notificationService) CreateChannel(ctx context.Context, req *connect.Request[apiv1.CreateChannelRequest]) (*connect.Response[apiv1.CreateChannelResponse], error) {
	who := caller(ctx)
	var c *channel.Channel
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		if c, err = s.channels.On(tx).Create(ctx, who.orgID, channelSettings(req.Msg.GetSettings()), req.Msg.GetSecret()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"channel.created", c.ID, c.Name, compare(nil, channelFacts(c))})
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "added a notification channel", "channel", c.ID, "kind", c.Kind, "by", who.id)
	return connect.NewResponse(&apiv1.CreateChannelResponse{Channel: describeChannel(c)}), nil
}

// UpdateChannel implements the service.
func (s notificationService) UpdateChannel(ctx context.Context, req *connect.Request[apiv1.UpdateChannelRequest]) (*connect.Response[apiv1.UpdateChannelResponse], error) {
	who := caller(ctx)
	var c *channel.Channel
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		if err := takeTurns(ctx, tx, who.orgID); err != nil {
			return err
		}
		on := s.channels.On(tx)
		old, err := on.Get(ctx, who.orgID, req.Msg.GetChannelId())
		if err != nil {
			return err
		}
		if err := unchanged(req.Msg.GetRevision(), describeChannel(old).GetRevision()); err != nil {
			return err
		}
		settings := channelSettings(req.Msg.GetSettings())
		if settings.Webhook != nil && old.Webhook != nil {
			*settings.Webhook = settings.Webhook.Instead(*old.Webhook)
		}
		if c, err = on.Update(ctx, who.orgID, req.Msg.GetChannelId(), settings, req.Msg.Secret); err != nil {
			return err
		}
		// Only its name, and whether it's in use, can change just like that. Whatever else there is says where
		// alerts go, and they'd go there for longer than this session.
		same := c.Settings
		same.Name, same.Enabled = old.Name, old.Enabled
		if err := s.asksIf(ctx, req.Msg.Secret != nil || !reflect.DeepEqual(same, old.Settings), "sending alerts elsewhere"); err != nil {
			return err
		}
		before, after := channelFacts(old), channelFacts(c)
		before["secret"], after["secret"] = long("as it was"), long("as it was")
		if req.Msg.Secret != nil {
			after["secret"] = long("entered again")
		}
		return s.recordChange(ctx, tx, "channel.changed", c.ID, old.Name, before, after)
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "changed a notification channel", "channel", c.ID, "secret_changed", req.Msg.Secret != nil, "by", who.id)
	return connect.NewResponse(&apiv1.UpdateChannelResponse{Channel: describeChannel(c)}), nil
}

// DeleteChannel implements the service.
func (s notificationService) DeleteChannel(ctx context.Context, req *connect.Request[apiv1.DeleteChannelRequest]) (*connect.Response[apiv1.DeleteChannelResponse], error) {
	who := caller(ctx)
	if err := s.write(ctx, func(tx pgx.Tx) error {
		on := s.channels.On(tx)
		old, err := on.Get(ctx, who.orgID, req.Msg.GetChannelId())
		if err != nil {
			return err
		}
		if err := on.Delete(ctx, who.orgID, req.Msg.GetChannelId()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"channel.deleted", old.ID, old.Name, compare(channelFacts(old), nil)})
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "deleted a notification channel", "channel", req.Msg.GetChannelId(), "by", who.id)
	return connect.NewResponse(&apiv1.DeleteChannelResponse{}), nil
}

// TestChannel implements the service. The notifier does the sending, and this looks up how
// that went.
func (s notificationService) TestChannel(ctx context.Context, req *connect.Request[apiv1.TestChannelRequest]) (*connect.Response[apiv1.TestChannelResponse], error) {
	who := caller(ctx)
	var alertID string
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		on := s.channels.On(tx)
		c, err := on.Get(ctx, who.orgID, req.Msg.GetChannelId())
		if err != nil {
			return err
		}
		if alertID, err = on.Test(ctx, who.orgID, req.Msg.GetChannelId()); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"channel.tested", c.ID, c.Name, nil})
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "testing a notification channel", "channel", req.Msg.GetChannelId(), "by", who.id)
	deadline := time.Now().Add(testWait)
	for {
		list, err := s.channels.Results(ctx, who.orgID, alertID)
		if err != nil {
			return nil, err
		}
		waiting := slices.ContainsFunc(list, func(d channel.Delivery) bool { return d.State == channel.Waiting })
		if !waiting || time.Now().After(deadline) {
			resp := &apiv1.TestChannelResponse{}
			for _, d := range list {
				resp.Deliveries = append(resp.Deliveries, describeDelivery(d))
			}
			return connect.NewResponse(resp), nil
		}
		t := time.NewTimer(testPoll)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

// nobodyYet is the revision of a trigger that nobody gets alerts of.
var nobodyYet = subscriptionRevision(nil)

func subscriptionRevision(subs []*apiv1.Subscription) string {
	return revisionOf(&apiv1.Trigger{Subscriptions: subs})
}

// subscriptionRevisions returns the revision of who gets the alerts of each trigger. Channels and switches are listed by their names,
// and ingest can find out that a switch is another device, or none that it knows. None of that is a change to who gets alerts. So this
// goes by the channels' IDs, and by those that the switches have in the settings.
func subscriptionRevisions(ctx context.Context, q db.Querier, orgID string) (map[alert.Trigger]string, error) {
	rows, _ := q.Query(ctx, `
		SELECT s.trigger, s.channel_id, s.all_sites, s.randomized, s.roaming,
			ARRAY(SELECT site_id FROM notification_subscription_sites t
				WHERE (t.org_id, t.trigger, t.channel_id) = (s.org_id, s.trigger, s.channel_id) ORDER BY site_id COLLATE "C"),
			(SELECT coalesce(json_agg(json_build_object('switch_id', p.infrastructure_device_id, 'port', p.port)
					ORDER BY p.infrastructure_device_id COLLATE "C", p.port COLLATE "C"), '[]')
				FROM notification_subscription_ports p WHERE (p.org_id, p.trigger, p.channel_id) = (s.org_id, s.trigger, s.channel_id))
		FROM notification_subscriptions s JOIN notification_channels c USING (org_id, channel_id)
		WHERE s.org_id = $1 AND c.deleted_at IS NULL ORDER BY s.trigger, s.channel_id COLLATE "C"`, orgID)
	subs := map[alert.Trigger][]*apiv1.Subscription{}
	var trigger alert.Trigger
	var id string
	var everywhere, roaming bool
	var randomized channel.Randomized
	var sites []string
	var ports []struct {
		SwitchID string `json:"switch_id"`
		Port     string `json:"port"`
	}
	_, err := pgx.ForEachRow(rows, []any{&trigger, &id, &everywhere, &randomized, &roaming, &sites, &ports}, func() error {
		sub := &apiv1.Subscription{ChannelId: id, AllSites: everywhere, SiteIds: slices.Clone(sites), IncludeRoaming: roaming, RandomMacs: policies[randomized]}
		for _, p := range ports {
			sub.Ports = append(sub.Ports, &apiv1.SubscriptionPort{SwitchId: p.SwitchID, Port: p.Port})
		}
		subs[trigger] = append(subs[trigger], sub)
		ports = nil
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading what gives the subscriptions their revision: %w", err)
	}
	revisions := map[alert.Trigger]string{}
	for trigger, all := range subs {
		revisions[trigger] = subscriptionRevision(all)
	}
	return revisions, nil
}

// SetSubscriptions implements the service.
func (s notificationService) SetSubscriptions(ctx context.Context, req *connect.Request[apiv1.SetSubscriptionsRequest]) (*connect.Response[apiv1.SetSubscriptionsResponse], error) {
	who := caller(ctx)
	var subs []channel.Subscription
	for _, r := range req.Msg.GetSubscriptions() {
		sub := channel.Subscription{ChannelID: r.GetChannelId(), AllSites: r.GetAllSites(), Sites: r.GetSiteIds(), Roaming: r.GetIncludeRoaming()}
		for _, p := range r.GetPorts() {
			sub.Ports = append(sub.Ports, channel.Port{SwitchID: p.GetSwitchId(), InfrastructureID: p.GetInfrastructureDeviceId(), Name: p.GetPort()})
		}
		if p := r.GetRandomMacs(); p != apiv1.RandomMacPolicy_RANDOM_MAC_POLICY_UNSPECIFIED {
			sub.Randomized = "unknown"
			for name, number := range policies {
				if number == p {
					sub.Randomized = name
				}
			}
		}
		subs = append(subs, sub)
	}
	if err := s.write(ctx, func(tx pgx.Tx) error {
		return s.subscribe(ctx, tx, who.orgID, alert.Trigger(req.Msg.GetTrigger()), subs, req.Msg.GetRevision())
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "changed who gets alerts", "trigger", req.Msg.GetTrigger(), "channels", len(subs), "by", who.id)
	return connect.NewResponse(&apiv1.SetSubscriptionsResponse{}), nil
}

// subscribe decides who gets the alerts of a trigger, and writes it down.
func (s notificationService) subscribe(ctx context.Context, tx pgx.Tx, orgID string, trigger alert.Trigger, subs []channel.Subscription, revision string) error {
	if err := takeTurns(ctx, tx, orgID); err != nil {
		return err
	}
	// A switch deletion also deletes its watches. Wait for it before comparing revisions.
	if channel.HasPorts(trigger) {
		if _, err := tx.Exec(ctx, `
			SELECT FROM infrastructure_devices i JOIN notification_subscription_ports p USING (org_id, infrastructure_device_id)
			WHERE i.org_id = $1 AND p.trigger = $2
			ORDER BY i.infrastructure_device_id COLLATE "C" FOR KEY SHARE OF i`, orgID, trigger); err != nil {
			return err
		}
	}
	on := s.channels.On(tx)
	before, err := on.Subscriptions(ctx, orgID)
	if err != nil {
		return err
	}
	name := trigger.Name()
	if trigger.IsRule() {
		all, err := listRules(ctx, tx, orgID, "")
		if err != nil {
			return err
		}
		i := slices.IndexFunc(all, func(r *apiv1.AlertRule) bool { return r.GetTrigger() == string(trigger) })
		if i < 0 {
			return errNoRule
		}
		name = all[i].GetSettings().GetName()
	}
	revisions, err := subscriptionRevisions(ctx, tx, orgID)
	if err != nil {
		return err
	}
	if err := unchanged(revision, cmp.Or(revisions[trigger], nobodyYet)); err != nil {
		return err
	}
	// Older pages never saw a switch without a device, and can't ask to remove it. One that's still open after an update gets such a
	// watch, and sends it back without either ID.
	if revision == "" && channel.HasPorts(trigger) {
		for i := range subs {
			subs[i].Ports = slices.DeleteFunc(subs[i].Ports, func(p channel.Port) bool { return p.SwitchID == "" && p.InfrastructureID == "" })
			for _, old := range before[trigger] {
				if old.ChannelID == subs[i].ChannelID {
					for _, p := range old.Ports {
						if p.SwitchID == "" && !slices.Contains(subs[i].Ports, p) {
							subs[i].Ports = append(subs[i].Ports, p)
						}
					}
				}
			}
		}
	}
	if err := on.Subscribe(ctx, orgID, trigger, subs); err != nil {
		return err
	}
	after, err := on.Subscriptions(ctx, orgID)
	if err != nil {
		return err
	}
	about := func(subs []channel.Subscription) facts {
		var channels listOf
		for _, sub := range subs {
			channels = append(channels, sub.ChannelID)
		}
		raw, _ := json.Marshal(subs) //nolint:errchkjson // it's only text and choices
		return facts{"channels": channels, "limits": long(raw)}
	}
	return s.recordChange(ctx, tx, "trigger.changed", string(trigger), name, about(before[trigger]), about(after[trigger]))
}

var deliveryStates = map[channel.State]apiv1.DeliveryState{
	channel.Waiting:   apiv1.DeliveryState_DELIVERY_STATE_WAITING,
	channel.Delivered: apiv1.DeliveryState_DELIVERY_STATE_DELIVERED,
	channel.Failed:    apiv1.DeliveryState_DELIVERY_STATE_FAILED,
	channel.Cancelled: apiv1.DeliveryState_DELIVERY_STATE_CANCELLED,
}

func describeDelivery(d channel.Delivery) *apiv1.Delivery {
	return &apiv1.Delivery{
		AlertId: d.AlertID, Channel: &apiv1.Named{Id: d.ChannelID, Name: d.ChannelName}, Target: d.Target,
		Title: d.Title, Digest: d.Type == alert.Digest, State: deliveryStates[d.State],
		CreatedAt: timestamp(&d.CreatedAt), NextAttemptAt: timestamp(&d.NextAt), FinishedAt: timestamp(&d.FinishedAt),
		Attempts: uint32(max(d.Attempts, 0)), StatusCode: uint32(max(d.StatusCode, 0)), //nolint:gosec // both are small
		Error: d.LastError,
	}
}

// ListDeliveries implements the service.
func (s notificationService) ListDeliveries(ctx context.Context, req *connect.Request[apiv1.ListDeliveriesRequest]) (*connect.Response[apiv1.ListDeliveriesResponse], error) {
	r := req.Msg
	size := int(min(r.GetPageSize(), maxDeliveries))
	if size == 0 {
		size = defaultDeliveries
	}
	f := channel.Filter{ChannelID: r.GetChannelId(), Limit: size + 1}
	for _, number := range r.GetStates() {
		known := false
		for state, n := range deliveryStates {
			if n == number {
				f.States, known = append(f.States, state), true
			}
		}
		if !known {
			return nil, refuse(connect.CodeInvalidArgument, "there's no such state of a delivery")
		}
	}
	if c := r.GetCursor(); c != "" {
		raw, err := base64.RawURLEncoding.DecodeString(c)
		f.After = &channel.Position{}
		if err != nil || json.Unmarshal(raw, f.After) != nil {
			return nil, refuse(connect.CodeInvalidArgument, "that cursor isn't from a list of deliveries")
		}
	}
	list, err := s.channels.Deliveries(ctx, caller(ctx).orgID, f)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDeliveriesResponse{}
	if len(list) > size {
		list = list[:size]
		raw, err := json.Marshal(list[size-1].Position())
		if err != nil {
			return nil, err
		}
		resp.NextCursor = base64.RawURLEncoding.EncodeToString(raw)
	}
	for _, d := range list {
		resp.Deliveries = append(resp.Deliveries, describeDelivery(d))
	}
	return connect.NewResponse(resp), nil
}

// RetryDeliveries implements the service.
func (s notificationService) RetryDeliveries(ctx context.Context, req *connect.Request[apiv1.RetryDeliveriesRequest]) (*connect.Response[apiv1.RetryDeliveriesResponse], error) {
	r, who := req.Msg, caller(ctx)
	if r.GetAlertId() == "" && r.GetTarget() != "" {
		return nil, refuse(connect.CodeInvalidArgument, "a target needs an alert to go with it")
	}
	var n int
	if err := s.write(ctx, func(tx pgx.Tx) (err error) {
		on := s.channels.On(tx)
		if n, err = on.Retry(ctx, who.orgID, r.GetChannelId(), r.GetAlertId(), r.GetTarget()); err != nil {
			return err
		}
		if n == 0 {
			leaveOut(ctx)
			return nil
		}
		c, err := on.Get(ctx, who.orgID, r.GetChannelId())
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"channel.retried", c.ID, c.Name, compare(nil, facts{"deliveries": number(n)})})
	}); err != nil {
		return nil, channelProblem(err)
	}
	s.log.InfoContext(ctx, "sending alerts again", "channel", r.GetChannelId(), "deliveries", n, "by", who.id)
	return connect.NewResponse(&apiv1.RetryDeliveriesResponse{Count: uint32(n)}), nil //nolint:gosec // it's a count of rows
}

// GetAlertsState implements the service.
func (s notificationService) GetAlertsState(ctx context.Context, _ *connect.Request[apiv1.GetAlertsStateRequest]) (*connect.Response[apiv1.GetAlertsStateResponse], error) {
	// A channel that nobody has chosen any alerts for doesn't count, whether it works or not.
	var since *time.Time
	if err := s.pool.QueryRow(ctx, `
		SELECT CASE WHEN bool_and(h.failing_since IS NOT NULL) THEN max(h.failing_since) END
		FROM notification_channels c LEFT JOIN notification_channel_health h USING (org_id, channel_id)
		WHERE c.org_id = $1 AND c.enabled AND c.deleted_at IS NULL
			AND EXISTS (SELECT FROM notification_subscriptions s WHERE s.org_id = c.org_id AND s.channel_id = c.channel_id)`, caller(ctx).orgID).Scan(&since); err != nil {
		return nil, fmt.Errorf("looking at the channels for alerts: %w", err)
	}
	resp := &apiv1.GetAlertsStateResponse{}
	if since != nil && !since.After(s.now().Add(-unheardAfter)) {
		resp.UnheardSince = timestamp(since)
	}
	return connect.NewResponse(resp), nil
}
