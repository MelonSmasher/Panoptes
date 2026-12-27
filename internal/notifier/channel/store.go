package channel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

const (
	// maxChannels is per organization.
	maxChannels = 100
	// maxPorts is per subscription.
	maxPorts = 1000
)

var (
	// ErrNotFound means there's no such channel, or it was deleted.
	ErrNotFound = errors.New("channel: there's no such channel")
	// ErrNameTaken means another channel has that name.
	ErrNameTaken = errors.New("channel: another channel has that name")
	// ErrNoDelivery means there's no such delivery, or none to try again.
	ErrNoDelivery = errors.New("channel: there's no such delivery")

	// errClosed means that a channel was read without the key to its address.
	errClosed = errors.New("channel: its address hasn't been opened")
)

// hostOnly is an SQL expression: the configuration of c, with only the beginning of a webhook's address.
const hostOnly = `CASE WHEN c.kind = 'webhook' AND c.config ? 'url'
	THEN jsonb_set(c.config, '{url}', to_jsonb(coalesce(substring(c.config->>'url' FROM '(?i)^https?://[^/?#]+'), ''))) ELSE c.config END`

// Store reads and writes channels and what belongs to them.
type Store struct {
	pool database
	box  *secrets.Box
	now  func() time.Time
}

// database is a pool, or a transaction. In one, what begins another only makes a savepoint.
type database interface {
	db.Querier
	Begin(ctx context.Context) (pgx.Tx, error)
}

// On returns a store that does everything in a transaction, for what has to happen together with it.
func (s *Store) On(tx pgx.Tx) *Store {
	on := *s
	on.pool = tx
	return &on
}

// NewStore returns a Store. Without keys, it can't take a channel that has a secret: that
// fails with secrets.ErrNoKey.
func NewStore(pool *pgxpool.Pool, keys *secrets.Keyring, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{pool: pool, box: keys.For("notification channels"), now: now}
}

const columns = `c.org_id, c.channel_id, c.name, c.kind, c.enabled, c.config, c.secret, c.address, c.created_at, c.updated_at,
	h.last_delivered_at, h.failing_since, h.last_failed_at, coalesce(h.last_error, ''), coalesce(h.warnings, '[]')
	FROM notification_channels c LEFT JOIN notification_channel_health h USING (org_id, channel_id)`

func scan(row pgx.CollectableRow) (*Channel, error) {
	c := &Channel{}
	var raw, warnings []byte
	var delivered, failing, failed *time.Time
	if err := row.Scan(&c.OrgID, &c.ID, &c.Name, &c.Kind, &c.Enabled, &raw, &c.sealed, &c.address, &c.CreatedAt, &c.UpdatedAt,
		&delivered, &failing, &failed, &c.Health.LastError, &warnings); err != nil {
		return nil, err
	}
	for from, to := range map[*time.Time]*time.Time{delivered: &c.Health.LastDeliveredAt, failing: &c.Health.FailingSince, failed: &c.Health.LastFailedAt} {
		if from != nil {
			*to = *from
		}
	}
	c.HasSecret = c.sealed != nil
	if err := json.Unmarshal(warnings, &c.Health.Warnings); err != nil {
		return nil, err
	}
	return c, c.unpack(raw)
}

// open fills in the whole address of a webhook. If that can't be opened, the channel says why once somebody
// wants to send something there.
func (s *Store) open(c *Channel) *Channel {
	if c == nil || c.address == nil || c.Webhook == nil {
		return c
	}
	url, err := s.box.Open(c.address, c.OrgID, c.ID, addressPlace)
	if c.closed = err; err == nil {
		c.Webhook.URL = string(url)
	}
	return c
}

// addressPlace is part of what an address is bound to, so that it can't pass for the secret next to it.
const addressPlace = "address"

func (s *Store) sealAddress(orgID, id string, settings *Settings) ([]byte, error) {
	if settings.Webhook == nil {
		return nil, nil
	}
	return s.box.Seal([]byte(settings.Webhook.URL), orgID, id, addressPlace)
}

// List returns an organization's channels, by name.
func (s *Store) List(ctx context.Context, orgID string) ([]*Channel, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+columns+` WHERE c.org_id = $1 AND c.deleted_at IS NULL ORDER BY lower(c.name), c.channel_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("channel: listing them: %w", err)
	}
	list, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("channel: listing them: %w", err)
	}
	for _, c := range list {
		s.open(c)
	}
	return list, nil
}

// Get returns a channel.
func (s *Store) Get(ctx context.Context, orgID, id string) (*Channel, error) {
	c, err := get(ctx, s.pool, orgID, id, "")
	return s.open(c), err
}

func get(ctx context.Context, q db.Querier, orgID, id, lock string) (*Channel, error) {
	rows, err := q.Query(ctx, `SELECT `+columns+` WHERE c.org_id = $1 AND c.channel_id = $2 AND c.deleted_at IS NULL `+lock, orgID, id)
	if err != nil {
		return nil, fmt.Errorf("channel: reading one: %w", err)
	}
	c, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("channel: reading one: %w", err)
	}
	return c, nil
}

// fromTheStart is what a new channel gets by itself. Everything else has to be chosen for it.
var fromTheStart = []alert.Trigger{alert.Guessing, alert.DHCPFull}

// Create adds a channel. Without a secret where one is needed, that's an InvalidError.
func (s *Store) Create(ctx context.Context, orgID string, settings Settings, secret string) (*Channel, error) {
	kind, raw, err := settings.check()
	if err != nil {
		return nil, err
	}
	if err := settings.checkSecret(secret); err != nil {
		return nil, err
	}
	id := db.NewID()
	sealed, err := s.seal(orgID, id, secret)
	if err != nil {
		return nil, err
	}
	address, err := s.sealAddress(orgID, id, &settings)
	if err != nil {
		return nil, err
	}
	var c *Channel
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The lock makes two that come at once take turns, so that both count.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM organizations WHERE org_id = $1 FOR NO KEY UPDATE`, orgID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM notification_channels WHERE org_id = $1 AND deleted_at IS NULL`, orgID).Scan(&n); err != nil {
			return err
		}
		if n >= maxChannels {
			return invalid("there can't be more than %d channels", maxChannels)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO notification_channels (org_id, channel_id, name, kind, enabled, config, secret, address, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)`, orgID, id, settings.Name, kind, settings.Enabled, raw, sealed, address, s.now()); err != nil {
			return err
		}
		for _, trigger := range fromTheStart {
			if _, err := tx.Exec(ctx, `INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, created_at) VALUES ($1, $2, $3, true, $4)`, orgID, trigger, id, s.now()); err != nil {
				return err
			}
		}
		c, err = get(ctx, tx, orgID, id, "")
		return err
	})
	return s.open(c), named(err, "adding one")
}

// Update changes a channel, though not its kind. If secret is nil, the one it has stays, if
// that's safe.
func (s *Store) Update(ctx context.Context, orgID, id string, settings Settings, secret *string) (*Channel, error) {
	var c *Channel
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		old, err := get(ctx, tx, orgID, id, "FOR NO KEY UPDATE OF c")
		if err != nil {
			return err
		}
		s.open(old)
		stays := old.closed != nil && settings.Webhook != nil && settings.Webhook.URL == old.Webhook.URL
		kind, raw, err := settings.checkUnless(stays)
		if err != nil {
			return err
		}
		address := old.address
		if !stays {
			if address, err = s.sealAddress(orgID, id, &settings); err != nil {
				return err
			}
		}
		if old.Kind != kind {
			return invalid("a channel can't become one of another kind")
		}
		sealed := old.sealed
		switch {
		case secret != nil:
			if err := settings.checkSecret(*secret); err != nil {
				return err
			}
			if sealed, err = s.seal(orgID, id, *secret); err != nil {
				return err
			}
		case settings.Email != nil && settings.Email.Username == "":
			sealed = nil // there's nobody to sign in as any more
		case !settings.keepsSecret(&old.Settings):
			return invalid("the password has to be entered again when the server or the user name changes")
		}
		// Whoever has the settings open sees by this that they've changed. A clock that's put back mustn't hide it.
		at := s.now()
		if at.Sub(old.UpdatedAt) < time.Microsecond {
			at = old.UpdatedAt.Add(time.Microsecond)
		}
		if secret == nil && reflect.DeepEqual(settings, old.Settings) {
			at = old.UpdatedAt // nothing is different
		}
		if _, err := tx.Exec(ctx, `
			UPDATE notification_channels SET name = $3, enabled = $4, config = $5, secret = $6, address = $7, updated_at = $8
			WHERE org_id = $1 AND channel_id = $2`, orgID, id, settings.Name, settings.Enabled, raw, sealed, address, at); err != nil {
			return err
		}
		c, err = get(ctx, tx, orgID, id, "")
		return err
	})
	return s.open(c), named(err, "changing one")
}

// Delete removes a channel, its secret, its address and its subscriptions. What was on its way through it
// is cancelled.
func (s *Store) Delete(ctx context.Context, orgID, id string) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := get(ctx, tx, orgID, id, "FOR UPDATE OF c"); err != nil {
			return err
		}
		now := s.now()
		for _, step := range []struct {
			sql  string
			args []any
		}{
			{`UPDATE notification_channels c SET deleted_at = $3, secret = NULL, address = NULL, config = ` + hostOnly + ` WHERE org_id = $1 AND channel_id = $2`, []any{orgID, id, now}},
			{`DELETE FROM notification_subscriptions WHERE org_id = $1 AND channel_id = $2`, []any{orgID, id}},
			{`DELETE FROM notification_channel_health WHERE org_id = $1 AND channel_id = $2`, []any{orgID, id}},
			{`DELETE FROM alert_digest_items WHERE org_id = $1 AND channel_id = $2 AND alert_id IS NULL`, []any{orgID, id}},
			{`UPDATE alert_deliveries SET state = 'cancelled', next_at = NULL, attempt_id = NULL, finished_at = $3
				WHERE org_id = $1 AND channel_id = $2 AND state = 'waiting'`, []any{orgID, id, now}},
		} {
			if _, err := tx.Exec(ctx, step.sql, step.args...); err != nil {
				return err
			}
		}
		return nil
	})
	return named(err, "deleting one")
}

// named adds what was being done to errors that nobody expects.
func named(err error, doing string) error {
	var pe *pgconn.PgError
	var bad *InvalidError
	switch {
	case err == nil, errors.As(err, &bad), errors.Is(err, ErrNotFound), errors.Is(err, ErrNoDelivery):
		return err
	case errors.As(err, &pe) && pe.ConstraintName == "notification_channels_name":
		return ErrNameTaken
	}
	return fmt.Errorf("channel: %s: %w", doing, err)
}

func (s *Store) seal(orgID, id, secret string) ([]byte, error) {
	if secret == "" {
		return nil, nil
	}
	return s.box.Seal([]byte(secret), orgID, id)
}

// Secret opens a channel's secret. It's "" for one that has none. If the channel's address couldn't be
// opened, it returns why: nothing may be sent then.
func (s *Store) Secret(c *Channel) (string, error) {
	if c.closed != nil {
		return "", c.closed
	}
	if c.sealed == nil {
		return "", nil
	}
	secret, err := s.box.Open(c.sealed, c.OrgID, c.ID)
	return string(secret), err
}

// Reseal seals secrets and addresses again that were sealed with a key that's on its way out, and addresses
// that are from before they were sealed at all. It returns of how many channels. Those that can't be opened
// stay as they are, and are in failed. It also takes the addresses out of channels that are deleted.
func (s *Store) Reseal(ctx context.Context) (n int, failed []string, err error) {
	if _, err := s.pool.Exec(ctx, `UPDATE notification_channels c SET config = `+hostOnly+` WHERE c.deleted_at IS NOT NULL AND c.config <> `+hostOnly); err != nil {
		return 0, nil, fmt.Errorf("channel: taking the addresses out of deleted ones: %w", err)
	}
	head := s.box.Header()
	if head == nil {
		return 0, nil, nil // there's no key
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+columns+` WHERE c.deleted_at IS NULL AND (substr(c.secret, 1, $1) <> $2 OR substr(c.address, 1, $1) <> $2
			OR c.address IS NULL AND c.kind = 'webhook') FOR NO KEY UPDATE OF c`, len(head), head)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, scan)
		if err != nil {
			return err
		}
		for _, c := range list {
			lost, sealed, address := false, c.sealed, c.address
			if c.sealed != nil {
				if secret, err := s.box.Open(c.sealed, c.OrgID, c.ID); err != nil {
					lost = true
				} else if sealed, err = s.seal(c.OrgID, c.ID, string(secret)); err != nil {
					return err
				}
			}
			if s.open(c); c.closed != nil {
				lost = true
			} else if address, err = s.sealAddress(c.OrgID, c.ID, &c.Settings); err != nil {
				return err
			}
			_, config, err := c.config()
			if err != nil {
				return err
			}
			raw, err := stored(config)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE notification_channels SET secret = $3, address = $4, config = $5 WHERE org_id = $1 AND channel_id = $2`,
				c.OrgID, c.ID, sealed, address, raw); err != nil {
				return err
			}
			if lost {
				failed = append(failed, c.ID)
				continue
			}
			n++
		}
		return nil
	})
	return n, failed, named(err, "sealing secrets again")
}

// Subscriptions returns who gets the alerts of each trigger.
func (s *Store) Subscriptions(ctx context.Context, orgID string) (map[alert.Trigger][]Subscription, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.trigger, s.channel_id, s.all_sites, s.randomized, s.roaming,
			ARRAY(SELECT site_id FROM notification_subscription_sites t
				WHERE (t.org_id, t.trigger, t.channel_id) = (s.org_id, s.trigger, s.channel_id) ORDER BY site_id),
			(SELECT coalesce(json_agg(json_build_object('SwitchID', i.device_id, 'InfrastructureID', i.infrastructure_device_id, 'Name', p.port) ORDER BY i.name, p.port COLLATE "C"), '[]')
				FROM notification_subscription_ports p JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				WHERE (p.org_id, p.trigger, p.channel_id) = (s.org_id, s.trigger, s.channel_id))
		FROM notification_subscriptions s JOIN notification_channels c USING (org_id, channel_id)
		WHERE s.org_id = $1 AND c.deleted_at IS NULL ORDER BY s.trigger, lower(c.name), c.channel_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("channel: reading subscriptions: %w", err)
	}
	all := map[alert.Trigger][]Subscription{}
	var trigger alert.Trigger
	var sub Subscription
	var ports []byte
	_, err = pgx.ForEachRow(rows, []any{&trigger, &sub.ChannelID, &sub.AllSites, &sub.Randomized, &sub.Roaming, &sub.Sites, &ports}, func() error {
		if err := json.Unmarshal(ports, &sub.Ports); err != nil {
			return err
		}
		all[trigger] = append(all[trigger], sub)
		sub.Sites, sub.Ports = nil, nil // the next one has its own
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("channel: reading subscriptions: %w", err)
	}
	return all, nil
}

var errNoTrigger = invalid("there's no such trigger")

// Subscribe decides who gets the alerts of a trigger, in place of whoever did before.
func (s *Store) Subscribe(ctx context.Context, orgID string, trigger alert.Trigger, subs []Subscription) error {
	if !trigger.IsRule() && !slices.Contains(alert.Triggers(), trigger) {
		return errNoTrigger
	}
	var ids []string
	for i := range subs {
		sub := &subs[i]
		if sub.Randomized == "" {
			if sub.Randomized = InDigest; trigger == alert.NewOnPort {
				sub.Randomized = AsOthers
			}
		}
		switch {
		case slices.Contains(ids, sub.ChannelID):
			return invalid("a channel is there twice")
		case sub.AllSites && len(sub.Sites) > 0:
			return invalid("a subscription is either for all sites or for some")
		case !sub.AllSites && len(sub.Sites) == 0:
			return invalid("a subscription has to be for at least one site")
		case !slices.Contains([]Randomized{InDigest, AsOthers, Ignored}, sub.Randomized):
			return invalid("there's no such choice for devices with random MAC addresses")
		case sub.Roaming && !HasRoaming(trigger):
			return invalid("these alerts have nothing to do with access points")
		case len(sub.Ports) > 0 && !HasPorts(trigger):
			return invalid("these alerts can't be limited to ports")
		case len(sub.Ports) == 0 && HasPorts(trigger):
			return invalid("this alert is only for the switches and ports that it is given, so it needs at least one (in the API, that is the field ports)")
		case len(sub.Ports) > maxPorts:
			return invalid("a subscription can have at most %d ports. Choose whole switches instead", maxPorts)
		}
		ids = append(ids, sub.ChannelID)
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// Whoever changes the same trigger waits here, and so does whoever deletes one of the
		// channels.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(' ', 'subscriptions', $1::text, $2::text), 0))`, orgID, string(trigger)); err != nil {
			return err
		}
		if trigger.IsRule() {
			// Nobody can delete the rule until this is done. Then its subscriptions go too.
			rule, err := tx.Exec(ctx, `SELECT FROM alert_rules WHERE org_id = $1 AND 'rule_' || lower(rule_id) = $2 FOR KEY SHARE`, orgID, string(trigger))
			if err != nil {
				return err
			}
			if rule.RowsAffected() == 0 {
				return errNoTrigger
			}
		}
		rows, err := tx.Query(ctx, `SELECT channel_id FROM notification_channels WHERE org_id = $1 AND channel_id = ANY ($2) AND deleted_at IS NULL FOR KEY SHARE`, orgID, ids)
		if err != nil {
			return err
		}
		found, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if len(found) != len(ids) {
			return ErrNotFound
		}
		// An existing watch is kept by the switch's own ID, whatever has become of the switch. A new one
		// has to pass the checks in watch. Keep the parent until the ports are back.
		type watchKey struct{ channel, switchID, port string }
		existing := make(map[watchKey]bool)
		if HasPorts(trigger) {
			if err := LockSwitches(ctx, tx, orgID, trigger, subs); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `
				SELECT p.channel_id, p.infrastructure_device_id, p.port
				FROM notification_subscription_ports p WHERE p.org_id = $1 AND p.trigger = $2`, orgID, trigger)
			if err != nil {
				return err
			}
			var k watchKey
			if _, err := pgx.ForEachRow(rows, []any{&k.channel, &k.switchID, &k.port}, func() error {
				existing[k] = true
				return nil
			}); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM notification_subscriptions WHERE org_id = $1 AND trigger = $2`, orgID, trigger); err != nil {
			return err
		}
		for _, sub := range subs {
			if _, err := tx.Exec(ctx, `
				INSERT INTO notification_subscriptions (org_id, trigger, channel_id, all_sites, randomized, roaming, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				orgID, trigger, sub.ChannelID, sub.AllSites, sub.Randomized, sub.Roaming, s.now()); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO notification_subscription_sites (org_id, trigger, channel_id, site_id) SELECT DISTINCT $1::text, $2::text, $3::text, unnest($4::text[])`,
				orgID, trigger, sub.ChannelID, sub.Sites); err != nil {
				var pe *pgconn.PgError
				if errors.As(err, &pe) && pe.Code == "23503" { // foreign_key_violation
					return invalid("there's no such site")
				}
				return err
			}
			for _, p := range sub.Ports {
				kept := existing[watchKey{sub.ChannelID, p.InfrastructureID, p.Name}]
				if err := watch(ctx, tx, orgID, trigger, sub.ChannelID, p, kept); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return named(err, "subscribing")
}

// LockSwitches keeps the switches of a trigger from being deleted until the end of the transaction: those that are watched, and those that
// are to be. All of them at once and in order, before anything about the watches is changed. Whoever deletes a switch waits for that, and
// both would wait for each other if a switch came only after the watches.
func LockSwitches(ctx context.Context, tx pgx.Tx, orgID string, trigger alert.Trigger, subs []Subscription) error {
	if !HasPorts(trigger) {
		return nil
	}
	own, devices := []string{}, []string{}
	for _, sub := range subs {
		for _, p := range sub.Ports {
			own, devices = append(own, p.InfrastructureID), append(devices, p.SwitchID)
		}
	}
	if _, err := tx.Exec(ctx, `
		SELECT FROM infrastructure_devices i WHERE i.org_id = $1 AND (i.infrastructure_device_id = ANY ($3)
			OR i.infrastructure_device_id IN (SELECT infrastructure_device_id FROM notification_subscription_ports WHERE org_id = $1 AND trigger = $2)
			OR i.device_id IN (SELECT coalesce(a.new_device_id, d.id) FROM unnest($4::text[]) d (id) LEFT JOIN device_aliases a ON a.org_id = $1 AND a.old_device_id = d.id))
		ORDER BY i.infrastructure_device_id COLLATE "C" FOR KEY SHARE OF i`, orgID, trigger, own, devices); err != nil {
		return fmt.Errorf("channel: waiting for the switches of a subscription: %w", err)
	}
	return nil
}

// watch stores one port of a subscription. kept says that it was there before, so nobody chooses it now.
func watch(ctx context.Context, tx pgx.Tx, orgID string, trigger alert.Trigger, channelID string, p Port, kept bool) error {
	id := p.InfrastructureID
	if !kept {
		// Whoever chose it has seen a switch with a device. By now, that device can belong to another one, or to a record of this
		// one that's out of service. A switch without a device can only be told by its own ID.
		var inUse, there bool
		err := tx.QueryRow(ctx, `
			SELECT i.infrastructure_device_id, i.out_of_service_at IS NULL AND i.same_as IS NULL, $3 = '' OR EXISTS (SELECT 1 FROM infrastructure_interfaces f
				WHERE f.org_id = i.org_id AND f.infrastructure_device_id = i.infrastructure_device_id AND f.name = $3)
			FROM infrastructure_devices i
			WHERE i.org_id = $1 AND ($4 = '' OR i.infrastructure_device_id = $4)
				AND ($2 = '' AND $4 <> '' OR i.device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2))
			FOR KEY SHARE OF i`, orgID, p.SwitchID, p.Name, p.InfrastructureID).Scan(&id, &inUse, &there)
		switch {
		case p.InfrastructureID != "" && (errors.Is(err, pgx.ErrNoRows) || err == nil && !inUse):
			return invalid("one of the switches isn't the one that it was, or isn't read any more. Remove it here, and choose it again")
		case errors.Is(err, pgx.ErrNoRows):
			return invalid("one of the devices isn't a switch that Panoptes polls")
		case err != nil:
			return err
		case !there:
			return invalid("one of the switches has no port %q", p.Name)
		}
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO notification_subscription_ports (org_id, trigger, channel_id, infrastructure_device_id, port)
		VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING`, orgID, trigger, channelID, id, p.Name)
	return err
}

// Watched returns the channels that want to know about a port, by the subscriptions of a trigger.
// The switch goes by its ID as a device, which can be from before it was merged with another. A
// port that belongs to a LAG counts as the LAG, because that's where the switch says that devices
// are.
func Watched(ctx context.Context, q db.Querier, orgID string, trigger alert.Trigger, at Port) (map[string]bool, error) {
	rows, err := q.Query(ctx, `
		SELECT DISTINCT p.channel_id FROM notification_subscription_ports p
		JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
		WHERE p.org_id = $1 AND p.trigger = $2
			AND i.device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $3), $3)
			AND (p.port IN ('', $4) OR EXISTS (SELECT 1 FROM infrastructure_interfaces f
				WHERE f.org_id = p.org_id AND f.infrastructure_device_id = p.infrastructure_device_id AND f.name = p.port AND f.lag = $4))`,
		orgID, trigger, at.SwitchID, at.Name)
	if err != nil {
		return nil, fmt.Errorf("channel: looking up who watches a port: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("channel: looking up who watches a port: %w", err)
	}
	watched := map[string]bool{}
	for _, id := range ids {
		watched[id] = true
	}
	return watched, nil
}

// Subscribed returns the subscriptions to a trigger, without their ports, and the channel of each. Channels that
// are turned off aren't among them.
func Subscribed(ctx context.Context, q db.Querier, orgID string, trigger alert.Trigger) ([]Subscription, []*Channel, error) {
	rows, err := q.Query(ctx, `
		SELECT s.channel_id, s.all_sites, s.randomized, s.roaming,
			ARRAY(SELECT site_id FROM notification_subscription_sites t
				WHERE (t.org_id, t.trigger, t.channel_id) = (s.org_id, s.trigger, s.channel_id) ORDER BY site_id),
			`+columns+` JOIN notification_subscriptions s USING (org_id, channel_id)
		WHERE s.org_id = $1 AND s.trigger = $2 AND c.enabled AND c.deleted_at IS NULL ORDER BY c.channel_id
		FOR KEY SHARE OF c`, orgID, trigger)
	if err != nil {
		return nil, nil, fmt.Errorf("channel: reading a trigger's subscriptions: %w", err)
	}
	var subs []Subscription
	channels, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Channel, error) {
		var sub Subscription
		c, err := scan(leading{row, []any{&sub.ChannelID, &sub.AllSites, &sub.Randomized, &sub.Roaming, &sub.Sites}})
		subs = append(subs, sub)
		return c, err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("channel: reading a trigger's subscriptions: %w", err)
	}
	return subs, channels, nil
}

// leading scans the first columns of a row into places of its own.
type leading struct {
	pgx.CollectableRow
	first []any
}

func (l leading) Scan(dest ...any) error { return l.CollectableRow.Scan(append(l.first, dest...)...) }

// Lookup returns a channel, as part of whatever else is going on. Of a webhook's address, it only has what
// may be shown.
func Lookup(ctx context.Context, q db.Querier, orgID, id string) (*Channel, error) {
	return get(ctx, q, orgID, id, "")
}

// Warn stores what an administrator should look into about a channel, in place of what was there.
func (s *Store) Warn(ctx context.Context, orgID, id string, warnings []string) error {
	if warnings == nil {
		warnings = []string{}
	}
	raw, err := json.Marshal(warnings)
	if err != nil {
		return fmt.Errorf("channel: storing warnings: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO notification_channel_health AS h (org_id, channel_id, warnings)
		SELECT org_id, channel_id, $3::jsonb FROM notification_channels WHERE org_id = $1 AND channel_id = $2 AND deleted_at IS NULL
		ON CONFLICT (org_id, channel_id) DO UPDATE SET warnings = excluded.warnings WHERE h.warnings <> excluded.warnings`, orgID, id, raw); err != nil {
		return fmt.Errorf("channel: storing warnings: %w", err)
	}
	return nil
}
