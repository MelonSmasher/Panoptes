// Package server is the central side of enrollment. It answers eyes that want to join or
// need a new JWT, and has what an admin's interface needs: making tokens, revoking eyes and
// writing their configs.
package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nkeys"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

var (
	// ErrNoSite means there's no such site.
	ErrNoSite = errors.New("no such site")
	// ErrNotEnrolled means that an eye has no key at the moment.
	ErrNotEnrolled = errors.New("the eye isn't enrolled")
)

// DefaultTokenTTL is how long a token is good for if nobody says otherwise.
const DefaultTokenTTL = time.Hour

// TokenRequest is what a token is for.
type TokenRequest struct {
	OrgID string
	// SiteID is where a new eye will be. Leave it out if there's an EyeID.
	SiteID string
	// EyeID is an eye that's to get new keys. Its old ones stop working once it has enrolled.
	EyeID string
	// TTL is DefaultTokenTTL if it's zero.
	TTL time.Duration
}

// NewToken is a token that was just made.
type NewToken struct {
	ID      string
	Expires time.Time
	// Token is shown to the admin once. Only a hash of it is stored.
	Token enroll.Token
}

// CreateToken makes a one-time token. The certificate is that of the authority behind the
// enrollment endpoint's own.
func CreateToken(ctx context.Context, tx pgx.Tx, ca *x509.Certificate, r TokenRequest) (NewToken, error) {
	if r.TTL <= 0 {
		r.TTL = DefaultTokenTTL
	}
	if (r.SiteID == "") == (r.EyeID == "") {
		return NewToken{}, errors.New("enroll: a token is either for a site or for an eye")
	}
	missing := ErrNoSite
	query := `SELECT site_id FROM sites WHERE org_id = $1 AND site_id = $2`
	if r.EyeID != "" {
		missing = outbox.ErrNoEye
		query = `SELECT site_id FROM eyes WHERE org_id = $1 AND eye_id = $2`
	}
	var siteID string
	err := tx.QueryRow(ctx, query, r.OrgID, r.SiteID+r.EyeID).Scan(&siteID)
	if errors.Is(err, pgx.ErrNoRows) {
		return NewToken{}, fmt.Errorf("enroll: %w", missing)
	}
	if err != nil {
		return NewToken{}, fmt.Errorf("enroll: creating a token: %w", err)
	}
	t := NewToken{ID: db.NewID(), Token: enroll.NewToken(ca)}
	err = tx.QueryRow(ctx, `
		INSERT INTO enrollment_tokens (org_id, token_id, site_id, eye_id, secret_hash, expires_at)
		VALUES ($1, $2, $3, nullif($4, ''), $5, now() + $6::bigint * interval '1 millisecond')
		RETURNING expires_at`,
		r.OrgID, t.ID, siteID, r.EyeID, enroll.SecretHash(t.Token.Secret[:]), r.TTL.Milliseconds()).Scan(&t.Expires)
	if err != nil {
		return NewToken{}, fmt.Errorf("enroll: creating a token: %w", err)
	}
	return t, nil
}

// RevokeToken makes sure that a token won't be used any more. It does nothing to an eye that
// has already enrolled with it.
func RevokeToken(ctx context.Context, tx pgx.Tx, orgID, tokenID string) error {
	_, err := tx.Exec(ctx, `
		UPDATE enrollment_tokens SET revoked_at = now()
		WHERE org_id = $1 AND token_id = $2 AND revoked_at IS NULL`, orgID, tokenID)
	if err != nil {
		return fmt.Errorf("enroll: revoking a token: %w", err)
	}
	return nil
}

// RevokeEye shuts an eye out. From when this commits, it gets no new JWT, and the role
// nats-auth has it disconnected within seconds. To let it back in, make a token for it.
func RevokeEye(ctx context.Context, tx pgx.Tx, orgID, eyeID string) error {
	done, err := tx.Exec(ctx, `
		UPDATE eye_keys SET revoked_at = now()
		WHERE org_id = $1 AND eye_id = $2 AND revoked_at IS NULL`, orgID, eyeID)
	if err != nil {
		return fmt.Errorf("enroll: revoking eye %s: %w", eyeID, err)
	}
	if done.RowsAffected() == 0 {
		return fmt.Errorf("enroll: eye %s: %w", eyeID, ErrNotEnrolled)
	}
	return nil
}

// Configs writes the configs of eyes.
type Configs struct {
	// Key is the api's curve key. Eyes know its public half since they enrolled, so it has to
	// stay the same.
	Key nkeys.KeyPair
	// Secrets open the credentials of infrastructure devices. A config that's written without them
	// says that the credentials are on their way, and a Finisher sees to that.
	Secrets *secrets.Keyring
	// ReadsGear has eyes take first looks at gear in management networks, and ask single addresses there at once who they
	// are. See api.Config. While it's off, no config has any of that, whatever is in the database.
	ReadsGear bool
	// TellsNetworks has configs say by whom an eye recognizes its networks. From then on, it sends no login while others are around it.
	TellsNetworks bool
	// Trusted is inventory.TrustedAtFirst, unless a simulation says that its own time can be trusted.
	Trusted func(context.Context, db.Querier, time.Time) (time.Time, error)
}

// trusted is the time to go by for whether something about whom eyes ask is so old that it's forgotten. If the clock
// jumps ahead, that's nothing. In an installation's first days it's the clock's time all the same: an eye would otherwise
// run out of questions for a day, and whoever is forgotten too early is still asked once a day.
func (c Configs) trusted(ctx context.Context, q db.Querier, now time.Time) (time.Time, error) {
	if c.Trusted == nil {
		c.Trusted = inventory.TrustedAtFirst
	}
	return c.Trusted(ctx, q, now)
}

// LockSettings makes everyone who changes what eyes should do take turns until their
// transactions end: the settings of an organization, and which eyes it has. Call it before
// reading any of that. Otherwise an eye that enrolls at the same moment as an exclusion is
// added could miss it: neither transaction would see what the other one adds.
//
// Take it before any lock on an eye.
func LockSettings(ctx context.Context, tx pgx.Tx, orgID string) error {
	return db.LockSettings(ctx, tx, orgID)
}

// approvedKey is whether an administrator has let in the key k of an eye: a token was used to enroll
// this very key, and the token was made for that eye, or for a new one that this was the first key
// of. A token's used_at is also the key's enrolled_at, and an eye never has two keys from the same
// moment, so a token is good for one key.
//
// It's looked up once for each key, and then kept in its column approved. The token may be gone
// later, along with the site that it was made for.
const approvedKey = `EXISTS (
	SELECT 1 FROM enrollment_tokens t WHERE t.org_id = k.org_id AND t.used_by_eye_id = k.eye_id AND t.used_at = k.enrolled_at
		AND (t.eye_id = k.eye_id OR t.eye_id IS NULL AND NOT EXISTS (
			SELECT 1 FROM eye_keys o WHERE o.org_id = k.org_id AND o.eye_id = k.eye_id AND o.enrolled_at < k.enrolled_at)))`

// recipient is the key that a config is sealed to.
type recipient struct {
	nkey, curveKey string
	enrolledAt     time.Time
	approved       bool
	// undecided means that nobody has looked at this key before.
	undecided bool
	eyeName   string
}

// Write writes the next version of an eye's config, from what the database says it should
// do, and has it published. Call it in the transaction that changes any of that. It returns
// the version, which is higher than any that's known, and than `above`.
//
// If no administrator has let in the eye's key, the config has no credentials in it, and the first
// time, people are told. Write does not clear config_incomplete_since while it still marks an
// unfinished enrollment: only Finisher clears that, because Finisher also ensures the eye's NATS
// config consumer exists.
func (c Configs) Write(ctx context.Context, tx pgx.Tx, orgID, eyeID string, above uint64) (uint64, error) {
	return c.write(ctx, tx, orgID, eyeID, above, false)
}

func (c Configs) write(ctx context.Context, tx pgx.Tx, orgID, eyeID string, above uint64, clearEnrollment bool) (uint64, error) {
	if err := LockSettings(ctx, tx, orgID); err != nil {
		return 0, err
	}
	// Lock this eye's single-device approvals before lockEye so Configs.Write and ingest
	// always acquire single_approvals before eyes (preventing a 40P01 deadlock between
	// single_refresh and noteSingleTold).
	if _, err := tx.Exec(ctx, `SELECT 1 FROM single_approvals WHERE org_id = $1 AND eye_id = $2 ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, orgID, eyeID); err != nil {
		return 0, fmt.Errorf("enroll: locking single-device approvals for eye %s: %w", eyeID, err)
	}
	var had int64 // when it enrolled
	err := tx.QueryRow(ctx, `SELECT config_above FROM eyes WHERE org_id = $1 AND eye_id = $2`, orgID, eyeID).Scan(&had)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return 0, fmt.Errorf("enroll: reading eye %s: %w", eyeID, err)
	}
	var config *enrollv1.EyeConfig
	var to recipient
	var singlePending bool
	version, err := outbox.WriteEyeConfig(ctx, tx, orgID, eyeID, max(above, uint64(had)), //nolint:gosec // not negative
		func(ctx context.Context, tx pgx.Tx, version uint64) (_ outbox.EyeConfig, err error) {
			if config, to, singlePending, err = c.build(ctx, tx, orgID, eyeID); err != nil {
				return nil, err
			}
			config.Version = version
			return enroll.SealConfig(config, c.Key, to.curveKey)
		})
	if err != nil {
		return 0, err
	}
	if err := noteScope(ctx, tx, config); err != nil {
		return 0, err
	}
	if err := noteLeftAlone(ctx, tx, config); err != nil {
		return 0, err
	}
	if err := noteNetworks(ctx, tx, config); err != nil {
		return 0, err
	}
	if to.undecided {
		if err := decide(ctx, tx, config, to); err != nil {
			return 0, err
		}
	}
	pending := singlePending || slices.ContainsFunc(config.GetInfrastructureDevices(), (*enrollv1.InfrastructureDevice).GetCredentialsPending)
	return version, markIncomplete(ctx, tx, orgID, eyeID, pending, to.enrolledAt, clearEnrollment)
}

// decide notes whether an administrator has let in the key that a config is for. If nobody has, it
// adds an event about that to the log.
func decide(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig, to recipient) error {
	if _, err := tx.Exec(ctx, `UPDATE eye_keys SET approved = $4 WHERE org_id = $1 AND eye_id = $2 AND nkey = $3`,
		config.GetOrgId(), config.GetEyeId(), to.nkey, to.approved); err != nil {
		return fmt.Errorf("enroll: noting who let in eye %s: %w", config.GetEyeId(), err)
	}
	if to.approved {
		return nil
	}
	ev := &eventsv1.Event{
		OrgId: config.GetOrgId(), OccurredAt: timestamppb.Now(),
		Detail: &eventsv1.Event_EyeUnapproved{EyeUnapproved: &eventsv1.EyeUnapproved{
			SiteId: config.GetSiteId(), EyeId: config.GetEyeId(), Name: to.eyeName, EnrolledAt: timestamppb.New(to.enrolledAt),
		}},
	}
	var out outbox.Batch
	out.Event(ev) // this gives it its ID
	raw, err := proto.Marshal(ev)
	if err != nil {
		return fmt.Errorf("enroll: encoding an event: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)`,
		ev.GetOrgId(), ev.GetEventId(), ev.GetOccurredAt().AsTime(), wire.EventType(ev), raw); err != nil {
		return fmt.Errorf("enroll: logging an event: %w", err)
	}
	return out.Write(ctx, tx)
}

// build reads what an eye should do, and the key to seal it to.
func (c Configs) build(ctx context.Context, tx pgx.Tx, orgID, eyeID string) (*enrollv1.EyeConfig, recipient, bool, error) {
	config := &enrollv1.EyeConfig{OrgId: orgID, EyeId: eyeID}
	var to recipient
	err := tx.QueryRow(ctx, `
		SELECT e.site_id, e.name, e.routed_packets_per_second, k.nkey, k.curve_key, k.enrolled_at,
			coalesce(k.approved, `+approvedKey+`), k.approved IS NULL
		FROM eyes e
		JOIN eye_keys k ON k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL
		WHERE e.org_id = $1 AND e.eye_id = $2`, orgID, eyeID).
		Scan(&config.SiteId, &to.eyeName, &config.RoutedPacketsPerSecond, &to.nkey, &to.curveKey, &to.enrolledAt, &to.approved, &to.undecided)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, to, false, ErrNotEnrolled
	}
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the eye: %w", err)
	}
	if err := addRanges(ctx, tx, config); err != nil {
		return nil, to, false, fmt.Errorf("reading the ranges: %w", err)
	}
	if err := c.addDevices(ctx, tx, config, !to.approved); err != nil {
		return nil, to, false, fmt.Errorf("reading the infrastructure devices: %w", err)
	}
	singlePending, err := c.addSingleDevices(ctx, tx, config, !to.approved)
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the single devices: %w", err)
	}
	if to.approved {
		if c.TellsNetworks {
			if err := addNetworks(ctx, tx, config); err != nil {
				return nil, to, false, fmt.Errorf("reading by whom it recognizes its networks: %w", err)
			}
		}
		if err := addDiscoveries(ctx, tx, config); err != nil {
			return nil, to, false, fmt.Errorf("reading the management networks: %w", err)
		}
		if c.ReadsGear {
			if err := addLooks(ctx, tx, config); err != nil {
				return nil, to, false, fmt.Errorf("reading whom to ask at once: %w", err)
			}
		}
		if err := c.addTries(ctx, tx, config); err != nil {
			return nil, to, false, fmt.Errorf("reading which gear to try: %w", err)
		}
	}

	rows, err := tx.Query(ctx, `SELECT cidr FROM owned_networks WHERE org_id = $1 ORDER BY cidr`, orgID)
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the owned networks: %w", err)
	}
	config.OwnedSpace, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*envelopev1.IpPrefix, error) {
		var cidr netip.Prefix
		err := row.Scan(&cidr)
		return prefix(cidr), err
	})
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the owned networks: %w", err)
	}

	// Only what matters to this eye. It has no business knowing the rest.
	rows, err = tx.Query(ctx, `
		SELECT address_space_id, cidr FROM exclusions
		WHERE org_id = $1 AND (address_space_id IS NULL OR address_space_id IN (
			SELECT address_space_id FROM ranges WHERE org_id = $1 AND eye_id = $2
			UNION SELECT address_space_id FROM infrastructure_devices WHERE org_id = $1 AND poller_eye_id = $2
			UNION SELECT address_space_id FROM single_approvals WHERE org_id = $1 AND eye_id = $2
			UNION SELECT m.address_space_id FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id) WHERE m.org_id = $1 AND e.eye_id = $2))
		ORDER BY exclusion_id`, orgID, eyeID)
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the exclusions: %w", err)
	}
	config.Exclusions, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrollv1.Exclusion, error) {
		x := &enrollv1.Exclusion{}
		var cidr netip.Prefix
		if err := row.Scan(&x.AddressSpaceId, &cidr); err != nil {
			return nil, err
		}
		x.Prefix = prefix(cidr)
		return x, nil
	})
	if err != nil {
		return nil, to, false, fmt.Errorf("reading the exclusions: %w", err)
	}
	return config, to, singlePending, nil
}

// AsksV3 is an SQL condition for the row m of management_networks: its eyes ask there who answers over SNMPv3. Without a login for that,
// the answer would be of no use to anybody.
const AsksV3 = `(m.asks AND EXISTS (SELECT 1 FROM management_network_logins al JOIN snmp_logins av USING (org_id, login_id) WHERE al.org_id = m.org_id AND al.management_network_id = m.management_network_id AND av.version = 'v3'))`

// addDiscoveries has the eye ask each address of the management networks that name it which SNMPv3 engine it has, once a
// day. There's no login in that. An administrator has said so for each of them, with the password. Every eye of a network
// asks, because only that tells which of them gets an answer.
func addDiscoveries(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	rows, err := tx.Query(ctx, `SELECT m.management_network_id, m.site_id, m.address_space_id, m.cidr, `+leftAloneIn+`
		FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id)
		WHERE m.org_id = $1 AND e.eye_id = $2 AND `+AsksV3+` ORDER BY m.management_network_id COLLATE "C"`, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	config.EngineDiscoveries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrollv1.EngineDiscovery, error) {
		d := &enrollv1.EngineDiscovery{}
		var cidr netip.Prefix
		var alone []netip.Addr
		err := row.Scan(&d.DiscoveryId, &d.SiteId, &d.AddressSpaceId, &cidr, &alone)
		for _, ip := range alone {
			d.LeftAloneIps = append(d.LeftAloneIps, ip.Unmap().AsSlice())
		}
		d.Prefix = prefix(cidr)
		return d, err
	})
	return err
}

// addRanges adds the eye's ranges, and the interfaces that they're on, with their schedules.
func addRanges(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	rows, err := tx.Query(ctx, `
		SELECT range_id, site_id, address_space_id, kind, cidr, coalesce(interface, ''), anchor,
			tcp_ports, resolvers, coalesce(packets_per_second, 0), listen, ask_every, may_ask_names(org_id, address_space_id, cidr),
			ARRAY(SELECT s.method FROM range_schedules s WHERE s.org_id = r.org_id AND s.range_id = r.range_id ORDER BY s.method),
			ARRAY(SELECT s.every FROM range_schedules s WHERE s.org_id = r.org_id AND s.range_id = r.range_id ORDER BY s.method)
		FROM ranges r WHERE org_id = $1 AND eye_id = $2 ORDER BY range_id`, config.GetOrgId(), config.GetEyeId())
	if err != nil {
		return err
	}
	interfaces := map[string]*onInterface{}
	var id, siteID, space, kind, iface string
	var cidr netip.Prefix
	var anchor *netip.Addr
	var ports []uint32
	var resolvers []netip.Addr
	var rate uint32
	var listen, methods []string
	var ask *time.Duration
	var mayAsk bool
	var intervals []time.Duration
	if _, err := pgx.ForEachRow(rows, []any{
		&id, &siteID, &space, &kind, &cidr, &iface, &anchor, &ports, &resolvers, &rate, &listen, &ask, &mayAsk, &methods, &intervals,
	}, func() error {
		every := map[string]time.Duration{}
		for i, m := range methods {
			every[m] = intervals[i]
		}
		r := &enrollv1.Range{RangeId: id, SiteId: siteID, AddressSpaceId: space, Prefix: prefix(cidr), PacketsPerSecond: rate}
		for _, a := range resolvers {
			r.ResolverIps = append(r.ResolverIps, a.Unmap().AsSlice())
		}
		switch {
		case kind == "attached":
			r.Reach = &enrollv1.Range_Attached{Attached: &enrollv1.AttachedRange{Interface: iface}}
			r.Schedules = schedules(every, envelopev1.Method_METHOD_ARP_SWEEP, envelopev1.Method_METHOD_ARP_REFRESH, envelopev1.Method_METHOD_REVERSE_DNS)
			on := interfaces[iface]
			if on == nil {
				on = &onInterface{space: space, every: map[string]time.Duration{}, listen: map[string]bool{}}
				interfaces[iface] = on
			}
			if on.space != space {
				return fmt.Errorf("the interface %s is in two address spaces", iface)
			}
			on.add(every, listen, ask)
			on.quiet = on.quiet || !mayAsk
		case kind == "routed" && anchor != nil:
			r.Reach = &enrollv1.Range_Routed{Routed: &enrollv1.RoutedRange{
				AnchorIp: anchor.Unmap().AsSlice(), TcpPorts: slices.Clone(ports), NoTcp: len(ports) == 0,
			}}
			r.Schedules = schedules(every, envelopev1.Method_METHOD_IP_SWEEP, envelopev1.Method_METHOD_REVERSE_DNS)
		default:
			return fmt.Errorf("range %s is of a kind this program doesn't know: %s", id, kind)
		}
		config.Ranges = append(config.Ranges, r)
		// The next row mustn't write into what this one's slices hold.
		ports, resolvers, listen, methods, intervals, ask, anchor = nil, nil, nil, nil, nil, nil, nil
		return nil
	}); err != nil {
		return err
	}
	for _, name := range slices.Sorted(maps.Keys(interfaces)) {
		config.Interfaces = append(config.Interfaces, interfaces[name].message(name))
	}
	return nil
}

// onInterface is what the ranges on one interface want of it together.
type onInterface struct {
	space  string
	every  map[string]time.Duration // by method. The shortest wins.
	listen map[string]bool
	ask    time.Duration // zero: never
	// quiet says that a network for visitors is there. A question goes to everybody on the interface, so then
	// nobody is asked what they're called.
	quiet bool
}

func (i *onInterface) add(every map[string]time.Duration, listen []string, ask *time.Duration) {
	for method, d := range every {
		if have, ok := i.every[method]; !ok || d < have {
			i.every[method] = d
		}
	}
	for _, protocol := range listen {
		i.listen[protocol] = true
	}
	if ask != nil && (i.ask == 0 || *ask < i.ask) {
		i.ask = *ask
	}
}

func (i *onInterface) message(name string) *enrollv1.Interface {
	if i.quiet {
		i.ask = 0
		delete(i.every, "reverse_dns") // for the addresses here that are in no range
	}
	listening := &enrollv1.Listening{Quiet: i.ask == 0}
	if i.ask > 0 {
		listening.AskInterval = durationpb.New(i.ask)
	}
	for _, protocol := range slices.Sorted(maps.Keys(i.listen)) {
		number := envelopev1.PassiveProtocol_value["PASSIVE_PROTOCOL_"+strings.ToUpper(protocol)]
		listening.Protocols = append(listening.Protocols, envelopev1.PassiveProtocol(number))
	}
	return &enrollv1.Interface{
		Name: name, AddressSpaceId: i.space, Listening: listening,
		Schedules: schedules(i.every, envelopev1.Method_METHOD_IPV6_PROBE, envelopev1.Method_METHOD_NEIGHBOR_TABLE, envelopev1.Method_METHOD_REVERSE_DNS),
	}
}

// schedules says for each of these methods how often it runs, or that it doesn't. An eye would
// take a method that isn't mentioned to run at its default interval.
func schedules(every map[string]time.Duration, methods ...envelopev1.Method) []*enrollv1.Schedule {
	var out []*enrollv1.Schedule
	for _, m := range methods {
		s := &enrollv1.Schedule{Method: m}
		if d, ok := every[strings.ToLower(strings.TrimPrefix(m.String(), "METHOD_"))]; ok {
			s.Interval = durationpb.New(d)
		} else {
			s.Off = true
		}
		out = append(out, s)
	}
	return out
}

func prefix(p netip.Prefix) *envelopev1.IpPrefix {
	//nolint:gosec // 0 to 128
	return &envelopev1.IpPrefix{NetworkIp: p.Masked().Addr().Unmap().AsSlice(), Length: uint32(p.Bits())}
}
