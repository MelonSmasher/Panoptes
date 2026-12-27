package api

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats.go"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
	"github.com/melonsmasher/panoptes/internal/ingest/single"
	"github.com/melonsmasher/panoptes/internal/natsauth/permissions"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

const (
	// listenEvery is how often the api takes the heartbeats that have come in.
	listenEvery = time.Second
	// reconcileEvery is how often the api does something about an eye's config at most, and how
	// long an eye may be behind before it does.
	reconcileEvery = 5 * time.Minute
	// maxStatuses is far more collectors than an eye has.
	maxStatuses = 5000
	// maxStatusText is how much of a message from an eye is kept.
	maxStatusText = 1000
	// maxQuoted is how much of an error goes into the log. It can quote what the eye sent.
	maxQuoted = 300
	// farAhead is more than the clocks of two servers are apart.
	farAhead = 10 * time.Minute
)

// future reports whether a stored time was written while the server's clock was ahead. If nothing gave up
// on such a time, everything that compares with it would wait until the clock gets there.
func future(t, now time.Time) bool { return t.Sub(now) > farAhead }

// heartbeats takes in what eyes say about themselves. An eye that sends faster than the
// database can take it only holds up itself: of what's waiting, only its newest counts, here and
// in the stream that they come from.
type heartbeats struct {
	*Server
	mu      sync.Mutex
	waiting map[string]heard // by subject
	taking  map[string]bool  // the subjects whose heartbeats are being stored
	wake    chan struct{}
	// look is what came in the current look, and suspects who was there when some had been missed.
	look     look
	suspects map[string][]sighting
	flooding []flood
}

// look is one time that the api took what was in the stream.
type look struct {
	number uint64
	at     time.Time
	// before is how many of all heartbeats had been replaced unseen by the end of the look before this one,
	// and now the same by now. Without a look before, there's no telling.
	before, now uint64
	first       bool
	// seen is the same up to each eye's newest one in this look.
	seen map[string]uint64
}

// sighting is an eye in a look before which some heartbeats had been replaced unseen.
type sighting struct {
	at time.Time
	// missed is how many those were, and own how many of them can have been this eye's.
	missed, own uint64
}

// flood is an eye that sends too many heartbeats.
type flood struct {
	subject string
	rate    uint64 // how many a second
}

// An eye sends a heartbeat every 30 seconds, and at most one every 2 when something keeps changing. It also
// sends one each time it starts, and one that keeps crashing starts often. If far more than that come within
// countFor, it's a flood. The guard in the role nats-auth only sees messages of any kind, and lets an eye send
// a lot of them. A heartbeat that the server has no time for is lost, so many eyes together could make honest
// ones look like they're offline without going over that.
//
// The api only gets to see the newest one of each eye in each look. But it knows how many were replaced
// before that. An eye's own ones all came before its newest. So what was replaced after that one was
// somebody else's. With an eye that floods, nearly everything comes before its newest one, look after look.
// With any other, it's about half, because it could have come at any time.
//
// This takes one process that sees all of them. If the role api ever runs in several, they share the
// heartbeats, and a flood can go unnoticed.
const (
	countFor = time.Minute
	tooMany  = 200
	// looksWith is in how many looks an eye has to have been, and ownPart which part of what was replaced
	// has to come before its newest, in percent.
	looksWith = 10
	ownPart   = 90
)

type heard struct {
	data []byte
	at   time.Time
}

func newHeartbeats(s *Server) *heartbeats {
	return &heartbeats{Server: s, waiting: map[string]heard{}, taking: map[string]bool{}, suspects: map[string][]sighting{}, wake: make(chan struct{}, 1)}
}

// run listens until ctx is cancelled.
func (h *heartbeats) run(ctx context.Context, nc *nats.Conn) error {
	var listening sync.WaitGroup
	defer listening.Wait()
	listening.Go(func() { bus.Listen(ctx, nc, permissions.API, listenEvery, h.log, h.hear, nil) })
	h.work(ctx)
	return nil
}

// takenAtOnce is how many heartbeats are stored at the same time, each of another eye. One that takes long, because of
// what's in it or because somebody else holds its rows, only takes up one of these places.
const takenAtOnce = 4

// work stores what has been heard, until ctx is cancelled.
func (h *heartbeats) work(ctx context.Context) {
	var working sync.WaitGroup
	defer working.Wait()
	places := make(chan struct{}, takenAtOnce)
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.wake:
		}
		for ctx.Err() == nil {
			for _, f := range h.floods() { // each time: there can always be another heartbeat
				if err := h.shutOut(ctx, f); err != nil && ctx.Err() == nil {
					h.log.ErrorContext(ctx, "couldn't shut out an eye that floods the bus with heartbeats", "subject", f.subject, "error", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case places <- struct{}{}:
			}
			subject, m, ok := h.next()
			if !ok {
				<-places
				break
			}
			working.Go(func() {
				defer func() {
					h.done(subject)
					<-places
				}()
				if err := h.take(ctx, subject, m); err != nil && ctx.Err() == nil {
					// It isn't tried again: the next one says everything again.
					h.log.WarnContext(ctx, "a heartbeat was lost", "subject", subject, "error", cutTo(err.Error(), maxQuoted))
				}
			})
		}
	}
}

func (h *heartbeats) hear(m bus.Heard) {
	h.mu.Lock()
	now := h.now()
	h.waiting[m.Subject] = heard{m.Data, now}
	h.count(m, now)
	h.mu.Unlock()
	h.rouse()
}

func (h *heartbeats) rouse() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// done lets the next heartbeat of an eye have its turn.
func (h *heartbeats) done(subject string) {
	h.mu.Lock()
	delete(h.taking, subject)
	h.mu.Unlock()
	h.rouse()
}

// count takes note of a heartbeat. When it's the first one of a look, the one before is over.
func (h *heartbeats) count(m bus.Heard, at time.Time) {
	replaced := m.Came - min(m.Read, m.Came)
	if m.Look != h.look.number {
		h.judge()
		next := look{number: m.Look, at: at, before: h.look.now, seen: map[string]uint64{}}
		if m.Look < h.look.number || h.look.number == 0 || replaced < h.look.now {
			// The reader was away, or the stream is a new one. Who knows who sent what in the meantime.
			next.first = true
			clear(h.suspects)
		}
		h.look = next
	}
	h.look.now, h.look.seen[m.Subject] = replaced, replaced
}

// judge sees who can have sent what was replaced by the end of the last look, and whether that's too much.
func (h *heartbeats) judge() {
	l, at := h.look, h.look.at
	if l.first || l.now == l.before {
		return
	}
	for subject, own := range l.seen {
		all := slices.DeleteFunc(h.suspects[subject], func(s sighting) bool { return at.Sub(s.at) > countFor })
		all = append(all, sighting{at: at, missed: l.now - l.before, own: own - l.before})
		var sum sighting
		for _, s := range all {
			sum.missed, sum.own = sum.missed+s.missed, sum.own+s.own
		}
		if len(all) >= looksWith && sum.own >= tooMany && sum.own*100 >= sum.missed*ownPart {
			took := at.Sub(all[0].at) + listenEvery // what was replaced before the first came in that time
			h.flooding = append(h.flooding, flood{subject, uint64(float64(sum.own) / took.Seconds())})
			all = nil // once, unless it goes on
		}
		h.suspects[subject] = all
	}
	for subject, all := range h.suspects {
		if len(all) == 0 || at.Sub(all[len(all)-1].at) > countFor {
			delete(h.suspects, subject)
		}
	}
}

// floods returns who has sent too many since it was last asked.
func (h *heartbeats) floods() []flood {
	h.mu.Lock()
	defer h.mu.Unlock()
	all := h.flooding
	h.flooding = nil
	return all
}

// shutOut suspends an eye that sends far too many heartbeats. The role nats-auth has the server know.
func (h *heartbeats) shutOut(ctx context.Context, f flood) error {
	t := strings.Split(f.subject, ".") // hb.<org>.<eye>
	if len(t) != 3 {
		return fmt.Errorf("%q isn't the subject of heartbeats", f.subject)
	}
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	done, err := h.pool.Exec(ctx, `
		SELECT suspend_from_bus(nkey, $3, 0, true) FROM eye_keys
		WHERE org_id = $1 AND eye_id = $2 AND revoked_at IS NULL AND suspended_until(nkey) IS NULL`, t[1], t[2], min(f.rate, math.MaxInt32))
	if err != nil {
		return err
	}
	if done.RowsAffected() > 0 {
		h.log.ErrorContext(ctx, "an eye floods the bus with heartbeats, so it's suspended", "eye", t[2], "a_second", f.rate)
	}
	return nil
}

// next returns a heartbeat of an eye that has none being stored. Whoever gets it has to call done.
func (h *heartbeats) next() (string, heard, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for subject, m := range h.waiting { // in no order, so nobody comes first every time
		if h.taking[subject] {
			continue
		}
		delete(h.waiting, subject)
		h.taking[subject] = true
		return subject, m, true
	}
	return "", heard{}, false
}

// take stores a heartbeat, and then sees to the eye's config if that isn't the one it should
// have.
func (h *heartbeats) take(ctx context.Context, subject string, m heard) error {
	ctx, cancel := context.WithTimeout(ctx, maxTime)
	defer cancel()
	beat, err := bus.OpenHeartbeat(subject, m.data)
	if err != nil {
		return err
	}
	fresh, err := h.store(ctx, beat, m.at)
	if err != nil || !fresh {
		return err
	}
	if err := h.settleLogins(ctx, beat); err != nil {
		return fmt.Errorf("noting which devices have their new login, as eye %s says: %w", beat.EyeID, err)
	}
	if err := h.reconcile(ctx, beat.OrgID, beat.EyeID, m.at); err != nil {
		return fmt.Errorf("seeing to the config of eye %s: %w", beat.EyeID, err)
	}
	return nil
}

// guardStates are the states of the guard by their names in the database.
var guardStates = map[eyev1.GuardState]string{
	eyev1.GuardState_GUARD_STATE_OK: "ok", eyev1.GuardState_GUARD_STATE_MISSING: "missing",
	eyev1.GuardState_GUARD_STATE_STALE: "stale", eyev1.GuardState_GUARD_STATE_FAILED: "failed",
}

// guardState never takes a state that it doesn't know for a good one.
func guardState(s eyev1.GuardState) string {
	if name := guardStates[s]; name != "" {
		return name
	}
	return "failed"
}

// collectorStates are the states of collectors by their names in the database.
var collectorStates = map[eyev1.CollectorState]string{
	eyev1.CollectorState_COLLECTOR_STATE_OK: "ok", eyev1.CollectorState_COLLECTOR_STATE_WARNING: "warning",
	eyev1.CollectorState_COLLECTOR_STATE_ERROR: "error", eyev1.CollectorState_COLLECTOR_STATE_DISABLED: "disabled",
}

func collectorState(s eyev1.CollectorState) string {
	if name := collectorStates[s]; name != "" {
		return name
	}
	return "error"
}

// collectorName is a method's or a protocol's name, such as arp_sweep or mdns. It's empty for
// one that this program doesn't know.
func collectorName(c *eyev1.CollectorStatus) string {
	switch c := c.GetCollector().(type) {
	case *eyev1.CollectorStatus_Method:
		if envelopev1.Method_name[int32(c.Method)] != "" && c.Method != 0 {
			return strings.ToLower(strings.TrimPrefix(c.Method.String(), "METHOD_"))
		}
	case *eyev1.CollectorStatus_Protocol:
		if envelopev1.PassiveProtocol_name[int32(c.Protocol)] != "" && c.Protocol != 0 {
			return strings.ToLower(strings.TrimPrefix(c.Protocol.String(), "PASSIVE_PROTOCOL_"))
		}
	}
	return ""
}

// ingestName is what ingest calls a collector. It has another name for neighbor discovery.
func ingestName(name string) string {
	if name == "ndp" {
		return "nd"
	}
	return name
}

// cut shortens a text from an eye to what's worth keeping.
func cut(s string) string {
	s = strings.ToValidUTF8(s, "")
	if r := []rune(s); len(r) > maxStatusText {
		s = string(r[:maxStatusText]) + "…"
	}
	return strings.ReplaceAll(s, "\x00", "") // which Postgres doesn't take
}

// timeOf returns the time, or nil if it's unset or nonsense.
func timeOf(t *timestamppb.Timestamp) *time.Time {
	if t.CheckValid() != nil {
		return nil
	}
	v := t.AsTime()
	return &v
}

// store writes down how an eye is doing. It returns false if there's something newer, unless that's from
// the future.
func (h *heartbeats) store(ctx context.Context, beat *bus.Heartbeat, received time.Time) (fresh bool, err error) {
	hb := beat.Heartbeat
	raw, err := proto.Marshal(hb)
	if err != nil {
		return false, fmt.Errorf("encoding a heartbeat: %w", err)
	}
	var applied *int64
	var hash []byte
	if c := hb.GetAppliedConfig(); c.GetVersion() > 0 && c.GetVersion() < 1<<62 && len(c.GetSha256()) == 32 {
		v := int64(c.GetVersion()) //nolint:gosec // checked above
		applied, hash = &v, c.GetSha256()
	}
	started := timeOf(hb.GetStartedAt())
	if started != nil {
		*started = started.Truncate(time.Microsecond) // which is as fine as it's stored
	}
	type key struct{ collector, target string }
	seen := map[key]bool{}
	var names, targets, states, messages []string
	var since []time.Time
	for _, c := range hb.GetCollectors() {
		k := key{ingestName(collectorName(c)), cut(c.GetTarget())}
		if k.collector == "" || seen[k] || len(names) == maxStatuses {
			continue
		}
		seen[k] = true
		from := received
		if t := timeOf(c.GetSince()); t != nil && t.Before(received) {
			from = *t
		}
		names, targets, states = append(names, k.collector), append(targets, k.target), append(states, collectorState(c.GetState()))
		messages, since = append(messages, cut(c.GetMessage())), append(since, from)
	}

	err = pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		// An eye that's been shut out has nothing to say, even if it's still connected.
		done, err := tx.Exec(ctx, `
			INSERT INTO eye_heartbeats AS h (org_id, eye_id, received_at, eye_clock, applied_config_version, applied_config_sha256,
				guard_state, guard_checked_at, guard_rules_hash, heartbeat, started_at, asks_for_own_macs)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $12, $14
			WHERE EXISTS (SELECT 1 FROM eye_keys WHERE org_id = $1 AND eye_id = $2 AND revoked_at IS NULL)
			ON CONFLICT (org_id, eye_id) DO UPDATE SET received_at = EXCLUDED.received_at, eye_clock = EXCLUDED.eye_clock,
				applied_config_version = EXCLUDED.applied_config_version, applied_config_sha256 = EXCLUDED.applied_config_sha256,
				guard_state = EXCLUDED.guard_state, guard_checked_at = EXCLUDED.guard_checked_at, guard_rules_hash = EXCLUDED.guard_rules_hash,
				heartbeat = EXCLUDED.heartbeat, started_at = EXCLUDED.started_at, asks_for_own_macs = EXCLUDED.asks_for_own_macs,
				started_before = CASE WHEN h.started_at IS DISTINCT FROM EXCLUDED.started_at THEN h.started_at ELSE h.started_before END,
				twice_at = CASE WHEN h.started_at <> EXCLUDED.started_at AND h.started_before = EXCLUDED.started_at THEN EXCLUDED.received_at ELSE h.twice_at END,
				twice_since = CASE WHEN h.twice_at > EXCLUDED.received_at - $13::interval THEN h.twice_since
					WHEN h.started_at <> EXCLUDED.started_at AND h.started_before = EXCLUDED.started_at THEN EXCLUDED.received_at END,
				-- It got another one, so there's nothing wrong with how it gets them.
				config_behind_since = CASE WHEN h.applied_config_version IS NOT DISTINCT FROM EXCLUDED.applied_config_version THEN h.config_behind_since END
			WHERE h.received_at < EXCLUDED.received_at OR h.received_at > $11`,
			beat.OrgID, beat.EyeID, received, beat.SentAt, applied, hash,
			guardState(hb.GetGuard().GetState()), timeOf(hb.GetGuard().GetCheckedAt()), cut(hb.GetGuard().GetRuleSet()), raw, received.Add(farAhead), started, twiceFor, hb.GetAsksForOwnMacs())
		if err != nil {
			return err
		}
		if fresh = done.RowsAffected() > 0; !fresh {
			return nil
		}
		if err := tellTwice(ctx, tx, beat, received); err != nil {
			return err
		}
		if err := storeGateways(ctx, tx, beat, received); err != nil {
			return err
		}
		if err := storeCards(ctx, tx, beat, received); err != nil {
			return err
		}
		if err := storeOwnAddresses(ctx, tx, beat, received); err != nil {
			return err
		}
		if err := storeNetworks(ctx, tx, beat, received); err != nil {
			return err
		}
		// An eye that has restarted doesn't know how long something has been going on.
		if _, err := tx.Exec(ctx, `
			INSERT INTO eye_collector_status AS s (org_id, eye_id, collector, target, state, message, since, reported_at)
			SELECT $1, $2, c.*, $3 FROM unnest($4::text[], $5::text[], $6::text[], $7::text[], $8::timestamptz[]) c
			ON CONFLICT (org_id, eye_id, collector, target) DO UPDATE SET state = EXCLUDED.state, message = EXCLUDED.message, reported_at = EXCLUDED.reported_at,
				since = CASE WHEN s.state = EXCLUDED.state THEN least(s.since, EXCLUDED.since) ELSE EXCLUDED.since END`,
			beat.OrgID, beat.EyeID, received, names, targets, states, messages, since); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM eye_collector_status WHERE org_id = $1 AND eye_id = $2 AND reported_at <> $3`, beat.OrgID, beat.EyeID, received)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("storing a heartbeat: %w", err)
	}
	return fresh, nil
}

const (
	// twiceFor is how long two machines count as having an eye's keys, after that was last seen. It's
	// seen with every other heartbeat.
	twiceFor = 10 * time.Minute
	// twiceTold is how long they have to before people are told, and twiceAgain how long they aren't told again.
	twiceTold, twiceAgain = time.Minute, 24 * time.Hour
)

// tellTwice tells people if two machines have the keys of the eye whose heartbeat has just been stored.
func tellTwice(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, received time.Time) error {
	detail := &eventsv1.EyeCopied{SiteId: beat.SiteID, EyeId: beat.EyeID}
	var one, other time.Time
	err := tx.QueryRow(ctx, `
		UPDATE eye_heartbeats h SET twice_told_at = $3 FROM eyes e
		WHERE h.org_id = $1 AND h.eye_id = $2 AND h.twice_at = $3 AND h.twice_since <= $4
			AND (h.twice_told_at IS NULL OR h.twice_told_at NOT BETWEEN $5 AND $6) AND e.org_id = h.org_id AND e.eye_id = h.eye_id
		RETURNING e.site_id, e.name, greatest(h.started_at, h.started_before), least(h.started_at, h.started_before)`,
		beat.OrgID, beat.EyeID, received, received.Add(-twiceTold), received.Add(-twiceAgain), received.Add(farAhead)).
		Scan(&detail.SiteId, &detail.Name, &one, &other)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("looking for two machines with the same keys: %w", err)
	}
	detail.StartedAt = []*timestamppb.Timestamp{timestamppb.New(one), timestamppb.New(other)}
	ev := &eventsv1.Event{OrgId: beat.OrgID, OccurredAt: timestamppb.New(received), Detail: &eventsv1.Event_EyeCopied{EyeCopied: detail}}
	var out outbox.Batch
	out.Event(ev) // this gives it its ID
	raw, err := proto.Marshal(ev)
	if err != nil {
		return fmt.Errorf("encoding an event: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, event) VALUES ($1, $2, $3, $4, $5)`,
		ev.GetOrgId(), ev.GetEventId(), received, wire.EventType(ev), raw); err != nil {
		return fmt.Errorf("logging an event: %w", err)
	}
	return out.Write(ctx, tx)
}

// reconcile compares the config that an eye goes by with the newest one, after a heartbeat.
//
//   - If the eye has been behind for a while, the message must have been lost, so the newest
//     config is published again.
//   - If the eye is ahead, or has the same version with something else in it, the database has
//     been restored from a backup. Then it gets a new one, with a version above both.
func (h *heartbeats) reconcile(ctx context.Context, orgID, eyeID string, now time.Time) error {
	var c configs
	if err := h.pool.QueryRow(ctx, `
		SELECT coalesce(h.applied_config_version, 0), h.applied_config_sha256, h.config_behind_since,
			coalesce(c.version, 0), c.payload_sha256, e.config_reconciled_at
		FROM eye_heartbeats h JOIN eyes e USING (org_id, eye_id)
		LEFT JOIN LATERAL (SELECT version, payload_sha256 FROM eye_configs c
			WHERE c.org_id = h.org_id AND c.eye_id = h.eye_id ORDER BY version DESC LIMIT 1) c ON true
		WHERE h.org_id = $1 AND h.eye_id = $2`, orgID, eyeID).
		Scan(&c.applied, &c.appliedHash, &c.behindSince, &c.newest, &c.newestHash, &c.reconciled); err != nil {
		return err
	}
	todo := c.compare(now)
	var since *time.Time
	if todo != configCurrent {
		since = &now
	}
	if (since == nil) != (c.behindSince == nil) || since != nil && future(*c.behindSince, now) {
		if _, err := h.pool.Exec(ctx, `UPDATE eye_heartbeats SET config_behind_since = $3 WHERE org_id = $1 AND eye_id = $2`, orgID, eyeID, since); err != nil {
			return err
		}
	}
	if todo != configLost && todo != configForeign {
		return nil
	}
	if h.cfg.Consumers != nil {
		// The bucket is the relay's to make. It does when it can't publish.
		if err := h.cfg.Consumers.Ensure(ctx, orgID, eyeID); err != nil {
			h.log.WarnContext(ctx, "couldn't check how an eye gets its config", "eye", eyeID, "error", err)
		}
	}
	var version uint64
	err := pgx.BeginFunc(ctx, h.pool, func(tx pgx.Tx) error {
		if err := server.LockSettings(ctx, tx, orgID); err != nil {
			return err
		}
		if err := single.LockEyes(ctx, tx, orgID, single.Whose{Eyes: []string{eyeID}}); err != nil {
			return err
		}
		// Of several processes, one acts.
		done, err := tx.Exec(ctx, `UPDATE eyes SET config_reconciled_at = $3
			WHERE org_id = $1 AND eye_id = $2 AND (config_reconciled_at IS NULL OR config_reconciled_at <= $4 OR config_reconciled_at > $5)`,
			orgID, eyeID, now, now.Add(-reconcileEvery), now.Add(farAhead))
		if err != nil || done.RowsAffected() == 0 {
			return err
		}
		if todo == configLost {
			version, err = outbox.RequeueEyeConfig(ctx, tx, orgID, eyeID)
			if !errors.Is(err, outbox.ErrNoEyeConfig) && !errors.Is(err, outbox.ErrOldConfigType) {
				return err
			}
		}
		if todo == configForeign {
			// The database is from before that config, so it doesn't know what has ended since. Nobody can tell any more who has an
			// address that a community string goes to, so somebody has to say that again. See also restore.sh.
			if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp s SET pressed_address_at = NULL FROM infrastructure_devices d
				WHERE s.org_id = $1 AND d.org_id = $1 AND d.infrastructure_device_id = s.infrastructure_device_id AND d.poller_eye_id = $2 AND s.pressed_address_at IS NOT NULL`, orgID, eyeID); err != nil {
				return fmt.Errorf("ending presses for addresses: %w", err)
			}
		}
		if h.cfg.Configs == nil {
			return errors.New("the eye needs a new config, and this process has no key to seal it with")
		}
		version, err = h.cfg.Configs.Write(ctx, tx, orgID, eyeID, uint64(c.applied)) //nolint:gosec // it's not negative
		if errors.Is(err, server.ErrNotEnrolled) {
			return nil // it's just been shut out
		}
		return err
	})
	if err == nil && version > 0 {
		h.log.InfoContext(ctx, "an eye's config wasn't the newest, so it was sent again", "eye", eyeID, "had", c.applied, "version", version, "new", todo == configForeign)
	}
	return err
}

// configs is what's known of an eye's config: the one it goes by, and the newest there is. A
// version of 0 means none.
type configs struct {
	applied, newest         int64
	appliedHash, newestHash []byte
	behindSince, reconciled *time.Time
}

type configState int

const (
	configCurrent configState = iota
	// configBehind: the eye should get the newest one any moment.
	configBehind
	// configLost: it should have it by now.
	configLost
	// configForeign: the eye has one that the database doesn't know.
	configForeign
)

func (c configs) compare(now time.Time) configState {
	recently := c.reconciled != nil && now.Sub(*c.reconciled) < reconcileEvery && !future(*c.reconciled, now)
	switch {
	case c.applied > c.newest, c.applied == c.newest && c.newest > 0 && string(c.appliedHash) != string(c.newestHash):
		if recently {
			return configBehind
		}
		return configForeign
	case c.applied == c.newest && c.newest > 0:
		return configCurrent
	case c.behindSince == nil || now.Sub(*c.behindSince) < reconcileEvery || recently:
		return configBehind
	}
	return configLost
}
