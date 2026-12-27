// Package devices keeps the type of every device in the database up to date, by the rules in package
// classify.
//
// # Reading
//
// The view device_types_now has the type that counts: a user's choice, or else what the rules say.
// A device without a row is unknown.
//
// # What counts as evidence
//
// Nobody may change the type of another device. So only what a device says itself counts, and what
// Panoptes finds by asking it:
//
//   - Ingest passes on, through Note, what the sender of a packet says about itself. What others say
//     about a device, like an mDNS record for its address, isn't evidence.
//   - Workers and SNMP polls connect to the device itself.
//   - LLDP and CDP count if the hardware address of the neighbor or of its port is a device's, and that device is
//     plugged in on the same port. A neighbor that's gone still counts for a while.
//   - An eye says who its default gateway is, and package api sees to it that nobody becomes that by taking the
//     address over.
//   - Names count if a user gave them, or the device did. The DNS doesn't, because it isn't known
//     who writes it.
//   - A directory only counts for which Windows it is, and only if the device says that computer's full name itself, and
//     a build that fits, or has signed in to the network with that computer's own account. See inDirectory and bySignIn.
//
// Whoever can take over a device's hardware address is that device, for the network and for this.
//
// # What else is known
//
// The table device_facts has the maker, the model, the firmware, the operating system and whether it's a virtual machine,
// as far as the device says so. The last one also goes by its hardware addresses.
// The view device_facts_now has what counts, with what users said before that. Everybody else reads that one.
// It never has who a hardware address is registered to: that can be the maker of the network card.
//
// # Makers
//
// The table probable_makers has who probably made a device whose address isn't registered to anybody.
// It goes by the same evidence, and classify.ProbablyMadeBy says how. It's kept apart from
// device_macs.vendor, which only ever has what the IEEE's registry says.
//
// # Changing evidence
//
// Nobody has to do anything. Triggers put the device in a queue, and the role results works
// through it. They also do when something gets too old to count.
//
// Whoever takes away something that was never true sets panoptes.correction to on for the transaction. Then nobody is
// told that the device is something else now.
//
// # Telling people
//
// The event device.classified comes at most once a day for each device, so that one that keeps
// saying something else can't flood anybody. If the type is another one after that day, that's when
// they hear of it. A user's choice is told at once: devices can't make any.
package devices

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

const (
	// idle is how long the engine waits when there's nothing in the queue, and portion how many
	// devices it takes at a time.
	idle    = 2 * time.Second
	portion = 50
	// recent is how long before the newest announcement of an address another one still counts, and how
	// long a neighbor does that's gone, before the device was last seen. A machine can get another
	// operating system. The triggers have this number too.
	recent = 30 * 24 * time.Hour
	// quiet is how long after telling people about a device's type they aren't told of another one.
	quiet = 24 * time.Hour
	// cooldown is how often a noisy device is classified and indexed again once it has spent its burst.
	cooldown = 5 * time.Minute
	burst    = 5
	// maxReasons is how many of the rules that fitted are kept.
	maxReasons = 20
)

// Engine works through the queue. Any number of them can, in any number of processes.
type Engine struct {
	pool  *pgxpool.Pool
	store *inventory.Store
	rules *classify.Set
	now   func() time.Time
	log   *slog.Logger
}

// NewEngine returns an engine for this database.
func NewEngine(pool *pgxpool.Pool, log *slog.Logger) *Engine {
	return &Engine{pool: pool, store: inventory.New(pool, inventory.Config{}), rules: classify.Default(), now: time.Now, log: log}
}

// Run works until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	last := ""
	renewed := false
	for ctx.Err() == nil {
		var err error
		if !renewed {
			err = e.Renew(ctx)
			renewed = err == nil
		}
		done := 0
		if err == nil {
			done, err = e.Step(ctx, portion)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			last = ""
		case err.Error() != last:
			last = err.Error()
			e.log.WarnContext(ctx, "working out the types of devices failed; it's tried again", "error", err)
		}
		if done == 0 || err != nil {
			select {
			case <-ctx.Done():
			case <-time.After(idle):
			}
		}
	}
}

// Renew puts the devices in the queue that older rules decided about, or that don't have a stored network_type yet.
func (e *Engine) Renew(ctx context.Context) error {
	if _, err := e.pool.Exec(ctx, `
		INSERT INTO classify_queue (org_id, device_id, baseline)
			SELECT t.org_id, t.device_id, true FROM device_types t JOIN devices d USING (org_id, device_id)
			WHERE (t.rules_version < $1 OR t.network_type IS NULL) AND d.status IN ('active', 'stale') ORDER BY 1, 2
		ON CONFLICT DO NOTHING`, classify.Version); err != nil {
		return fmt.Errorf("classify: looking for old decisions: %w", err)
	}
	return nil
}

// job is a row of the queue.
type job struct {
	org      identity.OrgID
	id       identity.DeviceID
	baseline bool
	stamp    int64
}

var errTaken = errors.New("somebody else has it")

// Step looks at devices of the queue, at most as many as given, and returns how many it's done with.
// The error is about the first one that failed; the others are done.
func (e *Engine) Step(ctx context.Context, most int) (int, error) {
	// People may have to hear by now what came too soon after the last time.
	if _, err := e.pool.Exec(ctx, `
		WITH due AS (UPDATE device_types SET tell_at = NULL WHERE tell_at <= $1 RETURNING org_id, device_id, tell_baseline)
		INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, tell_baseline FROM due ORDER BY 1, 2
		ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp`, e.now()); err != nil {
		return 0, fmt.Errorf("classify: looking for types to tell about: %w", err)
	}
	// And something may be too old by now to count against what came after it.
	if _, err := e.pool.Exec(ctx, `
		WITH due AS (UPDATE device_types SET recheck_at = NULL WHERE recheck_at <= $1 RETURNING org_id, device_id)
		INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, false FROM due ORDER BY 1, 2
		ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = false, stamp = EXCLUDED.stamp`, e.now()); err != nil {
		return 0, fmt.Errorf("classify: looking for what's too old: %w", err)
	}
	// And a noisy device that was put off may be due by now.
	if _, err := e.pool.Exec(ctx, `
		WITH due AS (UPDATE device_types SET wait_at = NULL WHERE wait_at <= $1 RETURNING org_id, device_id, wait_baseline)
		INSERT INTO classify_queue (org_id, device_id, baseline) SELECT org_id, device_id, wait_baseline FROM due ORDER BY 1, 2
		ON CONFLICT (org_id, device_id) DO UPDATE SET baseline = classify_queue.baseline AND EXCLUDED.baseline, stamp = EXCLUDED.stamp`, e.now()); err != nil {
		return 0, fmt.Errorf("classify: looking for noisy devices to check again: %w", err)
	}
	head := func(baseline bool, most int) ([]job, error) {
		rows, _ := e.pool.Query(ctx, `SELECT org_id, device_id FROM classify_queue WHERE baseline = $1 ORDER BY stamp LIMIT $2`, baseline, most)
		jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (j job, err error) {
			return j, row.Scan(&j.org, &j.id)
		})
		if err != nil {
			return nil, fmt.Errorf("classify: reading the queue: %w", err)
		}
		return jobs, nil
	}
	// The ones with something new go first. But there's always room for some of the others, or else
	// they'd never have their turn where there's always something new.
	again, err := head(true, most)
	if err != nil {
		return 0, err
	}
	jobs, err := head(false, most-min(len(again), most/10))
	if err != nil {
		return 0, err
	}
	jobs = append(jobs, again[:min(len(again), most-len(jobs))]...)
	done := 0
	var first error
	for _, j := range jobs {
		err := e.store.Update(ctx, j.org, func(ctx context.Context, tx *inventory.Tx) error { return e.look(ctx, tx, j) })
		switch {
		case ctx.Err() != nil:
			return done, ctx.Err()
		case errors.Is(err, errTaken):
		case err != nil:
			first = cmp.Or(first, fmt.Errorf("classify: device %s: %w", j.id, err))
			// It goes to the end, so that one bad device doesn't hold up the others.
			if _, err := e.pool.Exec(ctx, `UPDATE classify_queue SET stamp = nextval('classify_queue_stamp') WHERE org_id = $1 AND device_id = $2`, j.org, j.id); err != nil {
				return done, fmt.Errorf("classify: %w", err)
			}
		default:
			done++
		}
	}
	return done, first
}

// look does everything for one device of the queue.
func (e *Engine) look(ctx context.Context, tx *inventory.Tx, j job) error {
	var mine bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('classify ' || $1 || ' ' || $2, 0))`, j.org, j.id).Scan(&mine); err != nil {
		return err
	}
	if !mine {
		return errTaken
	}
	var userEdit bool
	err := tx.QueryRow(ctx, `SELECT baseline, stamp, user_edit FROM classify_queue WHERE org_id = $1 AND device_id = $2`, j.org, j.id).Scan(&j.baseline, &j.stamp, &userEdit)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	// An empty decision can also withdraw a release.
	if err := catalog.HoldSupport(ctx, tx.Tx); err != nil {
		return err
	}
	var there bool
	// The lock keeps anybody from deleting it before what's found here is written.
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM (SELECT status FROM devices WHERE org_id = $1 AND device_id = $2 FOR KEY SHARE) d WHERE status IN ('active', 'stale'))`, j.org, j.id).Scan(&there); err != nil {
		return err
	}
	if j.baseline {
		// New rules, or something that's put right: the device hasn't changed, whatever it's said to run now.
		if _, err := tx.Exec(ctx, `SET LOCAL panoptes.correction = 'on'`); err != nil {
			return err
		}
	}
	if there {
		now := e.now().UTC()
		var pace *time.Time
		if err := tx.QueryRow(ctx, `SELECT pace_until FROM device_types WHERE org_id = $1 AND device_id = $2`, j.org, j.id).Scan(&pace); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if userEdit {
			pace = nil
		}
		var due time.Time
		if pace != nil {
			due = pace.Add(-(burst - 1) * cooldown)
		}
		if !j.baseline && due.After(now) {
			if _, err := tx.Exec(ctx, `UPDATE device_types SET wait_at = $3, wait_baseline = false WHERE org_id = $1 AND device_id = $2`, j.org, j.id, due); err != nil {
				return fmt.Errorf("classify: putting off a noisy device: %w", err)
			}
		} else if err := e.decide(ctx, tx, j, now, pace); err != nil {
			return err
		}
	}
	// If somebody is putting it back in right now, they have a lock on it, and it stays.
	_, err = tx.Exec(ctx, `DELETE FROM classify_queue WHERE (org_id, device_id) IN (
		SELECT org_id, device_id FROM classify_queue WHERE org_id = $1 AND device_id = $2 AND stamp = $3 FOR UPDATE SKIP LOCKED)`, j.org, j.id, j.stamp)
	return err
}

func (e *Engine) decide(ctx context.Context, tx *inventory.Tx, j job, now time.Time, pace *time.Time) error {
	ev, moved, err := evidence(ctx, tx, j.org, j.id, now)
	if err != nil {
		return err
	}
	ev.Now = now
	d := e.rules.Classify(ev)
	if ev.Directory != nil && !ev.Directory.SignedInAt.IsZero() {
		// Nothing says when that's too old. A device that's off keeps it, so it's looked at once a day from then on.
		if soon := later(ev.Directory.SignedInAt.Add(signInCounts), now.Add(24*time.Hour)); d.Again.IsZero() || soon.Before(d.Again) {
			d.Again = soon
		}
	}
	if soon := now.Add(movedAgain); moved && (d.Again.IsZero() || soon.Before(d.Again)) {
		d.Again = soon
	}
	netType := d.Type
	if ev.Given != "" || len(ev.Chosen) > 0 || ev.Gateway {
		netType = networkType(e.rules, ev)
	}
	if err := guessMakers(ctx, tx, j, ev, d); err != nil {
		return fmt.Errorf("working out who made it: %w", err)
	}
	if err := writeFacts(ctx, tx, j, d.Facts); err != nil {
		return fmt.Errorf("writing what else is known: %w", err)
	}
	reasons := d.Reasons[:min(len(d.Reasons), maxReasons)]
	if reasons == nil {
		reasons = []classify.Reason{}
	}
	list, err := json.Marshal(reasons)
	if err != nil {
		return err
	}
	const counts = `coalesce((SELECT n.type FROM device_types_now n WHERE n.org_id = $1 AND n.device_id = $2), '')`
	var before string
	if err := tx.QueryRow(ctx, `SELECT `+counts, j.org, j.id).Scan(&before); err != nil {
		return fmt.Errorf("reading what counted: %w", err)
	}
	var again *time.Time
	if !d.Again.IsZero() {
		again = &d.Again
	}
	var nextPace *time.Time
	if j.baseline {
		nextPace = pace
	} else {
		start := now
		if pace != nil && pace.After(now) {
			start = *pace
		}
		p := start.Add(cooldown)
		nextPace = &p
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO device_types AS t (org_id, device_id, type, network_type, confidence, rule, reasons, rules_version, decided_at, recheck_at, pace_until) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (org_id, device_id) DO UPDATE SET type = EXCLUDED.type, network_type = EXCLUDED.network_type, confidence = EXCLUDED.confidence, rule = EXCLUDED.rule, reasons = EXCLUDED.reasons,
			rules_version = EXCLUDED.rules_version, decided_at = CASE WHEN t.type = EXCLUDED.type THEN t.decided_at ELSE EXCLUDED.decided_at END,
			recheck_at = EXCLUDED.recheck_at, pace_until = EXCLUDED.pace_until, wait_at = NULL
		WHERE (t.type, t.network_type, t.confidence, t.rule, t.reasons, t.rules_version, t.recheck_at, t.pace_until, t.wait_at) IS DISTINCT FROM (EXCLUDED.type, EXCLUDED.network_type, EXCLUDED.confidence, EXCLUDED.rule, EXCLUDED.reasons, EXCLUDED.rules_version, EXCLUDED.recheck_at, EXCLUDED.pace_until, NULL)`,
		j.org, j.id, d.Type, netType, float32(d.Confidence), d.Rule, list, classify.Version, now, again, nextPace); err != nil {
		return fmt.Errorf("writing the type: %w", err)
	}

	var told, is string
	var toldAt, tellAt *time.Time
	var chosen, tellBaseline bool
	if err := tx.QueryRow(ctx, `SELECT t.told, t.told_at, t.tell_at, t.tell_baseline, `+counts+`, EXISTS (SELECT 1 FROM device_types_now n WHERE n.org_id = $1 AND n.device_id = $2 AND n.chosen)
		FROM device_types t WHERE t.org_id = $1 AND t.device_id = $2`, j.org, j.id).Scan(&told, &toldAt, &tellAt, &tellBaseline, &is, &chosen); err != nil {
		return fmt.Errorf("reading what counts: %w", err)
	}
	if before != is {
		tx.Touch(j.id)
	}
	if before != is || told != is { // a user's choice counts since before this
		if err := touchConnected(ctx, tx, j); err != nil {
			return err
		}
	}
	remember := func(sql string, args ...any) error {
		if _, err := tx.Exec(ctx, `UPDATE device_types SET `+sql+` WHERE org_id = $1 AND device_id = $2`, append([]any{j.org, j.id}, args...)...); err != nil {
			return fmt.Errorf("remembering what people were told: %w", err)
		}
		return nil
	}
	switch {
	case told == is || is == classify.Unknown:
		// Not to know any more is no news, and if the old type comes back, that isn't either.
		if tellAt == nil {
			return nil
		}
		return remember(`tell_at = NULL`)
	case !chosen && toldAt != nil && now.Before(toldAt.Add(quiet)):
		return remember(`tell_at = $3, tell_baseline = $4 AND (tell_at IS NULL OR tell_baseline)`, toldAt.Add(quiet), j.baseline)
	}
	if err := remember(`told = $3, told_at = $4, tell_at = NULL`, is, now); err != nil {
		return err
	}
	detail := &eventsv1.DeviceClassified{NewType: is}
	if told != "" {
		detail.OldType = &told
	}
	tx.Event(&eventsv1.Event{
		OccurredAt: timestamppb.New(now), DeviceId: proto.String(string(j.id)),
		Baseline: j.baseline && (tellAt == nil || tellBaseline), // or else it was put off, and is news
		Detail:   &eventsv1.Event_DeviceClassified{DeviceClassified: detail},
	})
	return nil
}

// touchConnected has the devices indexed again that are connected through this one, in case it has become an access
// point, or isn't one any more.
func touchConnected(ctx context.Context, tx *inventory.Tx, j job) error {
	rows, _ := tx.Query(ctx, `SELECT connected_through($1, $2)`, j.org, j.id)
	list, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("finding the devices that are connected through it: %w", err)
	}
	for _, id := range list {
		tx.Touch(id)
	}
	return nil
}

// radioName fits the names that Linux and others give radios as access points: ra0 and rai3 (MediaTek), ath1
// and wifi0ap0 (Qualcomm), wl0.1 (Broadcom), wlan1, phy0-ap0, Dot11Radio0. Few devices say that it's a radio
// (ifType 71): for many, it's Ethernet like any other.
const radioName = `^(ra|rai|rax|rae|ath|wifi|wl|wlan|phy[0-9]+-ap|dot11radio)[0-9]`

// networkType is what the network itself says a device is, which is what a network's login goes by. A name or facts that a
// person entered don't count. Being an eye's default gateway doesn't either: anybody can have that who answers DHCP there. If
// nothing else says that it's gear, it isn't known what it is.
func networkType(rules *classify.Set, ev classify.Evidence) string {
	ev.Given, ev.Chosen = "", nil
	is := rules.Classify(ev).Type
	if !ev.Gateway {
		return is
	}
	ev.Gateway = false
	without := rules.Classify(ev).Type
	if without == is || slices.Contains(deletion.GearTypes, without) {
		return without
	}
	return classify.Unknown
}

// NetworkType is networkType for a device as it is now. It is used when a device_types row predates the network_type column
// and a user-given name is present.
func NetworkType(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, now time.Time) (string, error) {
	ev, _, err := evidence(ctx, tx, org, id, now)
	if err != nil {
		return "", err
	}
	ev.Now = now
	return networkType(classify.Default(), ev), nil
}

// evidence reads everything that a device showed of itself. moved is whether some of that is from the port that it was on before.
func evidence(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, now time.Time) (e classify.Evidence, moved bool, err error) {
	fail := func(what string, err error) (classify.Evidence, bool, error) {
		return e, false, fmt.Errorf("reading %s: %w", what, err)
	}
	if err := tx.QueryRow(ctx, `
		SELECT d.randomized, coalesce((SELECT n.name FROM device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id AND n.source = 'user' LIMIT 1), ''),
			ARRAY(SELECT DISTINCT m.vendor FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND m.vendor <> '' ORDER BY 1)
		FROM devices d WHERE d.org_id = $1 AND d.device_id = $2`, org, id).Scan(&e.Randomized, &e.Given, &e.Vendors); err != nil {
		return fail("the device", err)
	}
	if e.Guests, err = guests(ctx, tx, org, id); err != nil {
		return fail("its addresses", err)
	}
	said, err := ChosenFacts(ctx, tx, org, id)
	if err != nil {
		return fail("what users said", err)
	}
	e.Chosen = said
	if err := announcements(ctx, tx, org, id, &e); err != nil {
		return fail("announcements", err)
	}

	rows, _ := tx.Query(ctx, `
		SELECT s.service, s.last_seen, s.address_space_id, host(s.ip), s.transport, s.port FROM active_services s
		WHERE s.org_id = $1 AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.ip
			AND b.generation = s.generation AND b.device_id = $2 AND NOT b.contested)
			AND (s.device_id = $2 OR s.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))
		ORDER BY s.port, s.transport, s.address_space_id, s.ip LIMIT 1000`, org, id)
	var found []byte
	var at time.Time
	var c clue
	seen := halves{}
	_, err = pgx.ForEachRow(rows, []any{&found, &at, &c.Space, &c.IP, &c.Transport, &c.Port}, func() error {
		s := &enrichv1.Service{}
		if proto.Unmarshal(found, s) == nil {
			from := classify.Origin{Clue: c.String(), At: at}
			signs := addService(&e, s, from)
			addProxy(&e, seen, signs, proxies.HalfOf(s, c.IP), c, from)
		}
		return nil
	})
	if err != nil {
		return fail("services", err)
	}
	slices.SortStableFunc(e.MDNS, func(a, b classify.MDNS) int { return cmp.Compare(a.Service, b.Service) })

	// It stays after nobody reads it any more: it was one.
	err = tx.QueryRow(ctx, `SELECT CASE kind WHEN 1 THEN 'printer' WHEN 2 THEN 'ups' ELSE 'storage' END FROM single_kinds
		WHERE org_id = $1 AND (device_id = $2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))
		ORDER BY since DESC, device_id LIMIT 1`, org, id).Scan(&e.AnswersAs)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail("what it answers as", err)
	}

	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_gateways WHERE org_id = $1 AND device_id = $2)`, org, id).Scan(&e.Gateway); err != nil {
		return fail("the eyes' gateways", err)
	}

	rows, _ = tx.Query(ctx, `SELECT n.system_name, n.description, n.capabilities, max(n.last_seen) `+asNeighbor+`
		GROUP BY 1, 2, 3 ORDER BY 1, 2, 3 LIMIT 50`, org, id, recent, now)
	e.Neighbors, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (classify.Neighbor, error) {
		var n classify.Neighbor
		err := row.Scan(&n.Name, &n.Description, &n.Capabilities, &n.At)
		return n, err
	})
	if err != nil {
		return fail("neighbors", err)
	}
	if e.MED, err = toldSwitch(ctx, tx, org, id, now); err != nil {
		return fail("what it says over LLDP-MED", err)
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 `+asNeighbor+` AND NOT `+atNeighbor+`)`, org, id, recent, now).Scan(&moved); err != nil {
		return fail("where it was before", err)
	}

	err = tx.QueryRow(ctx, `
		SELECT s.system_name, s.description, s.object_id,
			EXISTS (SELECT 1 FROM forwarding_runs f WHERE f.org_id = i.org_id AND f.infrastructure_device_id = i.infrastructure_device_id
				AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = f.org_id AND m.mac = f.mac AND m.device_id = i.device_id)),
			(SELECT count(DISTINCT a.net) FROM (
				-- Some don't say how large their networks are. Most are this large.
				SELECT a.address_space_id, network(set_masklen(a.ip, coalesce(a.prefix_length, 24))) AS net FROM infrastructure_addresses a
				WHERE a.org_id = i.org_id AND a.infrastructure_device_id = i.infrastructure_device_id AND family(a.ip) = 4 AND NOT a.ip <<= '127.0.0.0/8') a
				WHERE EXISTS (SELECT 1 FROM router_listings l WHERE l.org_id = i.org_id AND l.infrastructure_device_id = i.infrastructure_device_id
					AND l.address_space_id = a.address_space_id AND l.ip << a.net)) > 1,
			(SELECT count(*) FROM infrastructure_interfaces x WHERE x.org_id = i.org_id AND x.infrastructure_device_id = i.infrastructure_device_id
				AND x.oper_status = 'up' AND (x.if_type = 71 OR x.name ~* $3)) > 1,
			(SELECT count(*) FROM infrastructure_interfaces x WHERE x.org_id = i.org_id AND x.infrastructure_device_id = i.infrastructure_device_id
				AND x.physical AND x.if_type = 6 AND x.name ~ '[0-9]/[0-9]+$') > 3,
			coalesce(s.system_at, s.answered_at)
		FROM infrastructure_devices i JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
		WHERE i.org_id = $1 AND i.device_id = $2 LIMIT 1`, org, id, radioName).
		Scan(&e.SNMP.Name, &e.SNMP.Description, &e.SNMP.ObjectID, &e.Forwards, &e.Routes, &e.Radios, &e.Ports, &e.PolledAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fail("what it says when it's polled", err)
	}
	e.SNMP.ObjectID = strings.TrimPrefix(e.SNMP.ObjectID, ".")
	if e.SNMP.Name != "" {
		e.Names = append(e.Names, e.SNMP.Name)
	}
	if e.Interfaces, err = tellingInterfaces(ctx, tx, org, id); err != nil {
		return fail("its interfaces", err)
	}
	if e.Units, err = units(ctx, tx, org, id); err != nil {
		return fail("what it's made of", err)
	}
	if e.Directory, err = inDirectory(ctx, tx, org, id, e.Services); err == nil && e.Directory == nil {
		e.Directory, err = bySignIn(ctx, tx, org, id, now)
	}
	if err != nil {
		return e, false, err
	}
	return e, moved, nil
}

// toldSwitch returns what a device tells its switch over LLDP-MED: one, or none. If it gets another IP address, it can be another
// neighbor, and the one from before stays for a while. The one that's there now counts, then the one with the device's own address
// rather than its port's, and then the latest.
//
// Anybody on the same port can say that they have its address. If two who are there now say something different, nobody knows whose word
// is the device's, and neither counts. The same said many times is one, so nobody can crowd out another by repeating it.
func toldSwitch(ctx context.Context, q db.Querier, org identity.OrgID, id identity.DeviceID, now time.Time) ([]classify.MED, error) {
	rows, _ := q.Query(ctx, `SELECT n.infrastructure_device_id || ' ' || n.port, n.current, n.med, max(n.last_seen) `+asNeighbor+` AND n.med IS NOT NULL AND n.remote_device_id IS NULL
		GROUP BY n.infrastructure_device_id, n.port, n.current, n.med
		ORDER BY n.current DESC, bool_or(n.mac IS NOT DISTINCT FROM m.mac) DESC, max(n.last_seen) DESC, n.infrastructure_device_id, n.port, n.med LIMIT 50`, org, id, recent, now)
	type neighbor struct {
		Place    string
		Current  bool
		MED      topology.MED
		LastSeen time.Time
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[neighbor])
	if err != nil || len(list) == 0 {
		return nil, err
	}
	first := list[0]
	if first.Current && slices.ContainsFunc(list, func(n neighbor) bool { return n.Current && n.Place == first.Place && n.MED != first.MED }) {
		return nil, nil
	}
	said := first.MED
	return []classify.MED{{
		Class: said.Class, Maker: said.Maker, Model: said.Model, Serial: said.Serial, Asset: said.Asset,
		// The software is what it runs, as with a switch's units. The firmware is often only what starts it.
		Firmware: cmp.Or(said.Software, said.Firmware), Origin: classify.Origin{Clue: classify.ClueNeighbor, At: first.LastSeen},
	}}, nil
}

// ToldSwitchAt returns when a device last told its switch what's known about it over LLDP-MED or, if none of that counts, in its
// description, or nil.
func ToldSwitchAt(ctx context.Context, q db.Querier, org identity.OrgID, id identity.DeviceID, now time.Time) (*time.Time, error) {
	list, err := toldSwitch(ctx, q, org, id, now)
	if err != nil {
		return nil, err
	}
	if len(list) > 0 {
		return &list[0].At, nil
	}
	var at *time.Time
	err = q.QueryRow(ctx, `SELECT max(n.last_seen) `+asNeighbor+` AND n.description <> ''`, org, id, recent, now).Scan(&at)
	return at, err
}

// asNeighbor are the neighbors n that are the device $2, going by the MAC address that it announces for itself, or for its own port, as
// telephones do that go by their IP address. Anybody can announce any, so the switch has to have it on that port as well. If it has both
// addresses there, it's the one that the neighbor announces for itself. A port's address says nothing about a device that's polled.
//
// Switches are asked more often who's on their ports than who announces themselves there. So one that has just been moved goes on being
// the neighbor at its old port until the switch at the new one has said who's there, for a day at most.
const asNeighbor = `FROM device_macs m
	JOIN devices d ON d.org_id = m.org_id AND d.device_id = m.device_id
	JOIN infrastructure_neighbors n ON n.org_id = m.org_id AND (n.mac = m.mac OR n.port_mac = m.mac AND n.remote_device_id IS NULL)
	JOIN infrastructure_devices w ON w.org_id = n.org_id AND w.infrastructure_device_id = n.infrastructure_device_id AND CASE m.address_space_id
		WHEN '' THEN NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.address_space_id = w.address_space_id)
		ELSE m.address_space_id = w.address_space_id END
	JOIN locations l ON l.org_id = n.org_id AND l.mac = m.mac AND (` + atNeighbor + ` OR EXISTS (SELECT 1 FROM location_history l
			WHERE l.org_id = n.org_id AND l.mac = m.mac AND l.end_reason = 'moved' AND l.ended_at > $4::timestamptz - interval '1 day' AND n.first_seen <= l.ended_at AND ` + atNeighbor + `)
		AND NOT EXISTS (SELECT 1 FROM infrastructure_snapshots s WHERE s.org_id = l.org_id AND s.infrastructure_device_id = l.infrastructure_device_id AND s.method = 'snmp_lldp' AND s.started_at > l.since))
	WHERE m.org_id = $1 AND m.device_id = $2 AND (n.current OR n.last_seen > d.last_seen - $3::interval)
		AND (n.mac IS NULL OR n.mac = m.mac OR NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id = n.org_id AND l.mac = n.mac AND ` + atNeighbor + `))`

// atNeighbor is whether a place l is the port of a neighbor n, or the LAG that this is in.
const atNeighbor = `(l.infrastructure_device_id = n.infrastructure_device_id AND (l.port = n.port OR EXISTS (SELECT 1 FROM infrastructure_interfaces i
	WHERE i.org_id = n.org_id AND i.infrastructure_device_id = n.infrastructure_device_id AND i.name = n.port AND i.lag = l.port)))`

// movedAgain is how soon to look again at a device that counts as the neighbor at its old port: nothing says when that's over.
const movedAgain = time.Hour

func announcements(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, e *classify.Evidence) error {
	// The trigger that has a device looked at again goes by the same view. The order has nothing to do with
	// when something was heard: nobody looks again because the same was said once more.
	rows, _ := tx.Query(ctx, `
		WITH own AS (SELECT kind, mac, address_space_id, name, said, heard_at, max(heard_at) OVER () AS newest FROM device_own_announcements WHERE org_id = $1 AND device_id = $2)
		SELECT kind, said, mac::text, address_space_id, name, heard_at FROM own WHERE heard_at > newest - $3::interval ORDER BY kind, mac, address_space_id, name LIMIT 1000`, org, id, recent)
	var kind string
	var raw []byte
	var c clue
	var at time.Time
	_, err := pgx.ForEachRow(rows, []any{&kind, &raw, &c.MAC, &c.Space, &c.Name, &at}, func() error {
		c.Kind = kind
		from := classify.Origin{Clue: c.String(), At: at}
		var s Said
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}
		if s.Hostname != "" {
			e.Names = append(e.Names, s.Hostname)
		}
		switch kind {
		case "dhcp":
			if s.Class != "" || s.Options != "" {
				e.DHCP = append(e.DHCP, classify.DHCP{Class: s.Class, Options: s.Options, Origin: from})
			}
			if s.V6Enterprise != "" || s.V6Class != "" || s.V6Options != "" {
				e.DHCPv6 = append(e.DHCPv6, classify.DHCPv6{Enterprise: s.V6Enterprise, Class: s.V6Class, Options: s.V6Options, Origin: from})
			}
		case "mdns":
			e.MDNS = append(e.MDNS, classify.MDNS{Service: s.Service, Name: s.Label, Text: s.Text, Origin: from})
		case "upnp":
			e.UPnP = append(e.UPnP, classify.UPnP{Type: s.Type, Server: s.Server, Origin: from})
		}
		return nil
	})
	return err
}

var serviceType = regexp.MustCompile(`^_[A-Za-z0-9-]+\._(tcp|udp)$`)

// addService takes in what a worker found on a port.
func addService(e *classify.Evidence, s *enrichv1.Service, from classify.Origin) []proxies.Proxy {
	proxy, signs := proxies.Inspect(s)
	out := classify.Service{
		Port: int(s.GetPort()), UDP: s.GetTransport() == enrichv1.Transport_TRANSPORT_UDP, Protocol: s.GetProtocol(), Product: s.GetProduct(), OS: s.GetOs(),
		Title: s.GetHttp().GetTitle(), Server: s.GetHttp().GetServer(), Cert: s.GetSsl().GetCert().GetSubject(), Issuer: s.GetSsl().GetCert().GetIssuer(), Text: s.GetData(), Behind: proxy.Behind(), Origin: from,
	}
	if ssh := s.GetSsh(); ssh != nil {
		out.Hassh, out.KeyType = ssh.GetHassh(), ssh.GetType()
		out.Kex, out.HostKeys = ssh.GetKexAlgorithms(), ssh.GetHostKeyAlgorithms()
		out.Ciphers, out.MACs = ssh.GetCiphers(), ssh.GetMacs()
	}
	if smb := s.GetSmb(); smb != nil {
		out.SMBVersions = smb.GetVersions()
		switch smb.GetSigning() {
		case enrichv1.SmbSigning_SMB_SIGNING_OFF:
			out.SMBSigning = "off"
		case enrichv1.SmbSigning_SMB_SIGNING_OPTIONAL:
			out.SMBSigning = "optional"
		case enrichv1.SmbSigning_SMB_SIGNING_REQUIRED:
			out.SMBSigning = "required"
		}
	}
	for _, a := range s.GetAbout() {
		if a.GetSubject() == enrichv1.AboutSubject_ABOUT_SUBJECT_APPLICATION && proxy.Level == proxies.No && out.App == "" && a.GetRule() != "" {
			out.App, out.Version = a.GetRule(), a.GetVersion()
		}
		if a.GetSubject() != enrichv1.AboutSubject_ABOUT_SUBJECT_DEVICE || proxy.Behind() {
			continue
		}
		read := from
		if at := a.GetObservedAt(); at.IsValid() {
			read.At = at.AsTime()
		}
		// ESXi has an Envoy of its own in front of all of its pages. If another server gives its name there, it passes on what an ESXi says.
		itsOwn := a.GetRule() == "esxi" && proxy.Key == "envoy" && (out.Server == "" || strings.EqualFold(out.Server, "envoy"))
		proxied := proxy.Level != proxies.No && !itsOwn
		e.Answers = append(e.Answers, classify.Answer{Rule: a.GetRule(), Maker: a.GetMaker(), Model: a.GetModel(), Firmware: a.GetFirmware(), Version: a.GetVersion(), Proxied: proxied, Origin: read})
	}
	e.Services = append(e.Services, out)
	if u := s.GetUpnp(); u != nil {
		e.UPnP = append(e.UPnP, classify.UPnP{Type: u.GetDeviceType(), Manufacturer: u.GetManufacturer(), Model: u.GetModelName(), Origin: from})
	}
	if s.GetProtocol() == "mdns" { // it listed the types of its services
		for line := range strings.Lines(s.GetData()) {
			if t := strings.ToLower(strings.TrimSpace(line)); serviceType.MatchString(t) {
				e.MDNS = append(e.MDNS, classify.MDNS{Service: t, Origin: from})
			}
		}
	}
	return signs
}
