package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Every address in a management network is asked once a day for its SNMPv3 engine. Some don't wait for that, by each eye
// that may ask there: somebody new, gear that hasn't been read for an hour, whoever was excluded and isn't any more, and
// whoever is back after a sweep has missed them. They're asked at once, after some minutes and after an hour, and then daily
// again. Whoever is back is only asked once. There's no login in the question.
//
// An eye has one look at a time, which is a part of its config: those that are due, as many as it asks in lookTakes. The
// next one is written once it has said what came of that. So an eye that's cut off, and one that's too old to know what a
// look is, get no more than one config a day out of this, and whoever comes back asks for who's of interest then. What can
// wait goes along, or is asked together some minutes after the last look.
//
// Each eye goes by its own whole runs, and by whom those have really asked: a run says whom it couldn't. So one that's let
// in again, or has been off, asks for all who have come since, and one that's new in a network begins with a whole run
// right away.

const (
	// unreadFor is how long gear isn't read before other eyes ask it too.
	unreadFor = time.Hour
	// lookTakes is about how long an eye needs for the addresses in one look, and lookRate how many it asks in a second
	// if its own limit isn't lower: as in internal/snmp. Runs of whole networks stand still meanwhile.
	lookTakes = 20
	lookRate  = 50
	// lookWaits is how long to wait for what an eye says about a look. After that, it gets another one.
	lookWaits = 24 * time.Hour
	// endedKept is how long it's remembered that an exclusion has ended. An eye that was off for longer than a day goes
	// through all of its networks when it's back.
	endedKept = 7 * 24 * time.Hour
	// askedADay is how often an eye asks one address at once within lookWaits, whatever happens there. Otherwise somebody
	// who makes up a MAC address again and again would be new each time. Only somebody new gets all of them: the last
	// askedForNew are kept for that, or a phone that comes and goes could use up those of a switch that gets its address.
	askedADay, askedForNew = 6, 3
	// patience is how long after an eye's last look there's another one only for what can wait. If there's one anyway, that
	// goes along. Once it has waited for longest, it goes before everybody else.
	patience, longest = 10 * time.Minute, time.Hour
	// startsUp is how long somebody who's new or back may need until they answer. A whole run before that isn't the last word.
	startsUp = time.Hour
)

// lookers are the eyes that may ask in the management networks of an organization ($1), with when the last whole
// run began that got to its end. Before the first one, nobody there is new: that run asks them all.
const lookers = `SELECT m.management_network_id, m.address_space_id, m.cidr, e.eye_id,
		(SELECT c.last_ok_started_at FROM collection_coverage c WHERE c.org_id = $1 AND c.eye_id = e.eye_id AND c.method = 'engine_discovery'
			AND c.target_kind = 'range' AND c.target = m.management_network_id AND c.cidr = m.cidr) AS run_at
	FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id)
	WHERE m.org_id = $1 AND ` + AsksV3 + ` AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved)`

// wholeRuns are the runs of whole networks that got to their end, for the CTE runs that wantedLooks takes. An eye that
// doesn't say whom it has skipped has asked everybody, as far as anybody knows.
const wholeRuns = `SELECT eye_id, target, cidr, counted_from AS started_at, config_version, skipped FROM collection_runs WHERE org_id = $1 AND method = 'engine_discovery' AND target_kind = 'range' AND complete`

// comings are the queries for who has come to an address, since when, and as what: address_space_id, ip, since and kind.
// $1 is the organization. Whatever else says that somebody is at an address who should be asked soon is one more in here.
// The rest goes by itself: who may ask, the exclusions, when it's off the list, and the limits, which are those of its kind.
var comings = []string{
	`SELECT address_space_id, ip, opened_at AS since, 'new' AS kind FROM bindings WHERE org_id = $1 AND closed_at IS NULL AND family(ip) = 4`,
	`SELECT b.address_space_id, b.ip, m.back_at, 'back' FROM missed_bindings m JOIN bindings b USING (org_id, binding_id)
		WHERE m.org_id = $1 AND m.back_at IS NOT NULL AND b.closed_at IS NULL AND family(b.ip) = 4`,
	// Known gear that has got another address has no binding there, because ingest makes no device of its MAC address.
	`SELECT address_space_id, ip, since, 'new' FROM (` + inventory.Traces("t.address_space_id", "'0.0.0.0/0'::inet", "$2::timestamptz") + `) k`,
}

// holders are all of those, and once more whoever of them was excluded. Only a whole run from run_from on that has asked
// them takes them off the list again, and if its config is newer than after_version. eye_id is NULL if it's so for every
// eye. $4 is startsUp.
var holders = `SELECT address_space_id, ip, since, kind, NULL::text AS eye_id, since + $4::interval AS run_from, -1::bigint AS after_version FROM (` + strings.Join(comings, " UNION ALL ") + `) c
	UNION ALL
	SELECT c.address_space_id, c.ip, greatest(c.since, x.ended_at), 'freed', x.eye_id, x.ended_at, x.config_version
	FROM exclusions_ended x JOIN (` + strings.Join(comings, " UNION ALL ") + `) c ON x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = c.address_space_id)
		-- An exclusion of one address was for the whole device.
		AND (c.ip <<= x.cidr OR EXISTS (SELECT 1 FROM infrastructure_addresses o JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id)
			WHERE o.org_id = $1 AND o.address_space_id = c.address_space_id AND o.ip = c.ip AND i.address_space_id = c.address_space_id AND host(i.ip)::cidr = x.cidr))`

// wantedLooks are the addresses that shouldn't wait, one row for each eye and address. $2 is now, and $3 is unreadFor.
// Whoever has answered an eye since isn't in there, and neither is who's left alone.
var wantedLooks = `SELECT DISTINCT ON (w.management_network_id, w.eye_id, w.ip) w.management_network_id, w.eye_id, w.ip, w.since, w.kind FROM (
		SELECT l.management_network_id, l.address_space_id, l.eye_id, h.ip, h.since, h.kind
		FROM (` + lookers + `) l JOIN (` + holders + `) h ON h.address_space_id = l.address_space_id AND h.ip <<= l.cidr AND (h.eye_id IS NULL OR h.eye_id = l.eye_id)
		WHERE l.run_at IS NOT NULL AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.eye_id = l.eye_id AND r.target = l.management_network_id AND r.cidr = l.cidr
			AND r.started_at >= h.run_from AND r.config_version > h.after_version AND NOT h.ip <<= ANY (r.skipped))
		UNION ALL
		SELECT l.management_network_id, l.address_space_id, l.eye_id, d.address, u.since, 'gear'
		FROM (` + lookers + `) l JOIN infrastructure_devices d ON d.org_id = $1 AND d.address_space_id = l.address_space_id AND d.address <<= l.cidr
			AND d.poller_eye_id IS NOT NULL AND ` + inventory.InService("d") + `
			LEFT JOIN infrastructure_state s ON s.org_id = $1 AND s.infrastructure_device_id = d.infrastructure_device_id
			CROSS JOIN LATERAL (SELECT coalesce(s.answered_at, d.created_at) + $3::interval AS since) u
		WHERE u.since <= $2
	) w
	WHERE NOT EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND a.address_space_id = w.address_space_id AND a.ip = w.ip AND a.eye_id = w.eye_id AND a.answered_at >= w.since)
		AND NOT ` + leftAlone("w.address_space_id", "w.ip") + `
	ORDER BY w.management_network_id, w.eye_id, w.ip, w.since DESC, w.kind DESC`

// noteMissed notes who's missing, as the absence engine has it (absence.Run.canMiss): somebody who has given an answer
// before, and none since a complete sweep of their address began. An IP sweep only misses who has answered one: many
// computers never do. What a router still has in its table says nothing.
const noteMissed = `INSERT INTO missed_bindings AS o (org_id, binding_id, missed_at) SELECT $1, b.binding_id, max(c.last_ok_started_at)
	FROM management_networks m JOIN bindings b ON b.org_id = $1 AND b.address_space_id = m.address_space_id AND b.ip <<= m.cidr AND b.closed_at IS NULL AND b.mac IS NOT NULL
		JOIN collection_coverage c ON c.org_id = $1 AND c.target_kind = 'range' AND c.address_space_id = m.address_space_id AND c.cidr >>= b.ip AND NOT b.ip <<= ANY (c.skipped)
			AND c.last_ok_started_at > b.last_confirmed_alive
			AND (c.method = 'arp_sweep' OR c.method = 'ip_sweep' AND b.sources @> '[{"method": "ip_sweep"}]' AND EXISTS (
				SELECT 1 FROM address_probes p WHERE p.org_id = $1 AND p.address_space_id = b.address_space_id AND p.ip = b.ip AND p.answered_at < c.last_ok_started_at
					AND (p.tcp_port = 0 OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.range_id = c.target AND p.tcp_port = ANY (r.tcp_ports)))))
	WHERE m.org_id = $1 AND ` + AsksV3 + ` GROUP BY b.binding_id
	ON CONFLICT (org_id, binding_id) DO UPDATE SET missed_at = EXCLUDED.missed_at, back_at = NULL WHERE o.missed_at < EXCLUDED.missed_at`

// leftAlone is an SQL condition, for expressions of an address space and an address there: it's excluded, or its device is.
// $1 is the organization.
func leftAlone(space, ip string) string {
	return `(EXISTS (SELECT 1 FROM exclusions x WHERE x.org_id = $1 AND (x.address_space_id IS NULL OR x.address_space_id = ` + space + `) AND x.cidr >>= ` + ip + `)
		OR ` + otherExcluded(space, ip) + `)`
}

// otherExcluded is the same condition for: just one other address of the same device is excluded. That means the device
// (see mayuse.ExcludesOnly), unless somebody has pressed for this address since.
func otherExcluded(space, ip string) string {
	return `EXISTS (SELECT 1 FROM infrastructure_devices d JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id) JOIN exclusions x ON ` + mayuse.ExcludesOnly("x", "i.address_space_id", "i.ip") + `
			WHERE d.org_id = $1 AND d.by_network AND ` + inventory.InService("d") + ` AND d.address_space_id = ` + space + ` AND i.ip <> ` + ip + `
				AND (d.address = ` + ip + ` OR EXISTS (SELECT 1 FROM infrastructure_addresses o WHERE o.org_id = $1 AND o.infrastructure_device_id = d.infrastructure_device_id AND o.address_space_id = d.address_space_id AND o.ip = ` + ip + `))
				AND NOT EXISTS (SELECT 1 FROM gear_choices g JOIN management_networks n USING (org_id, management_network_id)
					WHERE g.org_id = $1 AND g.wanted = 'read' AND n.address_space_id = d.address_space_id AND g.ip = ` + ip + ` AND i.ip = ANY (g.despite)))`
}

// leftAloneIn is an SQL expression for the addresses in a management network m that no eye may ask because of otherExcluded.
// They're in each config, for the daily runs too, and in management_network_eyes as they are in the eye's newest.
var leftAloneIn = `ARRAY(SELECT z.ip FROM (SELECT address_space_id, address AS ip FROM infrastructure_devices WHERE org_id = $1 AND by_network
		UNION SELECT i.address_space_id, i.ip FROM infrastructure_addresses i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE org_id = $1 AND d.by_network) z
	WHERE z.address_space_id = m.address_space_id AND z.ip <<= m.cidr AND ` + otherExcluded("m.address_space_id", "z.ip") + ` ORDER BY z.ip)`

// noteLeftAlone notes which of them are in a config that was just written.
func noteLeftAlone(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	type told struct {
		Network string       `json:"network"`
		IPs     []netip.Addr `json:"ips"`
	}
	var all []told
	for _, d := range config.GetEngineDiscoveries() {
		n := told{d.GetDiscoveryId(), []netip.Addr{}}
		for _, b := range d.GetLeftAloneIps() {
			ip, _ := netip.AddrFromSlice(b)
			n.IPs = append(n.IPs, ip)
		}
		all = append(all, n)
	}
	if len(all) == 0 {
		return nil
	}
	list, err := json.Marshal(all)
	if err != nil {
		return fmt.Errorf("enroll: noting whom eye %s leaves alone: %w", config.GetEyeId(), err)
	}
	if _, err := tx.Exec(ctx, `UPDATE management_network_eyes e SET left_alone = n.ips FROM (
			SELECT network, ARRAY(SELECT value::inet FROM jsonb_array_elements_text(ips) WITH ORDINALITY x (value, place) ORDER BY place) AS ips FROM jsonb_to_recordset($3::jsonb) t (network text, ips jsonb)) n
		WHERE e.org_id = $1 AND e.eye_id = $2 AND e.management_network_id = n.network AND e.left_alone <> n.ips`, config.GetOrgId(), config.GetEyeId(), string(list)); err != nil {
		return fmt.Errorf("enroll: noting whom eye %s leaves alone: %w", config.GetEyeId(), err)
	}
	return nil
}

// askAtOnce has the eyes ask those that shouldn't wait for the daily run.
func (f *Finisher) askAtOnce(ctx context.Context) error {
	// Exclusions are noted when they end in every organization, also in those where no eye asks for gear.
	trusted, err := f.Configs.trusted(ctx, f.Pool, time.Now())
	if err != nil {
		return err
	}
	if _, err := f.Pool.Exec(ctx, `DELETE FROM exclusions_ended WHERE ended_at < $1`, trusted.Add(-endedKept)); err != nil {
		return fmt.Errorf("enroll: forgetting old exclusions: %w", err)
	}
	if !f.Configs.ReadsGear {
		return nil // then there's only the daily run
	}
	// Without a key, the config would lack the logins that the eye has already. Finish says so.
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // see above
	}
	rows, _ := f.Pool.Query(ctx, `SELECT org_id FROM management_networks WHERE asks UNION SELECT org_id FROM engine_looks ORDER BY 1`)
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("enroll: looking for networks to ask in: %w", err)
	}
	var problems []error
	for _, org := range orgs {
		problems = append(problems, pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
			return f.Configs.AskAtOnce(ctx, tx, org, time.Now())
		}))
	}
	return errors.Join(problems...)
}

// AskAtOnce does it for one organization, as of now.
func (c Configs) AskAtOnce(ctx context.Context, tx pgx.Tx, orgID string, now time.Time) error {
	if err := LockSettings(ctx, tx, orgID); err != nil {
		return err
	}
	trusted, err := c.trusted(ctx, tx, now)
	if err != nil {
		return err
	}
	for _, q := range []struct {
		what, sql string
		args      []any
	}{
		// Ingest notes what came of a look, and takes them in this order too.
		{"locking the looks", `SELECT count(*) FROM (SELECT 1 FROM engine_looks WHERE org_id = $1 ORDER BY management_network_id, eye_id, ip FOR UPDATE) l`, nil},
		{"forgetting old exclusions", `DELETE FROM exclusions_ended WHERE org_id = $1 AND ended_at < $2`, []any{trusted.Add(-endedKept)}},
		{"forgetting who isn't there any more", `DELETE FROM missed_bindings o WHERE org_id = $1 AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.binding_id = o.binding_id AND b.closed_at IS NULL)`, nil},
		{"noting who's missing", noteMissed, nil},
		{"noting who's back", `UPDATE missed_bindings o SET back_at = b.last_confirmed_alive FROM bindings b
			WHERE o.org_id = $1 AND o.back_at IS NULL AND b.org_id = $1 AND b.binding_id = o.binding_id AND b.last_confirmed_alive >= o.missed_at`, nil},
		{"finding who should be asked at once", `WITH runs AS MATERIALIZED (` + wholeRuns + `), wanted AS MATERIALIZED (` + wantedLooks + `),
			gone AS (DELETE FROM engine_looks l WHERE l.org_id = $1 AND NOT EXISTS (SELECT 1 FROM wanted w WHERE (w.management_network_id, w.eye_id, w.ip) = (l.management_network_id, l.eye_id, l.ip)))
			INSERT INTO engine_looks AS l (org_id, management_network_id, eye_id, ip, since, kind, next_at) SELECT $1, management_network_id, eye_id, ip, since, kind, $2 FROM wanted
			ON CONFLICT (org_id, management_network_id, eye_id, ip) DO UPDATE SET since = EXCLUDED.since, kind = EXCLUDED.kind, times = 0, missed = 0, next_at = EXCLUDED.next_at
			WHERE l.since < EXCLUDED.since
				-- Whoever is only back goes on with the questions that are left, which are more than one.
				AND NOT (EXCLUDED.kind = 'back' AND l.kind <> 'back' AND l.next_at IS NOT NULL)`, []any{now, unreadFor, startsUp}},
		{"forgetting who was asked long ago", `DELETE FROM engine_asked WHERE org_id = $1 AND asked_at <= $2`, []any{trusted.Add(-lookWaits)}},
		{"giving up on looks", `UPDATE engine_looks SET look_id = NULL, put_at = NULL WHERE org_id = $1 AND put_at <= $2`, []any{now.Add(-lookWaits)}},
	} {
		if _, err := tx.Exec(ctx, q.sql, append([]any{orgID}, q.args...)...); err != nil {
			return fmt.Errorf("enroll: %s: %w", q.what, err)
		}
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT l.eye_id FROM engine_looks l WHERE l.org_id = $1 AND `+dueNow+` AND (`+cantWait+` OR NOT EXISTS (SELECT 1 FROM engine_lists p WHERE p.org_id = $1 AND p.eye_id = l.eye_id AND p.put_at > $6))
		AND NOT EXISTS (SELECT 1 FROM engine_looks o WHERE o.org_id = $1 AND o.eye_id = l.eye_id AND o.look_id IS NOT NULL) ORDER BY 1`, orgID, now, askedADay, askedADay-askedForNew, now.Add(-longest), now.Add(-patience))
	eyes, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("enroll: looking for eyes that should ask: %w", err)
	}
	for _, eye := range eyes {
		// Those that have waited for too long come first, then those that were never asked, and gear before anybody else.
		if _, err := tx.Exec(ctx, `UPDATE engine_looks l SET look_id = $7, put_at = $2 FROM (
				SELECT l.management_network_id, l.ip FROM engine_looks l WHERE l.org_id = $1 AND l.eye_id = $6 AND `+dueNow+`
				ORDER BY NOT (`+cantWait+`), l.next_at > $5, l.times, l.kind <> 'gear', l.next_at, l.ip
				LIMIT (SELECT $8 * least(coalesce(nullif(routed_packets_per_second, 0), $9), $9) FROM eyes WHERE org_id = $1 AND eye_id = $6)) n
			WHERE l.org_id = $1 AND l.eye_id = $6 AND l.management_network_id = n.management_network_id AND l.ip = n.ip`,
			orgID, now, askedADay, askedADay-askedForNew, now.Add(-longest), eye, db.NewID(), lookTakes, lookRate); err != nil {
			return fmt.Errorf("enroll: choosing whom eye %s asks: %w", eye, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO engine_lists (org_id, eye_id, put_at) VALUES ($1, $2, $3) ON CONFLICT (org_id, eye_id) DO UPDATE SET put_at = EXCLUDED.put_at`, orgID, eye, now); err != nil {
			return fmt.Errorf("enroll: noting when eye %s got a look: %w", eye, err)
		}
		if _, err := c.Write(ctx, tx, orgID, eye, 0); err != nil && !errors.Is(err, ErrNotEnrolled) {
			return err
		}
	}
	// Whose addresses are whose changes by itself, and so does whom an exclusion means.
	rows, _ = tx.Query(ctx, `SELECT DISTINCT e.eye_id FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id)
		WHERE m.org_id = $1 AND `+AsksV3+` AND e.left_alone <> `+leftAloneIn+` AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = $1 AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved) ORDER BY 1`, orgID)
	if eyes, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fmt.Errorf("enroll: looking for eyes that should leave somebody alone: %w", err)
	}
	for _, eye := range eyes {
		if _, err := c.Write(ctx, tx, orgID, eye, 0); err != nil && !errors.Is(err, ErrNotEnrolled) {
			return err
		}
	}
	return nil
}

// dueNow is an SQL condition: a row l of engine_looks can get into a look. $2 is now, $3 askedADay, and $4 how many of those
// are for anybody.
const dueNow = `l.look_id IS NULL AND l.next_at <= $2
	AND (SELECT count(*) FROM engine_asked n WHERE n.org_id = $1 AND n.eye_id = l.eye_id AND n.ip = l.ip AND n.management_network_id = l.management_network_id) < CASE l.kind WHEN 'new' THEN $3::integer ELSE $4::integer END`

// cantWait is an SQL condition for such a row: it's the first question, and not to somebody who's only back, or it has been
// due since before $5.
const cantWait = `(l.times = 0 AND l.kind <> 'back' OR l.next_at <= $5)`

// addLooks adds to the networks where an eye asks whom it's to ask there at once.
func addLooks(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	rows, _ := tx.Query(ctx, `SELECT l.management_network_id, l.look_id, l.ip FROM engine_looks l JOIN management_networks m USING (org_id, management_network_id)
		WHERE l.org_id = $1 AND l.eye_id = $2 AND l.look_id IS NOT NULL AND l.ip <<= m.cidr
			AND NOT `+leftAlone("m.address_space_id", "l.ip")+`
		ORDER BY l.ip`, config.GetOrgId(), config.GetEyeId())
	looks := map[string]*enrollv1.EngineLook{}
	var network, look string
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&network, &look, &ip}, func() error {
		if looks[network] == nil {
			looks[network] = &enrollv1.EngineLook{LookId: look}
		}
		looks[network].Ips = append(looks[network].Ips, ip.Unmap().AsSlice())
		return nil
	}); err != nil {
		return err
	}
	for _, d := range config.GetEngineDiscoveries() {
		d.Look = looks[d.GetDiscoveryId()]
	}
	return nil
}
