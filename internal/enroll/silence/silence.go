// Package silence tells since when switches, routers and access points are silent. Ingest writes down what came of each try to read
// one, and what else has shown it. Nothing goes out of service by that yet.
//
// Silence isn't the same as hearing nothing. A day counts if the eye that's to read a device has tried, could reach the
// network, and got no answer. A pause, an eye that's off, an interface that's down, a login that's kept back, a building
// that's cut off and a network that nobody looked at are gaps: they neither count nor start the days again. Any sign of the
// device does.
//
// The silent days are distinct from infrastructure_unanswered_days. The latter only decides when to stop a community string.
package silence

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// together is how far apart a try and a look at the network may be, to be about the same silence, and how long after a sign of a
// device a try in vain says nothing yet. An eye tries a device that doesn't answer every half an hour, or more often.
const together = 2 * time.Hour

// virtual is a regular expression for the MAC addresses of virtual gateways: VRRP, HSRP and GLBP. See identity.ParseVirtualGateway.
const virtual = `^(00:00:5e:00:0[12]:|00:00:0c:07:ac:|00:00:0c:9f:f|00:05:73:a0:0|00:07:b4:0[0-3]:)`

// itsMACs is an SQL subquery: the MAC addresses of the device d that no other device in service lists. Two switches that
// share their links can have a MAC address in common, and routers one for a virtual gateway. Those show that one of them is
// there, and not which.
var itsMACs = `(SELECT x.mac FROM (
		SELECT i.mac FROM infrastructure_interfaces i WHERE i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id AND i.mac IS NOT NULL
		UNION SELECT unnest(h.port_macs) FROM infrastructure_hardware h WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id
			AND h.first_at = (SELECT max(l.first_at) FROM infrastructure_hardware l WHERE l.org_id = d.org_id AND l.infrastructure_device_id = d.infrastructure_device_id)
		UNION SELECT m.mac FROM device_macs m WHERE m.org_id = d.org_id AND m.device_id = d.device_id) x
	WHERE x.mac & '01:00:00:00:00:00' = '00:00:00:00:00:00' AND x.mac <> '00:00:00:00:00:00'
		AND x.mac::text !~ '` + virtual + `'
		AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces o JOIN infrastructure_devices od USING (org_id, infrastructure_device_id)
			WHERE o.org_id = d.org_id AND o.mac = x.mac AND o.infrastructure_device_id <> d.infrastructure_device_id AND ` + inventory.InService("od") + `))`

// noMACs is an SQL condition: nobody sees MAC addresses where the device d is.
const noMACs = `NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = d.org_id AND r.address_space_id = d.address_space_id AND r.kind = 'attached' AND r.cidr >>= d.address)
	AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.mac IS NOT NULL AND b.closed_at IS NULL)`

// someoneElses is an SQL condition: another device has signed that the address of the device d is its own.
var someoneElses = `EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_devices od USING (org_id, infrastructure_device_id)
	JOIN infrastructure_hardware oh USING (org_id, infrastructure_device_id)
	WHERE a.org_id = d.org_id AND a.address_space_id = d.address_space_id AND a.ip = d.address AND a.infrastructure_device_id <> d.infrastructure_device_id
		AND ` + inventory.InService("od") + ` AND od.poller_eye_id IS NOT NULL AND oh.engine_id IS NOT NULL)`

// replaced is an SQL condition: other hardware has signed at the address of the device d. So whoever answers there isn't d.
// Ingest and whoever takes first looks note that, for gear that's read because of a management network.
const replaced = `d.other_at IS NOT NULL`

// lastSign is an SQL expression: when there was last a sign of the device d, whose infrastructure_contact is c. That's a
// reading, or one of its own MAC addresses: at an address, on a neighbor's port, or in a switch's forwarding table. A
// router's cache isn't among them, because it keeps entries of who's gone. An answer at its address alone says that
// somebody is there. That only counts where nobody could tell more.
var lastSign = `greatest(
	(SELECT t.answered_at FROM infrastructure_state t WHERE t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id),
	(SELECT max(s.last_at) FROM interface_sightings s WHERE s.org_id = d.org_id AND s.mac IN (SELECT mac FROM own)),
	(SELECT max(b.last_confirmed_alive) FROM bindings b WHERE b.org_id = d.org_id AND b.closed_at IS NULL AND b.mac IN (SELECT mac FROM own)),
	(SELECT max(n.last_seen) FROM infrastructure_neighbors n WHERE n.org_id = d.org_id AND n.infrastructure_device_id <> d.infrastructure_device_id AND n.mac IN (SELECT mac FROM own)),
	(SELECT max(n.last_seen) FROM eye_neighbors n WHERE n.org_id = d.org_id AND n.mac IN (SELECT mac FROM own)),
	(SELECT max(coalesce(f.last_at, (SELECT max(p.polled_at) FROM forwarding_polls p WHERE p.org_id = f.org_id AND p.infrastructure_device_id = f.infrastructure_device_id AND p.context = f.context)))
		FROM forwarding_runs f WHERE f.org_id = d.org_id AND f.infrastructure_device_id <> d.infrastructure_device_id AND f.mac IN (SELECT mac FROM own)),
	CASE WHEN ` + noMACs + ` AND NOT ` + someoneElses + ` AND NOT ` + replaced + ` THEN greatest(c.there_at,
		(SELECT max(e.answered_at) FROM engine_answers e WHERE e.org_id = d.org_id AND e.address_space_id = d.address_space_id AND e.ip = d.address),
		(SELECT max(b.last_confirmed_alive) FROM bindings b WHERE b.org_id = d.org_id AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL)) END)`

// lately is how long ago a device can have been read for nobody to look for other signs of it.
const lately = 30 * time.Minute

// NoteSigns writes down when there was last a sign of each device in service that hasn't been read just now, and starts the
// days again for those of which there was one since.
func NoteSigns(ctx context.Context, tx pgx.Tx, orgID string, now time.Time) error {
	return noteSigns(ctx, tx, orgID, now, nil)
}

func noteSigns(ctx context.Context, tx pgx.Tx, orgID string, now time.Time, only []string) error {
	// Lock parents before contacts, and contacts before days. Only a new sign can end a run of silence.
	// Include recently read devices that still have days, even though they need no search for MAC addresses.
	// Take a new statement snapshot after waiting for a concurrent sweep. Its days must be
	// visible to the deletion even if no newer sign ever comes in.
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id FROM infrastructure_devices d LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND ($4::text[] IS NULL OR d.infrastructure_device_id=ANY($4)) AND d.out_of_service_at IS NULL AND (t.answered_at IS NULL OR t.answered_at <= $2::timestamptz - $3::interval
			OR d.displaced_at IS NOT NULL OR d.retirement_question IS NOT NULL OR EXISTS (SELECT 1 FROM infrastructure_silent_days u WHERE u.org_id = $1 AND u.infrastructure_device_id = d.infrastructure_device_id))
		ORDER BY d.infrastructure_device_id COLLATE "C" FOR NO KEY UPDATE OF d`, orgID, now, lately, only)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("silence: locking devices before checking for signs: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `WITH subjects AS MATERIALIZED (
			SELECT d.*, t.answered_at FROM infrastructure_devices d LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
			WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($5)),
		signs AS MATERIALIZED (
			SELECT d.infrastructure_device_id AS id, CASE WHEN d.answered_at > $2::timestamptz - $3::interval THEN d.answered_at
				ELSE (WITH own AS MATERIALIZED `+itsMACs+` SELECT `+lastSign+`) END AS at
			FROM subjects d LEFT JOIN infrastructure_contact c USING (org_id, infrastructure_device_id)),
		changed AS (
			INSERT INTO infrastructure_contact AS c (org_id, infrastructure_device_id, confirmed_at)
			SELECT $1, id, at FROM signs WHERE at IS NOT NULL ORDER BY id COLLATE "C"
			ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET confirmed_at = EXCLUDED.confirmed_at
			WHERE c.confirmed_at IS NULL OR c.confirmed_at < EXCLUDED.confirmed_at
			RETURNING infrastructure_device_id, confirmed_at)
		DELETE FROM infrastructure_silent_days u USING changed x WHERE u.org_id = $1 AND u.infrastructure_device_id = x.infrastructure_device_id
			AND u.at <= x.confirmed_at + $4::interval`, orgID, now, lately, together, ids); err != nil {
		return fmt.Errorf("silence: noting when there was a sign of each device: %w", err)
	}
	// Remember the outage before one member can return, be handed over or be
	// deleted. Only this device's own next reading starts a new interval.
	// Include manual stops as peers, but only update parents locked above.
	if _, err := tx.Exec(ctx, `WITH quiet AS (
			SELECT infrastructure_device_id AS id,
				answered_at-lag(answered_at) OVER by_eye <= interval '30 minutes' OR
				lead(answered_at) OVER by_eye-answered_at <= interval '30 minutes' AS together
			FROM infrastructure_state
			WHERE org_id=$1 AND last_read_eye_id IS NOT NULL AND answered_at <= $2::timestamptz-$3::interval
			WINDOW by_eye AS (PARTITION BY last_read_eye_id ORDER BY answered_at))
		UPDATE infrastructure_state t SET fell_together=true FROM quiet q
		WHERE t.org_id=$1 AND t.infrastructure_device_id=q.id AND q.id=ANY($4) AND q.together AND NOT t.fell_together`,
		orgID, now, lately, ids); err != nil {
		return fmt.Errorf("silence: remembering a shared outage: %w", err)
	}
	return withdrawContests(ctx, tx, orgID, ids)
}

// spaceOf is an SQL expression: the address space that an interface of an eye is in, for a row that names both. $1 is the
// organization. Two spaces can have the same addresses, and being in one says nothing about the other.
func spaceOf(row string) string {
	return `coalesce((SELECT r.address_space_id FROM ranges r WHERE r.org_id = $1 AND r.eye_id = ` + row + `.eye_id AND r.interface = ` + row + `.interface ORDER BY r.range_id LIMIT 1),
			(SELECT y.routed_address_space_id FROM eyes y WHERE y.org_id = $1 AND y.eye_id = ` + row + `.eye_id))`
}

// isGateway is an SQL condition: the address ip leads out of the network that it's in, so an answer from there says nothing of
// the others: a router in the main building answers for a network whose building is cut off. That's the anchor of a routed
// range, a virtual gateway, an eye's own gateway, and any address of a router that's in other networks too, with the 24 bits
// that networks usually have. $1 is the organization.
func isGateway(space, ip string) string {
	return `(EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = ` + space + ` AND r.anchor = ` + ip + `)
		OR EXISTS (SELECT 1 FROM virtual_gateways v WHERE v.org_id = $1 AND v.address_space_id = ` + space + ` AND v.ip = ` + ip + `)
		OR EXISTS (SELECT 1 FROM eye_gateways g WHERE g.org_id = $1 AND g.ip = ` + ip + ` AND ` + spaceOf("g") + ` = ` + space + `)
		OR EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_addresses b USING (org_id, infrastructure_device_id)
			WHERE a.org_id = $1 AND a.address_space_id = ` + space + ` AND a.ip = ` + ip + ` AND family(b.ip) = family(a.ip) AND NOT b.ip <<= '127.0.0.0/8' AND NOT b.ip <<= 'fe80::/10' AND b.ip <> '::1'
				AND NOT b.ip <<= set_masklen(a.ip, coalesce(nullif(a.prefix_length, 0), CASE family(a.ip) WHEN 4 THEN 24 ELSE 64 END))::cidr))`
}

// Gateways returns those of some addresses that say nothing about the others in their network. See isGateway.
func Gateways(ctx context.Context, q db.Querier, orgID, space string, ips []netip.Addr) ([]netip.Addr, error) {
	rows, _ := q.Query(ctx, `SELECT u.ip FROM unnest($3::inet[]) u (ip) WHERE `+isGateway("$2::text", "u.ip"), orgID, space, ips)
	out, err := pgx.CollectRows(rows, pgx.RowTo[netip.Addr])
	if err != nil {
		return nil, fmt.Errorf("silence: looking which addresses are gateways: %w", err)
	}
	return out, nil
}

// Use the most specific link directly attached to this eye. A routed
// management network can span several buildings, even inside a /24.
func localBits(eye string) string {
	return `coalesce((SELECT max(masklen(r.cidr)) FROM ranges r
		WHERE r.org_id = d.org_id AND r.eye_id = ` + eye + ` AND r.address_space_id = d.address_space_id
			AND r.kind = 'attached' AND r.cidr >>= d.address),
		greatest(CASE family(d.address) WHEN 4 THEN 24 ELSE 64 END,
			(SELECT a.prefix_length FROM infrastructure_addresses a WHERE a.org_id = d.org_id AND a.infrastructure_device_id = d.infrastructure_device_id
				AND a.address_space_id = d.address_space_id AND a.ip = d.address)))`
}

func near(eye, ip string) string {
	return `set_masklen(d.address, ` + localBits(eye) + `)::cidr >>= ` + ip
}

// LocalDevice describes a device that a sweep can check. A displaced
// device has no poller, so the final decision also checks who may look.
type LocalDevice struct {
	ID                             string
	Address                        netip.Addr
	Prefix                         netip.Prefix
	Displaced, SaveSweep, Assigned bool
	PreviousMiss                   string
	RepliedTo                      []string
}

// Local returns each device's prefix and the addresses this eye has actually read at their current assignment.
func Local(ctx context.Context, q db.Querier, org, eye, space string, network netip.Prefix, attached bool) ([]LocalDevice, map[netip.Addr]bool, error) {
	rows, _ := q.Query(ctx, `SELECT d.infrastructure_device_id, d.address, `+localBits("$2")+`, t.read_here_at IS NOT NULL, d.displaced_at IS NOT NULL, g.gear_silent_weeks>0, coalesce(d.poller_eye_id=$2,false),
        coalesce(CASE WHEN c.sweep_since IS NOT NULL AND NOT c.sweep_answered THEN c.sweep_eye_id END,''),
        CASE WHEN g.gear_silent_weeks>0 THEN ARRAY(
            SELECT a.eye_id FROM infrastructure_sweep_replies a
            WHERE a.org_id=$1 AND a.infrastructure_device_id=d.infrastructure_device_id AND (a.probe=-1)=$5
            AND (a.latest BETWEEN t.answered_at-interval '26 hours' AND t.answered_at+interval '2 hours'
                OR a.while_read BETWEEN t.answered_at-interval '26 hours' AND t.answered_at+interval '2 hours')
        ) END
		FROM infrastructure_devices d LEFT JOIN infrastructure_contact c USING (org_id,infrastructure_device_id) JOIN organizations g USING (org_id) LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE d.org_id = $1 AND d.address_space_id = $3 AND d.address <<= $4 AND d.out_of_service_at IS NULL AND
			(d.poller_eye_id IS NOT NULL AND d.displaced_at IS NULL OR d.poller_eye_id IS NULL AND d.displaced_at IS NOT NULL AND d.other_at IS NOT NULL
				AND g.gear_silent_weeks>0)`, org, eye, space, network, attached)
	var local []LocalDevice
	known := map[netip.Addr]bool{}
	var d LocalDevice
	var bits int
	var read bool
	if _, err := pgx.ForEachRow(rows, []any{&d.ID, &d.Address, &bits, &read, &d.Displaced, &d.SaveSweep, &d.Assigned, &d.PreviousMiss, &d.RepliedTo}, func() error {
		d.Prefix = netip.PrefixFrom(d.Address, bits).Masked()
		local = append(local, d)
		if read && d.Assigned {
			known[d.Address] = true
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("silence: looking up the local networks: %w", err)
	}
	return local, known, nil
}

// The inventory keeps the intervals of past disputes. A timeout that fell inside one
// stays inconclusive even if the next sweep arrives after the dispute ends.
func disputed(at string) string {
	return `EXISTS (SELECT 1 FROM addresses n CROSS JOIN LATERAL jsonb_array_elements(n.contests) j
		WHERE n.org_id = d.org_id AND n.address_space_id = d.address_space_id AND n.ip = d.address
			AND (j->>'from')::timestamptz <= ` + at + ` AND coalesce((j->>'until')::timestamptz, 'infinity') >= ` + at + `)`
}

func withdrawContests(ctx context.Context, tx pgx.Tx, org string, ids []string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_silent_days u USING infrastructure_devices d
		WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND u.org_id = d.org_id AND u.infrastructure_device_id = d.infrastructure_device_id
			AND `+disputed("u.at"), org, ids); err != nil {
		return fmt.Errorf("silence: withdrawing tries during address disputes: %w", err)
	}
	return nil
}

// A matching engine elsewhere only makes a try doubtful. It never identifies the device.
var elsewhere = `(e.address_space_id, e.ip) <> (d.address_space_id, d.address)
	AND NOT EXISTS (SELECT 1 FROM infrastructure_addresses a WHERE a.org_id = $1 AND a.infrastructure_device_id = d.infrastructure_device_id AND a.address_space_id = e.address_space_id AND a.ip = e.ip)
	AND NOT EXISTS (SELECT 1 FROM infrastructure_devices o JOIN infrastructure_hardware oh USING (org_id, infrastructure_device_id)
		WHERE o.org_id = $1 AND o.infrastructure_device_id <> d.infrastructure_device_id AND o.address_space_id = e.address_space_id AND o.address = e.ip AND ` + inventory.InService("o") + ` AND oh.engine_id IS NOT NULL)`

var claimed = `(EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = d.address_space_id AND b.ip = d.address AND b.closed_at IS NULL AND b.contested)
	OR EXISTS (SELECT 1 FROM addresses n WHERE n.org_id = $1 AND n.address_space_id = d.address_space_id AND n.ip = d.address AND n.contest_until = 'infinity')
	OR ` + disputed("c.at") + `)`

// Claims also checks older observations that don't replace the latest engine_answers row.
func Claims(ctx context.Context, q db.Querier, org, space string, ips []netip.Addr, engines [][]byte, answered []time.Time, note func(string, time.Time)) error {
	rows, _ := q.Query(ctx, `WITH e AS (SELECT $2::text AS address_space_id, x.* FROM unnest($3::inet[], $4::bytea[], $5::timestamptz[]) x(ip,engine_id,at))
		SELECT d.infrastructure_device_id, e.at FROM e JOIN infrastructure_hardware h ON h.org_id = $1 AND h.engine_id = e.engine_id
		JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE `+inventory.InService("d")+` AND `+elsewhere, org, space, ips, engines, answered)
	var id string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error { note(id, at); return nil }); err != nil {
		return fmt.Errorf("silence: looking for claims at other addresses: %w", err)
	}
	return nil
}

// AnswersFor returns those of the devices in an address space that list one of some addresses, besides their own one where
// they're read, although nobody can tell whether it's them who answer there. Nobody tries their login there. A pair of
// firewalls has such an address, and its answers have a MAC address that neither lists. If another device has signed that
// the address is its own, that one was told apart.
func AnswersFor(ctx context.Context, q db.Querier, orgID, space string, ips []netip.Addr) ([]string, error) {
	rows, _ := q.Query(ctx, `SELECT DISTINCT k.infrastructure_device_id FROM infrastructure_addresses k JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE k.org_id = $1 AND k.address_space_id = $2 AND k.ip = ANY ($3) AND (d.address_space_id, d.address) <> (k.address_space_id, k.ip) AND d.out_of_service_at IS NULL
			AND NOT EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_devices o USING (org_id, infrastructure_device_id) JOIN infrastructure_hardware oh USING (org_id, infrastructure_device_id)
				WHERE a.org_id = $1 AND a.address_space_id = k.address_space_id AND a.ip = k.ip AND a.infrastructure_device_id <> d.infrastructure_device_id
					AND `+inventory.InService("o")+` AND o.poller_eye_id IS NOT NULL AND oh.engine_id IS NOT NULL)`, orgID, space, ips)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("silence: looking whose addresses answer: %w", err)
	}
	return ids, nil
}

// Record combines observations for the locked devices. A late answer rules out a timeout just before it and any
// in the next 26 hours (the next daily discovery can be a little late). An empty sweep rules out attempts within two
// hours. Neither takes away days outside that window. Keep the windows a little longer than an eye's seven-day outbox,
// so that a newer sweep doesn't erase an older answer before the timeout arrives. A silent device is
// tried every half hour. Allow 512 distinct timeouts for the eight days so even an eye with a bad clock
// can't grow the row without bound.
func Record(ctx context.Context, tx pgx.Tx, orgID string, ids []string, at [8][]*time.Time) error {
	const recent = `greatest(c.tried_at, c.looked_at, c.alone_at, c.there_at, c.maybe_at, c.other_at,
		EXCLUDED.tried_at, EXCLUDED.looked_at, EXCLUDED.alone_at, EXCLUDED.there_at, EXCLUDED.maybe_at, EXCLUDED.other_at) - interval '8 days'`
	if _, err := tx.Exec(ctx, `WITH reports AS (
			SELECT * FROM unnest($2::text[], $3::timestamptz[], $4::timestamptz[], $5::timestamptz[], $6::timestamptz[], $7::timestamptz[], $8::timestamptz[], $9::timestamptz[],
				$10::timestamptz[]) AS n (id, tried, unanswered, refused, looked, alone, other, there, maybe))
		INSERT INTO infrastructure_contact AS c (org_id, infrastructure_device_id, tried_at, unanswered_at, refused_at, looked_at, alone_at, other_at, there_at, maybe_at, doubtful, timeouts, reached)
		SELECT $1, n.*, coalesce((SELECT range_agg(tstzrange(v.at - interval '2 hours', v.at + v.duration, '[]')) FROM (VALUES
			(n.alone, interval '2 hours'), (n.maybe, interval '26 hours'), (n.other, interval '26 hours'), (n.refused, interval '26 hours'),
			-- Remember a claim that already existed when we learned this device's engine.
			-- A newer answer at the same address may replace it before replay.
			((SELECT max(e.answered_at) FROM engine_answers e JOIN infrastructure_hardware h ON h.org_id = e.org_id AND h.engine_id = e.engine_id
				WHERE n.unanswered IS NOT NULL AND e.org_id = $1 AND h.infrastructure_device_id = d.infrastructure_device_id
					AND e.answered_at BETWEEN n.unanswered - interval '26 hours' AND n.unanswered + interval '2 hours'
					AND `+elsewhere+`), interval '26 hours'),
			(CASE WHEN n.there IS NOT NULL AND NOT `+replaced+` AND NOT `+someoneElses+` THEN n.there END, interval '26 hours')
			) v(at, duration) WHERE v.at IS NOT NULL), '{}'),
			array_remove(ARRAY[n.unanswered], NULL),
			CASE WHEN n.looked IS NULL THEN '{}' ELSE tstzmultirange(tstzrange(n.looked - interval '2 hours', n.looked + interval '2 hours', '[]')) END
		FROM reports n JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = n.id ORDER BY n.id COLLATE "C"
		ON CONFLICT (org_id, infrastructure_device_id) DO UPDATE SET tried_at = greatest(c.tried_at, EXCLUDED.tried_at), unanswered_at = greatest(c.unanswered_at, EXCLUDED.unanswered_at),
			refused_at = greatest(c.refused_at, EXCLUDED.refused_at), looked_at = greatest(c.looked_at, EXCLUDED.looked_at), alone_at = greatest(c.alone_at, EXCLUDED.alone_at),
			other_at = greatest(c.other_at, EXCLUDED.other_at), there_at = greatest(c.there_at, EXCLUDED.there_at), maybe_at = greatest(c.maybe_at, EXCLUDED.maybe_at),
			doubtful = (c.doubtful + EXCLUDED.doubtful) * tstzmultirange(tstzrange(`+recent+`, NULL)),
			reached = (c.reached + EXCLUDED.reached) * tstzmultirange(tstzrange(`+recent+`, NULL)),
			timeouts = ARRAY(SELECT DISTINCT x FROM unnest(c.timeouts || EXCLUDED.timeouts) t(x)
				WHERE x >= `+recent+` ORDER BY x DESC LIMIT 512)`,
		orgID, ids, at[0], at[1], at[2], at[3], at[4], at[5], at[6], at[7]); err != nil {
		return fmt.Errorf("silence: noting how reading devices went: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM infrastructure_silent_days u USING infrastructure_contact c
		WHERE u.org_id = $1 AND u.infrastructure_device_id = ANY ($2) AND c.org_id = u.org_id AND c.infrastructure_device_id = u.infrastructure_device_id
			AND u.at <@ c.doubtful`, orgID, ids); err != nil {
		return fmt.Errorf("silence: taking back doubtful days: %w", err)
	}
	if err := withdrawContests(ctx, tx, orgID, ids); err != nil {
		return err
	}
	return countDays(ctx, tx, orgID, ids)
}

// reached is how the eye that got the timeout at c.at knew it could reach that network.
// A later empty sweep can still take that observation back. An interface that only came up after the
// attempt tells us nothing about it, even if the eye reported the change before handing over its backlog.
var reached = func() string {
	const around = `BETWEEN c.at - interval '2 hours' AND c.at + interval '2 hours'`
	others := `SELECT 1 FROM infrastructure_devices o JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		WHERE o.org_id = $1 AND o.infrastructure_device_id <> d.infrastructure_device_id AND ` + inventory.InService("o") + ` AND o.poller_eye_id = d.poller_eye_id
			AND o.address_space_id = d.address_space_id AND ` + near("d.poller_eye_id", "o.address") + ` AND NOT ` + isGateway("o.address_space_id", "o.address")
	return `CASE WHEN d.displaced_at IS NOT NULL THEN 'discovery'
		WHEN c.at <@ c.reached THEN 'sweep'
		WHEN EXISTS (` + others + ` AND t.read_here_at ` + around + `) THEN 'neighbor'
		WHEN EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = d.poller_eye_id AND a.up AND NOT a.containers
			AND a.since <= c.at + interval '1 minute' AND set_masklen(a.ip, a.prefix_length)::inet >>= d.address
			AND ` + spaceOf("a") + ` = d.address_space_id) AND NOT EXISTS (` + others + `) THEN 'interface' END`
}()

// tries includes the latest timeout and any others backed by a local sweep. A later inconclusive try
// doesn't hide an earlier one even if it arrived first. On displacement only a completed search counts.
// The skipped addresses in collection_coverage belong to the latest run only. A completed discovery in another
// building says nothing about this one. The replacement itself can be the local respondent.
var tries = `JOIN infrastructure_contact o USING (org_id, infrastructure_device_id)
	JOIN LATERAL (
		SELECT o.confirmed_at, o.doubtful, o.reached, x.at FROM unnest(o.timeouts) x(at)
		WHERE d.displaced_at IS NULL AND (x.at = o.unanswered_at OR x.at <@ o.reached)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_silent_days u WHERE u.org_id = d.org_id AND u.infrastructure_device_id = d.infrastructure_device_id
				AND u.day = (x.at AT TIME ZONE 'UTC')::date AND u.at <= x.at)
		UNION ALL
		SELECT o.confirmed_at, o.doubtful, o.reached, (SELECT max(v.last_ok_started_at)
		FROM management_networks m JOIN management_network_eyes e USING (org_id, management_network_id)
		JOIN collection_coverage v ON v.org_id = m.org_id AND v.eye_id = e.eye_id AND v.method = 'engine_discovery' AND v.target_kind = 'range' AND v.target = m.management_network_id AND v.cidr = m.cidr
		WHERE m.org_id = d.org_id AND m.asks AND m.address_space_id = d.address_space_id AND m.cidr >>= d.address AND v.last_ok_started_at > d.other_at
			AND v.address_space_id = d.address_space_id AND v.last_ok AND NOT d.address <<= ANY (v.skipped)
			AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL AND k.approved)
			AND EXISTS (SELECT 1 FROM engine_answers reply WHERE reply.org_id = e.org_id AND reply.eye_id = e.eye_id AND reply.address_space_id = m.address_space_id
				AND reply.ip <<= m.cidr AND reply.answered_at BETWEEN v.last_started_at AND v.last_completed_at
				AND ` + near("e.eye_id", "reply.ip") + ` AND NOT ` + isGateway("reply.address_space_id", "reply.ip") + `))
		WHERE d.displaced_at IS NOT NULL) c ON true`

// countDays records the observation that makes a UTC day count. No reading is attempted on a displaced device.
func countDays(ctx context.Context, tx pgx.Tx, orgID string, ids []string) error {
	if _, err := tx.Exec(ctx, `WITH attempts AS MATERIALIZED (
		SELECT d.infrastructure_device_id AS id, c.at, `+reached+` AS reason FROM infrastructure_devices d `+tries+`
		WHERE d.org_id = $1 AND d.infrastructure_device_id = ANY ($2) AND d.out_of_service_at IS NULL AND NOT c.at <@ c.doubtful
			AND c.at > coalesce(c.confirmed_at + interval '2 hours', '-infinity')
			AND c.at > coalesce((SELECT t.answered_at + interval '2 hours' FROM infrastructure_state t WHERE t.org_id = $1 AND t.infrastructure_device_id = d.infrastructure_device_id), '-infinity')
			AND CASE WHEN d.displaced_at IS NOT NULL THEN d.other_at IS NOT NULL AND d.split_into IS NULL
				ELSE d.poller_eye_id IS NOT NULL AND NOT `+claimed+`
					AND NOT EXISTS (SELECT 1 FROM infrastructure_snmp w WHERE w.org_id = $1 AND w.infrastructure_device_id = d.infrastructure_device_id AND w.withheld <> '') END)
		INSERT INTO infrastructure_silent_days (org_id, infrastructure_device_id, day, at, reason)
		SELECT DISTINCT ON (id COLLATE "C", (at AT TIME ZONE 'UTC')::date) $1, id, (at AT TIME ZONE 'UTC')::date, at, reason
		FROM attempts WHERE reason IS NOT NULL ORDER BY id COLLATE "C", (at AT TIME ZONE 'UTC')::date, at
		ON CONFLICT (org_id, infrastructure_device_id, day) DO UPDATE SET at = EXCLUDED.at, reason = EXCLUDED.reason
			WHERE infrastructure_silent_days.at > EXCLUDED.at`, orgID, ids); err != nil {
		return fmt.Errorf("silence: counting a day: %w", err)
	}
	return nil
}

// CountSought adds a day for those that are looked for, because other hardware is at their address.
func CountSought(ctx context.Context, tx pgx.Tx, orgID string) error {
	rows, _ := tx.Query(ctx, `SELECT infrastructure_device_id FROM infrastructure_devices WHERE org_id = $1 AND displaced_at IS NOT NULL AND other_at IS NOT NULL AND out_of_service_at IS NULL ORDER BY 1`, orgID)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("silence: looking for devices that are looked for: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	return countDays(ctx, tx, orgID, ids)
}
