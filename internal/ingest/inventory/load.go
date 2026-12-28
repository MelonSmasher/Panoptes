package inventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
)

var _ identity.Loader = (*Tx)(nil)

// columns are addresses in the form that a query takes a list of them: a column for each part.
type columns struct {
	spaces []string
	ips    []netip.Addr
	since  []time.Time
}

func columnsOf(keys []identity.AddrKey) columns {
	var c columns
	for _, k := range keys {
		c.spaces, c.ips = append(c.spaces, string(k.Space)), append(c.ips, k.IP)
	}
	return c
}

func columnsSince(addrs []identity.AddrSince) (c columns, earliest time.Time) {
	for i, a := range addrs {
		c.spaces, c.ips, c.since = append(c.spaces, string(a.Addr.Space)), append(c.ips, a.Addr.IP), append(c.since, a.Since)
		if i == 0 || a.Since.Before(earliest) {
			earliest = a.Since
		}
	}
	return c, earliest
}

// toMAC converts a MAC that was read. NULL is the zero value.
func toMAC(m net.HardwareAddr) identity.MAC {
	var out identity.MAC
	copy(out[:], m)
	return out
}

func texts[S ~string](list []S) []string { return each(list, str) }

// collect reads every row of a query. scan gets each row in turn.
func collect[T any](rows pgx.Rows, queryErr error, what string, scan func(pgx.CollectableRow) (T, error)) ([]T, error) {
	if queryErr != nil {
		return nil, fmt.Errorf("inventory: loading %s: %w", what, queryErr)
	}
	list, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return nil, fmt.Errorf("inventory: loading %s: %w", what, err)
	}
	return list, nil
}

// routerAnswered is when the polled device that an address record a names last answered, if it's polled there or its last
// list has the address. When it listed it doesn't matter: the list is read far less often than the rest, and even less if
// that has failed, while the device goes on answering. If a host turns up at an address that's only listed, the record
// doesn't name the device any more by then (see checkClaims in package ingest). What's read of a displaced one was said by
// something else.
var routerAnswered = `(SELECT max(t.answered_at) FROM infrastructure_devices d JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
	WHERE d.org_id = a.org_id AND d.device_id = a.router_device_id AND ` + InService("d") + `
		AND (d.address_space_id = a.address_space_id AND d.address = a.ip
			OR EXISTS (SELECT 1 FROM infrastructure_addresses i WHERE i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id
				AND i.address_space_id = a.address_space_id AND i.ip = a.ip)))`

// routerFailed is when the polled device that an address record a names was last asked in vain, and not because of the eye. The
// newest reading that asks what it is says so until the next one. If that one fails on the way, what's kept of the contact
// still knows it. That's about all readings, and a table that a device never gives fails while it's there, so it only counts
// if nothing was answered for an hour before: what it is, is asked at least that often.
//
// If the login is held back because somebody else is there than an administrator has approved (see package mayuse),
// nobody asks. Then it's now, until somebody approves the other MAC: whether that's a newcomer or the device with another
// interface, nobody can tell. That nobody is seen there says nothing about who is.
var routerFailed = `CASE WHEN a.router_device_id IS NOT NULL THEN (SELECT max(greatest(CASE WHEN s.withheld = 'other_mac' THEN now() END,
		CASE WHEN NOT c.last_ok AND split_part(c.last_error, ':', 1) IN ('timeout', 'auth', 'other_device', 'bad_answer') THEN c.last_started_at END,
		CASE WHEN greatest(k.unanswered_at, k.refused_at, k.other_at) > coalesce(t.answered_at, '-infinity') + interval '1 hour' THEN greatest(k.unanswered_at, k.refused_at, k.other_at) END))
	FROM infrastructure_devices d LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
	LEFT JOIN infrastructure_state t USING (org_id, infrastructure_device_id) LEFT JOIN infrastructure_contact k USING (org_id, infrastructure_device_id)
	LEFT JOIN collection_coverage c ON c.org_id = d.org_id AND c.eye_id = d.poller_eye_id AND c.method = 'snmp_system' AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id
	WHERE d.org_id = a.org_id AND d.device_id = a.router_device_id AND ` + InService("d") + `
		AND (d.address_space_id = a.address_space_id AND d.address = a.ip
			OR EXISTS (SELECT 1 FROM infrastructure_addresses i WHERE i.org_id = d.org_id AND i.infrastructure_device_id = d.infrastructure_device_id
				AND i.address_space_id = a.address_space_id AND i.ip = a.ip))) END`

// readThere is whether some polled device is read at the address of an address record a, by what's in the settings: it
// may not have answered yet, or be out of service or displaced for now. So this doesn't ask for InService, on purpose.
// Whoever is there meanwhile has to count, or what's in dispute there could be over when somebody reads it again.
// Merged historical records (same_as IS NOT NULL) can't be brought back, so they don't hold their old address.
const readThere = `(a.address_space_id, a.ip) IN (SELECT d.address_space_id, d.address FROM infrastructure_devices d WHERE d.org_id = $1 AND d.same_as IS NULL)`

// routerShares are the MACs that this device lists although another polled one has them. They only matter where it's
// read, and a large router has hundreds of other addresses.
//
// Whoever answers in its place can make up such a list, or gives its own. So the list has to come from the SNMPv3 engine
// that the login is for, on hardware that nothing contradicts (see noteHardware) and that isn't a part of a stack that
// has split, and at least one of the MACs has to be a maker-assigned one of the device's own. If that isn't so, nothing is shared, and two who answer there are in dispute.
// One that somebody has set by hand can have started again without having said anything of its hardware yet. That contradicts nothing. See stillSet.
//
// A device that's read with a community string can leave out the MAC that it answers with. If that's the one that its login has been approved
// for, it counts as well, also if it's on a device of its own because it was seen at another address, such as an IPv6 one. A pair has two, and
// they're two devices.
var routerShares = `CASE WHEN a.router_device_id IS NOT NULL AND ` + readThere + ` THEN ARRAY(SELECT n.mac FROM infrastructure_devices d
		JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id) JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
		JOIN LATERAL (SELECT h.engine_id, h.last_at, h.unclear_since, h.part_since, h.part_serials, h.part_ports FROM infrastructure_hardware h
			WHERE h.org_id = d.org_id AND h.infrastructure_device_id = d.infrastructure_device_id ORDER BY h.first_at DESC LIMIT 1) h
			ON h.engine_id = s.engine_id AND h.last_at >= t.interfaces_at AND h.unclear_since IS NULL
				AND (h.part_since IS NULL OR NOT d.by_network AND h.part_serials = '{}' AND h.part_ports = '{}')
		JOIN infrastructure_interfaces n ON n.org_id = d.org_id AND n.infrastructure_device_id = d.infrastructure_device_id
		JOIN device_macs m ON m.org_id = n.org_id AND m.mac = n.mac AND m.device_id <> a.router_device_id AND (m.address_space_id = a.address_space_id
			OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs x WHERE x.org_id = m.org_id AND x.mac = m.mac AND x.address_space_id = a.address_space_id))
		JOIN devices o ON o.org_id = m.org_id AND o.device_id = m.device_id AND o.kind = 'infrastructure'
	WHERE d.org_id = a.org_id AND d.device_id = a.router_device_id AND d.address_space_id = a.address_space_id AND d.address = a.ip AND ` + InService("d") + ` AND s.version = 'v3'
		AND EXISTS (SELECT 1 FROM infrastructure_interfaces y JOIN device_macs z ON z.org_id = y.org_id AND z.mac = y.mac AND z.device_id = a.router_device_id
			WHERE y.org_id = d.org_id AND y.infrastructure_device_id = d.infrastructure_device_id
				AND z.mac <> '00:00:00:00:00:00'::macaddr AND (z.mac & '03:00:00:00:00:00'::macaddr) = '00:00:00:00:00:00'::macaddr)
	UNION SELECT s.approved_macs[1] FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
	WHERE d.org_id = a.org_id AND d.device_id = a.router_device_id AND d.address_space_id = a.address_space_id AND d.address = a.ip AND ` + InService("d") + `
		AND (` + mayuse.VersionInUse("s") + `) <> 'v3' AND cardinality(s.approved_macs) = 1
		AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN devices o USING (org_id, device_id) WHERE m.org_id = d.org_id AND m.mac = s.approved_macs[1] AND m.device_id <> a.router_device_id AND o.kind = 'infrastructure')) END`

// Addresses implements identity.Loader. It locks the records, and makes a blank one for each
// address in keys.Addrs that has none: a row that isn't there can't be locked.
func (t *Tx) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	addrs := slices.Clone(keys.Addrs)
	slices.SortFunc(addrs, identity.AddrKey.Compare)
	c := columnsOf(addrs)
	lock := "FOR UPDATE OF a"
	planned := t.lookups
	if planned != nil {
		if !planned.reading || keys.Timer || len(keys.Sweeps) != 0 || !planned.cache && len(keys.Tables)+len(keys.Chances) != 0 {
			return nil, identity.ErrBindingsChanged
		}
		// Every explicit key must have been reserved in the sorted
		// batch. Don't insert anything or wait for a newly due claim
		// while holding device locks. Check the fresh selection below.
		if err := planned.Check(append(addrs, planned.assigned...)...); err != nil {
			return nil, err
		}
		lock = ""
	} else if len(addrs) > 0 {
		if _, err := t.Exec(ctx, `INSERT INTO addresses (org_id, address_space_id, ip)
			SELECT $1::text, k.space, k.ip FROM unnest($2::text[], $3::inet[]) AS k (space, ip) ON CONFLICT DO NOTHING`, t.org, c.spaces, c.ips); err != nil {
			return nil, fmt.Errorf("inventory: adding addresses: %w", err)
		}
	}
	var spaces []string
	var nets []netip.Prefix
	var started []time.Time
	for _, s := range keys.Sweeps {
		spaces, nets, started = append(spaces, string(s.Space)), append(nets, s.Prefix), append(started, s.StartedAt)
	}
	var claimSpaces []string
	var claimNets []netip.Prefix
	var claimed []time.Time
	for _, c := range keys.Chances {
		claimSpaces, claimNets, claimed = append(claimSpaces, string(c.Space)), append(claimNets, c.Prefix), append(claimed, c.Since)
	}
	// This finds a few more than were asked for, and the check below sorts those out again.
	rows, err := t.Query(ctx, `
		WITH swept AS (SELECT * FROM unnest($6::text[], $7::cidr[], $8::timestamptz[]) AS s (space, net, started)),
		wanted AS (
			SELECT * FROM unnest($2::text[], $3::inet[]) AS k (address_space_id, ip)
			UNION SELECT address_space_id, ip FROM addresses WHERE org_id = $1 AND claim_since IS NOT NULL AND claim_hold_until <= $4
			UNION SELECT address_space_id, ip FROM addresses WHERE org_id = $1 AND $5 AND contest_until = 'infinity'
			UNION SELECT a.address_space_id, a.ip FROM swept s JOIN addresses a
				ON a.org_id = $1 AND a.address_space_id = s.space AND a.ip <<= s.net AND a.claim_since IS NOT NULL
			UNION SELECT a.address_space_id, a.ip FROM swept s JOIN addresses a
				ON a.org_id = $1 AND a.address_space_id = s.space AND a.ip <<= s.net AND a.contest_until >= s.started
			UNION SELECT a.address_space_id, a.ip FROM unnest($9::text[], $10::cidr[], $11::timestamptz[]) AS c (space, net, since) JOIN addresses a
				ON a.org_id = $1 AND a.address_space_id = c.space AND a.ip <<= c.net AND a.claim_since <= c.since
		)
		SELECT a.address_space_id, a.ip, a.generation, a.router_device_id, `+routerAnswered+`, `+routerFailed+`, `+readThere+`, `+routerShares+`, a.claim_since, a.claim_last, a.claim_hold_until,
			a.claim_baseline, a.provisional_device_id, a.contests, a.waiting_lookups, a.apart_lookups, a.applied_lookups
		FROM wanted w JOIN addresses a ON a.org_id = $1 AND a.address_space_id = w.address_space_id AND a.ip = w.ip
		ORDER BY a.address_space_id COLLATE "C", a.ip
		`+lock, t.org, c.spaces, c.ips, keys.DueBy, keys.Timer, spaces, nets, started, claimSpaces, claimNets, claimed)
	list, err := collect(rows, err, "addresses", scanAddress)
	if err != nil {
		return nil, err
	}
	if planned != nil {
		for _, a := range list {
			if _, ok := planned.rows[a.Key]; !ok {
				return nil, identity.ErrBindingsChanged
			}
		}
		t.lookups = nil
	}
	list = slices.DeleteFunc(list, func(a identity.Address) bool {
		_, asked := slices.BinarySearchFunc(addrs, a.Key, identity.AddrKey.Compare)
		return !asked && !keys.Selects(a)
	})
	for _, a := range list {
		if a.Claim != nil {
			t.claims[a.Key] = a.Claim.Since
		}
	}
	return list, nil
}

func scanAddress(row pgx.CollectableRow) (identity.Address, error) {
	var (
		a                       identity.Address
		space                   string
		router, provisional     *string
		since, last, hold       *time.Time
		answered, failed        *time.Time
		shared                  []net.HardwareAddr
		baseline                bool
		contests                []contest
		waiting, apart, applied []lookup
	)
	err := row.Scan(&space, &a.Key.IP, &a.Generation, &router, &answered, &failed, &a.Polled, &shared, &since, &last, &hold, &baseline, &provisional,
		&contests, &waiting, &apart, &applied)
	a.Key.Space = identity.SpaceID(space)
	a.Answered, a.Failed = utc(answered), utc(failed)
	for _, m := range shared {
		a.Shared = append(a.Shared, toMAC(m))
	}
	a.Router, a.Provisional = identity.DeviceID(orZero(router)), identity.DeviceID(orZero(provisional))
	if since != nil {
		a.Claim = &identity.Claim{Since: utc(since), Last: utc(last), HoldUntil: utc(hold), Baseline: baseline}
	}
	a.Contests = back(contests, contest.identity)
	a.Waiting, a.Apart, a.LookedUp = back(waiting, lookup.identity), back(apart, lookup.identity), back(applied, lookup.ref)
	return a, err
}

// Coverage implements identity.Loader.
func (t *Tx) Coverage(ctx context.Context, org identity.OrgID, spaces []identity.SpaceID, since time.Time) ([]identity.Coverage, error) {
	rows, err := t.Query(ctx, `SELECT c.address_space_id, c.cidr, c.skipped, c.sweep_interval, c.covered_from, c.covered_until, coalesce(r.eye_id, '')
		FROM arp_coverage c LEFT JOIN ranges r USING (org_id, range_id)
		WHERE c.org_id = $1 AND c.address_space_id = ANY($2) AND (c.covered_until IS NULL OR c.covered_until >= $3)
		ORDER BY c.range_id, c.covered_from`, org, texts(spaces), since)
	return collect(rows, err, "the coverage", func(row pgx.CollectableRow) (identity.Coverage, error) {
		var c identity.Coverage
		var from time.Time
		var until *time.Time
		err := row.Scan((*string)(&c.Space), &c.Prefix, &c.Skipped, &c.Interval, &from, &until, &c.Reporter)
		c.From, c.Until = from.UTC(), utc(until)
		return c, err
	})
}

// Sweeps implements identity.Loader.
func (t *Tx) Sweeps(ctx context.Context, org identity.OrgID, spaces []identity.SpaceID, since time.Time) ([]identity.Sweep, error) {
	rows, err := t.Query(ctx, `SELECT s.snapshot_id, s.range_id, s.address_space_id, s.cidr, s.skipped, s.started_at, s.finished_at
		FROM arp_sweeps s WHERE s.org_id = $1 AND s.address_space_id = ANY($2) AND (s.finished_at >= $3
			OR (s.range_id, s.started_at) IN (SELECT range_id, max(started_at) FROM arp_sweeps WHERE org_id = $1 GROUP BY range_id))
		ORDER BY s.started_at, s.snapshot_id`, org, texts(spaces), since)
	return collect(rows, err, "the sweeps", func(row pgx.CollectableRow) (identity.Sweep, error) {
		var s identity.Sweep
		err := row.Scan(&s.ID, &s.Range, (*string)(&s.Space), &s.Prefix, &s.Skipped, &s.StartedAt, &s.FinishedAt)
		s.StartedAt, s.FinishedAt = s.StartedAt.UTC(), s.FinishedAt.UTC()
		return s, err
	})
}

const bindingColumns = `b.binding_id, b.address_space_id, b.ip, b.mac, b.earlier_macs, b.device_id, b.generation, b.generation_at,
	b.opened_at, b.closed_at, b.close_reason, b.contested, b.last_bound, b.last_observed, b.last_confirmed_alive, b.source_interval,
	b.seen, b.sources, b.lookups, b.blame, b.visitor_network_id`

func scanBinding(row pgx.CollectableRow) (identity.Binding, error) {
	var (
		b                                          identity.Binding
		mac                                        net.HardwareAddr
		earlier                                    []net.HardwareAddr
		device, reason                             *string
		generationAt, closed, lastBound, lastAlive *time.Time
		seen                                       []span
		sources                                    []source
		lookups                                    []lookup
		who                                        blame
	)
	err := row.Scan((*string)(&b.ID), (*string)(&b.Addr.Space), &b.Addr.IP, &mac, &earlier, &device, &b.Generation, &generationAt,
		&b.OpenedAt, &closed, &reason, &b.Contested, &lastBound, &b.LastObserved, &lastAlive, &b.Interval, &seen, &sources, &lookups, &who, (*string)(&b.Visitors))
	if err != nil {
		return b, err
	}
	b.Blame = who.identity()
	b.MAC, b.Earlier = toMAC(mac), back(earlier, toMAC)
	b.Device, b.CloseReason = identity.DeviceID(orZero(device)), identity.CloseReason(orZero(reason))
	b.OpenedAt, b.LastObserved = b.OpenedAt.UTC(), b.LastObserved.UTC()
	b.GenerationAt, b.ClosedAt, b.LastBound, b.LastConfirmedAlive = utc(generationAt), utc(closed), utc(lastBound), utc(lastAlive)
	b.Seen, b.Sources, b.Lookups = back(seen, span.identity), back(sources, source.identity), back(lookups, lookup.identity)
	return b, nil
}

// BindingsAt implements identity.Loader.
func (t *Tx) BindingsAt(ctx context.Context, addrs []identity.AddrSince) ([]identity.Binding, error) {
	c, _ := columnsSince(addrs)
	rows, err := t.Query(ctx, `
		WITH k AS (SELECT * FROM unnest($2::text[], $3::inet[], $4::timestamptz[]) AS u (space, ip, since)),
		wanted AS (
			SELECT o.binding_id FROM k JOIN bindings o ON o.org_id = $1 AND o.address_space_id = k.space AND o.ip = k.ip
				AND (o.closed_at IS NULL OR o.relevant_until >= k.since)
			UNION SELECT prev.binding_id FROM k CROSS JOIN LATERAL (
				SELECT l.binding_id FROM bindings l WHERE l.org_id = $1 AND l.address_space_id = k.space AND l.ip = k.ip
					AND l.closed_at IS NOT NULL AND l.close_reason NOT IN ('contested', 'merged')
				ORDER BY l.closed_at DESC, l.binding_id COLLATE "C" LIMIT 1) AS prev
		)
		SELECT `+bindingColumns+` FROM wanted JOIN bindings b ON b.org_id = $1 AND b.binding_id = wanted.binding_id
		ORDER BY b.binding_id COLLATE "C"`, t.org, c.spaces, c.ips, c.since)
	return collect(rows, err, "bindings", scanBinding)
}

// PlanDeviceBindings previews the two calls to fetchDevices in LoadDevices.
// Follow merges from the given IDs, include the other owners of those MACs
// once, then follow their merges too. UNION also terminates on an alias cycle.
// No rows are locked here. LoadDevices rechecks after taking the device locks.
func (t *Tx) PlanDeviceBindings(ctx context.Context, ids []identity.DeviceID) ([]identity.Binding, error) {
	rows, err := t.Query(ctx, `WITH RECURSIVE
		original(id) AS (
			SELECT unnest($2::text[])
			UNION SELECT d.merged_into FROM original o JOIN devices d ON d.org_id = $1 AND d.device_id = o.id
			WHERE d.merged_into IS NOT NULL
		), macs(mac) AS (
			SELECT DISTINCT a.mac FROM original o JOIN device_macs a ON a.org_id = $1 AND a.device_id = o.id
		), related(id) AS (
			SELECT id FROM original
			UNION SELECT b.device_id FROM macs a JOIN device_macs b ON b.org_id = $1 AND b.mac = a.mac
		), all_ids(id) AS (
			SELECT id FROM related
			UNION SELECT d.merged_into FROM all_ids a JOIN devices d ON d.org_id = $1 AND d.device_id = a.id
			WHERE d.merged_into IS NOT NULL
		) SELECT id FROM all_ids ORDER BY id COLLATE "C"`, t.org, texts(ids))
	all, err := collect(rows, err, "devices sharing addresses", pgx.RowTo[identity.DeviceID])
	if err != nil {
		return nil, err
	}
	return t.CurrentBindings(ctx, all)
}

// CurrentBindings implements identity.Loader.
func (t *Tx) CurrentBindings(ctx context.Context, ids []identity.DeviceID) ([]identity.Binding, error) {
	rows, err := t.Query(ctx, `
		WITH wanted AS (
			SELECT o.binding_id FROM bindings o WHERE o.org_id = $1 AND o.device_id = ANY($2) AND o.closed_at IS NULL
			UNION ALL SELECT prev.binding_id FROM (
				SELECT DISTINCT ON (l.device_id, l.address_space_id, family(l.ip)) l.binding_id FROM bindings l
				WHERE l.org_id = $1 AND l.device_id = ANY($2) AND l.closed_at IS NOT NULL AND l.close_reason <> 'contested'
				ORDER BY l.device_id, l.address_space_id, family(l.ip), l.last_held DESC, l.binding_id COLLATE "C") AS prev
		)
		SELECT `+bindingColumns+` FROM wanted JOIN bindings b ON b.org_id = $1 AND b.binding_id = wanted.binding_id
		ORDER BY b.binding_id COLLATE "C"`, t.org, texts(ids))
	return collect(rows, err, "the devices' bindings", scanBinding)
}

// Sightings implements identity.Loader.
func (t *Tx) Sightings(ctx context.Context, addrs []identity.AddrSince) ([]identity.Sighting, error) {
	c, earliest := columnsSince(addrs)
	// The earliest time says which partitions to look in at all.
	rows, err := t.Query(ctx, `SELECT s.address_space_id, s.ip, s.mac, s.seen_at
		FROM unnest($2::text[], $3::inet[], $4::timestamptz[]) AS k (space, ip, since)
		JOIN sightings s ON s.org_id = $1 AND s.address_space_id = k.space AND s.ip = k.ip AND s.seen_at >= k.since
		WHERE s.seen_at >= $5`, t.org, c.spaces, c.ips, c.since, earliest)
	list, err := collect(rows, err, "sightings", scanSighting)
	addrs = slices.DeleteFunc(slices.Clone(addrs), func(a identity.AddrSince) bool { return !a.Newest })
	if err != nil || len(addrs) == 0 {
		return list, err
	}
	c, _ = columnsSince(addrs)
	// Postgres has to look for each address's newest time first. Left to itself, it may well do that again for each
	// of the address's sightings.
	rows, err = t.Query(ctx, `WITH newest AS MATERIALIZED (
			SELECT k.space, k.ip, (SELECT o.seen_at FROM sightings o WHERE o.org_id = $1 AND o.address_space_id = k.space AND o.ip = k.ip
				AND o.seen_at < k.since ORDER BY o.seen_at DESC LIMIT 1) AS seen_at
			FROM unnest($2::text[], $3::inet[], $4::timestamptz[]) AS k (space, ip, since))
		SELECT s.address_space_id, s.ip, s.mac, s.seen_at FROM newest n
		JOIN sightings s ON s.org_id = $1 AND s.address_space_id = n.space AND s.ip = n.ip AND s.seen_at = n.seen_at`, t.org, c.spaces, c.ips, c.since)
	older, err := collect(rows, err, "the newest sightings", scanSighting)
	return append(list, older...), err
}

var _ identity.VisitLoader = (*Tx)(nil)

// FirstSeen implements identity.VisitLoader. Each one is looked up by itself, so that it ends with the first row it finds: whoever
// was always there is found at once, and that's what most of them are when many switches fall silent.
func (t *Tx) FirstSeen(ctx context.Context, org identity.OrgID, visits []identity.Visit) (map[identity.Visit]time.Time, error) {
	var c columns
	var macs []string
	for _, v := range visits {
		c.spaces, c.ips, macs = append(c.spaces, string(v.Addr.Space)), append(c.ips, v.Addr.IP), append(macs, v.MAC.String())
	}
	rows, err := t.Query(ctx, `SELECT u.n, x.seen_at FROM unnest($2::text[], $3::inet[], $4::macaddr[]) WITH ORDINALITY AS u (space, ip, mac, n)
		CROSS JOIN LATERAL (SELECT s.seen_at FROM sightings s WHERE s.org_id = $1 AND s.address_space_id = u.space AND s.ip = u.ip AND s.mac = u.mac ORDER BY s.seen_at LIMIT 1) x`,
		org, c.spaces, c.ips, macs)
	if err != nil {
		return nil, fmt.Errorf("inventory: loading when MACs were first seen: %w", err)
	}
	out := map[identity.Visit]time.Time{}
	var n int
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&n, &at}, func() error { out[visits[n-1]] = at.UTC(); return nil }); err != nil {
		return nil, fmt.Errorf("inventory: loading when MACs were first seen: %w", err)
	}
	return out, nil
}

func scanSighting(row pgx.CollectableRow) (identity.Sighting, error) {
	var s identity.Sighting
	var mac net.HardwareAddr
	if err := row.Scan((*string)(&s.Addr.Space), &s.Addr.IP, &mac, &s.At); err != nil {
		return s, err
	}
	s.MAC, s.At = toMAC(mac), s.At.UTC()
	return s, nil
}

// Answers implements identity.Loader.
func (t *Tx) Answers(ctx context.Context, addrs []identity.AddrSince) ([]identity.Answer, error) {
	addrs = slices.Clone(addrs)
	for i, a := range addrs {
		if claimed, ok := t.claims[a.Addr]; ok && claimed.Before(a.Since) {
			addrs[i].Since = claimed
		}
	}
	c, earliest := columnsSince(addrs)
	rows, err := t.Query(ctx, `SELECT a.address_space_id, a.ip, a.answered_at, a.method, a.reporter, a.site_id, a.source_interval, a.baseline, a.hold_until
		FROM unnest($2::text[], $3::inet[], $4::timestamptz[]) AS k (space, ip, since)
		JOIN address_answers a ON a.org_id = $1 AND a.address_space_id = k.space AND a.ip = k.ip AND a.answered_at >= k.since
		WHERE a.answered_at >= $5`, t.org, c.spaces, c.ips, c.since, earliest)
	return collect(rows, err, "answers", func(row pgx.CollectableRow) (identity.Answer, error) {
		var a identity.Answer
		err := row.Scan((*string)(&a.Addr.Space), &a.Addr.IP, &a.At, (*string)(&a.Method), &a.Reporter, (*string)(&a.Site),
			&a.Interval, &a.Baseline, &a.HoldUntil)
		a.At, a.HoldUntil = a.At.UTC(), a.HoldUntil.UTC()
		return a, err
	})
}

// PlanPollOwners returns the same owner IDs as Devices for these MACs, in
// every address space. LoadPoll checks again after locking the devices.
func (t *Tx) PlanPollOwners(ctx context.Context, org identity.OrgID, macs []identity.MAC) ([]identity.DeviceID, error) {
	rows, err := t.Query(ctx, `SELECT DISTINCT device_id COLLATE "C" FROM device_macs
		WHERE org_id = $1 AND mac = ANY($2::macaddr[]) ORDER BY 1`, org, each(macs, identity.MAC.String))
	return collect(rows, err, "the MACs' owners", pgx.RowTo[identity.DeviceID])
}

// BusyDevice identifies one row a sweep must wait for after releasing
// its addresses. Never reuse a previous attempt's owner selection.
type BusyDevice struct{ id string }

func (*BusyDevice) Error() string { return "inventory: busy device during sweep" }

// Wait drops the temporary row lock before the next attempt reads
// addresses and resolves the current owners of the MACs.
func (b *BusyDevice) Wait(ctx context.Context, tx *Tx) error {
	wait, err := tx.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := wait.Exec(ctx, `SELECT 1 FROM devices WHERE org_id=$1 AND device_id=$2 FOR NO KEY UPDATE`, tx.org, b.id); err != nil {
		return fmt.Errorf("inventory: waiting for sweep device: %w", err)
	}
	return wait.Rollback(ctx)
}

// Devices implements identity.Loader, and locks them.
func (t *Tx) Devices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	return t.loadDevices(ctx, org, macs, ids, false)
}

// SweepDevices gives way if a device writer holding a MAC owner
// could itself be waiting for an address already held by the sweep.
func (t *Tx) SweepDevices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	return t.loadDevices(ctx, org, macs, ids, true)
}

const wantedDevices = ` FROM devices WHERE org_id = $1 AND device_id IN (SELECT unnest($2::text[])
                UNION SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = ANY($3::macaddr[]))`

// Compare the complete visible selection and the locked set on one
// snapshot. A skipped row must abort the attempt, never disappear.
func (t *Tx) lockSweepDevices(ctx context.Context, org identity.OrgID, want, hw []string) error {
	var busy BusyDevice
	err := t.QueryRow(ctx, `WITH wanted AS (SELECT device_id`+wantedDevices+`),
        locked AS (SELECT d.device_id FROM devices d JOIN wanted USING (device_id)
            WHERE d.org_id=$1 ORDER BY d.device_id COLLATE "C" FOR NO KEY UPDATE OF d SKIP LOCKED)
        SELECT * FROM wanted EXCEPT SELECT * FROM locked LIMIT 1`, org, want, hw).Scan(&busy.id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inventory: locking sweep devices: %w", err)
	}
	return &busy
}

func (t *Tx) loadDevices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID, sweep bool) ([]identity.Device, error) {
	want := texts(ids)
	hw := each(macs, identity.MAC.String)
	// While this waits for a lock, a MAC can move to another device. So it looks again until
	// it holds the locks of everyone it's about.
	for {
		if sweep {
			if err := t.lockSweepDevices(ctx, org, want, hw); err != nil {
				return nil, err
			}
		} else if _, err := t.Exec(ctx, `SELECT 1`+wantedDevices+`
            ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, want, hw); err != nil {
			return nil, fmt.Errorf("inventory: locking devices: %w", err)
		}
		if len(hw) == 0 {
			break
		}
		rows, err := t.Query(ctx, `SELECT DISTINCT device_id FROM device_macs
			WHERE org_id = $1 AND mac = ANY($3::macaddr[]) AND device_id <> ALL($2::text[])`, org, want, hw)
		more, err := collect(rows, err, "the MACs' owners", pgx.RowTo[string])
		if err != nil {
			return nil, err
		}
		if len(more) == 0 {
			break
		}
		want = append(want, more...)
	}
	return t.existingDevices(ctx, org, want)
}

// existingDevices also serves an unlocked absence preview. A concurrent deletion
// must still restart the transaction.
func (t *Tx) existingDevices(ctx context.Context, org identity.OrgID, want []string) ([]identity.Device, error) {
	if len(want) == 0 {
		return nil, nil
	}
	devices, err := t.readDevices(ctx, org, want)
	if err != nil {
		return nil, err
	}
	// A device can be deleted after something was read that points to it. Then that has to be read again.
	if there := each(devices, func(d identity.Device) string { return string(d.ID) }); slices.ContainsFunc(want, func(id string) bool { return !slices.Contains(there, id) }) {
		var gone bool
		if err := t.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM deleted_devices WHERE org_id = $1 AND device_id = ANY($2) AND device_id <> ALL($3))`, org, want, there).Scan(&gone); err != nil {
			return nil, fmt.Errorf("inventory: looking for deleted devices: %w", err)
		}
		if gone {
			return nil, ErrConflict
		}
	}
	return devices, nil
}

func (t *Tx) readDevices(ctx context.Context, org identity.OrgID, ids []string) ([]identity.Device, error) {
	rows, err := t.Query(ctx, `SELECT d.device_id, d.version, d.kind, d.status, d.status_at, d.randomized, d.site_id, d.site_at,
			d.first_seen, d.last_seen, d.last_confirmed_alive, d.indexed_last_seen, d.claim_broken, d.conflicts, d.merged_into,
			d.visitor_since, d.joined_at, d.unplaced, d.untold, d.known OR d.notes <> '' OR EXISTS (SELECT 1 FROM device_tags g WHERE g.org_id = d.org_id AND g.device_id = d.device_id)
		FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY($2) ORDER BY d.device_id COLLATE "C"`, org, ids)
	list, err := collect(rows, err, "devices", func(row pgx.CollectableRow) (identity.Device, error) {
		d := identity.Device{Org: org}
		var site, merged *string
		var siteAt, alive, visitor, joined *time.Time
		var conflicts []conflict
		err := row.Scan((*string)(&d.ID), &d.Version, (*string)(&d.Kind), (*string)(&d.Status), &d.StatusAt, &d.Randomized, &site, &siteAt,
			&d.FirstSeen, &d.LastSeen, &alive, &d.IndexedLastSeen, &d.ClaimBroken, &conflicts, &merged, &visitor, &joined, &d.Unplaced, &d.Untold, &d.Curated)
		d.Site, d.MergedInto = identity.SiteID(orZero(site)), identity.DeviceID(orZero(merged))
		d.StatusAt, d.FirstSeen, d.LastSeen, d.IndexedLastSeen = d.StatusAt.UTC(), d.FirstSeen.UTC(), d.LastSeen.UTC(), d.IndexedLastSeen.UTC()
		d.SiteAt, d.LastConfirmedAlive, d.VisitorSince, d.JoinedAt = utc(siteAt), utc(alive), utc(visitor), utc(joined)
		d.Conflicts = back(conflicts, conflict.identity)
		return d, err
	})
	if err != nil {
		return nil, err
	}
	at := make(map[string]int, len(list))
	for i, d := range list {
		at[string(d.ID)] = i
	}

	rows, err = t.Query(ctx, `SELECT device_id, mac, address_space_id, presence, by_hand FROM device_macs
		WHERE org_id = $1 AND device_id = ANY($2) ORDER BY mac, address_space_id COLLATE "C"`, org, ids)
	if _, err := collect(rows, err, "the devices' MACs", func(row pgx.CollectableRow) (struct{}, error) {
		var device, space string
		var mac net.HardwareAddr
		var seen []presence
		var byHand bool
		if err := row.Scan(&device, &mac, &space, &seen, &byHand); err != nil {
			return struct{}{}, err
		}
		d := &list[at[device]]
		d.MACs = append(d.MACs, identity.DeviceMAC{MAC: toMAC(mac), Space: identity.SpaceID(space), Presence: back(seen, presence.identity), ByHand: byHand})
		return struct{}{}, nil
	}); err != nil {
		return nil, err
	}

	rows, err = t.Query(ctx, `SELECT device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen, other_last_seen
		FROM device_names WHERE org_id = $1 AND device_id = ANY($2)`, org, ids)
	if _, err := collect(rows, err, "the devices' names", func(row pgx.CollectableRow) (struct{}, error) {
		var device string
		var mac net.HardwareAddr
		var n identity.Name
		var other *time.Time
		if err := row.Scan(&device, (*string)(&n.Source), &mac, (*string)(&n.Space), &n.Name, &n.Reporter, &n.First, &n.Last, &other); err != nil {
			return struct{}{}, err
		}
		n.MAC, n.First, n.Last, n.OtherLast = toMAC(mac), n.First.UTC(), n.Last.UTC(), utc(other)
		d := &list[at[device]]
		d.Names = append(d.Names, n)
		return struct{}{}, nil
	}); err != nil {
		return nil, err
	}
	return list, nil
}

// InfrastructureMACs implements identity.Loader.
func (t *Tx) InfrastructureMACs(ctx context.Context, org identity.OrgID, macs []identity.MAC) ([]identity.MAC, error) {
	rows, err := t.Query(ctx, `SELECT DISTINCT m.mac FROM device_macs m
		JOIN devices d ON d.org_id = m.org_id AND d.device_id = m.device_id AND d.kind = 'infrastructure'
		WHERE m.org_id = $1 AND m.mac = ANY($2::macaddr[]) AND NOT m.by_hand`, org, each(macs, identity.MAC.String))
	return collect(rows, err, "infrastructure MACs", func(row pgx.CollectableRow) (identity.MAC, error) {
		var mac net.HardwareAddr
		if err := row.Scan(&mac); err != nil {
			return identity.MAC{}, err
		}
		return toMAC(mac), nil
	})
}
