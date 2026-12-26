package ingest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// Whose a MAC is that a polled device lists is up to the identity engine (see identity.Poll). Here is what it
// goes by: where eyes have seen those MACs, and what the device has listed until now.

const (
	// newHere is how long a polled device's word counts for more, after its interfaces were read for the
	// first time: they may have been known as devices of their own until then. It doesn't matter when
	// somebody added it. It can take days until it's set up to answer.
	newHere = 24 * time.Hour
	// justAppeared is how long before a reading of a device's interfaces a MAC can have turned up for the
	// first time, and still be a new interface's. That's no longer after a silence: whoever has got an
	// interface meanwhile stays a device of its own then, because one that wants somebody else's MACs can be
	// silent on purpose.
	justAppeared = 2 * time.Hour

	// sightingsKept is how long it's known where an eye has seen a MAC.
	sightingsKept = 30 * 24 * time.Hour
	// sightingStep is how exactly it's known when that was last.
	sightingStep = time.Hour
	// sightingsEach is how many addresses are kept for each MAC, apart from those that polled devices list. Its
	// host can use as many as it likes.
	sightingsEach = 100
)

// noteSightings writes down where eyes have seen the MACs that polled devices list or have listed.
func noteSightings(ctx context.Context, tx pgx.Tx, e *evidence) error {
	if len(e.net.devices) == 0 {
		// Those that are looked for aren't in there. After a power cut that can be all of them, and this is how they're found.
		var lookedFor bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1 AND out_of_service_at IS NULL)`, string(e.batch.Org)).Scan(&lookedFor); err != nil {
			return fmt.Errorf("ingest: looking for gear that's looked for: %w", err)
		}
		if !lookedFor {
			return nil
		}
	}
	var spaces, macs []string
	var ips []netip.Addr
	var times []time.Time
	for _, o := range e.batch.Observations {
		if k, ok := o.Sighting(); ok {
			at := o.ObservedAt
			if at.After(e.batch.Now) {
				at = e.batch.Now
			}
			spaces, ips, macs, times = append(spaces, string(k.Space)), append(ips, k.IP), append(macs, o.MAC.String()), append(times, at)
		}
	}
	if len(ips) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `INSERT INTO interface_sightings AS s (org_id, mac, address_space_id, ip, first_at, last_at)
		SELECT $1::text, o.mac, o.space, o.ip, min(o.at), max(o.at) FROM unnest($2::text[], $3::inet[], $4::macaddr[], $5::timestamptz[]) AS o (space, ip, mac, at)
		WHERE (EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.mac = o.mac)
				OR EXISTS (SELECT 1 FROM infrastructure_former_macs f WHERE f.org_id = $1 AND f.mac = o.mac))
			AND ((SELECT count(*) FROM interface_sightings x WHERE x.org_id = $1 AND x.mac = o.mac) < $6
				OR EXISTS (SELECT 1 FROM interface_sightings x WHERE x.org_id = $1 AND x.mac = o.mac AND x.address_space_id = o.space AND x.ip = o.ip)
				OR EXISTS (SELECT 1 FROM infrastructure_addresses a JOIN infrastructure_interfaces i USING (org_id, infrastructure_device_id)
					WHERE a.org_id = $1 AND a.address_space_id = o.space AND a.ip = o.ip AND i.mac = o.mac))
		GROUP BY o.mac, o.space, o.ip
		ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET first_at = least(s.first_at, EXCLUDED.first_at), last_at = greatest(s.last_at, EXCLUDED.last_at)
			WHERE EXCLUDED.first_at < s.first_at OR EXCLUDED.last_at > s.last_at + $7::interval`,
		string(e.batch.Org), spaces, ips, macs, times, sightingsEach, sightingStep); err != nil {
		return fmt.Errorf("ingest: noting where interfaces were seen: %w", err)
	}
	// The first time after a device has stopped listing one is kept by itself: it can have been seen at that address
	// long before, and it goes on being seen there.
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_former_macs f SET seen_at = n.at FROM (
			SELECT f.infrastructure_device_id, f.mac, min(o.at) AS at FROM unnest($2::macaddr[], $3::timestamptz[]) AS o (mac, at)
			JOIN infrastructure_former_macs f ON f.org_id = $1 AND f.mac = o.mac AND o.at > f.gone_at GROUP BY 1, 2) n
		WHERE f.org_id = $1 AND f.infrastructure_device_id = n.infrastructure_device_id AND f.mac = n.mac AND (f.seen_at IS NULL OR n.at < f.seen_at)`,
		string(e.batch.Org), macs, times); err != nil {
		return fmt.Errorf("ingest: noting when former interfaces were seen: %w", err)
	}
	return nil
}

// recall does the same for MACs that a device hasn't listed until now, by the addresses that their hosts have had.
func (s *switches) recall(ctx context.Context, macs []identity.MAC) error {
	if len(macs) == 0 {
		return nil
	}
	if _, err := s.Exec(ctx, `INSERT INTO interface_sightings AS s (org_id, mac, address_space_id, ip, first_at, last_at)
		SELECT $1::text, m.mac, b.address_space_id, b.ip, min((o ->> 'first')::timestamptz), max((o ->> 'last')::timestamptz)
		FROM device_macs m JOIN LATERAL (SELECT address_space_id, ip, mac, earlier_macs, sources FROM bindings WHERE org_id = $1 AND device_id = m.device_id
				UNION ALL SELECT address_space_id, ip, mac, earlier_macs, sources FROM binding_history WHERE org_id = $1 AND device_id = m.device_id AND closed_at > $4) b
			ON m.mac = b.mac OR m.mac = ANY (b.earlier_macs) AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.device_id = m.device_id)
		CROSS JOIN jsonb_array_elements(b.sources) o
		WHERE m.org_id = $1 AND m.mac = ANY ($2::macaddr[]) AND o ->> 'method' = ANY ($3::text[]) AND (o ->> 'last')::timestamptz > $4
		GROUP BY m.mac, b.address_space_id, b.ip
		ON CONFLICT (org_id, mac, address_space_id, ip) DO UPDATE SET first_at = least(s.first_at, EXCLUDED.first_at), last_at = greatest(s.last_at, EXCLUDED.last_at)`,
		s.org, macTexts(macs), identity.SightingMethods(), s.evidence.batch.Now.Add(-sightingsKept)); err != nil {
		return fmt.Errorf("ingest: finding out where interfaces were seen: %w", err)
	}
	return nil
}

// seen returns what the identity engine wants to know about the MACs that a device lists or has, and for each
// that was seen at an address that the device lists, one of those.
func (s *switches) seen(ctx context.Context, p *polled) (map[identity.MAC]identity.Seen, map[identity.MAC]identity.AddrKey, error) {
	rows, _ := s.Query(ctx, `
		WITH macs AS (SELECT unnest($3::macaddr[]) AS mac UNION SELECT mac FROM device_macs WHERE org_id = $1 AND device_id = $4),
		lists AS MATERIALIZED (SELECT a.address_space_id, a.ip, i.mac FROM infrastructure_addresses a
			LEFT JOIN infrastructure_interfaces i USING (org_id, infrastructure_device_id, if_index) WHERE a.org_id = $1 AND a.infrastructure_device_id = $2),
		own AS MATERIALIZED (SELECT address_space_id, ip, true AS now, NULL::timestamptz AS gone_at FROM lists
			UNION SELECT address_space_id, ip, false, gone_at FROM infrastructure_former_addresses f WHERE org_id = $1 AND infrastructure_device_id = $2
				AND NOT EXISTS (SELECT 1 FROM lists WHERE lists.address_space_id = f.address_space_id AND lists.ip = f.ip)),
		kinds AS MATERIALIZED (SELECT DISTINCT address_space_id, family(ip) AS family FROM lists
			WHERE NOT (address_space_id = $5 AND ip = $6) AND NOT ip <<= 'fe80::/10' AND NOT ip <<= '169.254.0.0/16')
		SELECT macs.mac, min(s.first_at) FILTER (WHERE s.address_space_id = $5 AND s.ip = $6), count(s.ip) > 0, coalesce(bool_or(own.ip IS NOT NULL), false),
			coalesce(bool_or(EXISTS (SELECT 1 FROM lists WHERE lists.mac = s.mac AND lists.address_space_id = s.address_space_id AND lists.ip = s.ip)), false),
			min(s.first_at) FILTER (WHERE own.ip IS NULL AND kinds.family IS NOT NULL),
			min(f.seen_at),
			(array_agg(s.address_space_id ORDER BY s.address_space_id, s.ip) FILTER (WHERE own.now))[1], (array_agg(s.ip ORDER BY s.address_space_id, s.ip) FILTER (WHERE own.now))[1]
		FROM macs LEFT JOIN interface_sightings s ON s.org_id = $1 AND s.mac = macs.mac
			LEFT JOIN own ON own.address_space_id = s.address_space_id AND own.ip = s.ip AND (own.now OR s.first_at <= own.gone_at) -- whoever comes later has it from somebody else
			LEFT JOIN kinds ON kinds.address_space_id = s.address_space_id AND kinds.family = family(s.ip)
			LEFT JOIN infrastructure_former_macs f ON f.org_id = $1 AND f.infrastructure_device_id = $2 AND f.mac = macs.mac
		GROUP BY macs.mac`, s.org, p.ID, macTexts(p.macs), p.Device, p.Space, p.Address)
	seen, listed := map[identity.MAC]identity.Seen{}, map[identity.MAC]identity.AddrKey{}
	var mac net.HardwareAddr
	var answering, strange, left *time.Time
	var x identity.Seen
	var space *string
	var ip *netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&mac, &answering, &x.Anywhere, &x.Listed, &x.AtInterface, &strange, &left, &space, &ip}, func() error {
		x.Answering, x.Strange, x.Left = timeOf(answering), timeOf(strange), timeOf(left)
		seen[macOf(mac)] = x
		if space != nil && ip != nil {
			listed[macOf(mac)] = identity.AddrKey{Space: identity.SpaceID(*space), IP: *ip}
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("ingest: reading where interfaces were seen: %w", err)
	}
	return seen, listed, nil
}

func timeOf(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

// elsewhere returns those of a polled device's MACs that other devices have and that aren't plugged in where
// the device is: right now, or when a switch saw them last, however long ago that was. A quiet host isn't in any
// forwarding table, and one that's off isn't either.
//
// A port leads to the polled device if a neighbor says so there, or if it has or lately had one of the MACs that
// are surely the device's. Whoever is on a port of the device itself isn't the device.
func (s *switches) elsewhere(ctx context.Context, p *polled, sure []identity.MAC) ([]identity.MAC, error) {
	rows, _ := s.Query(ctx, `
		WITH theirs AS MATERIALIZED (SELECT m.mac FROM device_macs m JOIN devices d USING (org_id, device_id) WHERE m.org_id = $1 AND m.mac = ANY ($3::macaddr[]) AND d.kind <> 'infrastructure'),
		-- A LAG is one place, whichever of its members a switch names.
		surely AS MATERIALIZED (SELECT x.infrastructure_device_id AS device, coalesce(i.lag, x.port) AS port FROM forwarding_runs x
			LEFT JOIN infrastructure_interfaces i ON i.org_id = x.org_id AND i.infrastructure_device_id = x.infrastructure_device_id AND i.name = x.port
			WHERE x.org_id = $1 AND x.mac = ANY ($4::macaddr[]) AND (x.last_at IS NULL OR x.last_at > $5)),
		at AS (
			SELECT r.mac, r.infrastructure_device_id AS device, coalesce(i.lag, r.port) AS port FROM theirs JOIN forwarding_runs r ON r.org_id = $1 AND r.mac = theirs.mac AND r.last_at IS NULL
				JOIN infrastructure_interfaces i ON i.org_id = r.org_id AND i.infrastructure_device_id = r.infrastructure_device_id AND i.name = r.port AND i.role = 'edge'
			UNION SELECT l.mac, l.infrastructure_device_id, l.port FROM theirs JOIN locations l ON l.org_id = $1 AND l.mac = theirs.mac)
		SELECT DISTINCT at.mac FROM at
		WHERE at.device = $2 OR NOT EXISTS (SELECT 1 FROM surely x WHERE x.device = at.device AND x.port = at.port)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_neighbors n JOIN infrastructure_interfaces l ON l.org_id = n.org_id AND l.infrastructure_device_id = n.infrastructure_device_id AND l.name = n.port
				WHERE n.org_id = $1 AND n.infrastructure_device_id = at.device AND at.port IN (l.name, l.lag) AND n.remote_device_id = $2 AND n.current)`,
		s.org, p.ID, macTexts(p.macs), macTexts(sure), s.evidence.batch.Now.Add(-topology.Linger))
	return macsIn(rows, "looking for a device's addresses on other switches")
}

// judged is what the identity engine needs to know about a polled device to find out whose the MACs are that it
// lists. listed are the addresses that somebody may be asked about.
func (s *switches) judged(ctx context.Context, p *polled, poll *identity.Poll) (listed map[identity.MAC]identity.AddrKey, err error) {
	poll.Name, poll.SystemName = p.Name, p.system.Name
	poll.Interfaces, poll.Addresses = p.readAt["interfaces_before"], p.readAt["addresses_before"]
	poll.New = true
	if first, last := p.readAt["interfaces_first_at"], p.readAt["interfaces_at"]; !first.IsZero() && latestOf(last, p.answered).Sub(first) >= newHere {
		// Its MACs and its addresses come one after the other, so it's not about the very last time. But if its
		// interfaces can't be read any more, what turns up meanwhile isn't new.
		poll.New, poll.Since = false, latestOf(last, p.answered).Add(-justAppeared)
	}
	if len(p.macs) == 0 {
		return nil, nil
	}
	if poll.Seen, listed, err = s.seen(ctx, p); err != nil {
		return nil, err
	}
	elsewhere, err := s.elsewhere(ctx, p, poll.Sure())
	if err != nil {
		return nil, err
	}
	for _, m := range elsewhere {
		x := poll.Seen[m]
		x.Elsewhere = true
		poll.Seen[m] = x
	}
	joined, err := s.joinedMACs(ctx, p)
	if err != nil {
		return nil, err
	}
	if len(joined) == 0 {
		return listed, nil
	}
	looks, err := s.looks(ctx, p, p.Device)
	if err != nil {
		return nil, err
	}
	for _, m := range joined {
		x := poll.Seen[m]
		x.Joined, x.Apart = true, apart(looks, m)
		poll.Seen[m] = x
	}
	return listed, nil
}

// noteFormerMACs writes down which of its MACs a device has stopped listing, before its interfaces are replaced by
// the ones that it lists now. It returns the MACs that it hasn't listed before.
func (s *switches) noteFormerMACs(ctx context.Context, p *polled, macs []identity.MAC, at time.Time) (added []identity.MAC, err error) {
	for _, sql := range []string{
		`DELETE FROM infrastructure_former_macs WHERE org_id = $1 AND infrastructure_device_id = $2 AND mac = ANY ($3::macaddr[]) AND $4::timestamptz IS NOT NULL AND $5::text IS NOT NULL`,
		`INSERT INTO infrastructure_former_macs (org_id, infrastructure_device_id, mac, gone_at, seen_at)
			SELECT DISTINCT i.org_id, i.infrastructure_device_id, i.mac, $4::timestamptz,
				(SELECT min(s.last_at) FROM interface_sightings s WHERE s.org_id = $1 AND s.mac = i.mac AND s.last_at > $4::timestamptz) -- if the reading arrives late
			FROM infrastructure_interfaces i JOIN device_macs m ON m.org_id = i.org_id AND m.mac = i.mac AND m.device_id = $5
			WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND i.mac <> ALL ($3::macaddr[]) ON CONFLICT DO NOTHING`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, macTexts(macs), at, p.Device); err != nil {
			return nil, fmt.Errorf("ingest: noting which interfaces a device has lost: %w", err)
		}
	}
	rows, _ := s.Query(ctx, `SELECT mac FROM unnest($3::macaddr[]) AS n (mac) WHERE NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $2 AND i.mac = n.mac)`,
		s.org, p.ID, macTexts(macs))
	return macsIn(rows, "looking for a device's new interfaces")
}

func macTexts(macs []identity.MAC) []string {
	out := make([]string, len(macs))
	for i, m := range macs {
		out[i] = m.String()
	}
	return out
}

func macsIn(rows pgx.Rows, what string) ([]identity.MAC, error) {
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (identity.MAC, error) {
		var mac net.HardwareAddr
		err := row.Scan(&mac)
		return macOf(mac), err
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: %s: %w", what, err)
	}
	slices.SortFunc(list, identity.MAC.Compare)
	return list, nil
}
