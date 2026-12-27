package ingest

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

// reviewSwitches does what no snapshot tells: administrators add, rename and remove polled
// devices, and say what a port is. Devices also stop answering, and hosts retire.
func (i *Ingest) reviewSwitches(ctx context.Context, org string, now time.Time) error {
	// One switch whose tables can't be finished mustn't keep all the others from being looked at.
	return errors.Join(i.finishDueVLANs(ctx, org, now), i.reviewAll(ctx, org, now))
}

func (i *Ingest) reviewAll(ctx context.Context, org string, now time.Time) error {
	var any bool
	if err := i.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM infrastructure_devices WHERE org_id = $1) OR EXISTS (SELECT 1 FROM locations WHERE org_id = $1)
		OR EXISTS (SELECT 1 FROM devices WHERE org_id = $1 AND kind = 'infrastructure')`, org).Scan(&any); err != nil {
		return fmt.Errorf("ingest: looking for switches: %w", err)
	}
	if !any {
		return nil
	}
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if err := lockSwitches(ctx, tx, org); err != nil {
			return err
		}
		n, err := loadNetwork(ctx, tx, org)
		if err != nil {
			return err
		}
		s := newSwitches(tx, org, n, i.engineFor(n), newEvidence(org, now, n, &i.cfg, nil))
		s.renamed = true // devices can have been taken away, and their addresses with them
		for _, step := range []func(context.Context) error{
			func(ctx context.Context) error { return claimAddresses(ctx, tx, org, now) },
			s.release, s.forgetStarts, s.endLocations, s.rewire, s.findUnsure, s.relocate, s.announce, s.rename,
			func(ctx context.Context) error { return s.noticeSilence(ctx, i.cfg.Freshness) },
		} {
			if err := step(ctx); err != nil {
				return err
			}
		}
		return nil
	})
}

// release makes devices that nobody polls any more like all the others in the inventory. Those that are out of service
// stay what they are: they'd be hidden after a while otherwise, like a laptop that nobody has seen for long.
func (s *switches) release(ctx context.Context) error {
	rows, _ := s.Query(ctx, `SELECT device_id FROM devices v WHERE org_id = $1 AND kind = 'infrastructure' AND status <> 'merged'
		AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.device_id = v.device_id AND (d.poller_eye_id IS NOT NULL OR d.out_of_service_at IS NOT NULL OR d.displaced_at IS NOT NULL))
		ORDER BY device_id COLLATE "C"`, s.org)
	list, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("ingest: finding devices that aren't polled any more: %w", err)
	}
	for _, id := range list {
		st, err := s.engine.LoadDevices(ctx, s.Tx, identity.OrgID(s.org), id)
		if err != nil {
			return err
		}
		ch, err := s.engine.Release(st, id, s.evidence.batch.Now)
		if err != nil {
			return err
		}
		if err := s.Write(ctx, ch); err != nil {
			return err
		}
	}
	return nil
}

// isHidden is an SQL condition: that the device with an address is hidden, because nobody has seen it for long.
func isHidden(mac string) string {
	return `EXISTS (SELECT 1 FROM device_macs m JOIN devices v USING (org_id, device_id) WHERE m.org_id = $1 AND m.mac = ` + mac + ` AND v.status = 'retired')
			AND NOT EXISTS (SELECT 1 FROM device_macs m JOIN devices v USING (org_id, device_id) WHERE m.org_id = $1 AND m.mac = ` + mac + ` AND v.status <> 'retired')`
}

// endLocations ends the locations on switches that have been taken away or out of service, and those of devices
// that nobody has seen for long. The hosts of the former may be known to be somewhere else. A switch that's being looked
// for still has its hosts, as one has that isn't read for a while: it's mostly found again within minutes.
func (s *switches) endLocations(ctx context.Context) error {
	for _, q := range []struct{ reason, condition string }{
		{endRemoved, `NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = l.infrastructure_device_id
			AND d.out_of_service_at IS NULL)`},
		// A switch that isn't read any more, or an entry that somebody typed in, still says that it's there.
		{endRetired, `NOT l.current AND ` + isHidden("l.mac")},
	} {
		rows, _ := s.Query(ctx, `WITH gone AS (DELETE FROM locations l WHERE org_id = $1 AND `+q.condition+` RETURNING l.*),
			-- If the switch had stopped telling the VLAN, that's two pieces, as in storeLocations.
			pieces AS (SELECT gone.*, vlan AS was, since AS began, last_seen AS seen, greatest(last_seen, $2) AS ended FROM gone WHERE last_known_vlan IS NULL
				UNION ALL SELECT gone.*, last_known_vlan, since, last_known_vlan_at, last_known_vlan_at FROM gone WHERE last_known_vlan IS NOT NULL
				UNION ALL SELECT gone.*, vlan, last_known_vlan_at, greatest(last_seen, last_known_vlan_at), greatest(last_seen, $2) FROM gone
					WHERE greatest(last_seen, $2) >= last_known_vlan_at + interval '1 minute'),
			kept AS (INSERT INTO location_history (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, ended_at, end_reason, exact)
				SELECT org_id, mac, was, infrastructure_device_id, switch_device_id, port, began, seen, ended, $3, exact FROM pieces ON CONFLICT DO NOTHING)
			SELECT mac FROM gone`, s.org, s.evidence.batch.Now, q.reason)
		if err := s.addHosts(rows); err != nil {
			return err
		}
	}
	// They look different in the search index now, wherever they are next.
	var macs []string
	for m := range s.hosts {
		macs = append(macs, m.String())
	}
	if len(macs) == 0 {
		return nil
	}
	rows, _ := s.Query(ctx, `SELECT DISTINCT m.device_id FROM device_macs m JOIN devices d USING (org_id, device_id)
		WHERE m.org_id = $1 AND m.mac = ANY($2::macaddr[]) AND d.status IN ('active', 'stale')`, s.org, macs)
	return s.touchAll(rows)
}

// forgetStarts has gear that's out of service not running since anything any more: nobody reads it, so nobody knows. Once it's
// read again, it says so itself.
func (s *switches) forgetStarts(ctx context.Context) error {
	rows, _ := s.Query(ctx, `UPDATE infrastructure_state t SET started_at = NULL FROM infrastructure_devices d
		WHERE t.org_id = $1 AND t.started_at IS NOT NULL AND d.org_id = $1 AND d.infrastructure_device_id = t.infrastructure_device_id AND d.out_of_service_at IS NOT NULL
		RETURNING coalesce(d.device_id, '')`, s.org)
	list, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
	if err != nil {
		return fmt.Errorf("ingest: forgetting when devices out of service started: %w", err)
	}
	for _, id := range list {
		if id != "" {
			s.Touch(id)
		}
	}
	return nil
}

// findUnsure adds the hosts that several switches have on ports where hosts are plugged in.
// Who's right can depend on how many others are there, and on how long ago each was asked. It also adds
// those that have no location although a switch has them on such a port: they counted as a polled device's
// own until now. Those that switches only have on uplinks can be between two of them. That takes an hour to tell, and it's looked at
// again for as long as they're there: nobody else says when it's over.
func (s *switches) findUnsure(ctx context.Context) error {
	rows, _ := s.Query(ctx, `SELECT mac FROM (SELECT DISTINCT r.mac, r.infrastructure_device_id FROM forwarding_runs r
			JOIN infrastructure_interfaces i ON i.org_id = r.org_id AND i.infrastructure_device_id = r.infrastructure_device_id AND i.name = r.port
			WHERE r.org_id = $1 AND i.role = 'edge' AND `+inService("r")+`) e
		GROUP BY mac HAVING count(*) > 1
		UNION SELECT r.mac FROM forwarding_runs r JOIN infrastructure_interfaces i ON i.org_id = r.org_id AND i.infrastructure_device_id = r.infrastructure_device_id AND i.name = r.port
			WHERE r.org_id = $1 AND r.last_at IS NULL AND i.role = 'edge' AND `+inService("r")+` AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.mac = r.mac)
		UNION SELECT r.mac FROM forwarding_runs r JOIN infrastructure_interfaces i ON i.org_id = r.org_id AND i.infrastructure_device_id = r.infrastructure_device_id AND i.name = r.port
			WHERE r.org_id = $1 AND r.last_at IS NULL AND r.first_at <= $2 AND i.role = 'uplink' AND `+inService("r")+` AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id = $1 AND l.mac = r.mac)
				AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces o WHERE o.org_id = $1 AND o.mac = r.mac)
		UNION SELECT l.mac FROM locations l JOIN infrastructure_interfaces i ON i.org_id = l.org_id AND i.infrastructure_device_id = l.infrastructure_device_id AND i.name = l.port
			WHERE l.org_id = $1 AND i.role = 'uplink'`, s.org, s.evidence.batch.Now.Add(-topology.Linger))
	return s.addHosts(rows)
}

// rename has the switches indexed again that have a new name, and the devices that are on them, or connected through
// them.
func (s *switches) rename(ctx context.Context) error {
	rows, _ := s.Query(ctx, `WITH renamed AS (UPDATE infrastructure_state t SET indexed_name = d.name FROM infrastructure_devices d
			WHERE t.org_id = $1 AND d.org_id = $1 AND d.infrastructure_device_id = t.infrastructure_device_id AND t.indexed_name <> d.name
			RETURNING t.infrastructure_device_id, d.device_id)
		SELECT m.device_id FROM renamed JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = renamed.infrastructure_device_id
		JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac
		UNION SELECT device_id FROM renamed WHERE device_id IS NOT NULL
		UNION SELECT connected_through($1, device_id) FROM renamed WHERE device_id IS NOT NULL`, s.org)
	return s.touchAll(rows)
}

// noticeSilence marks the polled devices as stale that haven't answered for long, although
// their eye kept asking, and that nobody else has seen at one of their addresses either. What a
// device said about its own addresses ends with it: nobody else would ever take that back. The same goes for one that's
// out of service, which isn't asked any more.
func (s *switches) noticeSilence(ctx context.Context, freshness time.Duration) error {
	rows, _ := s.Query(ctx, `
		WITH silent AS (
			SELECT v.device_id, c.failed_at, t.answered_at, false AS unwatched FROM infrastructure_devices d
			JOIN infrastructure_state t USING (org_id, infrastructure_device_id)
			JOIN devices v ON v.org_id = d.org_id AND v.device_id = d.device_id AND v.status = 'active'
			JOIN LATERAL (SELECT max(last_started_at) AS failed_at FROM collection_coverage c WHERE c.org_id = d.org_id AND c.eye_id = d.poller_eye_id
				AND c.target_kind = 'device' AND c.target = d.infrastructure_device_id AND NOT c.last_ok) c ON c.failed_at > t.answered_at + $2::interval
			WHERE d.org_id = $1
			UNION ALL SELECT v.device_id, coalesce(d.out_of_service_at, d.displaced_at), coalesce(t.answered_at, d.out_of_service_at, d.displaced_at), true FROM infrastructure_devices d
			JOIN devices v ON v.org_id = d.org_id AND v.device_id = d.device_id AND v.status = 'active'
			LEFT JOIN infrastructure_state t ON t.org_id = d.org_id AND t.infrastructure_device_id = d.infrastructure_device_id
			WHERE d.org_id = $1 AND NOT `+inventory.InService("d")+`)
		SELECT s.device_id, s.failed_at, s.unwatched, b.binding_id, b.address_space_id, b.ip FROM silent s
		LEFT JOIN bindings b ON b.org_id = $1 AND b.device_id = s.device_id AND b.closed_at IS NULL
		WHERE NOT EXISTS (SELECT 1 FROM bindings o WHERE o.org_id = $1 AND o.device_id = s.device_id AND o.closed_at IS NULL AND (o.last_observed > s.answered_at OR o.contested))
		ORDER BY s.device_id COLLATE "C", b.binding_id COLLATE "C"`, s.org, freshness)
	gone := identity.Absence{Org: identity.OrgID(s.org)}
	var x identity.Staleness
	var binding, space *string
	var ip *netip.Addr
	var unwatched bool
	if _, err := pgx.ForEachRow(rows, []any{&x.Device, &x.At, &unwatched, &binding, &space, &ip}, func() error {
		if n := len(gone.Stale); n == 0 || gone.Stale[n-1].Device != x.Device {
			gone.Stale = append(gone.Stale, x)
		}
		if binding != nil {
			gone.Closed = append(gone.Closed, identity.Closure{
				Binding: identity.BindingID(*binding), Addr: identity.AddrKey{Space: identity.SpaceID(*space), IP: *ip}, At: x.At, Unwatched: unwatched,
			})
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: looking for devices that don't answer: %w", err)
	}
	if len(gone.Stale) == 0 {
		return nil
	}
	st, err := s.engine.LoadAbsence(ctx, s.Tx, gone)
	if err != nil {
		return err
	}
	ch, err := s.engine.ApplyAbsence(st, gone, s.evidence.batch.Now)
	if err != nil {
		return err
	}
	return s.Write(ctx, ch)
}

// What the times that devices were connected go by.
const forwardingEntries, forwardingReadings = "forwarding entries", "readings"

// tidySwitches deletes what has stopped to matter to where anyone is.
func (i *Ingest) tidySwitches(ctx context.Context, org string, now time.Time) error {
	// If that fails, the tables stay until it's done. Nobody could find out later when anybody was there.
	unnoted := i.noteConnections(ctx, org, now)
	now, err := i.cfg.trusted(ctx, i.pool, now)
	if err != nil {
		return errors.Join(unnoted, err)
	}
	// A reading can have a time that's yet to come, from when the clock was ahead.
	for _, q := range []struct {
		what, sql string
		args      []any
	}{
		{forwardingEntries, `DELETE FROM forwarding_runs r USING (SELECT infrastructure_device_id, context, max(polled_at) AS newest FROM forwarding_polls WHERE org_id = $1 GROUP BY 1, 2) p
			WHERE r.org_id = $1 AND r.infrastructure_device_id = p.infrastructure_device_id AND r.context = p.context AND r.last_at < least(p.newest, $3) - $2::interval`, []any{org, runsKept, now}},
		{forwardingReadings, `DELETE FROM forwarding_polls r USING (SELECT infrastructure_device_id, context, max(polled_at) AS newest FROM forwarding_polls WHERE org_id = $1 GROUP BY 1, 2) p
			WHERE r.org_id = $1 AND r.infrastructure_device_id = p.infrastructure_device_id AND r.context = p.context AND r.polled_at < least(p.newest, $3) - $2::interval`, []any{org, runsKept, now}},
		{"readings of routers", `DELETE FROM router_polls p WHERE org_id = $1 AND polled_at < $2 AND EXISTS (SELECT 1 FROM router_polls n WHERE n.org_id = $1
			AND n.infrastructure_device_id = p.infrastructure_device_id AND n.context = p.context AND n.polled_at > p.polled_at)`, []any{org, now.Add(-inventory.EvidenceKept)}},
		{"router entries", `DELETE FROM router_listings WHERE org_id = $1 AND end_at < $2`, []any{org, now.Add(-inventory.EvidenceKept)}},
		{"watches", `DELETE FROM infrastructure_watches WHERE org_id = $1 AND watched_until < $2`, []any{org, now.Add(-inventory.EvidenceKept)}},
		{"neighbors", `DELETE FROM infrastructure_neighbors WHERE org_id = $1 AND NOT current AND last_seen < $2`, []any{org, now.Add(-neighborsKept)}},
		{"tables of switches", `DELETE FROM infrastructure_snapshots t WHERE org_id = $1 AND method = ANY ($2) AND received_at < $3
			AND (vlan_round IS NULL OR NOT ` + inService("t") + `)`, []any{org, ofHosts, now.Add(-hostsKept)}},
		{"changes of ports", `DELETE FROM port_changes WHERE org_id = $1 AND month + interval '1 month' < $2`, []any{org, now.Add(-i.cfg.HistoryKept)}},
		{"ports that are gone", `DELETE FROM port_states WHERE org_id = $1 AND missing_since < $2`, []any{org, now.Add(-i.cfg.HistoryKept)}},
		{"errors on ports", `DELETE FROM port_errors WHERE org_id = $1 AND day < ($2::timestamptz AT TIME ZONE 'UTC')::date`, []any{org, now.Add(-i.cfg.HistoryKept)}},
		{"counters of ports", `DELETE FROM port_counters WHERE org_id = $1 AND read_at < $2`, []any{org, now.Add(-unitsKept)}},
		{"power at ports", `DELETE FROM port_power WHERE org_id = $1 AND read_at < $2`, []any{org, now.Add(-unitsKept)}},
		{"power of units", `DELETE FROM power_units WHERE org_id = $1 AND read_at < $2`, []any{org, now.Add(-unitsKept)}},
		{"spanning tree ports that are gone", `DELETE FROM stp_port_states WHERE org_id = $1 AND missing_since < $2`, []any{org, now.Add(-i.cfg.HistoryKept)}},
		{"units", `DELETE FROM infrastructure_units u USING infrastructure_state t WHERE u.org_id = $1 AND t.org_id = $1
			AND t.infrastructure_device_id = u.infrastructure_device_id AND t.units_at < $2
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = u.infrastructure_device_id AND NOT ` + inventory.InService("d") + `)`, []any{org, now.Add(-unitsKept)}},
		{"neighbors of a port", `DELETE FROM infrastructure_neighbors n USING (
				SELECT infrastructure_device_id, port, protocol, neighbor, remote_port,
					row_number() OVER (PARTITION BY infrastructure_device_id, port ORDER BY last_seen DESC, protocol, neighbor, remote_port) AS place
				FROM infrastructure_neighbors WHERE org_id = $1 AND NOT current) x
			WHERE x.place > $2 AND n.org_id = $1 AND NOT n.current AND (n.infrastructure_device_id, n.port, n.protocol, n.neighbor, n.remote_port) = (x.infrastructure_device_id, x.port, x.protocol, x.neighbor, x.remote_port)`,
			[]any{org, neighborsGone}},
		{"former interfaces", `DELETE FROM infrastructure_former_macs f WHERE org_id = $1 AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d JOIN device_macs m USING (org_id, device_id)
			WHERE d.org_id = $1 AND d.infrastructure_device_id = f.infrastructure_device_id AND m.mac = f.mac)`, []any{org}},
		{"sightings of interfaces", `DELETE FROM interface_sightings s WHERE org_id = $1 AND (last_at < $2 OR NOT EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.mac = s.mac)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_former_macs f WHERE f.org_id = $1 AND f.mac = s.mac))`, []any{org, now.Add(-sightingsKept)}},
		{"former addresses", `DELETE FROM infrastructure_former_addresses f WHERE org_id = $1
			AND NOT EXISTS (SELECT 1 FROM interface_sightings s WHERE s.org_id = $1 AND s.address_space_id = f.address_space_id AND s.ip = f.ip AND s.first_at <= f.gone_at)`, []any{org}},
		{"answers for SNMPv3", `DELETE FROM engine_answers WHERE org_id = $1 AND answered_at < $2`, []any{org, now.Add(-answersKept)}},
		{"looks at single addresses", `DELETE FROM address_looks WHERE org_id = $1 AND looked_at < $2`, []any{org, now.Add(-answersKept)}},
		{"neighbors of eyes", `DELETE FROM eye_neighbors WHERE org_id = $1 AND last_seen < $2`, []any{org, now.Add(-neighborsKept)}},
	} {
		if unnoted != nil && (q.what == forwardingEntries || q.what == forwardingReadings) {
			continue
		}
		if _, err := i.pool.Exec(ctx, q.sql, q.args...); err != nil {
			return errors.Join(unnoted, fmt.Errorf("ingest: deleting old %s: %w", q.what, err))
		}
	}
	return unnoted
}

var _ topology.View = view{}
