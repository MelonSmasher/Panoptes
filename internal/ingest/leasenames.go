package ingest

import (
	"context"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
)

// leaseReporter is who all names from leases come from, whichever server had them. With a reporter for each, two servers of
// a pair would contradict each other whenever one has heard of a new name before the other.
const leaseReporter = "lease"

const (
	// leaseNamesAtATime is how many devices get or lose a name in one transaction, and leaseMACsAtATime how many MAC addresses
	// are looked at to find them.
	leaseNamesAtATime, leaseMACsAtATime = 500, 5000
	// A lease gets a day's grace after its end, or thirty days from its own
	// last confirmation if it has no end. An unread network confirms nothing.
	leaseDeadline = `coalesce(l.until_at + interval '24 hours', l.confirmed_at + interval '720 hours')`
)

// nameByLease gives devices the names that DHCP servers have for them, whenever one has sent a new list. If several have one
// for the same MAC address, the one that changed last counts. Those from a server's first list are the oldest: nobody
// knows since when it had them.
//
// If somebody has removed a server, its own names go first, then the others' are picked, and only then the server goes. So
// all of it happens again if this ends in between. Nobody holds the other servers for that, which would refuse their posts.
func (i *Ingest) nameByLease(ctx context.Context, org string, now time.Time) error {
	rows, _ := i.pool.Query(ctx, `SELECT server_id FROM lease_servers WHERE org_id = $1 AND removed_at IS NOT NULL ORDER BY server_id`, org)
	removed, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: looking for removed DHCP servers: %w", err)
	}
	if len(removed) > 0 {
		if err := i.takeLeaseNames(ctx, org, leaseNamesAtATime, leaseMACsAtATime); err != nil {
			return err
		}
	}
	if err := i.pickLeaseNames(ctx, org, now, len(removed) > 0, leaseNamesAtATime); err != nil {
		return err
	}
	return i.dropLeaseServers(ctx, org, removed)
}

// pickLeaseNames looks at the leases again when a new list comes, a lease loses its say, or a server goes.
func (i *Ingest) pickLeaseNames(ctx context.Context, org string, now time.Time, anyway bool, most int) error {
	// A list that comes while this goes on may be about devices that it's past already. So only the lists from before are done
	// at the end.
	rows, _ := i.pool.Query(ctx, `SELECT server_id, heard_at FROM lease_servers WHERE org_id = $1 AND removed_at IS NULL AND heard_at IS NOT NULL
		AND ($2 OR heard_at > coalesce(named_at, '-infinity') OR reconsider_at <= $3) ORDER BY server_id`, org, anyway, now)
	var servers []string
	var heard []time.Time
	var id string
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error { servers, heard = append(servers, id), append(heard, at); return nil }); err != nil {
		return fmt.Errorf("ingest: looking for new leases: %w", err)
	}
	if len(servers) == 0 {
		return nil
	}
	for after := "00:00:00:00:00:00"; ; {
		macs, err := i.nextMACs(ctx, `SELECT DISTINCT mac FROM dhcp_leases WHERE org_id = $1 AND mac > $2::text::macaddr ORDER BY mac LIMIT $3`, org, after, leaseMACsAtATime)
		if err != nil {
			return err
		}
		if len(macs) == 0 {
			break
		}
		after = macs[len(macs)-1]
		found, err := leaseNames(ctx, i.pool, org, now, macs)
		if err != nil {
			return err
		}
		macs = macs[:0]
		for _, n := range found {
			macs = append(macs, n.MAC.String())
		}
		for some := range slices.Chunk(slices.Compact(macs), most) {
			if err := i.giveLeaseNames(ctx, org, now, some); err != nil {
				return err
			}
		}
	}
	// Group staggered deadlines so each server wakes the full pass for expiry
	// at most once an hour. A new list still counts immediately, even during that hour.
	if _, err := i.pool.Exec(ctx, `UPDATE lease_servers s SET named_at = x.heard,
		reconsider_at = (SELECT min(greatest(`+leaseDeadline+`, $4::timestamptz + interval '1 hour'))
			FROM dhcp_leases l WHERE l.org_id = s.org_id AND l.server_id = s.server_id AND l.name <> '' AND `+leaseDeadline+` > $4)
		FROM unnest($2::text[], $3::timestamptz[]) x (id, heard)
		WHERE s.org_id = $1 AND s.server_id = x.id AND s.server_id IN (SELECT server_id FROM lease_servers WHERE org_id = $1 AND server_id = ANY ($2) ORDER BY server_id FOR NO KEY UPDATE SKIP LOCKED)`,
		org, servers, heard, now); err != nil {
		return fmt.Errorf("ingest: noting that names were picked: %w", err)
	}
	return nil
}

func (i *Ingest) nextMACs(ctx context.Context, sql string, args ...any) ([]string, error) {
	rows, _ := i.pool.Query(ctx, sql, args...)
	macs, err := pgx.CollectRows(rows, pgx.RowTo[net.HardwareAddr])
	if err != nil {
		return nil, fmt.Errorf("ingest: going through MAC addresses: %w", err)
	}
	out := make([]string, len(macs))
	for n, m := range macs {
		out[n] = m.String()
	}
	return out, nil
}

// leaseNames are the names from leases that the devices with these MAC addresses don't have yet, in the order of the addresses.
func leaseNames(ctx context.Context, q db.Querier, org string, now time.Time, macs []string) ([]identity.NameObservation, error) {
	rows, err := q.Query(ctx, `
		WITH best AS (
			SELECT DISTINCT ON (l.mac, s.address_space_id) s.address_space_id, l.mac, l.name, coalesce(l.changed_at, s.created_at) AS at
			FROM dhcp_leases l JOIN lease_servers s USING (org_id, server_id)
			WHERE l.org_id = $1 AND l.mac = ANY ($2::text[]::macaddr[]) AND l.name <> '' AND s.removed_at IS NULL AND visitor_network($1, s.address_space_id, l.ip) IS NULL
				AND `+leaseDeadline+` > $3
			-- Nothing that changes when a lease is renewed, or two servers would take turns.
			ORDER BY l.mac, s.address_space_id, l.changed_at DESC NULLS LAST, l.name COLLATE "C", l.ip)
		SELECT b.address_space_id, b.mac::text, b.name, greatest(b.at, n.last_seen + interval '1 millisecond')
		FROM best b
		JOIN device_macs m ON m.org_id = $1 AND m.mac = b.mac AND m.address_space_id IN ('', b.address_space_id)
		JOIN devices d ON d.org_id = $1 AND d.device_id = m.device_id AND d.status <> 'merged' AND NOT d.unplaced AND NOT d.untold AND NOT is_visitor(d.org_id, d.device_id)
		LEFT JOIN device_names n ON n.org_id = $1 AND n.device_id = d.device_id AND n.source = 'lease' AND n.mac = b.mac AND n.address_space_id = b.address_space_id
		WHERE n.name IS DISTINCT FROM b.name AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = b.mac AND o.device_id <> m.device_id)
		ORDER BY b.mac, b.address_space_id`, org, macs, now)
	if err != nil {
		return nil, fmt.Errorf("ingest: picking names from leases: %w", err)
	}
	var out []identity.NameObservation
	n := identity.NameObservation{Source: identity.NameLease, Reporter: leaseReporter, ReceivedAt: now}
	var mac string
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&n.Space), &mac, &n.Name, &n.ObservedAt}, func() (err error) {
		n.MAC, err = identity.ParseMAC(mac)
		out = append(out, n)
		return err
	}); err != nil {
		return nil, fmt.Errorf("ingest: picking names from leases: %w", err)
	}
	return out, nil
}

func (i *Ingest) giveLeaseNames(ctx context.Context, org string, now time.Time, macs []string) error {
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) (err error) {
		batch := identity.Batch{Org: identity.OrgID(org), Now: now}
		if batch.Names, err = leaseNames(ctx, tx, org, now, macs); err != nil || len(batch.Names) == 0 {
			return err
		}
		st, err := i.engine.Load(ctx, tx, batch)
		if err != nil {
			return err
		}
		// Load may have waited for somebody who has split the device, or made a visitor of it. It holds the devices now, so
		// what's found this time stays.
		if batch.Names, err = leaseNames(ctx, tx, org, now, macs); err != nil || len(batch.Names) == 0 {
			return err
		}
		ch, err := i.engine.Apply(st, batch)
		if err != nil {
			return err
		}
		return tx.Write(ctx, ch)
	})
}

// A name can still be on a device after its lease has ended. A name that's in the leases needn't
// also be in lease_names, so look in both when a server goes. Keep both sides of the
// union simple so Postgres can look up the MAC in both indexes. An empty name
// can't match a device name anyway.
const namesGiven = `(SELECT org_id, server_id, mac, name FROM lease_names
	UNION ALL SELECT org_id, server_id, mac, name FROM dhcp_leases)`

// takeLeaseNames retires names that no remaining server in the same address space
// supports. The last record can disappear during a visitors' review or while a
// name is being written, even if nobody removed its server.
func (i *Ingest) takeLeaseNames(ctx context.Context, org string, most, macsAtATime int) error {
	const unsupported = `n.org_id = $1 AND n.source = 'lease' AND n.mac = ANY ($2::text[]::macaddr[])
		AND NOT EXISTS (SELECT 1 FROM ` + namesGiven + ` g JOIN lease_servers s USING (org_id, server_id)
			WHERE g.org_id = $1 AND g.mac = n.mac AND g.name = n.name AND s.address_space_id = n.address_space_id AND s.removed_at IS NULL)`
	for after := "00:00:00:00:00:00"; ; {
		macs, err := i.nextMACs(ctx, `SELECT DISTINCT mac FROM device_names WHERE org_id = $1 AND source = 'lease' AND mac > $2::text::macaddr ORDER BY mac LIMIT $3`, org, after, macsAtATime)
		if err != nil {
			return err
		}
		if len(macs) == 0 {
			return nil
		}
		rows, _ := i.pool.Query(ctx, `SELECT DISTINCT n.device_id COLLATE "C" FROM device_names n WHERE `+unsupported+` ORDER BY 1`, org, macs)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("ingest: looking for a DHCP server's names: %w", err)
		}
		// A split may move a name while we wait for its former device. Only
		// pass these MACs once a fresh lookup finds nothing left to retire.
		if len(ids) == 0 {
			after = macs[len(macs)-1]
			continue
		}
		for some := range slices.Chunk(ids, most) {
			if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
				if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, some); err != nil {
					return fmt.Errorf("ingest: holding devices: %w", err)
				}
				rows, _ := tx.Query(ctx, `WITH gone AS (DELETE FROM device_names n WHERE `+unsupported+` AND n.device_id = ANY ($3) RETURNING n.*),
					past AS (INSERT INTO device_name_history (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen)
						SELECT org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen FROM gone ON CONFLICT DO NOTHING)
					SELECT DISTINCT device_id FROM gone`, org, macs, some)
				theirs, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
				if err != nil {
					return fmt.Errorf("ingest: taking a DHCP server's names away: %w", err)
				}
				for _, id := range theirs {
					tx.Touch(id)
				}
				return nil
			}); err != nil {
				return err
			}
		}
	}
}

// dropLeaseServers deletes removed servers and what's left of them, in the order in which a deletion of a device goes through
// these tables. The foreign keys would do it in another one.
func (i *Ingest) dropLeaseServers(ctx context.Context, org string, removed []string) error {
	if len(removed) == 0 {
		return nil
	}
	return i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT 1 FROM lease_servers WHERE org_id = $1 AND server_id = ANY ($2) ORDER BY server_id COLLATE "C" FOR UPDATE`, org, removed); err != nil {
			return fmt.Errorf("ingest: holding removed DHCP servers: %w", err)
		}
		for _, table := range []string{"dhcp_leases", "lease_names", "lease_parts", "lease_servers"} {
			if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE org_id = $1 AND server_id = ANY ($2)`, org, removed); err != nil {
				return fmt.Errorf("ingest: removing DHCP servers: %w", err)
			}
		}
		// Or nobody would hear of it if a network that they had comes back full.
		if _, err := tx.Exec(ctx, `DELETE FROM dhcp_scopes_full f WHERE org_id = $1 AND NOT EXISTS (SELECT 1 FROM dhcp_networks n
			WHERE n.org_id = f.org_id AND n.address_space_id = f.address_space_id AND n.network = f.network)`, org); err != nil {
			return fmt.Errorf("ingest: forgetting the full networks of removed DHCP servers: %w", err)
		}
		return nil
	})
}

// forgetVisitorLeases drops what DHCP servers have said about visitors, and names that nobody has any more, one server at a
// time. A server that's just taking in a list is waited for, or left for the next time.
func (i *Ingest) forgetVisitorLeases(ctx context.Context, org string, wait bool) error {
	rows, _ := i.pool.Query(ctx, `SELECT server_id FROM lease_servers WHERE org_id = $1 AND removed_at IS NULL ORDER BY server_id`, org)
	servers, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: looking for DHCP servers: %w", err)
	}
	hold := `SELECT 1 FROM lease_servers WHERE org_id = $1 AND server_id = $2 FOR UPDATE`
	if !wait {
		hold += ` SKIP LOCKED`
	}
	for _, id := range servers {
		if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
			held, err := tx.Exec(ctx, hold, org, id)
			if err != nil {
				return fmt.Errorf("ingest: holding a DHCP server: %w", err)
			}
			if held.RowsAffected() == 0 {
				return nil
			}
			return leases.ForgetVisitors(ctx, tx, org, id)
		}); err != nil {
			return err
		}
	}
	return i.takeLeaseNames(ctx, org, leaseNamesAtATime, leaseMACsAtATime)
}
