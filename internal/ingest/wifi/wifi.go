// Package wifi finds out by itself which Wi-Fi is in which VLAN. A sign-in says what the Wi-Fi is called and not the VLAN, and a
// switch says the VLAN and not the name. If both know the same device at the same time, they say it together.
//
// What a VLAN is called is for the devices in it that never sign in by themselves, such as those of guests with a password from
// the wall. For one that does, its own sign-in is what counts: see the SQL function device_wifi.
//
// A sign-in teaches where it was if all of this is so:
//
//   - The switch still has the device in that VLAN 10 minutes after the sign-in. Before that, it can be the old VLAN: most switches
//     forget a device after 5 minutes. For a device that has only just turned up there, that's within 30 minutes of the sign-in.
//     Switches are read every 5 minutes, so that's six looks.
//   - It's in one VLAN only, and no other one had it after the sign-in. So it neither came from there nor went there meanwhile. Most
//     switches still have the old VLAN for a while, so whoever comes from another Wi-Fi teaches with the next sign-in.
//
// A device can still leave before any switch has seen it, for a Wi-Fi without sign-ins. So a name only counts for a VLAN if all of
// this is so as well:
//
//   - Two devices say it, or one says it again at least 12 hours later. Addresses that phones make up are one device together, for
//     each day: one phone can have many.
//   - A quarter of the devices there have signed in to some Wi-Fi in that VLAN. Those are the ones behind access points and all that
//     made up their address, or everybody if no access point is known there: whoever is on a cable says nothing about the Wi-Fi. A
//     dormitory where nobody signs in has a few who also use the other Wi-Fi, and they're far below that. A name that's there stays
//     until it's less than an eighth, or else it would come and go.
//   - A tenth of those who have signed in there say this name. A small Wi-Fi can share the VLAN of a large one, and two who went
//     astray don't make one.
//   - No other name there was confirmed for 14 days longer. So a Wi-Fi with a new name has the old one for two weeks at most.
//
// An access point that's read says its names itself. Whoever is on one of its radios with a single name is on that Wi-Fi, whatever the
// VLAN. Many don't tell who's on them. If such a one has a single name altogether, a switch's word is enough, but only if everybody
// behind it is in one VLAN, and there are two of them: somebody could be on a cable. With several names, nobody can tell which one a
// VLAN goes with, nor if there can be others that it hasn't said. And it says nothing about those behind another access point that's
// connected to it. Nobody counts who was only there before it had these names. If it doesn't say them again for 14 days, they're gone:
// maybe nobody can read it any more, and then it can have others by now.
//
// What only access points have taught takes nobody off the Wi-Fi that they've signed in to themselves: see device_wifi.
//
// The devices there are those that were seen in the last 14 days of that VLAN, and since sign-ins have had names at that site.
// Before that, nobody could have said one. Many sign in once and then stay for days, so whoever was there before may not have had a
// chance to. For the first 14 days, a quarter of those who have come to where they are since then is enough as well. Somebody who comes
// back to the same place counts as one who was there, since switches have no other sign of it. As long as nobody has come, no name goes
// because of the others. The 14 days of a VLAN end when somebody who has signed in was last there, so holidays change
// nothing, even if a printer stays. Whoever has ever said a name there counts for it while it's there, so neither does a sign-in
// server that's off for weeks. Package nps deletes what a device has said 90 days after it last did.
package wifi

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// recent is how old a sign-in may be to be looked at. The place has to be close to it anyway, and this is run far more often.
	recent = 2 * time.Hour
	// settled is how long after a sign-in to a Wi-Fi nothing but a move can change whether a device is on it. A place counts after
	// 10 minutes, and this leaves time for some rounds. When a device moves, ingest has it indexed again.
	settled = 45 * time.Minute
	// batch is how many devices are changed in one transaction.
	batch = 500
	// spoken is for how long names count that an access point has said.
	spoken = 14 * 24 * time.Hour
)

// Count is what a run has done.
type Count struct {
	// Seen is how many sign-ins had a place, VLANs how many VLANs have other names than before, and Devices how many devices are
	// on another Wi-Fi by their own sign-ins.
	Seen, VLANs, Devices int
}

// Run learns from the latest sign-ins of an organization, and has those devices indexed again whose Wi-Fi is called something
// else now. If a part of it fails, it still does the others.
func Run(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time) (c Count, err error) {
	store := inventory.New(pool, inventory.Config{})
	var errs []error
	for _, step := range []struct {
		what string
		do   func() error
	}{
		{"learning where devices have signed in", func() (err error) { c.Seen, err = learn(ctx, pool, org, now); return err }},
		{"forgetting what access points said long ago", func() error { return forget(ctx, pool, store, org, now) }},
		{"working out which Wi-Fi leads to which VLAN", func() error { return judge(ctx, pool, org) }},
		{"having the devices of a VLAN indexed again", func() (err error) { c.VLANs, err = tellVLANs(ctx, pool, store, org); return err }},
		{"having devices indexed again", func() (err error) { c.Devices, err = tellDevices(ctx, pool, store, org, now); return err }},
	} {
		if err := step.do(); err != nil {
			errs = append(errs, fmt.Errorf("wifi: %s: %w", step.what, err))
		}
	}
	return c, errors.Join(errs...)
}

// touch gives devices a new version, and has them indexed again. It holds them first, in the order that everybody does.
func touch(ctx context.Context, tx *inventory.Tx, org identity.OrgID, devices []string) error {
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE org_id = $1 AND device_id = ANY ($2) ORDER BY device_id COLLATE "C" FOR NO KEY UPDATE`, org, devices); err != nil {
		return err
	}
	for _, id := range devices {
		tx.Touch(identity.DeviceID(id))
	}
	return nil
}

// pair is a sign-in with its place.
type pair struct {
	MAC, Name, Server string
	At                time.Time
	Site              string
	VLAN              int
	AtAccessPoint     bool
}

// pairsSQL finds the place of each sign-in after $2 that has none yet. One sign-in teaches once: if the device moves after that
// without another one, that says nothing about the Wi-Fi.
const pairsSQL = `
	WITH w AS MATERIALIZED (SELECT s.mac, s.name, s.server_id, s.since, s.last_at FROM signin_wifi s WHERE s.org_id = $1 AND s.last_at > $2
			AND NOT EXISTS (SELECT 1 FROM wifi_seen d WHERE d.org_id = $1 AND d.mac = s.mac AND d.name = s.name AND d.last_at >= s.last_at)
			AND NOT EXISTS (SELECT 1 FROM signin_days d WHERE d.org_id = $1 AND d.mac = s.mac AND d.port = 'Ethernet' AND d.last_at > s.last_at AND (d.kind <> 'hint' OR d.uncertain))),
	-- Of a device that a switch had in two VLANs for a while, ingest keeps the old one here for about an hour, and not in the history.
	l AS MATERIALIZED (SELECT w.mac, w.last_at, i.site_id, l.vlan, l.infrastructure_device_id AS switch, l.port, l.since, CASE WHEN l.current THEN greatest(l.last_seen, f.forwarding_at) ELSE l.last_seen END AS until
		FROM w JOIN locations l ON l.org_id = $1 AND l.mac = w.mac
		JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id
		LEFT JOIN infrastructure_state f ON f.org_id = $1 AND f.infrastructure_device_id = l.infrastructure_device_id),
	places AS (SELECT l.*, count(*) OVER (PARTITION BY l.mac) AS many FROM l WHERE l.since <= l.last_at + interval '30 minutes' AND l.until >= l.last_at + interval '10 minutes'),
	sure AS (SELECT p.* FROM places p WHERE p.many = 1 AND p.vlan > 0
		AND NOT EXISTS (SELECT 1 FROM l WHERE l.mac = p.mac AND l.until > p.last_at AND l.vlan NOT IN (0, p.vlan))
		AND NOT EXISTS (SELECT 1 FROM location_history h
		LEFT JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = h.infrastructure_device_id
		WHERE h.org_id = $1 AND h.mac = p.mac AND h.ended_at > $2 AND h.ended_at > p.last_at AND h.last_seen > p.last_at AND h.vlan <> 0 AND (h.vlan <> p.vlan OR i.site_id <> p.site_id))),
	ports AS MATERIALIZED (SELECT p.switch, p.port, at_access_point($1, p.switch, p.port) AS there FROM (SELECT DISTINCT switch, port FROM sure) p)
	SELECT w.mac::text, w.name, w.server_id, w.last_at, p.site_id, p.vlan, x.there
	FROM w JOIN sure p USING (mac) JOIN ports x USING (switch, port) ORDER BY w.mac`

func learn(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID, now time.Time) (seen int, err error) {
	rows, _ := pool.Query(ctx, pairsSQL, org, now.Add(-recent))
	pairs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[pair])
	if err != nil {
		return 0, err
	}
	for some := range slices.Chunk(pairs, batch) {
		var macs, names, servers, sites []string
		var times []time.Time
		var vlans []int
		var there []bool
		for _, p := range some {
			macs, names, servers, sites = append(macs, p.MAC), append(names, p.Name), append(servers, p.Server), append(sites, p.Site)
			times, vlans, there = append(times, p.At), append(vlans, p.VLAN), append(there, p.AtAccessPoint)
		}
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			// Nothing about a device may be left if it's deleted meanwhile, so it's held first.
			rows, _ := tx.Query(ctx, `SELECT m.mac::text FROM devices d JOIN device_macs m USING (org_id, device_id)
				WHERE m.org_id = $1 AND m.mac = ANY ($2::text[]::macaddr[]) ORDER BY d.device_id COLLATE "C" FOR KEY SHARE OF d`, org, macs)
			known, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			// A server or a site can be deleted at any time as well. Then there's nothing to write down.
			tag, err := tx.Exec(ctx, `INSERT INTO wifi_seen AS t (org_id, mac, site_id, vlan, name, server_id, first_at, last_at, at_access_point)
				SELECT $1, x.mac, x.site_id, x.vlan, x.name, x.server_id, x.at, x.at, x.there
				FROM unnest($2::text[]::macaddr[], $3::text[], $4::integer[], $5::text[], $6::text[], $7::timestamptz[], $8::boolean[]) x (mac, site_id, vlan, name, server_id, at, there)
				WHERE x.mac = ANY ($9::text[]::macaddr[]) AND EXISTS (SELECT 1 FROM sites s WHERE s.org_id = $1 AND s.site_id = x.site_id FOR KEY SHARE)
					AND EXISTS (SELECT 1 FROM signin_servers s WHERE s.org_id = $1 AND s.server_id = x.server_id FOR KEY SHARE)
				ORDER BY x.mac
				ON CONFLICT (org_id, mac, site_id, vlan, name) DO UPDATE SET server_id = excluded.server_id, first_at = least(t.first_at, excluded.first_at),
					last_at = greatest(t.last_at, excluded.last_at), at_access_point = excluded.at_access_point`,
				org, macs, sites, vlans, names, servers, times, there, known)
			seen += int(tag.RowsAffected())
			return err
		})
		if err != nil {
			return seen, err
		}
	}
	return seen, nil
}

// forget takes back what access points have said, once they haven't for too long, and has those indexed again who are connected through
// them.
func forget(ctx context.Context, pool *pgxpool.Pool, store *inventory.Store, org identity.OrgID, now time.Time) error {
	at, err := inventory.Trusted(ctx, pool, now)
	if err != nil {
		return err
	}
	type accessPoint struct{ ID, Device string }
	rows, _ := pool.Query(ctx, `SELECT i.infrastructure_device_id, coalesce(i.device_id, '') FROM infrastructure_devices i WHERE i.org_id = $1
		AND EXISTS (SELECT 1 FROM infrastructure_wifi w WHERE w.org_id = $1 AND w.infrastructure_device_id = i.infrastructure_device_id AND w.read_at < $2) ORDER BY 1`, org, at.Add(-spoken))
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[accessPoint])
	if err != nil {
		return err
	}
	var errs []error
	for _, ap := range list {
		errs = append(errs, store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			rows, _ := tx.Query(ctx, `SELECT connected_through($1, $2)`, org, ap.Device)
			devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if err := touch(ctx, tx, org, devices); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM infrastructure_wifi WHERE org_id = $1 AND infrastructure_device_id = $2 AND read_at < $3`, org, ap.ID, at.Add(-spoken))
			return err
		}))
	}
	return errors.Join(errs...)
}

// judgeSQL writes down which names count. The rules are at the top.
const judgeSQL = `
	WITH began AS (SELECT site_id, min(first_at) AS at FROM wifi_seen WHERE org_id = $1 GROUP BY site_id),
	places AS MATERIALIZED (SELECT i.site_id, l.vlan, l.mac, l.infrastructure_device_id AS switch, l.port, l.since, CASE WHEN l.current THEN greatest(l.last_seen, f.forwarding_at) ELSE l.last_seen END AS until
		FROM infrastructure_devices i JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = i.infrastructure_device_id
		LEFT JOIN infrastructure_state f ON f.org_id = $1 AND f.infrastructure_device_id = i.infrastructure_device_id
		WHERE i.org_id = $1 AND (i.site_id, l.vlan) IN (SELECT site_id, vlan FROM wifi_seen WHERE org_id = $1)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_neighbors n WHERE n.org_id = $1 AND n.mac = l.mac AND n.current AND 'wlan_access_point' = ANY (n.capabilities))), -- that's an access point itself
	ports AS MATERIALIZED (SELECT p.switch, p.port, at_access_point($1, p.switch, p.port) AS there FROM (SELECT DISTINCT switch, port FROM places) p),
	wireless AS (SELECT p.*, EXISTS (SELECT 1 FROM wifi_seen s WHERE s.org_id = $1 AND s.mac = p.mac AND s.site_id = p.site_id AND s.vlan = p.vlan) AS signed
		FROM (SELECT p.*, x.there, bool_or(x.there) OVER (PARTITION BY p.site_id, p.vlan) AS known FROM places p JOIN ports x USING (switch, port)) p
		WHERE there = known OR p.mac & '02:00:00:00:00:00' <> '00:00:00:00:00:00'),
	-- A switch can have somebody some minutes before the sign-in.
	there AS MATERIALIZED (SELECT DISTINCT p.site_id, p.vlan, p.mac, p.signed, p.since >= b.at - interval '10 minutes' OR p.until >= b.at + interval '14 days' AS came FROM (SELECT *, max(until) FILTER (WHERE signed) OVER (PARTITION BY site_id, vlan) AS newest FROM wireless) p JOIN began b USING (site_id)
		WHERE p.until >= greatest(p.newest - interval '14 days', b.at)),
	many AS (SELECT site_id, vlan, count(*) AS devices, count(*) FILTER (WHERE signed) AS signed, count(*) FILTER (WHERE came) AS came, count(*) FILTER (WHERE came AND signed) AS came_signed FROM there GROUP BY 1, 2),
	each AS (SELECT s.site_id, s.vlan, s.name, count(*) AS devices, count(*) FILTER (WHERE t.came) AS came FROM there t JOIN wifi_seen s ON s.org_id = $1 AND s.mac = t.mac AND s.site_id = t.site_id AND s.vlan = t.vlan GROUP BY 1, 2, 3),
	confirmed AS (SELECT s.site_id, s.vlan, s.name, max(s.last_at) AS last_at, max(max(s.last_at)) OVER (PARTITION BY s.site_id, s.vlan) AS newest,
			least(count(DISTINCT s.mac), count(DISTINCT CASE WHEN s.mac & '02:00:00:00:00:00' = '00:00:00:00:00:00' THEN coalesce(m.device_id, s.mac::text) ELSE 'made up, ' || (s.last_at AT TIME ZONE 'UTC')::date END)) AS devices,
			bool_or(s.last_at >= s.first_at + interval '12 hours') AS again
		FROM wifi_seen s LEFT JOIN device_macs m ON m.org_id = $1 AND m.mac = s.mac WHERE s.org_id = $1 GROUP BY 1, 2, 3),
	says AS MATERIALIZED (SELECT i.site_id, w.infrastructure_device_id AS ap, w.port, w.name, w.since, w.more FROM infrastructure_wifi w
		JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = w.infrastructure_device_id WHERE w.org_id = $1),
	-- Who was there before it had these names says nothing about them. A switch forgets somebody after some minutes.
	stays AS NOT MATERIALIZED (SELECT l.infrastructure_device_id AS switch, l.port, l.vlan, l.mac, CASE WHEN l.current THEN greatest(l.last_seen, f.forwarding_at) ELSE l.last_seen END - interval '10 minutes' AS until, f.forwarding_at
		FROM locations l LEFT JOIN infrastructure_state f ON f.org_id = $1 AND f.infrastructure_device_id = l.infrastructure_device_id WHERE l.org_id = $1),
	radio AS (SELECT s.site_id, l.vlan, s.name FROM says s JOIN stays l ON l.switch = s.ap AND l.port = s.port AND l.until >= s.since
		WHERE s.port <> '' AND NOT s.more AND l.vlan > 0 AND NOT EXISTS (SELECT 1 FROM says o WHERE o.ap = s.ap AND o.port = s.port AND o.name <> s.name)
			AND NOT another_access_point($1, s.ap, s.port, s.ap)),
	single AS MATERIALIZED (SELECT site_id, ap, min(name) AS name, max(since) AS since FROM says GROUP BY 1, 2 HAVING count(DISTINCT name) = 1 AND NOT bool_or(more)),
	behind AS (SELECT DISTINCT s.site_id, s.ap, s.name, s.since, n.infrastructure_device_id AS switch, coalesce(p.lag, n.port) AS port FROM single s
		JOIN infrastructure_neighbors n ON n.org_id = $1 AND n.remote_device_id = s.ap AND n.current
		JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = n.infrastructure_device_id AND i.site_id = s.site_id
		LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = n.infrastructure_device_id AND p.name = n.port),
	whole AS (SELECT b.site_id, max(l.vlan) AS vlan, b.name FROM behind b
		CROSS JOIN LATERAL announced_on_port($1, b.switch, b.port, NULL) a
		JOIN stays l ON l.switch = b.switch AND l.port = b.port AND l.until >= greatest(b.since, l.forwarding_at - interval '14 days')
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i JOIN device_macs m ON m.org_id = $1 AND m.device_id = i.device_id WHERE i.org_id = $1 AND i.infrastructure_device_id = b.ap AND m.mac = l.mac)
		WHERE a.how_many = 1 AND a.polled = b.ap AND NOT EXISTS (SELECT 1 FROM locations o WHERE o.org_id = $1 AND o.infrastructure_device_id = b.ap)
			AND NOT another_access_point($1, b.switch, b.port, b.ap)
		GROUP BY b.site_id, b.ap, b.name HAVING count(DISTINCT l.vlan) = 1 AND max(l.vlan) > 0 AND count(DISTINCT l.mac) > 1),
	good AS MATERIALIZED (SELECT site_id, vlan, name, bool_or(signed) AS signed, bool_or(NOT signed) AS taught FROM (
		SELECT site_id, vlan, name, false AS signed FROM radio UNION ALL SELECT site_id, vlan, name, false FROM whole UNION ALL SELECT c.site_id, c.vlan, c.name, true FROM confirmed c LEFT JOIN many m USING (site_id, vlan) LEFT JOIN each e USING (site_id, vlan, name)
			CROSS JOIN LATERAL (SELECT EXISTS (SELECT 1 FROM wifi_learned l WHERE l.org_id = $1 AND l.site_id = c.site_id AND l.vlan = c.vlan AND l.name = c.name AND l.signed) AS already) k
		WHERE (c.devices > 1 OR c.again) AND c.last_at > c.newest - interval '14 days'
			AND (m.devices IS NULL OR coalesce(e.devices, 0) * 10 >= m.signed AND m.signed * CASE WHEN k.already THEN 8 ELSE 4 END >= m.devices
				OR coalesce(e.came, 0) * 10 >= m.came_signed AND m.came_signed * CASE WHEN k.already THEN 8 ELSE 4 END >= m.came AND (k.already OR m.came_signed > 0))) x GROUP BY 1, 2, 3),
	gone AS (DELETE FROM wifi_learned l WHERE l.org_id = $1 AND NOT EXISTS (SELECT 1 FROM good g WHERE g.site_id = l.site_id AND g.vlan = l.vlan AND g.name = l.name)),
	-- Whether sign-ins say so makes a difference for who's on it elsewhere, so the index hears of it anew.
	anew AS (DELETE FROM wifi_told t WHERE t.org_id = $1 AND EXISTS (SELECT 1 FROM good g JOIN wifi_learned l ON l.org_id = $1 AND l.site_id = g.site_id AND l.vlan = g.vlan AND l.name = g.name
		WHERE l.signed <> g.signed AND g.site_id = t.site_id AND g.vlan = t.vlan))
	INSERT INTO wifi_learned AS l (org_id, site_id, vlan, name, signed, taught) SELECT $1, g.site_id, g.vlan, g.name, g.signed, g.taught FROM good g JOIN sites s ON s.org_id = $1 AND s.site_id = g.site_id ORDER BY 2, 3, 4
		ON CONFLICT (org_id, site_id, vlan, name) DO UPDATE SET signed = excluded.signed, taught = excluded.taught WHERE (l.signed, l.taught) <> (excluded.signed, excluded.taught)`

func judge(ctx context.Context, pool *pgxpool.Pool, org identity.OrgID) error {
	_, err := pool.Exec(ctx, judgeSQL, org)
	return err
}

// vlan is one with the names that it has now.
type vlan struct {
	Site  string
	VLAN  int
	Names []string
	// Changed are the names that are new, and those that are gone.
	Changed []string
}

// tellVLANs has the devices behind access points indexed again whose VLAN has other names than the index knows.
func tellVLANs(ctx context.Context, pool *pgxpool.Pool, store *inventory.Store, org identity.OrgID) (changed int, err error) {
	rows, _ := pool.Query(ctx, `
		SELECT site_id, vlan, coalesce(c.names, '{}'), ARRAY(SELECT n FROM unnest(c.names || t.names) n GROUP BY n HAVING count(*) = 1) FROM (SELECT site_id, vlan, array_agg(name ORDER BY name COLLATE "C") AS names FROM wifi_called WHERE org_id = $1 GROUP BY site_id, vlan) c
		FULL JOIN (SELECT site_id, vlan, names FROM wifi_told WHERE org_id = $1) t USING (site_id, vlan)
		WHERE c.names IS DISTINCT FROM t.names ORDER BY site_id, vlan`, org)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[vlan])
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, v := range list {
		if err := tellVLAN(ctx, pool, store, org, v); err != nil {
			errs = append(errs, err)
			continue
		}
		changed++
	}
	return changed, errors.Join(errs...)
}

func tellVLAN(ctx context.Context, pool *pgxpool.Pool, store *inventory.Store, org identity.OrgID, v vlan) error {
	rows, _ := pool.Query(ctx, `
		WITH here AS MATERIALIZED (SELECT l.mac, l.infrastructure_device_id AS switch, l.port FROM infrastructure_devices i
			JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = i.infrastructure_device_id WHERE i.org_id = $1 AND i.site_id = $2 AND l.vlan = $3),
		ports AS MATERIALIZED (SELECT p.switch, p.port FROM (SELECT DISTINCT switch, port FROM here) p WHERE at_access_point($1, p.switch, p.port))
		SELECT DISTINCT m.device_id FROM here JOIN device_macs m ON m.org_id = $1 AND m.mac = here.mac
			WHERE EXISTS (SELECT 1 FROM ports p WHERE p.switch = here.switch AND p.port = here.port) OR EXISTS (SELECT 1 FROM signin_wifi s WHERE s.org_id = $1 AND s.mac = here.mac) ORDER BY 1`, org, v.Site, v.VLAN)
	devices, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	// There can be thousands, and ingest waits for whoever changes a device. If this ends in between, all of it is done again.
	for some := range slices.Chunk(devices, batch) {
		if err := store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error { return touch(ctx, tx, org, some) }); err != nil {
			return err
		}
	}
	// With the first VLAN of a Wi-Fi at a site, whoever has signed in to it and is in another one there isn't on it any more, and without
	// the last one, they are again. That's for tellDevices.
	if _, err := pool.Exec(ctx, `
		WITH first AS (SELECT n FROM unnest($4::text[]) n WHERE NOT EXISTS (SELECT 1 FROM wifi_told o JOIN wifi_said c ON c.org_id = $1 AND c.site_id = $2 AND c.vlan = o.vlan AND c.name = n
				WHERE o.org_id = $1 AND o.site_id = $2 AND o.vlan <> $3 AND n = ANY (o.names))),
		x AS (SELECT s.mac FROM signin_wifi s WHERE s.org_id = $1 AND s.name IN (SELECT n FROM first) AND EXISTS (SELECT 1 FROM locations l
				JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.infrastructure_device_id WHERE l.org_id = $1 AND l.mac = s.mac AND i.site_id = $2
					AND NOT EXISTS (SELECT 1 FROM wifi_called c WHERE c.org_id = $1 AND c.site_id = $2 AND c.vlan = l.vlan AND c.name = s.name)) ORDER BY s.mac FOR UPDATE)
		UPDATE signin_wifi s SET told = NULL FROM x WHERE s.org_id = $1 AND s.mac = x.mac`, org, v.Site, v.VLAN, v.Changed); err != nil {
		return err
	}
	if len(v.Names) == 0 {
		_, err = pool.Exec(ctx, `DELETE FROM wifi_told WHERE org_id = $1 AND site_id = $2 AND vlan = $3`, org, v.Site, v.VLAN)
		return err
	}
	_, err = pool.Exec(ctx, `INSERT INTO wifi_told (org_id, site_id, vlan, names) SELECT $1, site_id, $3, $4 FROM sites WHERE org_id = $1 AND site_id = $2 FOR KEY SHARE
		ON CONFLICT (org_id, site_id, vlan) DO UPDATE SET names = excluded.names`, org, v.Site, v.VLAN, v.Names)
	return err
}

// tellDevices has those indexed again that are on another Wi-Fi than the index knows, by their own sign-ins. That can only have
// changed with one, or a while after it: whenever a switch has a device somewhere else, ingest has it indexed again.
func tellDevices(ctx context.Context, pool *pgxpool.Pool, store *inventory.Store, org identity.OrgID, now time.Time) (changed int, err error) {
	type device struct{ ID, MAC, Name string }
	rows, _ := pool.Query(ctx, `
		SELECT d.device_id, w.mac::text, CASE WHEN w.is_now THEN w.name ELSE '' END
		FROM (SELECT DISTINCT m.device_id FROM (SELECT mac FROM signin_wifi WHERE org_id = $1 AND (told IS NULL OR last_at > $2) UNION SELECT mac FROM signin_days WHERE org_id = $1 AND last_at > $3 AND port = 'Ethernet') s
			JOIN device_macs m ON m.org_id = $1 AND m.mac = s.mac) d
		CROSS JOIN LATERAL device_wifi($1, d.device_id) w JOIN signin_wifi s ON s.org_id = $1 AND s.mac = w.mac
		WHERE s.told IS DISTINCT FROM CASE WHEN w.is_now THEN w.name ELSE '' END ORDER BY 1`, org, now.Add(-settled), now.Add(-recent))
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[device])
	if err != nil {
		return 0, err
	}
	var errs []error
	for some := range slices.Chunk(list, batch) {
		if err := store.Update(ctx, org, func(ctx context.Context, tx *inventory.Tx) error {
			var ids, macs, names []string
			for _, d := range some {
				ids, macs, names = append(ids, d.ID), append(macs, d.MAC), append(names, d.Name)
			}
			if err := touch(ctx, tx, org, ids); err != nil {
				return err
			}
			// Another address of the device can be the newest again one day, and then nobody knows what the index has.
			_, err := tx.Exec(ctx, `WITH x AS (SELECT s.mac, x.name FROM device_macs m JOIN signin_wifi s ON s.org_id = $1 AND s.mac = m.mac LEFT JOIN unnest($2::text[]::macaddr[], $3::text[]) x (mac, name) ON x.mac = s.mac
					WHERE m.org_id = $1 AND m.device_id = ANY ($4) ORDER BY s.mac FOR UPDATE OF s)
				UPDATE signin_wifi s SET told = x.name FROM x WHERE s.org_id = $1 AND s.mac = x.mac AND s.told IS DISTINCT FROM x.name`, org, macs, names, ids)
			return err
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		changed += len(some)
	}
	return changed, errors.Join(errs...)
}
