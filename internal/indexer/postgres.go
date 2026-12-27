package indexer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/conventions"
	tables "github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/results/arrivals"
)

// Postgres reads devices from the inventory's tables. Package inventory says how to read
// them.
type Postgres struct{ pool *pgxpool.Pool }

// NewPostgres returns the source that indexers use outside of tests.
func NewPostgres(pool *pgxpool.Pool) *Postgres { return &Postgres{pool} }

// isGone says which rows of devices, called d, aren't in the index.
const isGone = `d.status IN ('merged', 'retired')`

// Devices implements Source.
func (p *Postgres) Devices(ctx context.Context, keys []Key) ([]Device, error) {
	return p.devices(ctx, keys, nil)
}

// DevicesWithin is like Devices for somebody who may only see some address spaces. It returns the
// devices as if there had never been any others: their addresses, services, vulnerabilities, names,
// locations, eyes and sites are left out, and so is a MAC address that has only been seen there.
//
// What isn't about any address space is there as always: the status, when it was first and last
// seen, its type, the tags, the name that a user gave it, and whether it's known. So whoever calls
// this has to decide first whether somebody may see the device at all.
//
// The index can't tell where a name or a location is from, so there's no such thing for documents.
func (p *Postgres) DevicesWithin(ctx context.Context, keys []Key, spaces []string) ([]Device, error) {
	return p.devices(ctx, keys, append([]string{}, spaces...)) // nil would be all of them
}

// DevicesWithoutVulns is Devices for somebody who may not know about vulnerabilities. It doesn't even look for them, or
// else it would take longer if there are many.
func (p *Postgres) DevicesWithoutVulns(ctx context.Context, keys []Key) (devices []Device, err error) {
	err = p.snapshot(ctx, func(tx pgx.Tx) (err error) {
		devices, err = load(ctx, tx, keys, nil, withoutVulns)
		return err
	})
	return devices, err
}

// withoutVulns drops the device query and the service query's lookups, including its page of suppressions.
func withoutVulns(sql string) string {
	if sql == deviceVulnsSQL {
		return ""
	}
	sql = strings.Replace(sql, snapBatchCTE, "", 1)
	return strings.Replace(sql, vulnsOf, "NULL::jsonb", 1)
}

func (p *Postgres) devices(ctx context.Context, keys []Key, spaces []string) ([]Device, error) {
	var devices []Device
	err := p.snapshot(ctx, func(tx pgx.Tx) (err error) {
		devices, err = load(ctx, tx, keys, spaces)
		return err
	})
	return devices, err
}

// Page implements Source.
func (p *Postgres) Page(ctx context.Context, after Key, limit int) ([]Device, error) {
	var devices []Device
	err := p.snapshot(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT d.org_id, d.device_id FROM devices d
			WHERE (d.org_id, d.device_id) > ($1, $2) AND NOT `+isGone+`
			ORDER BY d.org_id, d.device_id LIMIT $3`, after.OrgID, after.DeviceID, limit)
		if err != nil {
			return err
		}
		keys, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
		if err != nil {
			return err
		}
		devices, err = load(ctx, tx, keys, nil)
		return err
	})
	return devices, err
}

// Current implements Source.
func (p *Postgres) Current(ctx context.Context, after Key, limit int) ([]State, error) {
	rows, _ := p.pool.Query(ctx, `
		SELECT d.org_id, d.device_id, d.version FROM devices d
		WHERE (d.org_id, d.device_id) > ($1, $2) AND NOT `+isGone+`
			AND NOT EXISTS (SELECT 1 FROM search_gaps g WHERE g.org_id = d.org_id AND g.device_id = d.device_id AND g.lacks = 'all' AND g.version >= d.version)
		ORDER BY d.org_id, d.device_id LIMIT $3`, after.OrgID, after.DeviceID, limit)
	states, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s State, err error) {
		return s, row.Scan(&s.OrgID, &s.DeviceID, &s.Version)
	})
	if err != nil {
		return nil, fmt.Errorf("indexer: %w", err)
	}
	return states, nil
}

// PutGaps implements Source.
func (p *Postgres) PutGaps(ctx context.Context, gaps []Gap) error {
	var orgs, devices, lacks []string
	var versions []int64
	var services []int32
	for _, g := range gaps {
		orgs, devices, lacks = append(orgs, g.OrgID), append(devices, g.DeviceID), append(lacks, string(g.Lacks))
		versions, services = append(versions, g.Version), append(services, int32(g.Services)) //nolint:gosec // a device's services
	}
	// Nearly always, there's nothing to change. If the whole document was refused, the version says up to
	// which one nobody has to wait for it.
	if _, err := p.pool.Exec(ctx, `
		WITH now AS (SELECT * FROM unnest($1::text[], $2::text[], $3::bigint[], $4::text[], $5::integer[]) n (org_id, device_id, version, lacks, services)),
		closed AS (DELETE FROM search_gaps g USING now WHERE (g.org_id, g.device_id) = (now.org_id, now.device_id) AND now.lacks = '' AND g.version <= now.version)
		INSERT INTO search_gaps AS g (org_id, device_id, version, lacks, services, since)
		SELECT org_id, device_id, version, lacks, services, clock_timestamp() FROM now WHERE lacks <> '' ORDER BY 1, 2
		ON CONFLICT (org_id, device_id) DO UPDATE SET version = EXCLUDED.version, lacks = EXCLUDED.lacks, services = EXCLUDED.services
		WHERE g.version <= EXCLUDED.version AND ((g.lacks, g.services) <> (EXCLUDED.lacks, EXCLUDED.services) OR g.version < EXCLUDED.version AND EXCLUDED.lacks = 'all')`,
		orgs, devices, versions, lacks, services); err != nil {
		return fmt.Errorf("indexer: noting what the index lacks: %w", err)
	}
	return nil
}

// States implements Source.
func (p *Postgres) States(ctx context.Context, keys []Key) ([]State, error) {
	orgs, ids := split(keys)
	rows, err := p.pool.Query(ctx, `
		SELECT d.org_id, d.device_id, d.version, `+isGone+`
		FROM devices d JOIN unnest($1::text[], $2::text[]) AS k (org_id, device_id) USING (org_id, device_id)
		UNION ALL SELECT x.org_id, x.device_id, x.version, true
		FROM deleted_devices x JOIN unnest($1::text[], $2::text[]) AS k (org_id, device_id) USING (org_id, device_id)
		WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.org_id = x.org_id AND d.device_id = x.device_id)`, orgs, ids)
	if err != nil {
		return nil, fmt.Errorf("indexer: %w", err)
	}
	states, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s State, err error) {
		return s, row.Scan(&s.OrgID, &s.DeviceID, &s.Version, &s.Gone)
	})
	if err != nil {
		return nil, fmt.Errorf("indexer: %w", err)
	}
	return states, nil
}

// snapshot runs fn in a transaction in which every query sees the same moment. Otherwise a
// device could have an old version and new addresses.
func (p *Postgres) snapshot(ctx context.Context, fn func(pgx.Tx) error) error {
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	if err := pgx.BeginTxFunc(ctx, p.pool, opts, fn); err != nil {
		return fmt.Errorf("indexer: reading devices: %w", err)
	}
	return nil
}

func split(keys []Key) (orgs, ids []string) {
	orgs, ids = make([]string, len(keys)), make([]string, len(keys))
	for i, k := range keys {
		orgs[i], ids[i] = k.OrgID, k.DeviceID
	}
	return orgs, ids
}

// within is an SQL condition: that a column's address space is one that may be seen.
func within(column string) string {
	return "($3::text[] IS NULL OR " + column + " = ANY ($3))"
}

// unlimited turns a query into one for all address spaces. The indexer reads every device that way,
// and one plan for both would take it three times as long: Postgres would have to keep every
// condition, and be ready for somebody who may see little.
func unlimited(sql string) string { return strings.ReplaceAll(sql, "$3", "NULL::text[]") }

// siteWithin is where the device d was found last, in the address spaces that may be seen. A
// polled device is where it's polled. The device's own site can be somewhere else, so it only
// counts if there's nothing about the device in any other address space.
const siteWithin = `coalesce(
	(SELECT i.site_id FROM infrastructure_devices i WHERE i.org_id = d.org_id AND i.device_id = d.device_id AND i.address_space_id = ANY ($3)),
	(SELECT p ->> 'site' FROM device_macs m CROSS JOIN jsonb_array_elements(m.presence) p
		WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND p ->> 'space' = ANY ($3) AND p ->> 'site' <> ''
		ORDER BY (p ->> 'site_at')::timestamptz DESC NULLS LAST, p ->> 'site' LIMIT 1),
	(SELECT d.site_id WHERE EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.address_space_id = ANY ($3))
		AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.address_space_id <> ALL ($3))
		AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = d.org_id AND i.device_id = d.device_id AND i.address_space_id <> ALL ($3))
		AND NOT EXISTS (SELECT 1 FROM device_macs m CROSS JOIN jsonb_array_elements(m.presence) p
			WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND p ->> 'space' <> ALL ($3))))`

// load reads devices, in the order of their keys, and of them what's in the address spaces. Nil
// is for all there is. q has to be a transaction that sees one moment only. edit can take something out of the queries.
func load(ctx context.Context, q db.Querier, keys []Key, spaces []string, edit ...func(string) string) ([]Device, error) {
	orgs, ids := split(keys)
	query := func(sql string, everywhere bool) (pgx.Rows, error) {
		if spaces == nil {
			return q.Query(ctx, unlimited(sql), orgs, ids)
		}
		if everywhere {
			return q.Query(ctx, sql, orgs, ids)
		}
		// Postgres refuses an argument that a query doesn't use. So a part that forgets about address
		// spaces doesn't show somebody too much: it fails.
		return q.Query(ctx, sql, orgs, ids, spaces)
	}
	var devices []Device
	rows, err := query(`
		SELECT d.org_id, d.device_id, d.version, `+isGone+`, d.kind = 'provisional', d.status = 'stale', d.randomized,
			s.site_id, s.name, d.known, d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id), CASE WHEN $3::text[] IS NULL THEN d.notes ELSE '' END, d.first_seen, d.last_seen, d.kind = 'mac', `+arrivals.Arrived("d.org_id", "d.device_id", "coalesce(d.joined_at, d.first_seen)")+`
		FROM devices d JOIN unnest($1::text[], $2::text[]) AS k (org_id, device_id) USING (org_id, device_id)
		LEFT JOIN sites s ON s.org_id = d.org_id AND s.site_id = CASE WHEN $3::text[] IS NULL THEN d.site_id ELSE `+siteWithin+` END
		ORDER BY d.org_id, d.device_id`, false)
	if err != nil {
		return nil, err
	}
	byMAC := map[Key]bool{} // those that are known by their MAC addresses
	devices, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (d Device, err error) {
		var siteID, site *string
		var mac bool
		var arrived *time.Time
		err = row.Scan(&d.OrgID, &d.DeviceID, &d.Version, &d.Gone, &d.Provisional, &d.Stale, &d.Randomized,
			&siteID, &site, &d.Known, &d.Visitor, &d.Note, &d.FirstSeen, &d.LastSeen, &mac, &arrived)
		if arrived != nil {
			d.ArrivedAt = *arrived
		}
		if siteID != nil && site != nil {
			d.Site = &Ref{*siteID, *site}
		}
		byMAC[d.Key] = mac
		return d, err
	})
	if err != nil {
		return nil, err
	}
	at := map[Key]*Device{}
	for i := range devices {
		at[devices[i].Key] = &devices[i]
	}
	if len(at) == 0 {
		return devices, nil
	}
	for _, part := range parts {
		sql := part.sql
		for _, e := range edit {
			sql = e(sql)
		}
		if sql == "" {
			continue
		}
		rows, err := query(sql, part.everywhere)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			if err := part.scan(rows, at); err != nil {
				rows.Close()
				return nil, err
			}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	if spaces != nil {
		// It may have other MAC addresses elsewhere, and nobody needs to know what those are like.
		rules := map[string]*identity.MACRules{} // by organization
		for i, d := range devices {
			if rules[d.OrgID] == nil {
				if rules[d.OrgID], err = conventions.Rules(ctx, q, d.OrgID); err != nil {
					return nil, err
				}
			}
			devices[i].Randomized = byMAC[d.Key] && madeUp(rules[d.OrgID], d.MACs)
		}
	}
	return devices, nil
}

// madeUp says whether every one of the MAC addresses is one that its owner made up.
func madeUp(rules *identity.MACRules, macs []string) bool {
	return len(macs) > 0 && !slices.ContainsFunc(macs, func(text string) bool {
		mac, err := identity.ParseMAC(text)
		return err != nil || rules.Classify(mac) != identity.MACRandomized
	})
}

// part is a query for one part of many devices. $1 and $2 have their keys, $3 the address spaces
// that may be seen, or NULL for all of them, and the first two columns of each row say which device
// it's about.
type part struct {
	sql string
	// everywhere is for what isn't about any address space. Then there's no $3.
	everywhere bool
	scan       func(rows pgx.Rows, at map[Key]*Device) error
}

// snapBatchCTE computes device_last_scans_now WHERE in_use ONCE per device in the batch k so neither
// active-service rows nor 30+ match rows per device re-evaluate the view per row.
const snapBatchCTE = `, snap AS MATERIALIZED (
	SELECT l.org_id, l.device_id, l.address_space_id, l.family
	FROM k CROSS JOIN LATERAL (
		SELECT org_id, device_id, address_space_id, family
		FROM device_last_scans_now
		WHERE org_id = k.org_id AND device_id = k.device_id AND in_use
		OFFSET 0
	) l
), ignored AS MATERIALIZED (
	SELECT k.org_id, k.device_id, x.cve_id, coalesce(x.port, 0) AS port
	FROM k CROSS JOIN LATERAL (
		SELECT k.device_id AS id
		UNION ALL
		SELECT old_device_id FROM device_aliases WHERE org_id = k.org_id AND new_device_id = k.device_id
	) p
	JOIN vuln_suppressions x ON x.org_id = k.org_id AND x.device_id = p.id
	WHERE x.ended_at IS NULL AND (x.expires_at IS NULL OR x.expires_at > now())
)`

// Look up the page's suppressions once. Looking up every suppression for the same CVE for each
// device on the page can multiply the work by the size of the inventory. Port zero means all ports.
func suppressedInBatch(org, device string) string {
	key := org + ", " + device + ", m.cve_id, "
	return `((` + key + `m.port) IN (SELECT * FROM ignored) OR (` + key + `0) IN (SELECT * FROM ignored))`
}

// vulnsOf has the vulnerabilities of a service s that belongs to a device h, as JSON.
// When snap (device_last_scans_now WHERE in_use) contains (h.device_id, s.address_space_id, family(s.ip)),
// vuln_device_matches counts instead of vuln_matches via its primary key so a service is never
// counted twice.
var vulnsOf = `(
					SELECT jsonb_agg(jsonb_build_object('id', c.cve_id, 'kev', x.cve_id IS NOT NULL, 'epss', e.score, 'cvss', c.cvss,
						'severity', c.severity, 'confidence', m.confidence, 'suppressed', ` + suppressedInBatch("s.org_id", "h.device_id") + `))
					FROM (
						SELECT EXISTS (SELECT 1 FROM snap l
							WHERE l.org_id = s.org_id AND l.device_id = h.device_id
								AND l.address_space_id = s.address_space_id AND l.family = family(s.ip)) AS in_use
					) flag
					CROSS JOIN LATERAL (
						SELECT m.cve_id, m.port, m.confidence FROM vuln_matches m
						WHERE NOT flag.in_use
							AND (m.org_id, m.address_space_id, m.ip, m.transport, m.port) = (s.org_id, s.address_space_id, s.ip, s.transport, s.port)
						UNION ALL
						SELECT m.cve_id, m.port, m.confidence FROM vuln_device_matches m
						WHERE flag.in_use AND m.kind = 'last_service'
							AND m.org_id = s.org_id AND m.device_id = h.device_id
							AND m.subject_key = s.address_space_id || ' ' || host(s.ip) || ' ' || s.transport || ' ' || s.port
					) m JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev x USING (cve_id) LEFT JOIN vuln_epss e USING (cve_id))`

// deviceVulnsSQL loads active_device_vulns for each device in the batch within the caller's address
// spaces, evaluating device_last_scans_now once per device via snapBatchCTE.
// DevicesWithoutVulns skips this part completely.
var deviceVulnsSQL = wanted + snapBatchCTE + `
	SELECT m.org_id, m.device_id, c.cve_id, x.cve_id IS NOT NULL, e.score, c.cvss, c.severity, m.confidence,
		` + suppressedInBatch("m.org_id", "m.device_id") + `
	FROM k CROSS JOIN LATERAL (
		SELECT m.org_id, m.device_id, m.cve_id, m.port, m.confidence
		FROM vuln_device_matches m
		WHERE m.org_id = k.org_id AND m.device_id = k.device_id
			AND (m.address_space_id = '' OR ` + within("m.address_space_id") + `)
			AND (m.kind <> 'last_service'
				OR EXISTS (SELECT 1 FROM snap s WHERE s.org_id = m.org_id AND s.device_id = m.device_id
					AND s.address_space_id = m.address_space_id AND s.family = family(m.ip)))
		OFFSET 0
	) m
	JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev x USING (cve_id) LEFT JOIN vuln_epss e USING (cve_id)
	ORDER BY m.cve_id, m.confidence`

// whoseIs is whose a device is, and who has it.
type whoseIs struct{ person, personID, ownership, use, name, department string }

// refusal is why nobody was let into the network from a device.
type refusal struct {
	last    time.Time
	reasons []string
}

// wanted is the start of every part's query.
const wanted = `WITH k AS (SELECT * FROM unnest($1::text[], $2::text[]) AS k (org_id, device_id)) `

// Keep the keys inside the aggregate. Without OFFSET 0 Postgres pulls the
// join up and computes support for the whole inventory on every batch.
const supportForBatch = wanted + `
	SELECT s.org_id, s.device_id, s.ends::text, coalesce(s.regular::text, '')
	FROM k CROSS JOIN LATERAL (
		SELECT org_id, device_id, ends, regular FROM device_support
		WHERE org_id = k.org_id AND device_id = k.device_id AND NOT probable OFFSET 0
	) s`

// macs follows wanted, and has the devices' MAC addresses. Whatever goes by MAC address starts with these.
// Postgres mustn't look into it: it knows that all of it is of one organization, and sometimes starts by
// putting every device beside every row that there is of anybody.
const macs = `, macs AS MATERIALIZED (
		SELECT m.org_id, m.device_id, m.mac, m.address_space_id FROM device_macs m JOIN k USING (org_id, device_id)) `

// named follows wanted, and has the devices' names. The one from reverse DNS says that it's the
// whole device's, but it's that of one of its addresses, and those can be anywhere. So out of some
// address spaces, it's picked again as package identity does: from the open bindings that have
// one, or else the last binding.
const named = `, held AS (
		SELECT b.*, row_number() OVER (PARTITION BY b.org_id, b.device_id
			ORDER BY b.closed_at IS NOT NULL, b.last_held DESC, family(b.ip), b.address_space_id, b.binding_id) AS n
		FROM bindings b JOIN k USING (org_id, device_id)
		WHERE b.address_space_id = ANY ($3::text[]) AND b.close_reason IS DISTINCT FROM 'contested'
	), named AS (
		SELECT n.org_id, n.device_id, n.name, n.source, n.last_seen, n.reporter FROM all_device_names n JOIN k USING (org_id, device_id)
		WHERE $3 IS NULL OR n.source = 'user' OR n.source <> 'rdns' AND n.address_space_id = ANY ($3)
		UNION ALL
		(SELECT DISTINCT ON (h.org_id, h.device_id) h.org_id, h.device_id, l.names[1], 'rdns', l.at, l.reporter
		FROM held h CROSS JOIN LATERAL (
			SELECT ARRAY(SELECT jsonb_array_elements_text(x -> 'names')) AS names, (x ->> 'at')::timestamptz AS at, x ->> 'reporter' AS reporter
			FROM jsonb_array_elements(h.lookups) x WHERE jsonb_typeof(x -> 'names') = 'array' AND x -> 'names' <> '[]'
			ORDER BY 2 DESC, 3 LIMIT 1) l
		WHERE $3 IS NOT NULL AND (h.closed_at IS NULL OR h.n = 1)
		ORDER BY h.org_id, h.device_id, h.ip, l.names COLLATE "C", h.binding_id)) `

// of returns a scan function that reads one value, and adds it to its device. dest says where
// the columns after the key go.
func of[T any](dest func(*T) []any, add func(*Device, T)) func(pgx.Rows, map[Key]*Device) error {
	return func(rows pgx.Rows, at map[Key]*Device) error {
		var k Key
		var v T
		if err := rows.Scan(append([]any{&k.OrgID, &k.DeviceID}, dest(&v)...)...); err != nil {
			return err
		}
		add(at[k], v)
		return nil
	}
}

type bindingRow struct {
	Binding
	ip string
}

type serviceRow struct {
	Service
	fields []byte
}

type activeRow struct {
	Service
	found             []byte
	expired, expiring bool
	others            int
	sites             []string // the names that a web server has something for
	real              int      // how many of them, from the first on, are sites
}

type dhcpRow struct{ class, fingerprint *string }

type snmpRow struct {
	SNMP
	started *time.Time
}

type locationRow struct {
	Location
	vlan int
	ap   AccessPoint
	lldp LLDP
	runs PortRuns
}

// pluggedIn is an SQL condition: that the device with the location l is on the port t itself, by the names that the part about
// locations has. l.itself is what was known of that when it got there, and what's there now counts as well.
const pluggedIn = `t.plugged AND ((t.only_one OR t.leads_on) IS NOT TRUE OR t.one IS NOT DISTINCT FROM l.device_id) AND l.itself IS NOT FALSE`

var parts = []part{
	{sql: wanted + `SELECT a.org_id,a.device_id,a.projection FROM k JOIN single_approvals a USING(org_id,device_id)
 WHERE a.projection IS NOT NULL AND ` + within("a.address_space_id"),
		scan: func(rows pgx.Rows, at map[Key]*Device) error {
			var k Key
			var raw []byte
			if err := rows.Scan(&k.OrgID, &k.DeviceID, &raw); err != nil {
				return err
			}
			return json.Unmarshal(raw, &at[k].Reading)
		}},
	{
		sql: wanted + `
			SELECT m.org_id, m.device_id, m.mac::text, m.vendor, CASE WHEN $3::text[] IS NULL THEN coalesce(p.maker, '') ELSE '' END
			FROM device_macs m JOIN k USING (org_id, device_id) LEFT JOIN probable_makers p USING (org_id, device_id, mac)
			-- One that nobody has seen anywhere is on a polled device, or was.
			WHERE $3::text[] IS NULL OR CASE m.presence WHEN '[]'
				THEN (m.address_space_id = '' OR m.address_space_id = ANY ($3)) AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i
					WHERE i.org_id = m.org_id AND i.device_id = m.device_id AND i.address_space_id <> ALL ($3))
				ELSE EXISTS (SELECT 1 FROM jsonb_array_elements(m.presence) p WHERE p ->> 'space' = ANY ($3)) END
			ORDER BY m.mac, m.address_space_id`,
		scan: of(
			func(m *[3]string) []any { return []any{&m[0], &m[1], &m[2]} },
			func(d *Device, m [3]string) {
				d.MACs = append(d.MACs, m[0])
				if m[1] != "" {
					d.Vendors = append(d.Vendors, m[1])
				}
				if m[2] != "" {
					d.ProbableVendors = append(d.ProbableVendors, m[2])
				}
			}),
	},
	{
		sql: wanted + named + `SELECT org_id, device_id, name, source, last_seen FROM named`,
		scan: of(
			func(n *Name) []any { return []any{&n.Name, &n.Source, &n.LastSeen} },
			func(d *Device, n Name) { d.Names = append(d.Names, n) }),
	},
	{
		sql: wanted + `
			SELECT t.org_id, t.device_id, t.tag FROM device_tags t JOIN k USING (org_id, device_id)`,
		everywhere: true,
		scan: of(
			func(t *string) []any { return []any{t} },
			func(d *Device, t string) { d.Tags = append(d.Tags, t) }),
	},
	{
		sql: wanted + `
			SELECT DISTINCT m.org_id, m.device_id, r.tag FROM tag_rule_matches m JOIN k USING (org_id, device_id) JOIN tag_rules r USING (org_id, rule_id)
			WHERE $3::text[] IS NULL`,
		scan: of(
			func(t *string) []any { return []any{t} },
			func(d *Device, t string) { d.GivenTags = append(d.GivenTags, t) }),
	},
	{
		sql: wanted + `
			SELECT n.org_id, n.device_id, n.account, coalesce(nullif(n.person, ''), n.account), n.ownership, CASE WHEN n.person_chosen THEN 'main' ELSE coalesce(w.use, '') END,
				coalesce(p.full_name, ''), coalesce(p.department, '')
			FROM device_whose_now n JOIN k USING (org_id, device_id) LEFT JOIN device_whose w USING (org_id, device_id)
				LEFT JOIN directory_people p ON p.org_id = n.org_id AND p.identity_key = n.person AND n.person <> '' WHERE $3::text[] IS NULL`,
		scan: of(
			func(w *whoseIs) []any {
				return []any{&w.person, &w.personID, &w.ownership, &w.use, &w.name, &w.department}
			},
			func(d *Device, w whoseIs) {
				d.Person, d.PersonID, d.Ownership, d.Use = w.person, w.personID, w.ownership, w.use
				d.PersonName, d.PersonDepartment = w.name, w.department
			}),
	},
	{
		// If two devices have a MAC address, nobody can tell which of them it was.
		sql: wanted + `
			SELECT m.org_id, m.device_id, max(r.last_at), array_agg(DISTINCT r.reason ORDER BY r.reason)
			FROM (SELECT DISTINCT org_id, device_id, mac FROM device_macs JOIN k USING (org_id, device_id)) m JOIN signin_refusals r USING (org_id, mac)
			WHERE $3::text[] IS NULL AND r.kind <> 'computer' AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = m.org_id AND o.mac = m.mac AND o.device_id <> m.device_id)
			GROUP BY m.org_id, m.device_id`,
		scan: of(
			func(r *refusal) []any { return []any{&r.last, &r.reasons} },
			func(d *Device, r refusal) { d.SigninRefused, d.SigninReasons = r.last, r.reasons }),
	},
	{
		sql: wanted + `
			SELECT t.org_id, t.device_id, t.type FROM device_types_now t JOIN k USING (org_id, device_id)`,
		everywhere: true,
		scan: of(
			func(t *string) []any { return []any{t} },
			func(d *Device, t string) { d.Type = t }),
	},
	{
		sql:        supportForBatch,
		everywhere: true,
		scan: of(func(v *supportDate) []any { return []any{&v.end, &v.regular} }, func(d *Device, v supportDate) {
			d.SupportEnd, d.SupportRegular = v.end, v.regular
		}),
	},
	{
		sql: wanted + `
			SELECT f.org_id, f.device_id, f.fact, f.value, f.several, f.version, f.probably FROM device_facts_now f JOIN k USING (org_id, device_id)`,
		everywhere: true,
		scan: of(
			func(f *Fact) []any { return []any{&f.Fact, &f.Value, &f.Several, &f.Version, &f.Probably} },
			func(d *Device, f Fact) { d.Facts = append(d.Facts, f) }),
	},
	{
		// What a MAC said in an address space belongs to the device that owns it there, which
		// isn't always the one that owns it everywhere else.
		sql: wanted + macs + `, said AS (
				SELECT m.org_id, m.device_id, c.*
				FROM macs m JOIN LATERAL (
					SELECT vendor_class, vendor_class_at, fingerprint, fingerprint_at FROM dhcp_clients c
					WHERE c.org_id = m.org_id AND c.mac = m.mac AND ` + within("c.address_space_id") + ` AND CASE m.address_space_id
						WHEN '' THEN NOT EXISTS (SELECT 1 FROM device_macs o
							WHERE o.org_id = c.org_id AND o.mac = c.mac AND o.address_space_id = c.address_space_id)
						ELSE c.address_space_id = m.address_space_id END
				) c ON true)
			SELECT org_id, device_id,
				(array_agg(vendor_class ORDER BY vendor_class_at DESC, vendor_class) FILTER (WHERE vendor_class IS NOT NULL))[1],
				(array_agg(fingerprint ORDER BY fingerprint_at DESC, fingerprint) FILTER (WHERE fingerprint IS NOT NULL))[1]
			FROM said GROUP BY org_id, device_id`,
		scan: of(
			func(r *dhcpRow) []any { return []any{&r.class, &r.fingerprint} },
			func(d *Device, r dhcpRow) {
				if r.class != nil {
					d.DHCP.VendorClass = *r.class
				}
				if r.fingerprint != nil {
					d.DHCP.Fingerprint = *r.fingerprint
				}
			}),
	},
	{
		// Of the closed ones, only the last of each kind, and only where they count.
		sql: wanted + `, b AS (
				SELECT b.* FROM bindings b JOIN k USING (org_id, device_id) WHERE b.closed_at IS NULL
				UNION ALL
				(SELECT DISTINCT ON (b.org_id, b.device_id, b.address_space_id, family(b.ip)) b.*
				FROM bindings b JOIN k USING (org_id, device_id) JOIN devices d USING (org_id, device_id)
				WHERE d.status = 'stale' AND b.closed_at IS NOT NULL AND b.close_reason <> 'contested'
				ORDER BY b.org_id, b.device_id, b.address_space_id, family(b.ip), b.last_held DESC, b.binding_id))
			SELECT b.org_id, b.device_id, b.address_space_id, s.name, host(b.ip), b.closed_at IS NULL, b.contested, b.opened_at, b.last_held, ` + tables.AddressRank + `
			FROM b JOIN address_spaces s USING (org_id, address_space_id) WHERE ` + within("b.address_space_id"),
		scan: of(
			func(b *bindingRow) []any {
				return []any{&b.Space.ID, &b.Space.Name, &b.ip, &b.Open, &b.Contested, &b.FirstSeen, &b.LastSeen, &b.Rank}
			},
			func(d *Device, b bindingRow) {
				b.IP, _ = netip.ParseAddr(b.ip) // Postgres only has valid ones
				d.Bindings = append(d.Bindings, b.Binding)
			}),
	},
	{
		sql: wanted + `
			SELECT s.org_id, s.device_id, s.protocol, s.transport, s.port, s.data, s.fields, s.first_seen, s.last_seen
			FROM passive_services s JOIN k USING (org_id, device_id) WHERE ` + within("s.address_space_id") + `
			ORDER BY s.port, s.transport, s.protocol, s.instance`,
		scan: of(
			func(s *serviceRow) []any {
				return []any{&s.Protocol, &s.Transport, &s.Port, &s.Data, &s.fields, &s.FirstSeen, &s.LastSeen}
			},
			func(d *Device, s serviceRow) {
				s.Source = "passive"
				s.describe(s.fields)
				d.Services = append(d.Services, s.Service)
			}),
	},
	{
		// The view service_holders says whose it is what workers found at an address. Package vulns reads the
		// same, so that nobody hears of a service that no search finds.
		//
		// A device can say so much that nobody has the memory for it. So only what was seen last comes with
		// all that it said, up to maxFound.
		sql: wanted + snapBatchCTE + `, found AS (
			SELECT DISTINCT ON (s.org_id, s.address_space_id, s.ip, s.transport, s.port)
				h.org_id, h.device_id, s.transport, s.port, host(s.ip) AS ip, s.address_space_id, s.service, s.hash, s.access, s.cert_expired, coalesce(s.cert_warned_for = s.cert_not_after, false) AS cert_expiring,
				s.first_seen, s.last_seen, s.protocol, s.product, s.version, ` + vulnsOf + ` AS vulns,
				-- Whoever may only see some address spaces isn't told of devices in the others.
				CASE WHEN s.protocol = 'ssh' AND $3::text[] IS NULL THEN (SELECT x.others FROM shared_host_keys x WHERE x.org_id = h.org_id AND x.device_id = h.device_id AND x.fingerprint = ` + tables.HostKey("s") + `) END AS others,
				ARRAY(SELECT w.name FROM web_sites w
					WHERE s.transport = 'tcp' AND (w.org_id, w.address_space_id, w.ip) = (s.org_id, s.address_space_id, s.ip) AND w.port = s.port AND w.generation = s.generation AND w.gone_at IS NULL ORDER BY w.like_address OR w.like_unknown, w.name) AS sites,
				(SELECT count(*) FROM web_sites w
					WHERE s.transport = 'tcp' AND (w.org_id, w.address_space_id, w.ip) = (s.org_id, s.address_space_id, s.ip) AND w.port = s.port AND w.generation = s.generation AND w.gone_at IS NULL AND NOT w.like_address AND NOT w.like_unknown) AS real_sites
			FROM service_holders h JOIN k USING (org_id, device_id)
			JOIN active_services s ON s.org_id = h.org_id AND s.address_space_id = h.address_space_id AND s.ip = h.ip AND s.generation = h.generation
			WHERE ` + within("h.address_space_id") + `
			ORDER BY s.org_id, s.address_space_id, s.ip, s.transport, s.port, h.closed_at DESC NULLS FIRST, h.device_id)
			SELECT org_id, device_id, transport, port, ip, address_space_id,
				CASE WHEN sum(octet_length(service)) OVER (PARTITION BY org_id, device_id ORDER BY last_seen DESC, address_space_id, ip, transport, port) <= ` + strconv.Itoa(maxFound) + ` THEN service END,
				hash, access, cert_expired, cert_expiring, first_seen, last_seen, vulns, protocol, product, version, coalesce(others, 0), sites, real_sites
			FROM found ORDER BY address_space_id, ip, transport, port`,
		scan: of(
			func(a *activeRow) []any {
				return []any{&a.Transport, &a.Port, &a.IP, &a.SpaceID, &a.found, &a.Hash, &a.Access, &a.expired, &a.expiring, &a.FirstSeen, &a.LastSeen, &a.Vulns, &a.Protocol, &a.Product, &a.Version, &a.others, &a.sites, &a.real}
			},
			func(d *Device, a activeRow) {
				a.Source = "active"
				a.describe(a.found, a.expired, a.expiring, a.others)
				d.Services = append(d.Services, a.Service)
			}),
	},
	{
		sql: deviceVulnsSQL,
		scan: of(
			func(v *Vulnerability) []any {
				return []any{&v.ID, &v.KEV, &v.EPSS, &v.CVSS, &v.Severity, &v.Confidence, &v.Suppressed}
			},
			func(d *Device, v Vulnerability) {
				d.DeviceVulns = append(d.DeviceVulns, v)
			}),
	},
	{
		// A location goes by MAC address. Its owner is whoever has the address where the switch is.
		// The neighbors on a LAG are on its members. Many devices are on one port, so each port is only asked
		// about once. What these devices have for locations is read first, by itself. Otherwise Postgres can begin with the ports,
		// and read everybody else's on them as well.
		//
		// How the port runs, and what's written on it, is only about what's plugged in there itself: not about what's connected
		// through an access point or another polled device, nor about what's somewhere behind several. The device's page goes
		// by the same.
		sql: wanted + macs + `, placed AS MATERIALIZED (
				SELECT l.*, m.device_id, m.address_space_id, bool_or(l.exact) OVER (PARTITION BY l.org_id, m.device_id, l.infrastructure_device_id, l.port) AS itself
				FROM macs m JOIN locations l ON l.org_id = m.org_id AND l.mac = m.mac),
			here AS MATERIALIZED (SELECT DISTINCT org_id, infrastructure_device_id, port FROM placed),
			through AS MATERIALIZED (
				SELECT h.*, CASE WHEN x.itself THEN i.device_id WHEN n.how_many = 1 AND n.access_point THEN n.device_id END AS ap, x.itself OR n.how_many = 1 AND n.access_point AND n.polled IS NOT NULL AS polled,
					CASE WHEN x.itself THEN i.name WHEN n.how_many = 1 AND n.access_point THEN n.name END AS ap_name, i.site_id, x.itself OR coalesce(n.access_point, false) AS there, x.itself,
					s.names AS said, coalesce(s.complete, false) AS complete,
					NOT x.itself AND coalesce(n.how_many = 1 OR NOT n.access_point, true) AS plugged, n.how_many = 1 AND (n.access_point OR n.polled IS NOT NULL AND n.device_id IS NOT NULL) AS only_one, n.device_id AS one,
					r.speed, r.duplex, r.description, r.up_by, r.leads_on, bad.errors
				FROM here h JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				CROSS JOIN LATERAL (SELECT is_access_point(h.org_id, h.infrastructure_device_id) AS itself) x
				LEFT JOIN LATERAL announced_on_port(h.org_id, h.infrastructure_device_id, h.port, NULL) n ON true
				-- With another access point on that port, nobody knows which one they're on.
				LEFT JOIN LATERAL wifi_of(h.org_id, CASE WHEN x.itself THEN h.infrastructure_device_id WHEN n.how_many = 1 AND n.access_point THEN n.polled END, CASE WHEN x.itself THEN h.port ELSE '' END) s
					ON s.names IS NOT NULL AND (x.itself OR NOT another_access_point(h.org_id, h.infrastructure_device_id, h.port, n.polled))
				LEFT JOIN LATERAL (` + tables.PortRuns("h") + `) r ON true
				CROSS JOIN LATERAL (` + tables.PortErrors("h") + `) bad),
			called AS MATERIALIZED (
				SELECT v.*, w.names FROM (SELECT DISTINCT t.org_id, t.site_id, l.vlan FROM placed l
					JOIN through t ON t.org_id = l.org_id AND t.infrastructure_device_id = l.infrastructure_device_id AND t.port = l.port WHERE t.there AND l.vlan > 0) v
				CROSS JOIN LATERAL (SELECT array_agg(w.name) AS names FROM wifi_called w WHERE w.org_id = v.org_id AND w.site_id = v.site_id AND w.vlan = v.vlan) w)
			SELECT l.org_id, l.device_id, l.switch_device_id, i.name, l.port, l.vlan, l.since,
				CASE WHEN t.polled THEN coalesce(t.ap, '') ELSE '' END, CASE WHEN t.ap IS DISTINCT FROM l.device_id THEN coalesce(t.ap_name, '') ELSE '' END, n.names, n.capabilities,
				CASE WHEN ` + pluggedIn + ` AND ` + tables.SeenSinceUp("l", "t") + ` THEN trunc(coalesce(t.speed, 0) / 1000000) ELSE 0 END::bigint,
				CASE WHEN ` + pluggedIn + ` AND ` + tables.SeenSinceUp("l", "t") + ` THEN coalesce(t.duplex, '') ELSE '' END, CASE WHEN ` + pluggedIn + ` THEN coalesce(t.description, '') ELSE '' END,
				CASE WHEN ` + pluggedIn + ` AND ` + tables.SeenSinceUp("l", "t") + ` THEN t.errors ELSE 0 END,
				-- A radio with one name is certain, if there can't be others. Then the VLAN's names count, but only those that the access point has,
				-- if it has said all of them. Without any, it's the access point's own, if that's the only one.
				(SELECT x.names FROM (SELECT 1 AS n, t.said AS names WHERE t.itself AND t.complete AND cardinality(t.said) = 1
						UNION ALL SELECT 2, k.names FROM called w CROSS JOIN LATERAL (SELECT array_agg(n) AS names FROM unnest(w.names) n WHERE NOT t.complete OR n = ANY (t.said)) k
							WHERE w.org_id = l.org_id AND w.site_id = t.site_id AND w.vlan = l.vlan AND k.names IS NOT NULL
						UNION ALL SELECT 3, t.said WHERE t.complete AND cardinality(t.said) = 1) x WHERE t.there AND l.current ORDER BY x.n LIMIT 1)
			FROM placed l
			JOIN through t ON t.org_id = l.org_id AND t.infrastructure_device_id = l.infrastructure_device_id AND t.port = l.port
			JOIN infrastructure_devices i ON i.org_id = l.org_id AND i.infrastructure_device_id = l.infrastructure_device_id
			CROSS JOIN LATERAL (
				SELECT array_agg(DISTINCT n.system_name) FILTER (WHERE n.system_name <> '') AS names, array_agg(DISTINCT c) FILTER (WHERE c IS NOT NULL) AS capabilities
				FROM infrastructure_neighbors n LEFT JOIN LATERAL unnest(n.capabilities) c ON true
				WHERE n.org_id = l.org_id AND n.infrastructure_device_id = l.infrastructure_device_id AND n.current
					AND (n.port = l.port OR n.port IN (SELECT p.name FROM infrastructure_interfaces p
						WHERE p.org_id = l.org_id AND p.infrastructure_device_id = l.infrastructure_device_id AND p.lag = l.port))
			) n
			WHERE ` + within("i.address_space_id") + ` AND CASE l.address_space_id
				WHEN '' THEN NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = l.org_id AND o.mac = l.mac AND o.address_space_id = i.address_space_id)
				ELSE i.address_space_id = l.address_space_id END`,
		scan: of(
			func(l *locationRow) []any {
				return []any{&l.Switch.ID, &l.Switch.Name, &l.Switch.Port, &l.vlan, &l.Since, &l.ap.ID, &l.ap.Name, &l.lldp.Names, &l.lldp.Capabilities, &l.runs.Speed, &l.runs.Duplex, &l.runs.Description, &l.runs.Errors, &l.WiFi}
			},
			func(d *Device, l locationRow) {
				if l.vlan != 0 {
					l.VLAN = &l.vlan
				}
				if l.ap.Name != "" {
					l.AP = &l.ap
				}
				if len(l.lldp.Names)+len(l.lldp.Capabilities) > 0 {
					l.LLDP = &l.lldp
				}
				if l.runs != (PortRuns{}) {
					l.Port = &l.runs
				}
				d.Locations = append(d.Locations, l.Location)
			}),
	},
	{
		// A sign-in isn't about any address space, so only somebody who may see all of them gets to know it.
		sql: wanted + `
			SELECT k.org_id, k.device_id, w.name FROM k CROSS JOIN LATERAL device_wifi(k.org_id, k.device_id) w WHERE w.is_now AND $3::text[] IS NULL`,
		scan: of(
			func(w *string) []any { return []any{w} },
			func(d *Device, w string) { d.OwnWiFi = w }),
	},
	{
		sql: wanted + `
			SELECT i.org_id, i.device_id, s.system_name, s.description, s.location, s.contact, s.started_at
			FROM infrastructure_devices i JOIN k USING (org_id, device_id) JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
			WHERE ` + within("i.address_space_id"),
		scan: of(
			func(s *snmpRow) []any {
				return []any{&s.Name, &s.Description, &s.Location, &s.Contact, &s.started}
			},
			func(d *Device, s snmpRow) {
				if s.started != nil {
					s.StartedAt = s.started.UTC()
				}
				d.SNMP = s.SNMP
			}),
	},
	{
		// Everyone who reported something that the device still has. A switch can report too,
		// but it isn't an eye.
		sql: wanted + named + `, r AS (
				SELECT b.org_id, b.device_id, s ->> 'reporter' AS eye_id
				FROM bindings b JOIN k USING (org_id, device_id) CROSS JOIN jsonb_array_elements(b.sources) s WHERE ` + within("b.address_space_id") + `
				UNION SELECT n.org_id, n.device_id, n.reporter FROM named n
				UNION SELECT s.org_id, s.device_id, s.reporter FROM passive_services s JOIN k USING (org_id, device_id) WHERE ` + within("s.address_space_id") + `)
			SELECT r.org_id, r.device_id, e.eye_id, e.name FROM r JOIN eyes e USING (org_id, eye_id)`,
		scan: of(
			func(e *Ref) []any { return []any{&e.ID, &e.Name} },
			func(d *Device, e Ref) { d.Eyes = append(d.Eyes, e) }),
	},
}

// describe fills in the fields of the service's protocol, from the JSON that they're stored
// as. What isn't as expected is left out, rather than keeping the device out of the index.
func (s *Service) describe(fields []byte) {
	var f map[string]any
	if json.Unmarshal(fields, &f) != nil {
		return
	}
	get := func(name string) string {
		v, _ := f[name].(string)
		return v
	}
	switch s.Protocol {
	case "mdns":
		s.MDNS = &MDNS{Service: get("service"), Name: get("name")}
	case "netbios":
		s.NetBIOS = &NetBIOS{Name: get("name"), Workgroup: get("workgroup")}
	case "upnp":
		s.UPnP = &UPnP{NT: get("nt"), USN: get("usn"), Server: get("server"), Location: get("location")}
	}
}

var _ Source = (*Postgres)(nil)

type supportDate struct {
	end     string
	regular string
}
