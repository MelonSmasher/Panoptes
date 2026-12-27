package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// quietSwitch is how long a polled device can go without an answer before the map shows it as
	// stale, or three times as long as it's left alone between two looks.
	quietSwitch = 2 * time.Hour
	// stpNow is how old what a switch says about spanning tree can be without saying when that was. By default its interfaces are
	// read every 15 minutes.
	stpNow = 30 * time.Minute
	// quietTalker is the same for those that eyes hear. They announce themselves every few minutes at
	// least.
	quietTalker = 2 * time.Hour
)

type topologyService struct{ *Server }

// plugged has the devices that are on ports now, for a site ($2): with a MAC address that's theirs
// where the switch is.
var plugged = `
	SELECT DISTINCT l.infrastructure_device_id, l.port, l.vlan, m.device_id
	FROM infrastructure_devices i JOIN locations l ON l.org_id = i.org_id AND l.infrastructure_device_id = i.infrastructure_device_id AND l.current
	JOIN LATERAL (SELECT device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = l.mac AND m.address_space_id IN ('', i.address_space_id)
		ORDER BY m.address_space_id DESC LIMIT 1) m ON true
	WHERE i.org_id = $1 AND ` + inventory.InService("i") + ` AND i.site_id = `

// ListTopologySites implements the service.
func (s topologyService) ListTopologySites(ctx context.Context, _ *connect.Request[apiv1.ListTopologySitesRequest]) (*connect.Response[apiv1.ListTopologySitesResponse], error) {
	rows, _ := s.pool.Query(ctx, `
		SELECT s.site_id, s.name, (SELECT count(*) FROM infrastructure_devices i WHERE i.org_id = s.org_id AND i.site_id = s.site_id AND `+inventory.InService("i")+`),
			(SELECT count(DISTINCT p.device_id) FROM (`+plugged+`s.site_id) p)
		FROM sites s WHERE s.org_id = $1 ORDER BY lower(s.name), s.site_id`, caller(ctx).orgID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.TopologySite, error) {
		t := &apiv1.TopologySite{Site: &apiv1.Named{}}
		return t, row.Scan(&t.Site.Id, &t.Site.Name, &t.Polled, &t.Devices)
	})
	if err != nil {
		return nil, fmt.Errorf("listing the sites with switches: %w", err)
	}
	return connect.NewResponse(&apiv1.ListTopologySitesResponse{Sites: list}), nil
}

// GetTopology implements the service.
func (s topologyService) GetTopology(ctx context.Context, req *connect.Request[apiv1.GetTopologyRequest]) (*connect.Response[apiv1.GetTopologyResponse], error) {
	var in *mapInput
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		in, err = loadMap(ctx, tx, caller(ctx).orgID, req.Msg.GetSiteId(), s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(drawMap(in)), nil
}

// eyeSpace is the address space that an eye (e) hears a neighbor (n) in: that of the interface. A frame
// that comes in on a port below VLAN interfaces is in no range.
const eyeSpace = `coalesce((SELECT r.address_space_id FROM ranges r WHERE r.org_id = n.org_id AND r.eye_id = n.eye_id AND r.interface = n.interface ORDER BY r.range_id LIMIT 1), e.routed_address_space_id)`

// A switch can say of any MAC and any address that it's its own, by mistake or because somebody has broken
// into it. Ingest judges that: a MAC that's believed belongs to the switch's own device then, and an
// address record names it. These are the MACs and the addresses of the organization $1 that count as a
// switch's: those that nothing speaks against.
var (
	believedMACs = `SELECT x.infrastructure_device_id, x.mac FROM infrastructure_interfaces x JOIN infrastructure_devices xd USING (org_id, infrastructure_device_id)
		WHERE x.org_id = $1 AND ` + inventory.InService("xd") + ` AND x.mac IS NOT NULL AND NOT EXISTS (SELECT 1 FROM device_macs xm WHERE xm.org_id = $1 AND xm.mac = x.mac AND xm.device_id IS DISTINCT FROM xd.device_id)`
	believedAddresses = `SELECT infrastructure_device_id, address_space_id, address AS ip FROM infrastructure_devices WHERE org_id = $1 AND ` + inventory.InService("infrastructure_devices") + `
		UNION SELECT x.infrastructure_device_id, x.address_space_id, x.ip FROM infrastructure_addresses x JOIN infrastructure_devices xd USING (org_id, infrastructure_device_id)
			JOIN addresses xa ON xa.org_id = $1 AND xa.address_space_id = x.address_space_id AND xa.ip = x.ip AND xa.router_device_id = xd.device_id
		WHERE x.org_id = $1 AND ` + inventory.InService("xd")
)

// shortName is a system name without the domain and in lower case, as in internal/ingest/topology.
func shortName(name string) string {
	return `(CASE WHEN btrim(` + name + `) ~ '^[0-9]+([.][0-9]+){3}$' THEN btrim(` + name + `) ELSE split_part(lower(btrim(` + name + `)), '.', 1) END)`
}

// listedAndNamed is the polled device that a neighbor (n) of an eye is, if the MAC address that it announces belongs to another device in the
// inventory. It's the only one that lists the address, and it's called the same, by itself or by an administrator. Neither is enough alone.
// Ingest has the same rule for what polled devices hear: see Resolve in internal/ingest/topology. A core can have one address on all of its
// interfaces, which are hundreds.
var listedAndNamed = `(SELECT min(x.id) FROM (SELECT DISTINCT xi.infrastructure_device_id AS id FROM infrastructure_interfaces xi WHERE xi.org_id = n.org_id AND xi.mac = n.mac) x
	JOIN infrastructure_devices xd ON xd.org_id = n.org_id AND xd.infrastructure_device_id = x.id AND ` + inventory.InService("xd") + `
	LEFT JOIN infrastructure_state xs ON xs.org_id = n.org_id AND xs.infrastructure_device_id = x.id
	HAVING count(*) = 1
		AND bool_or(` + shortName("n.system_name") + ` <> '' AND ` + shortName("n.system_name") + ` IN (` + shortName("xd.name") + `, ` + shortName("xs.system_name") + `)))`

// farPort is the port of a polled device (o.id) that a neighbor (n) of an eye announces: by its name or its description, or else the only one
// that takes a cable and ends in the bare number that it says, such as 1:23 for 23.
const farPort = `coalesce((SELECT i.name FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = o.id AND n.remote_port IN (i.name, i.description)
		ORDER BY i.name <> n.remote_port, i.if_index LIMIT 1),
	(SELECT min(i.name) FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = o.id AND i.physical AND n.remote_port ~ '^[0-9]+$'
		AND right(i.name, length(n.remote_port) + 1) IN (':' || n.remote_port, '/' || n.remote_port) HAVING count(*) = 1), '')`

// wiredTo has the polled devices of some sites ($2), and those elsewhere that one of them is connected to.
var wiredTo = `
		WITH mine AS (SELECT infrastructure_device_id AS id FROM infrastructure_devices WHERE org_id = $1 AND site_id = ANY ($2) AND ` + inventory.InService("infrastructure_devices") + `),
		ids AS (
			SELECT id FROM mine
			UNION SELECT remote_device_id FROM infrastructure_neighbors WHERE org_id = $1 AND infrastructure_device_id IN (SELECT id FROM mine) AND remote_device_id IS NOT NULL
			UNION SELECT infrastructure_device_id FROM infrastructure_neighbors WHERE org_id = $1 AND remote_device_id IN (SELECT id FROM mine)
			UNION SELECT i.infrastructure_device_id FROM eyes e JOIN eye_neighbors n USING (org_id, eye_id) JOIN (` + believedMACs + `) i ON i.mac = n.mac
				WHERE e.org_id = $1 AND e.site_id = ANY ($2)
			UNION SELECT x.id FROM eyes e JOIN eye_neighbors n USING (org_id, eye_id) CROSS JOIN LATERAL (SELECT ` + listedAndNamed + ` AS id) x
				WHERE e.org_id = $1 AND e.site_id = ANY ($2) AND x.id IS NOT NULL
			UNION SELECT i.infrastructure_device_id FROM eyes e JOIN eye_neighbors n USING (org_id, eye_id) JOIN infrastructure_devices i ON i.org_id = $1 AND i.address_space_id = ` + eyeSpace + ` AND i.address = ANY (n.addresses)
				WHERE e.org_id = $1 AND e.site_id = ANY ($2)
			UNION SELECT jsonb_object_keys(carries) FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id IN (SELECT id FROM mine)
			UNION SELECT infrastructure_device_id FROM infrastructure_state WHERE org_id = $1 AND carries ?| ARRAY(SELECT id FROM mine))`

// loadMap reads what a site's map is made of.
func loadMap(ctx context.Context, q db.Querier, orgID, siteID string, now time.Time) (*mapInput, error) {
	also, err := heardElsewhere(ctx, q, orgID, siteID, now)
	if err != nil {
		return nil, err
	}
	placed, by, err := foundAt(ctx, q, orgID, siteID)
	if err != nil {
		return nil, err
	}
	in, _, err := loadWiring(ctx, q, orgID, []string{siteID}, now, append(also, by...)...)
	if err != nil {
		return nil, err
	}
	in.placed = placed
	if err := in.findAnnounced(ctx, q, orgID); err != nil {
		return nil, err
	}
	if err := in.sayWhatTheyRun(ctx, q, orgID); err != nil {
		return nil, err
	}
	return in, countForMap(ctx, q, orgID, siteID, in)
}

// sayWhatTheyRun reads the model of each polled device, and which version of which system is on it.
func (in *mapInput) sayWhatTheyRun(ctx context.Context, q db.Querier, orgID string) error {
	in.facts = map[string]map[string]string{}
	var ids []string
	for _, d := range in.devices {
		if d.device != nil {
			ids = append(ids, d.device.GetId())
		}
	}
	rows, _ := q.Query(ctx, `SELECT device_id, fact, value FROM device_facts_now WHERE org_id = $1 AND device_id = ANY ($2) AND fact IN ('model', 'os', 'firmware') AND NOT probably AND value <> '' ORDER BY 1, 2, 3`, orgID, ids)
	var id, fact, value string
	if _, err := pgx.ForEachRow(rows, []any{&id, &fact, &value}, func() error {
		if in.facts[id] == nil {
			in.facts[id] = map[string]string{}
		}
		if in.facts[id][fact] == "" {
			in.facts[id][fact] = value
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading what the switches are: %w", err)
	}
	return nil
}

// loadWiring reads how the polled devices and the eyes of some sites are connected, and with whom. The first site
// is the one that it's about. also are polled devices of other sites to read as well. It returns the IDs of the polled devices, too.
func loadWiring(ctx context.Context, q db.Querier, orgID string, sites []string, now time.Time, also ...string) (*mapInput, []string, error) {
	siteID := sites[0]
	in := &mapInput{site: &apiv1.Named{Id: siteID}, vlans: map[string]map[int]string{}, inventory: map[mapMAC]*apiv1.Named{}}
	err := q.QueryRow(ctx, `SELECT name FROM sites WHERE org_id = $1 AND site_id = $2`, orgID, siteID).Scan(&in.site.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, errNoSite
	}
	fail := func(what string, err error) (*mapInput, []string, error) {
		return nil, nil, fmt.Errorf("reading %s for the map: %w", what, err)
	}
	if err != nil {
		return fail("the site", err)
	}

	rows, _ := q.Query(ctx, wiredTo+`
		SELECT d.infrastructure_device_id, d.name, s.site_id, s.name, coalesce(d.device_id, ''), host(d.address), coalesce(t.description, ''), t.answered_at, t.forwarding_at IS NOT NULL,
			coalesce(t.carries <> '{}', false) OR EXISTS (SELECT 1 FROM forwarding_runs f WHERE f.org_id = $1 AND f.infrastructure_device_id = ids.id),
			coalesce((SELECT n.type FROM device_types_now n WHERE n.org_id = $1 AND n.device_id = d.device_id), ''),
			coalesce(t.answered_at < $3::timestamptz - greatest($4::interval, 3 * least(p.topology_every, p.fdb_every, p.neighbors_every)), false),
			coalesce(t.stp_read_at IS NOT NULL AND t.stp_checked_at = t.interfaces_at AND t.stp_read_at >= $3::timestamptz - $4::interval AND t.answered_at IS NOT NULL, false),
			coalesce(t.stp_multiple_trees, false), CASE WHEN t.stp_read_at < t.interfaces_at OR t.stp_read_at < $3::timestamptz - $5::interval THEN t.stp_read_at END
		FROM (SELECT id FROM ids UNION SELECT unnest($6::text[])) ids JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = ids.id AND `+inventory.InService("d")+` JOIN sites s ON s.org_id = $1 AND s.site_id = d.site_id
		LEFT JOIN infrastructure_state t ON t.org_id = $1 AND t.infrastructure_device_id = ids.id
		LEFT JOIN infrastructure_snmp p ON p.org_id = $1 AND p.infrastructure_device_id = ids.id`, orgID, sites, now, quietSwitch, stpNow, also)
	var ids []string
	stpFresh := []string{}
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		d := mapDevice{site: &apiv1.Named{}}
		var device string
		var stpCurrent bool
		err := row.Scan(&d.id, &d.name, &d.site.Id, &d.site.Name, &device, &d.address, &d.says, &d.lastSeen, &d.switching, &d.learned, &d.typ, &d.stale, &stpCurrent, &d.stpMultipleTrees, &d.stpReadAt)
		if device != "" {
			d.device = &apiv1.Named{Id: device, Name: d.name}
		}
		if stpCurrent && !d.stale {
			stpFresh = append(stpFresh, d.id)
		}
		in.devices, ids = append(in.devices, d), append(ids, d.id)
		return struct{}{}, err
	}); err != nil {
		return fail("the switches", err)
	}

	rows, _ = q.Query(ctx, `
		SELECT i.infrastructure_device_id, i.name, least(i.if_index, 1000000000)::integer, i.alias, coalesce(i.lag, ''), trunc(least(i.speed_bps, 1e18))::bigint,
			coalesce(st.state, ''), coalesce(st.is_root_port, false)
		FROM infrastructure_interfaces i
		LEFT JOIN stp_port_states st ON st.org_id = i.org_id AND st.infrastructure_device_id = i.infrastructure_device_id AND st.port = i.name AND st.missing_since IS NULL
			AND i.infrastructure_device_id = ANY ($3)
		WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($2)`, orgID, ids, stpFresh)
	if in.ports, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (p mapPort, err error) {
		return p, row.Scan(&p.device, &p.name, &p.order, &p.alias, &p.lag, &p.speed, &p.stpState, &p.stpRootPort)
	}); err != nil {
		return fail("the ports", err)
	}

	rows, _ = q.Query(ctx, `
		SELECT s.infrastructure_device_id, p.port, c.key FROM infrastructure_state s, jsonb_each(s.carries) c, jsonb_array_elements_text(c.value) p (port)
		WHERE s.org_id = $1 AND s.infrastructure_device_id = ANY ($2) AND EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.infrastructure_device_id = c.key AND `+inventory.InService("d")+`)`, orgID, ids)
	if in.carries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c mapCarry, err error) { return c, row.Scan(&c.device, &c.port, &c.other) }); err != nil {
		return fail("the forwarding tables", err)
	}

	rows, _ = q.Query(ctx, `
		SELECT false, n.infrastructure_device_id, n.port, n.protocol, coalesce(n.remote_device_id, ''), CASE WHEN n.remote_device_id IS NULL THEN n.remote_port ELSE n.remote_interface END,
			d.address_space_id, n.neighbor, n.system_name, n.description, n.mac, n.capabilities, n.addresses, n.first_seen, n.last_seen, n.current, coalesce((n.med ->> 'class')::integer, 0)
		FROM infrastructure_neighbors n JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE n.org_id = $1 AND n.infrastructure_device_id = ANY ($2)
		UNION ALL SELECT true, n.eye_id, n.interface, n.protocol, coalesce(o.id, ''),
			CASE WHEN o.id IS NULL THEN n.remote_port ELSE `+farPort+` END,
			x.space, n.neighbor, n.system_name, n.description, n.mac, n.capabilities, n.addresses, n.first_seen, n.last_seen, n.last_seen > $4, 0
		FROM eye_neighbors n JOIN eyes e USING (org_id, eye_id)
		CROSS JOIN LATERAL (SELECT `+eyeSpace+` AS space) x
		LEFT JOIN LATERAL (SELECT coalesce(
			(SELECT min(i.infrastructure_device_id) FROM (`+believedMACs+`) i WHERE i.mac = n.mac HAVING count(DISTINCT i.infrastructure_device_id) = 1),
			`+listedAndNamed+`,
			(SELECT min(i.infrastructure_device_id) FROM infrastructure_devices i WHERE i.org_id = $1 AND i.address_space_id = x.space AND i.address = ANY (n.addresses) AND `+inventory.InService("i")+`)) AS id) o ON true
		WHERE n.org_id = $1 AND e.site_id = ANY ($3)`, orgID, ids, sites, now.Add(-quietTalker))
	var macs, spaces []string
	if in.talkers, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (t mapTalker, err error) {
		var eye bool
		err = row.Scan(&eye, &t.device, &t.port, &t.protocol, &t.remote, &t.remotePort, &t.space, &t.id, &t.name, &t.says, &t.mac, &t.capabilities, &t.addresses, &t.first, &t.lastSeen, &t.current, &t.medClass)
		t.by = &apiv1.InfrastructureSuggestion_Sighting{}
		if eye {
			t.by.Eye = &apiv1.Named{Id: t.device}
		}
		if t.mac != nil && t.remote == "" {
			macs, spaces = append(macs, t.mac.String()), append(spaces, t.space)
		}
		return t, err
	}); err != nil {
		return fail("the neighbors", err)
	}

	rows, _ = q.Query(ctx, `
		SELECT e.eye_id, e.name, (SELECT h.received_at FROM eye_heartbeats h WHERE h.org_id = $1 AND h.eye_id = e.eye_id),
			EXISTS (SELECT 1 FROM eye_outages o WHERE o.org_id = $1 AND o.eye_id = e.eye_id AND o.ended_at IS NULL), s.site_id, s.name
		FROM eyes e JOIN sites s USING (org_id, site_id) WHERE e.org_id = $1 AND e.site_id = ANY ($2)`, orgID, sites)
	if _, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		d := mapDevice{eye: true, site: &apiv1.Named{}}
		err := row.Scan(&d.id, &d.name, &d.lastSeen, &d.stale, &d.site.Id, &d.site.Name)
		in.devices = append(in.devices, d)
		return struct{}{}, err
	}); err != nil {
		return fail("the eyes", err)
	}

	rows, _ = q.Query(ctx, `
		SELECT x.space, m.mac::text, d.device_id, coalesce(`+calledName+`, '') FROM (SELECT DISTINCT * FROM unnest($2::macaddr[], $3::text[]) x (mac, space)) x
		JOIN device_macs m ON m.org_id = $1 AND m.mac = x.mac AND m.address_space_id IN ('', x.space) JOIN devices d USING (org_id, device_id)
		WHERE d.status IN ('active', 'stale') ORDER BY m.address_space_id`, orgID, macs, spaces)
	var at mapMAC
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&at.space, &at.mac, &id, &name}, func() error {
		in.inventory[at] = &apiv1.Named{Id: id, Name: name}
		return nil
	}); err != nil {
		return fail("who the neighbors are", err)
	}
	return in, ids, nil
}

// countForMap reads how many devices are where at a site, and what its VLANs are called.
func countForMap(ctx context.Context, q db.Querier, orgID, siteID string, in *mapInput) error {
	rows, _ := q.Query(ctx, `
		WITH p AS MATERIALIZED (`+plugged+`$2)
		SELECT coalesce(infrastructure_device_id, ''), coalesce(port, ''), CASE grouping(vlan) WHEN 0 THEN vlan ELSE -1 END, count(DISTINCT device_id)
		FROM p GROUP BY GROUPING SETS ((infrastructure_device_id, port, vlan), (infrastructure_device_id, port), (infrastructure_device_id, vlan), (infrastructure_device_id), (vlan))`, orgID, siteID)
	var err error
	if in.counts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (c mapCount, err error) {
		return c, row.Scan(&c.device, &c.port, &c.vlan, &c.devices)
	}); err != nil {
		return fmt.Errorf("counting the devices for the map: %w", err)
	}

	rows, _ = q.Query(ctx, `SELECT v.infrastructure_device_id, v.vlan, v.name FROM infrastructure_vlans v JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
		WHERE v.org_id = $1 AND d.site_id = $2 AND `+inventory.InService("d")+``, orgID, siteID)
	var id, name string
	var vlan int
	if _, err := pgx.ForEachRow(rows, []any{&id, &vlan, &name}, func() error {
		if in.vlans[id] == nil {
			in.vlans[id] = map[int]string{}
		}
		in.vlans[id][vlan] = name
		return nil
	}); err != nil {
		return fmt.Errorf("reading the VLANs for the map: %w", err)
	}
	return nil
}
