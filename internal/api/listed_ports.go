package api

import (
	"cmp"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/encoding/protojson"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	defaultListed, maxListedPorts = 100, 500
	// portsAtATime is how many an export reads at once.
	portsAtATime = 5000
	// portStory is how many hosts or changes of a port come at once.
	portStory = 100
	// maxFreeDays is more than anybody has watched a port, and maxPortText longer than any name.
	maxFreeDays, maxPortText = 3650, 200
	// portsOutdated is how long a switch may not have told how its ports are, until that counts as how they were.
	portsOutdated = 24 * time.Hour
)

type portService struct{ *Server }

// The states that a port can be in, as they are in the queries below.
const stateOfPort = `CASE WHEN i.admin_status = 'down' THEN 3 WHEN i.oper_status IN ('up', 'dormant') THEN 1
	WHEN i.oper_status IN ('down', 'not_present', 'lower_layer_down') THEN 2 ELSE 0 END`

// portsWanted are the ports that somebody asks for. What's empty doesn't matter.
type portsWanted struct {
	orgID, siteID string
	// polled is the ID that a switch is polled under.
	polled, text string
	vlan         int32
	neighbor     string
	mismatches   []int32
	// freeSince is since when a port has to be free.
	freeSince *time.Time
	// errorsSince, if it's set, is since when it has to have had errors.
	errorsSince *time.Time
	state       int32
	// toldSince is since when a switch has to have told how its ports are, for that to be how they are now.
	toldSince time.Time
}

// These are about a port i. The member of a LAG g carries what the LAG does, and most switches only say it
// of the LAG. The other end of its cable is o, which can be the member of a LAG og.
//
// Each is looked up by its key, for one port after the other. That's what LIMIT is for: without statistics, Postgres
// guesses that there are few ports, and then compares each with all of them.
const (
	lagOfPort = `
		LEFT JOIN LATERAL (SELECT x.* FROM infrastructure_interfaces x WHERE x.org_id = $1 AND x.infrastructure_device_id = i.infrastructure_device_id AND x.name = i.lag LIMIT 1) g ON true`
	taggedOnPort   = `CASE WHEN g.name IS NULL THEN i.tagged_vlans ELSE g.tagged_vlans END`
	untaggedOnPort = `CASE WHEN g.name IS NULL THEN i.untagged_vlans ELSE g.untagged_vlans END`
	pvidOfPort     = `coalesce(g.pvid, i.pvid)`

	taggedOnOther   = `CASE WHEN og.name IS NULL THEN o.tagged_vlans ELSE og.tagged_vlans END`
	untaggedOnOther = `CASE WHEN og.name IS NULL THEN o.untagged_vlans ELSE og.untagged_vlans END`

	// The numbers are those of PortMismatch.
	mismatchesOfPort = `array_remove(ARRAY[
			CASE WHEN cardinality(` + taggedOnPort + `) + cardinality(` + untaggedOnPort + `) > 0 AND cardinality(` + taggedOnOther + `) + cardinality(` + untaggedOnOther + `) > 0
				AND (` + taggedOnPort + `, ` + untaggedOnPort + `) <> (` + taggedOnOther + `, ` + untaggedOnOther + `) THEN 1 END,
			CASE WHEN ` + stateOfPort + ` = 1 AND o.oper_status IN ('up', 'dormant') AND o.admin_status <> 'down' AND i.speed_bps > 0 AND o.speed_bps > 0 AND i.speed_bps <> o.speed_bps THEN 2 END,
			CASE WHEN (i.duplex, o.duplex) IN (('half', 'full'), ('full', 'half')) THEN 3 END], NULL)`
)

// otherEndOfPort finds the other end of a port's cable, o, and its switch od. Several neighbors on one mean that there's
// something in between. What's known of a switch that isn't in use any more is from back then, so there's nothing to
// compare with.
//
// It doesn't say IS NOT NULL about the remote device. There's an index for just those, by the other end,
// and without statistics Postgres would go through all of it for each port.
var otherEndOfPort = `
		LEFT JOIN LATERAL (SELECT min(n.remote_device_id) AS remote, min(n.remote_interface) AS port FROM infrastructure_neighbors n
			WHERE n.org_id = $1 AND n.infrastructure_device_id = i.infrastructure_device_id AND n.port = i.name AND n.current AND coalesce(n.remote_device_id, '') <> '' AND n.remote_interface <> ''
			HAVING count(DISTINCT (n.remote_device_id, n.remote_interface)) = 1) c ON true
		LEFT JOIN LATERAL (SELECT x.* FROM infrastructure_devices x WHERE c.remote IS NOT NULL AND x.org_id = $1 AND x.infrastructure_device_id = c.remote AND ` + inventory.InService("x") + ` LIMIT 1) od ON true
		LEFT JOIN LATERAL (SELECT x.* FROM infrastructure_interfaces x WHERE x.org_id = $1 AND x.infrastructure_device_id = od.infrastructure_device_id AND x.name = c.port AND x.physical LIMIT 1) o ON true
		LEFT JOIN LATERAL (SELECT x.* FROM infrastructure_interfaces x WHERE x.org_id = $1 AND x.infrastructure_device_id = o.infrastructure_device_id AND x.name = o.lag LIMIT 1) og ON true`

// sql makes the query for a page of ports, with how many there are in all. There's always at least one row,
// with the counts.
//
// Only switches in use count: the ports of one that was taken out of service stay the way that they were on its last day.
//
// With a filter for ends that don't match, a cable is there once, though both of its ends fit: by the one that comes first of
// those that the other filters leave. Whoever asks for a state gets it by an end in that state.
//
// It first finds out which ports are on the page, and only reads for that what somebody has asked for. What
// it takes to show them comes after that, by primary keys, and for those on the page alone. See
// TestIntegrationManyPorts for what that's worth.
func (w portsWanted) sql(start, size int) (string, []any) {
	args := []any{w.orgID}
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	toldSince := arg(w.toldSince)
	// Each end has its own last report. An explicitly disabled port stays disabled even if absent from a later report.
	asOf := func(interfaces, enabled, missing string) string {
		return "least(CASE WHEN " + interfaces + " < " + toldSince + " THEN " + interfaces + " END, CASE WHEN " + enabled + " AND " + missing + " < " + toldSince + " THEN " + missing + " END)"
	}
	// Order the page by the same keys as row_number so Postgres can stop numbering at the end of the page.
	const order = `since, lower(switch), switch, polled COLLATE "C", if_index, name COLLATE "C"`
	joins, conditions := "", ""
	and := func(condition string) { conditions += "\n\t\t\tAND " + condition }
	free, unsure, since := "true", "false", "NULL::timestamptz"
	// Which ports there are to list, what the other end of each is, and whether it's the end that stands for its cable.
	from, other, listed, once, onceInState := "fits", "NULL::text[]", "", "true", "true"
	if w.siteID != "" {
		and("d.site_id = " + arg(w.siteID))
	}
	if w.polled != "" {
		and("i.infrastructure_device_id = " + arg(w.polled))
	}
	if w.text != "" {
		a := "lower(" + arg(w.text) + ")"
		and("(position(" + a + " IN lower(i.name)) > 0 OR position(" + a + " IN lower(i.description)) > 0 OR position(" + a + " IN lower(i.alias)) > 0)")
	}
	if w.vlan != 0 || len(w.mismatches) > 0 {
		joins += lagOfPort
	}
	if w.vlan != 0 {
		a := arg(w.vlan)
		and("(" + a + " = ANY (" + taggedOnPort + ") OR " + a + " = ANY (" + untaggedOnPort + ") OR " + a + " = " + pvidOfPort + ")")
	}
	if w.neighbor != "" {
		a := "lower(" + arg(w.neighbor) + ")"
		// IS TRUE keeps Postgres from making a join of it, which can compare every port with every neighbor.
		and(`(EXISTS (SELECT 1 FROM infrastructure_neighbors n WHERE n.org_id = $1 AND n.infrastructure_device_id = i.infrastructure_device_id AND n.port = i.name AND n.current
				AND (position(` + a + ` IN lower(n.system_name)) > 0 OR position(` + a + ` IN n.mac::text) > 0))) IS TRUE`)
	}
	if len(w.mismatches) > 0 {
		joins += otherEndOfPort
		and(mismatchesOfPort + " && " + arg(w.mismatches))
		other = "ARRAY[o.infrastructure_device_id, o.name]"
		// The two ends of a cable name the same two ports. One whose other end sees somebody else there is by itself.
		firstOf := func(more string) string {
			return "row_number() OVER (PARTITION BY least(ARRAY[polled, name], other), greatest(ARRAY[polled, name], other), free" + more + ` ORDER BY lower(switch), switch, polled COLLATE "C", if_index, name COLLATE "C") = 1`
		}
		from, once, onceInState = "listed", "once", "once_in_state"
		listed = `
	listed AS MATERIALIZED (SELECT *, ` + firstOf("") + ` AS once, ` + firstOf(", state") + ` AS once_in_state FROM fits),`
	}
	if w.errorsSince != nil {
		// Only a few have any, so it begins with those, and doesn't look for each port.
		joins += `
		JOIN (SELECT x.infrastructure_device_id, x.port, sum(x.errors) AS errors FROM port_errors x WHERE x.org_id = $1 AND x.day >= ` + arg(w.errorsSince.Format(time.DateOnly)) + `::date
			GROUP BY 1, 2 HAVING sum(x.errors) > 0) er ON er.infrastructure_device_id = i.infrastructure_device_id AND er.port = i.name`
		since = "-er.errors"
	}
	if w.freeSince != nil {
		joins += `
		LEFT JOIN port_states st ON st.org_id = $1 AND st.infrastructure_device_id = i.infrastructure_device_id AND st.port = i.name`
		// Somebody could have plugged something in since a switch went quiet, or since it stopped to say how this port is.
		joins += `
		LEFT JOIN infrastructure_state told ON told.org_id = $1 AND told.infrastructure_device_id = d.infrastructure_device_id`
		a, now := arg(*w.freeSince), "coalesce(told.interfaces_at >= "+toldSince+", false) AND coalesce(st.missing_since >= "+toldSince+", true)"
		and(stateOfPort + " = 2")
		free, since = "coalesce(st.link_by <= "+a+" AND ("+now+"), false)", "st.link_by"
		unsure = "(st.link_by IS NULL OR st.link_by <= " + a + " AND NOT (" + now + ") OR st.link_by > " + a + " AND (st.link_after IS NULL OR st.link_after < " + a + "))"
	}
	wanted := "free AND " + once
	if w.state != 0 {
		wanted = "free AND " + onceInState + " AND state = " + arg(w.state)
	}
	return `
	WITH fits AS MATERIALIZED (
		SELECT i.infrastructure_device_id AS polled, i.name, coalesce(i.lag, '') AS lag, i.if_index, d.name AS switch, ` + stateOfPort + ` AS state, ` + free + ` AS free, ` + unsure + ` AS unsure, ` + since + ` AS since, ` + other + ` AS other
		FROM infrastructure_interfaces i
		JOIN infrastructure_devices d ON d.org_id = $1 AND d.infrastructure_device_id = i.infrastructure_device_id AND ` + inventory.InService("d") + joins + `
		WHERE i.org_id = $1 AND i.physical` + conditions + `),` + listed + `
	counts AS (SELECT count(*) FILTER (WHERE ` + wanted + `) AS total, count(*) FILTER (WHERE free AND ` + onceInState + ` AND state = 1) AS up, count(*) FILTER (WHERE free AND ` + onceInState + ` AND state = 2) AS down,
		count(*) FILTER (WHERE free AND ` + onceInState + ` AND state = 3) AS off, count(*) FILTER (WHERE unsure) AS unsure FROM ` + from + `),
	page AS MATERIALIZED (SELECT f.*, row_number() OVER (ORDER BY ` + order + `) AS n
		FROM ` + from + ` f WHERE ` + wanted + ` ORDER BY ` + order + ` OFFSET ` + strconv.Itoa(start) + ` LIMIT ` + strconv.Itoa(size) + `)
	SELECT k.total, k.up, k.down, k.off, k.unsure, p.polled, coalesce(w.device_id, ''), w.name, s.site_id, s.name, i.name, i.description, i.alias, p.lag, i.admin_status, i.oper_status, i.speed_bps::text, i.duplex,
		i.role, i.role_reason, coalesce(t.device_id, ''), coalesce(t.name, ''), ` + pvidOfPort + `, ` + taggedOnPort + `, ` + untaggedOnPort + `, p.state,
		st.link_after, st.link_by, coalesce(st.link_basis, ''), st.enabled_after, st.enabled_by, st.first_read,
		coalesce(od.device_id, ''), coalesce(od.name, ''), coalesce(o.name, ''), coalesce(o.oper_status, ''), coalesce(o.speed_bps, 0)::text, coalesce(o.duplex, ''),
		` + taggedOnOther + `, ` + untaggedOnOther + `, ` + mismatchesOfPort + `,
		h.mac::text, coalesce(h.vlan, 0), h.since, h.ended_at, CASE WHEN h.current THEN greatest(h.last_seen, x.forwarding_at) ELSE h.last_seen END, coalesce(h.current, false),
		coalesce(d.device_id, ''), coalesce(` + calledName + `, ''), coalesce(here.devices, 0),
		` + asOf("x.interfaces_at", "p.state <> 3", "st.missing_since") + `,
		` + asOf("ox.interfaces_at", "o.admin_status <> 'down'", "ost.missing_since") + `
	FROM counts k LEFT JOIN page p ON true
	LEFT JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = p.polled AND i.name = p.name
	LEFT JOIN infrastructure_devices w ON w.org_id = $1 AND w.infrastructure_device_id = p.polled
	LEFT JOIN sites s ON s.org_id = $1 AND s.site_id = w.site_id
	LEFT JOIN port_states st ON st.org_id = $1 AND st.infrastructure_device_id = p.polled AND st.port = p.name` + lagOfPort + otherEndOfPort + `
	LEFT JOIN infrastructure_devices t ON t.org_id = $1 AND t.infrastructure_device_id = i.leads_to
	LEFT JOIN infrastructure_state x ON x.org_id = $1 AND x.infrastructure_device_id = p.polled
	LEFT JOIN infrastructure_state ox ON ox.org_id = $1 AND ox.infrastructure_device_id = o.infrastructure_device_id
	LEFT JOIN LATERAL (SELECT ps.missing_since FROM port_states ps WHERE ps.org_id = $1 AND ps.infrastructure_device_id = o.infrastructure_device_id AND ps.port = o.name LIMIT 1) ost ON true
	LEFT JOIN LATERAL (` + hostsOfPort + ` ORDER BY current DESC, last_seen DESC, mac, vlan LIMIT 1) h ON true
	LEFT JOIN LATERAL (SELECT count(DISTINCT coalesce(m.device_id, h.mac::text)) AS devices FROM locations h LEFT JOIN LATERAL (` + whoseMAC + `) m ON true
		WHERE h.org_id = $1 AND h.infrastructure_device_id = p.polled AND h.port = coalesce(nullif(p.lag, ''), p.name) AND h.current) here ON true
	LEFT JOIN LATERAL (` + whoseMAC + `) m ON true
	LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = m.device_id
	ORDER BY p.n`, args
}

// hostsOfPort are those that are and were on a port p. One that turned out to be behind another switch
// was never there, and neither was a switch's own address.
var hostsOfPort = `
	SELECT mac, vlan, since, NULL::timestamptz AS ended_at, last_seen, current FROM locations
		WHERE org_id = $1 AND infrastructure_device_id = p.polled AND port = coalesce(nullif(p.lag, ''), p.name)
	UNION ALL SELECT mac, vlan, since, ended_at, last_seen, false FROM location_history
		WHERE org_id = $1 AND infrastructure_device_id = ANY (` + inventory.SameSwitch("p.polled") + `) AND port = coalesce(nullif(p.lag, ''), p.name) AND end_reason NOT IN ('infrastructure', 'rewired')`

// whoseMAC is the device that a host's MAC address h belongs to now, where the switch w is.
const whoseMAC = `SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = h.mac AND m.address_space_id IN ('', w.address_space_id) ORDER BY m.address_space_id DESC LIMIT 1`

// siteIs refuses a site that isn't there. None at all is fine.
func (s *Server) siteIs(ctx context.Context, orgID, siteID string) error {
	if siteID == "" {
		return nil
	}
	var is bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sites WHERE org_id = $1 AND site_id = $2)`, orgID, siteID).Scan(&is); err != nil {
		return fmt.Errorf("looking for a site: %w", err)
	}
	if !is {
		return refuse(connect.CodeNotFound, "there's no such site")
	}
	return nil
}

// portFilter checks what somebody asks for.
func (s *Server) portFilter(ctx context.Context, r *apiv1.ListPortsRequest) (w portsWanted, err error) {
	orgID := caller(ctx).orgID
	if err := s.siteIs(ctx, orgID, r.GetSiteId()); err != nil {
		return w, err
	}
	polled := ""
	if r.GetDeviceId() != "" {
		if polled, err = s.polledSwitch(ctx, orgID, r.GetDeviceId()); err != nil {
			return w, err
		}
	}
	mismatches := []int32{}
	for _, m := range r.GetMismatches() {
		if m == apiv1.PortMismatch_PORT_MISMATCH_UNSPECIFIED || apiv1.PortMismatch_name[int32(m)] == "" {
			return w, refuse(connect.CodeInvalidArgument, "two ends can differ in their VLAN, speed or duplex mode")
		}
		mismatches = append(mismatches, int32(m))
	}
	switch {
	case apiv1.PortState_name[int32(r.GetState())] == "":
		return w, refuse(connect.CodeInvalidArgument, "there's no such state")
	case r.GetVlan() > 4094:
		return w, refuse(connect.CodeInvalidArgument, "a VLAN is a number from 1 to 4094")
	case r.GetFreeDays() > maxFreeDays:
		return w, refuse(connect.CodeInvalidArgument, "a port can be free for %d days at most", maxFreeDays)
	case len(r.GetText()) > maxPortText || len(r.GetNeighbor()) > maxPortText:
		return w, refuse(connect.CodeInvalidArgument, "that text is too long")
	}
	var free, errorsSince *time.Time
	if r.GetWithErrors() {
		at := yesterday(s.now())
		errorsSince = &at
	}
	if days := r.GetFreeDays(); days > 0 {
		at := s.now().Add(-time.Duration(days) * 24 * time.Hour)
		free = &at
	}
	return portsWanted{
		orgID: orgID, siteID: r.GetSiteId(), polled: polled, text: stored(r.GetText()), vlan: int32(r.GetVlan()), neighbor: stored(r.GetNeighbor()), //nolint:gosec // it's checked above
		mismatches: mismatches, freeSince: free, errorsSince: errorsSince, state: int32(r.GetState()), toldSince: s.now().Add(-portsOutdated),
	}, nil
}

// stored is a text as it could be in the database, which can't have a zero byte, or anything that isn't UTF-8.
func stored(text string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(strings.TrimSpace(text), "\uFFFD"), "\x00", "\uFFFD")
}

// polledSwitch returns the ID that a switch is polled under, by its ID as a device.
func (s *Server) polledSwitch(ctx context.Context, orgID, deviceID string) (string, error) {
	id, err := resolve(ctx, s.pool, orgID, deviceID)
	if err != nil {
		return "", err
	}
	var polled string
	err = s.pool.QueryRow(ctx, `SELECT infrastructure_device_id FROM infrastructure_devices WHERE org_id = $1 AND device_id = $2`, orgID, id).Scan(&polled)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", refuse(connect.CodeNotFound, "this device isn't a switch that's polled")
	}
	if err != nil {
		return "", fmt.Errorf("looking for a switch: %w", err)
	}
	return polled, nil
}

// startOf reads a cursor, which is how many come before.
func startOf(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(cursor)
	if err != nil || n <= 0 || n > 10_000_000 {
		return 0, refuse(connect.CodeInvalidArgument, "that cursor isn't from this list")
	}
	return n, nil
}

// ListPorts implements the service.
func (s portService) ListPorts(ctx context.Context, req *connect.Request[apiv1.ListPortsRequest]) (*connect.Response[apiv1.ListPortsResponse], error) {
	wanted, err := s.portFilter(ctx, req.Msg)
	if err != nil {
		return nil, err
	}
	start, err := startOf(req.Msg.GetCursor())
	if err != nil {
		return nil, err
	}
	resp, err := s.listPorts(ctx, s.pool, wanted, start, int(cmp.Or(min(req.Msg.GetPageSize(), maxListedPorts), defaultListed)))
	if err != nil {
		return nil, err
	}
	resp.ExportLimit = uint32(s.cfg.ExportLimit) //nolint:gosec // New has checked it
	return connect.NewResponse(resp), nil
}

func (s *Server) listPorts(ctx context.Context, q db.Querier, wanted portsWanted, start, size int) (*apiv1.ListPortsResponse, error) {
	sql, args := wanted.sql(start, size)
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("listing ports: %w", err)
	}
	resp := &apiv1.ListPortsResponse{}
	byPort := map[string]map[string]*apiv1.GetSwitchResponse_Port{}
	_, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
		var polled, deviceID, name, siteID, site, port, description, alias, lag, admin, oper, speed, duplex, role, reason *string
		var leadsID, leadsName, basis, otherID, otherSwitch, otherPort, otherStatus, otherSpeed, otherDuplex, hostID, hostName string
		var hostMAC *string
		var pvid *uint32
		var tagged, untagged, otherTagged, otherUntagged []uint32
		var state *int32
		var differ []int32
		var after, by, enabledAfter, enabledBy, first, since, ended, seen, asOf, otherAsOf *time.Time
		var vlan, here uint32
		var current bool
		if err := row.Scan(&resp.Total, &resp.Up, &resp.Down, &resp.SwitchedOff, &resp.Unsure, &polled, &deviceID, &name, &siteID, &site, &port, &description, &alias, &lag, &admin, &oper, &speed, &duplex,
			&role, &reason, &leadsID, &leadsName, &pvid, &tagged, &untagged, &state, &after, &by, &basis, &enabledAfter, &enabledBy, &first,
			&otherID, &otherSwitch, &otherPort, &otherStatus, &otherSpeed, &otherDuplex, &otherTagged, &otherUntagged, &differ,
			&hostMAC, &vlan, &since, &ended, &seen, &current, &hostID, &hostName, &here, &asOf, &otherAsOf); err != nil || polled == nil {
			return struct{}{}, err // there are only the counts
		}
		p := &apiv1.GetSwitchResponse_Port{
			Name: *port, Description: *description, Alias: *alias, Physical: true, Lag: *lag, AdminStatus: *admin, Status: *oper, Duplex: *duplex, Pvid: pvid, TaggedVlans: tagged, UntaggedVlans: untagged,
			Role: portRoles[*role], RoleReason: *reason, LinkSince: sinceWhen(after, by, basis), AdminStatusSince: sinceWhen(enabledAfter, enabledBy, "first"), AttachedCount: here,
		}
		if _, err := fmt.Sscan(*speed, &p.SpeedBps); err != nil {
			return struct{}{}, fmt.Errorf("the speed of a port: %w", err)
		}
		if leadsID != "" {
			p.LeadsTo = &apiv1.Named{Id: leadsID, Name: leadsName}
		}
		x := &apiv1.ListedPort{Switch: &apiv1.Named{Id: *deviceID, Name: *name}, Site: &apiv1.Named{Id: *siteID, Name: *site}, Port: p, State: apiv1.PortState(*state), WatchedSince: timestamp(first), AsOf: timestamp(asOf)}
		if *deviceID != "" {
			x.Query = with("switch", *deviceID) + " " + with("switch.port", cmp.Or(*lag, *port))
		}
		for _, m := range differ {
			x.Mismatches = append(x.Mismatches, apiv1.PortMismatch(m))
		}
		if otherPort != "" {
			x.OtherEnd = &apiv1.ListedPort_OtherEnd{Port: portRef(otherID, otherSwitch, otherPort), Status: otherStatus, Duplex: otherDuplex, TaggedVlans: otherTagged, UntaggedVlans: otherUntagged, AsOf: timestamp(otherAsOf)}
			if _, err := fmt.Sscan(otherSpeed, &x.OtherEnd.SpeedBps); err != nil {
				return struct{}{}, fmt.Errorf("the speed of a port: %w", err)
			}
		}
		if hostMAC != nil {
			x.LastHost = portHost(hostID, hostName, *hostMAC, vlan, since, ended, seen, current)
		}
		if byPort[*polled] == nil {
			byPort[*polled] = map[string]*apiv1.GetSwitchResponse_Port{}
		}
		byPort[*polled][*port] = p
		resp.Ports = append(resp.Ports, x)
		return struct{}{}, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing ports: %w", err)
	}
	if next := start + len(resp.GetPorts()); len(resp.GetPorts()) == size && next < int(resp.GetTotal()) {
		resp.NextCursor = strconv.Itoa(next)
	}
	ids := make([]string, 0, len(byPort))
	for id := range byPort {
		ids = append(ids, id)
	}
	neighbors, err := s.neighborsOn(ctx, q, wanted.orgID, func(id, port string) bool { return byPort[id][port] != nil }, ids...)
	if err != nil {
		return nil, err
	}
	var all []onSwitch
	for id, ports := range byPort {
		for name, p := range ports {
			p.Neighbors = neighbors[id][name]
			all = append(all, onSwitch{id, name})
		}
	}
	if err := s.pluggedIn(ctx, q, wanted.orgID, byPort); err != nil {
		return nil, err
	}
	known, err := s.portHealth(ctx, wanted.orgID, all)
	if err != nil {
		return nil, err
	}
	for at, h := range known {
		p := byPort[at.polled][at.port]
		p.Errors, p.Power = h.errors, h.power
	}
	return resp, nil
}

func portHost(id, name, mac string, vlan uint32, since, ended, seen *time.Time, current bool) *apiv1.PortHost {
	h := &apiv1.PortHost{Device: &apiv1.Named{Id: id, Name: name}, Mac: mac, From: timestamp(since), To: timestamp(ended), LastSeenAt: timestamp(seen), Current: current}
	if vlan != 0 {
		h.Vlan = &vlan
	}
	return h
}

// ListPortHosts implements the service.
func (s portService) ListPortHosts(ctx context.Context, req *connect.Request[apiv1.ListPortHostsRequest]) (*connect.Response[apiv1.ListPortHostsResponse], error) {
	orgID := caller(ctx).orgID
	polled, err := s.polledSwitch(ctx, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	start, err := startOf(req.Msg.GetCursor())
	if err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		WITH p AS (SELECT $2::text AS polled, $3::text AS name, coalesce((SELECT lag FROM infrastructure_interfaces WHERE org_id = $1 AND infrastructure_device_id = $2 AND name = $3), '') AS lag),
		h AS (SELECT x.* FROM p, LATERAL (`+hostsOfPort+`) x ORDER BY ended_at DESC NULLS FIRST, current DESC, last_seen DESC, mac, vlan, since OFFSET $4 LIMIT $5)
		SELECT h.mac::text, h.vlan, h.since, h.ended_at, CASE WHEN h.current THEN greatest(h.last_seen, x.forwarding_at) ELSE h.last_seen END, h.current, coalesce(d.device_id, ''), coalesce(`+calledName+`, '')
		FROM h JOIN infrastructure_devices w ON w.org_id = $1 AND w.infrastructure_device_id = $2
		LEFT JOIN infrastructure_state x ON x.org_id = $1 AND x.infrastructure_device_id = $2
		LEFT JOIN LATERAL (`+whoseMAC+`) o ON true
		LEFT JOIN devices d ON d.org_id = $1 AND d.device_id = o.device_id
		ORDER BY h.ended_at DESC NULLS FIRST, h.current DESC, h.last_seen DESC, h.mac, h.vlan, h.since`, orgID, polled, stored(req.Msg.GetPort()), start, portStory+1)
	if err != nil {
		return nil, fmt.Errorf("reading who was on a port: %w", err)
	}
	resp := &apiv1.ListPortHostsResponse{}
	if resp.Hosts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.PortHost, error) {
		var mac, id, name string
		var vlan uint32
		var since, ended, seen *time.Time
		var current bool
		err := row.Scan(&mac, &vlan, &since, &ended, &seen, &current, &id, &name)
		return portHost(id, name, mac, vlan, since, ended, seen, current), err
	}); err != nil {
		return nil, fmt.Errorf("reading who was on a port: %w", err)
	}
	if len(resp.GetHosts()) > portStory {
		resp.Hosts, resp.NextCursor = resp.GetHosts()[:portStory], strconv.Itoa(start+portStory)
	}
	return connect.NewResponse(resp), nil
}

// ListPortChanges implements the service.
func (s portService) ListPortChanges(ctx context.Context, req *connect.Request[apiv1.ListPortChangesRequest]) (*connect.Response[apiv1.ListPortChangesResponse], error) {
	orgID := caller(ctx).orgID
	polled, err := s.polledSwitch(ctx, orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	start, err := startOf(req.Msg.GetCursor())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListPortChangesResponse{}
	port := stored(req.Msg.GetPort())
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(sum(left_out), 0) FROM port_changes WHERE org_id = $1 AND infrastructure_device_id = ANY (`+inventory.SameSwitch("$2::text")+`) AND port = $3`, orgID, polled, port).Scan(&resp.LeftOut); err != nil {
		return nil, fmt.Errorf("reading the changes of a port: %w", err)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT x.what, t.at - x.unsure * interval '1 second', t.at FROM port_changes c, unnest(c.at, c.unsure, c.what) WITH ORDINALITY AS x (at, unsure, what, n),
			LATERAL (SELECT (c.month::timestamp AT TIME ZONE 'UTC') + x.at * interval '1 second' AS at) t
		WHERE c.org_id = $1 AND c.infrastructure_device_id = ANY (`+inventory.SameSwitch("$2::text")+`) AND c.port = $3 ORDER BY c.month DESC, x.n DESC OFFSET $4 LIMIT $5`, orgID, polled, port, start, portStory+1)
	if err != nil {
		return nil, fmt.Errorf("reading the changes of a port: %w", err)
	}
	if resp.Changes, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.PortChange, error) {
		var what int32
		var after, by time.Time
		err := row.Scan(&what, &after, &by)
		return &apiv1.PortChange{What: apiv1.PortChange_What(what), Since: &apiv1.Since{After: timestamp(&after), By: timestamp(&by)}}, err
	}); err != nil {
		return nil, fmt.Errorf("reading the changes of a port: %w", err)
	}
	if len(resp.GetChanges()) > portStory {
		resp.Changes, resp.NextCursor = resp.GetChanges()[:portStory], strconv.Itoa(start+portStory)
	}
	return connect.NewResponse(resp), nil
}

// ---------------------------------------------------------------- as a file

var portColumns = []string{
	"switch_id", "switch", "site", "port", "description", "alias", "state", "since_after", "since_by", "since_basis", "watched_since", "speed_bps", "duplex", "lag", "untagged_vlans", "tagged_vlans",
	"neighbors", "other_switch", "other_port", "other_speed_bps", "other_duplex", "differ", "last_device_id", "last_device", "last_mac_address", "last_seen", "devices_now", "as_of", "pvid",
	"errors_since_yesterday", "damaged_since_yesterday", "power_milliwatts", "power_class", "other_as_of",
}

// lowerName is what an enum's value is called in a file, such as switched_off.
func lowerName(e fmt.Stringer, prefix string) string {
	name := strings.ToLower(strings.TrimPrefix(e.String(), prefix))
	if name == "unspecified" {
		return ""
	}
	return name
}

func portRow(x *apiv1.ListedPort) []string {
	p := x.GetPort()
	numbers := func(list []uint32) string {
		out := make([]string, len(list))
		for i, n := range list {
			out[i] = strconv.FormatUint(uint64(n), 10)
		}
		return several(out)
	}
	at := func(t interface{ AsTime() time.Time }, is bool) string {
		if !is {
			return ""
		}
		return when(t.AsTime())
	}
	var neighbors, differ []string
	for i, n := range p.GetNeighbors() {
		// Many say it over LLDP and CDP. Two that are called the same have different MAC addresses.
		name := cmp.Or(n.GetName(), n.GetMac())
		same := slices.ContainsFunc(p.GetNeighbors()[:i], func(o *apiv1.Neighbor) bool {
			return cmp.Or(o.GetName(), o.GetMac()) == name && (o.GetMac() == "" || n.GetMac() == "" || o.GetMac() == n.GetMac())
		})
		if !same {
			neighbors = append(neighbors, name)
		}
	}
	for _, m := range x.GetMismatches() {
		differ = append(differ, lowerName(m, "PORT_MISMATCH_"))
	}
	since, host := p.GetLinkSince(), x.GetLastHost()
	row := []string{
		x.GetSwitch().GetId(), x.GetSwitch().GetName(), x.GetSite().GetName(), p.GetName(), p.GetDescription(), p.GetAlias(), lowerName(x.GetState(), "PORT_STATE_"),
		at(since.GetAfter(), since.GetAfter() != nil), at(since.GetBy(), since.GetBy() != nil), lowerName(since.GetBasis(), "BASIS_"), at(x.GetWatchedSince(), x.GetWatchedSince() != nil),
		strconv.FormatUint(p.GetSpeedBps(), 10), p.GetDuplex(), p.GetLag(), numbers(p.GetUntaggedVlans()), numbers(p.GetTaggedVlans()), several(neighbors), "", "", "", "", several(differ),
		host.GetDevice().GetId(), host.GetDevice().GetName(), host.GetMac(), at(host.GetLastSeenAt(), host.GetLastSeenAt() != nil),
		strconv.FormatUint(uint64(p.GetAttachedCount()), 10), at(x.GetAsOf(), x.GetAsOf() != nil), "", "", "", "", "",
	}
	last := len(row) - 5
	if p.Pvid != nil {
		row[last] = strconv.FormatUint(uint64(p.GetPvid()), 10)
	}
	if e := p.GetErrors(); e != nil {
		row[last+1], row[last+2] = strconv.FormatUint(e.GetCount(), 10), strconv.FormatUint(e.GetDamaged(), 10)
	}
	if w := p.GetPower(); w != nil {
		for i, n := range []*uint32{w.Milliwatts, w.Class} {
			if n != nil {
				row[last+3+i] = strconv.FormatUint(uint64(*n), 10)
			}
		}
	}
	if o := x.GetOtherEnd(); o != nil {
		row[17], row[18], row[19], row[20] = o.GetPort().GetDevice().GetName(), o.GetPort().GetPort(), strconv.FormatUint(o.GetSpeedBps(), 10), o.GetDuplex()
	}
	return append(row, at(x.GetOtherEnd().GetAsOf(), x.GetOtherEnd().GetAsOf() != nil))
}

// portFile writes a list of ports in one of the formats.
type portFile struct {
	name, contentType string
	begin             func(more bool) error
	write             func(x *apiv1.ListedPort) error
	end               func() error
}

func newPortFile(w io.Writer, format string) (*portFile, error) {
	switch format {
	case "csv":
		out := csv.NewWriter(w)
		row := func(cells []string) error {
			safe := make([]string, len(cells))
			for i, c := range cells {
				safe[i] = harmless(c)
			}
			return out.Write(safe)
		}
		return &portFile{"csv", "text/csv; charset=utf-8", func(bool) error { return row(portColumns) }, func(x *apiv1.ListedPort) error { return row(portRow(x)) }, func() error {
			out.Flush()
			return out.Error()
		}}, nil
	case "json":
		separator := "\n"
		return &portFile{"json", "application/json", func(more bool) error {
			_, err := fmt.Fprintf(w, `{"more":%t,"ports":[`, more)
			return err
		}, func(x *apiv1.ListedPort) error {
			raw, err := protojson.MarshalOptions{UseProtoNames: true}.Marshal(x)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(w, "%s%s", separator, raw)
			separator = ",\n"
			return err
		}, func() error {
			_, err := io.WriteString(w, "\n]}\n")
			return err
		}}, nil
	}
	return nil, refuse(connect.CodeInvalidArgument, "the format is either csv or json")
}

// portsInURL reads the same filters as ListPorts has from a URL.
func portsInURL(r *http.Request) (*apiv1.ListPortsRequest, error) {
	out := &apiv1.ListPortsRequest{SiteId: r.FormValue("site_id"), DeviceId: r.FormValue("device_id"), Text: r.FormValue("text"), Neighbor: r.FormValue("neighbor")}
	for name, to := range map[string]*uint32{"free_days": &out.FreeDays, "vlan": &out.Vlan} {
		if text := r.FormValue(name); text != "" {
			n, err := strconv.ParseUint(text, 10, 32)
			if err != nil {
				return nil, refuse(connect.CodeInvalidArgument, "%s is a number", name)
			}
			*to = uint32(n)
		}
	}
	out.WithErrors = r.FormValue("with_errors") == "true"
	if text := r.FormValue("state"); text != "" {
		n, ok := apiv1.PortState_value["PORT_STATE_"+strings.ToUpper(text)]
		if !ok {
			return nil, refuse(connect.CodeInvalidArgument, "a port is up, down or switched_off")
		}
		out.State = apiv1.PortState(n)
	}
	for _, text := range r.Form["mismatches"] {
		out.Mismatches = append(out.Mismatches, apiv1.PortMismatch(apiv1.PortMismatch_value["PORT_MISMATCH_"+strings.ToUpper(text)]))
	}
	return out, nil
}

// exportPorts serves a list of ports as a file.
func (s *Server) exportPorts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), exportTime)
	defer cancel()
	began := false
	fail := func(err error) { s.exportFailed(ctx, w, began, err) }
	asked, err := portsInURL(r)
	if err != nil {
		fail(err)
		return
	}
	wanted, err := s.portFilter(ctx, asked)
	if err != nil {
		fail(err)
		return
	}
	file, err := newPortFile(w, r.FormValue("format"))
	if err != nil {
		fail(err)
		return
	}
	done, err := s.startExport(ctx)
	if err != nil {
		fail(err)
		return
	}
	defer done()
	// The list comes from the database a part at a time. All of them are of the same moment, or a port could be in it twice, or
	// be missing.
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		fail(fmt.Errorf("listing ports: %w", err))
		return
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()

	response := http.NewResponseController(w)
	for written, limit := 0, s.cfg.ExportLimit; ; {
		if err := response.SetWriteDeadline(time.Now().Add(exportStall)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			fail(err)
			return
		}
		page, err := s.listPorts(ctx, tx, wanted, written, min(portsAtATime, limit-written))
		if err != nil {
			fail(err)
			return
		}
		if !began {
			total := int(page.GetTotal())
			if err := s.logExport(ctx, facts{"format": file.name, "per": "port", "ports": strconv.Itoa(min(total, limit))}); err != nil {
				fail(err)
				return
			}
			s.exportHeaders(w, file.contentType, "panoptes-ports", file.name)
			began = true
			if err := file.begin(total > limit); err != nil {
				fail(err)
				return
			}
		}
		for _, x := range page.GetPorts() {
			if err := file.write(x); err != nil {
				fail(err)
				return
			}
		}
		if written += len(page.GetPorts()); page.GetNextCursor() == "" || written >= limit {
			if err := file.end(); err != nil {
				fail(err)
				return
			}
			s.log.InfoContext(ctx, "exported a list of ports", "ports", written, "format", file.name, "by", caller(ctx).id)
			return
		}
	}
}
