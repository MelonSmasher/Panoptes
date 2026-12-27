package api

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/connected"
)

type connectionService struct{ *Server }

const (
	// shownTimes and mostTimes are how many times a page shows at first, and at the most.
	shownTimes, mostTimes = 20, 200
	// personTimes is how many times of a person's own devices are looked at, the newest first, and how many of their days on others. personMACs is of
	// how many own addresses.
	personTimes, personMACs = 1000, 500
	// shownPlaces is how many places of a time are listed.
	shownPlaces = 10
)

func timesAsked(limit uint32) int {
	if limit == 0 {
		return shownTimes
	}
	return int(min(limit, mostTimes))
}

// ListDeviceConnections implements the service.
func (s connectionService) ListDeviceConnections(ctx context.Context, req *connect.Request[apiv1.ListDeviceConnectionsRequest]) (*connect.Response[apiv1.ListDeviceConnectionsResponse], error) {
	who := caller(ctx)
	id, err := resolve(ctx, s.pool, who.orgID, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, `SELECT DISTINCT mac::text FROM device_macs WHERE org_id = $1 AND device_id = $2 ORDER BY 1`, who.orgID, id)
	macs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("reading a device's MAC addresses: %w", err)
	}
	limit, now := timesAsked(req.Msg.GetLimit()), s.now()
	times, err := connected.List(ctx, s.pool, identity.OrgID(who.orgID), macs, now, limit+1)
	if err != nil {
		return nil, err
	}
	resp := &apiv1.ListDeviceConnectionsResponse{More: len(times) > limit}
	list, within, err := s.placeTimes(ctx, who.orgID, times[:min(len(times), limit)], now)
	if err != nil {
		return nil, err
	}
	for _, c := range list {
		if who.role != roleAdmin {
			c.People = nil
		}
		resp.Connections = append(resp.Connections, c.Connection)
	}
	resp.Within = within
	return connect.NewResponse(resp), nil
}

// ListPersonConnections implements the service.
func (s connectionService) ListPersonConnections(ctx context.Context, req *connect.Request[apiv1.ListPersonConnectionsRequest]) (*connect.Response[apiv1.ListPersonConnectionsResponse], error) {
	org, account, name, now := caller(ctx).orgID, req.Msg.GetAccountId(), req.Msg.GetName(), s.now()
	if account == "" && name == "" {
		return nil, refuse(connect.CodeInvalidArgument, "it doesn't say whose times to list")
	}
	// The devices that are theirs, with since when. The ones that were seen last come first.
	rows, _ := s.pool.Query(ctx, `
		WITH maybe AS (`+chosenFor(`c.person <> '' AND c.person = $2 OR c.person = '' AND lower(c.value) = lower($3)`)+`
				UNION SELECT device_id FROM device_whose WHERE org_id = $1 AND person <> '' AND person = $2),
			theirs AS (SELECT n.device_id, CASE WHEN n.person_chosen OR coalesce(w.at_least, false) THEN 'epoch' ELSE coalesce(w.since::timestamp AT TIME ZONE 'UTC', 'epoch') END AS since
				FROM maybe m JOIN device_whose_now n ON n.org_id = $1 AND n.device_id = m.device_id LEFT JOIN device_whose w ON w.org_id = n.org_id AND w.device_id = n.device_id
				WHERE n.person <> '' AND n.person = $2 OR n.person = '' AND lower(n.account) = lower($3))
		SELECT m.mac::text, min(t.since) FROM theirs t JOIN device_macs m ON m.org_id = $1 AND m.device_id = t.device_id JOIN devices v ON v.org_id = $1 AND v.device_id = m.device_id
		GROUP BY m.mac ORDER BY max(v.last_seen) DESC, m.mac LIMIT $4`, org, account, name, personMACs)
	theirs := map[string]time.Time{}
	macs := []string{} // for Postgres, none isn't the same as NULL
	var mac string
	var since time.Time
	if _, err := pgx.ForEachRow(rows, []any{&mac, &since}, func() error {
		macs, theirs[mac] = append(macs, mac), since
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing a person's devices: %w", err)
	}
	times, err := connected.List(ctx, s.pool, identity.OrgID(org), macs, now, personTimes)
	if err != nil {
		return nil, err
	}
	// On any other device, only those that they have signed in around. There can be hundreds of them, as with a help desk's account, each with
	// thousands of times of other people.
	rows, _ = s.pool.Query(ctx, `SELECT mac::text, min(first_at), max(last_at) FROM signin_servers JOIN signin_days USING (org_id, server_id) WHERE org_id = $1 AND kind = 'person' AND identity_key = $2 AND $2 <> '' AND NOT mac = ANY ($3::text[]::macaddr[])
		GROUP BY mac, day ORDER BY max(last_at) DESC, mac LIMIT $4`, org, account, macs, personTimes)
	stretches, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connected.Stretch])
	if err != nil {
		return nil, fmt.Errorf("listing a person's sign-ins: %w", err)
	}
	others, err := connected.Within(ctx, s.pool, identity.OrgID(org), stretches, now)
	if err != nil {
		return nil, err
	}
	times = append(times, others...)
	slices.SortStableFunc(times, func(a, b connected.Time) int { return b.From.Compare(a.From) })
	resp := &apiv1.ListPersonConnectionsResponse{}
	limit := timesAsked(req.Msg.GetLimit())
	var within time.Duration
	// Whose a time was is only known once that's read, so it's read in portions until there are enough.
	for some := range slices.Chunk(times, 100) {
		list, w, err := s.placeTimes(ctx, org, some, now)
		if err != nil {
			return nil, err
		}
		for _, c := range list {
			since, isTheirs := theirs[c.mac]
			here := slices.Contains(c.keys, account) && account != ""
			own := isTheirs && (c.GetTo() == nil || !c.GetTo().AsTime().Before(since)) && len(c.keys) == 0
			if !here && !own {
				continue
			}
			if len(resp.GetConnections()) == limit {
				resp.More = true
				break
			}
			resp.Connections = append(resp.Connections, c.Connection)
		}
		if within = max(within, w.AsDuration()); resp.GetMore() {
			break
		}
	}
	if within > 0 {
		resp.Within = durationpb.New(within)
	}
	return connect.NewResponse(resp), nil
}

// placedTime is a time of a device, with what a caller doesn't get to see.
type placedTime struct {
	*apiv1.Connection
	mac string
	// keys are the permanent IDs of the people.
	keys []string
}

// connectionsSQL says where each of some addresses was in a time, and who had signed in. $5 is now.
//
// A location stays when a device has left, and until it turns up somewhere else, so it's older than the time in most cases.
//
// While a device is there, nobody writes into its location when it was last seen, so if its switch is taken away, it's when that was that counts. And
// a port that has turned out to lead to another switch was never the device's own. It only says at which site it was, if nothing else does.
//
// The history and the sign-ins can have millions of rows. OFFSET 0 has Postgres look up those of each address, whatever it thinks of their number.
//
// Of a day, only the first and the last sign-in of each person are known. If none of them is in the time, it's the only person of that day,
// and only if they had signed in before it and again after it.
const connectionsSQL = `
	WITH x AS MATERIALIZED (SELECT * FROM unnest($2::text[]::macaddr[], $3::timestamptz[], $4::timestamptz[]) WITH ORDINALITY AS x (mac, from_at, until_at, n)),
	m AS MATERIALIZED (SELECT mac, min(from_at) AS since, max(coalesce(until_at, $5)) AS until FROM x GROUP BY mac),
	l AS MATERIALIZED (
		SELECT l.mac, l.vlan, l.infrastructure_device_id AS switch, l.switch_device_id, l.port, l.since, CASE WHEN l.current THEN $5::timestamptz ELSE l.last_seen END AS until, l.current, coalesce(l.exact, false) AS exact, false AS rewired
			FROM m CROSS JOIN LATERAL (SELECT * FROM locations l WHERE l.org_id = $1 AND l.mac = m.mac OFFSET 0) l
		UNION ALL SELECT h.mac, h.vlan, h.infrastructure_device_id, h.switch_device_id, h.port, h.since, CASE WHEN h.end_reason = 'removed' THEN greatest(h.ended_at, h.last_seen) ELSE h.last_seen END, false, coalesce(h.exact, false) AND h.end_reason <> 'rewired', h.end_reason = 'rewired'
			FROM m CROSS JOIN LATERAL (SELECT * FROM location_history h WHERE h.org_id = $1 AND h.mac = m.mac AND h.end_reason <> 'infrastructure' AND h.ended_at >= m.since AND h.since <= m.until OFFSET 0) h),
	at AS (SELECT DISTINCT ON (x.n, l.switch, l.port) x.n, l.*, least(l.until, coalesce(x.until_at, $5)) AS last FROM x JOIN l ON l.mac = x.mac AND l.since <= coalesce(x.until_at, $5) AND l.until >= x.from_at
		ORDER BY x.n, l.switch, l.port, l.until DESC, l.vlan),
	told AS (
		SELECT a.n, a.last, a.switch, a.port, a.switch_device_id, a.exact, a.vlan, a.rewired AND NOT bool_and(a.rewired) OVER (PARTITION BY a.n) AS nowhere, i.site_id, s.name AS site, i.name AS switch_name, coalesce(y.fdb_every, '5 minutes') AS every,
			coalesce(is_access_point($1, a.switch), false) AS itself, p.device_id AS point_id, p.name AS point, coalesce(p.access_point AND p.how_many = 1, false) AS through
		FROM at a JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = a.switch LEFT JOIN sites s ON s.org_id = $1 AND s.site_id = i.site_id
		LEFT JOIN infrastructure_snmp y ON y.org_id = $1 AND y.infrastructure_device_id = a.switch
		LEFT JOIN LATERAL announced_on_port($1, a.switch, a.port, CASE WHEN a.current AND a.last = $5 THEN NULL ELSE a.last END) p ON true),
	places AS (
		SELECT t.n, max(t.every) AS every, count(*) AS many, (jsonb_agg(jsonb_build_object('site_id', t.site_id, 'site', t.site, 'switch_id', t.switch_device_id, 'switch', t.switch_name, 'port', t.port,
				'direct', t.exact AND NOT t.itself AND NOT t.through, 'wireless', t.itself OR t.through,
				'point_id', CASE WHEN t.itself THEN t.switch_device_id ELSE t.point_id END, 'point', CASE WHEN t.itself THEN t.switch_name ELSE t.point END,
				'wifi', CASE WHEN t.itself OR t.through THEN (SELECT min(c.name) FROM wifi_called c WHERE c.org_id = $1 AND c.site_id = t.site_id AND c.vlan = t.vlan HAVING count(DISTINCT c.name) = 1) END) ORDER BY t.last DESC, t.switch, t.port)) AS list
		FROM told t WHERE NOT t.nowhere GROUP BY t.n),
	signed AS MATERIALIZED (SELECT d.mac, d.identity_key, d.account, d.first_at, d.last_at FROM m CROSS JOIN LATERAL (SELECT * FROM signin_days d WHERE d.org_id = $1 AND d.mac = m.mac AND d.kind = 'person'
		AND d.last_at >= date_trunc('day', m.since, 'UTC') AND d.last_at < date_trunc('day', m.until, 'UTC') + interval '1 day' OFFSET 0) d),
	days AS (SELECT x.n, d.identity_key, d.account, d.last_at, d.first_at BETWEEN x.from_at AND coalesce(x.until_at, $5) OR d.last_at BETWEEN x.from_at AND coalesce(x.until_at, $5) AS during,
			d.first_at <= x.from_at AND d.last_at >= coalesce(x.until_at, $5) AS around
		FROM x JOIN signed d ON d.mac = x.mac AND d.last_at >= date_trunc('day', x.from_at, 'UTC') AND d.last_at < date_trunc('day', coalesce(x.until_at, $5), 'UTC') + interval '1 day'),
	people AS (
		SELECT n, jsonb_agg(jsonb_build_object('key', identity_key, 'account', account, 'full_name', full_name) ORDER BY last_at DESC, identity_key) AS list FROM (
			SELECT DISTINCT ON (d.n, d.identity_key) d.n, d.identity_key, d.account, d.last_at, coalesce((SELECT p.full_name FROM directory_people p WHERE p.org_id = $1 AND p.identity_key = d.identity_key), '') AS full_name FROM days d
			WHERE d.during OR d.around AND NOT EXISTS (SELECT 1 FROM days o WHERE o.n = d.n AND (o.during OR o.identity_key <> d.identity_key)) ORDER BY d.n, d.identity_key, d.last_at DESC) k GROUP BY n)
	SELECT x.n, coalesce(m.device_id, ''), coalesce(p.list, '[]'), coalesce(p.many, 0), coalesce(p.every, '0'), coalesce(w.list, '[]')
	FROM x LEFT JOIN places p USING (n) LEFT JOIN people w USING (n) LEFT JOIN LATERAL (SELECT d.device_id FROM device_macs d WHERE d.org_id = $1 AND d.mac = x.mac ORDER BY d.device_id LIMIT 1) m ON true
	ORDER BY x.n`

// placeTimes adds to some times where the devices were, and who had signed in, both until they were heard for the last time. within is how often the slowest of the switches is read.
func (s *Server) placeTimes(ctx context.Context, orgID string, times []connected.Time, now time.Time) (out []placedTime, within *durationpb.Duration, err error) {
	if len(times) == 0 {
		return nil, nil, nil
	}
	macs, from, until := make([]string, len(times)), make([]time.Time, len(times)), make([]*time.Time, len(times))
	for i, t := range times {
		if macs[i], from[i] = t.MAC, t.From; !t.Here {
			until[i] = &t.Heard
		}
	}
	rows, _ := s.pool.Query(ctx, connectionsSQL, orgID, macs, from, until, now)
	var n, many int
	var device string
	var places, people []byte
	var every, slowest time.Duration
	var named []*apiv1.Named
	if _, err := pgx.ForEachRow(rows, []any{&n, &device, &places, &many, &every, &people}, func() error {
		t := times[n-1]
		c := placedTime{mac: t.MAC, Connection: &apiv1.Connection{From: timestamppb.New(t.From), OrEarlier: t.Earlier, OrLater: t.Later, PlaceCount: uint32(many), Device: &apiv1.Named{Id: device}}} //nolint:gosec // a count of rows
		if !t.Here {
			c.To = timestamppb.New(t.Heard)
			if c.StillPluggedIn = t.Until.IsZero(); t.Until.After(t.Heard) {
				c.PluggedInUntil = timestamppb.New(t.Until)
			}
		}
		var at []struct {
			SiteID   string `json:"site_id"`
			Site     string `json:"site"`
			SwitchID string `json:"switch_id"`
			Switch   string `json:"switch"`
			Port     string `json:"port"`
			Direct   bool   `json:"direct"`
			Wireless bool   `json:"wireless"`
			PointID  string `json:"point_id"`
			Point    string `json:"point"`
			Wifi     string `json:"wifi"`
		}
		if err := json.Unmarshal(places, &at); err != nil {
			return err
		}
		for _, p := range at[:min(len(at), shownPlaces)] {
			place := &apiv1.Connection_Place{Site: &apiv1.Named{Id: p.SiteID, Name: p.Site}, WifiName: p.Wifi}
			if p.Direct {
				place.Port = portRef(p.SwitchID, p.Switch, p.Port)
			}
			if p.Wireless {
				place.AccessPoint = &apiv1.Named{Id: p.PointID, Name: p.Point}
			}
			c.Places = append(c.Places, place)
		}
		var who []struct {
			Key      string `json:"key"`
			Account  string `json:"account"`
			FullName string `json:"full_name"`
		}
		if err := json.Unmarshal(people, &who); err != nil {
			return err
		}
		for _, p := range who {
			c.keys, c.People = append(c.keys, p.Key), append(c.People, &apiv1.Connection_Person{Account: p.Account, FullName: p.FullName})
		}
		if device != "" {
			named = append(named, c.Device)
		}
		out, slowest = append(out, c), max(slowest, every)
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("reading where devices were connected: %w", err)
	}
	if err := nameAll(ctx, s.pool, orgID, named); err != nil {
		return nil, nil, err
	}
	if slowest > 0 {
		within = durationpb.New(slowest)
	}
	return out, within, nil
}
