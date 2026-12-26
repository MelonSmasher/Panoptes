package api

import (
	"context"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// socket is a port of a polled device, which goes by its ID as a device.
type socket struct{ device, port string }

func socketOf(p *apiv1.PortRef) socket { return socket{p.GetDevice().GetId(), p.GetPort()} }

// onPort is what's announced on a port.
type onPort struct {
	// behind is what the devices there are connected through, or nil if there's nothing, or if nobody can tell.
	behind *apiv1.Behind
	// several says that there's more than one, and an access point among them. So something is in between that nobody
	// reads, and nobody can tell which way it goes.
	several bool
	// leadsOn says that a switch that nobody reads is at the other end, and itself is the one device that announces
	// itself on the port, if there's one. crowded says that it's only known by
	// how many devices are there.
	leadsOn, crowded bool
	itself           string
}

// somewhereBehind is whether a device isn't on the port itself, but somewhere behind it. Whoever announces itself there is on
// the port, such as a server that forwards for the machines on it.
func (o onPort) somewhereBehind(deviceID string) bool {
	return o.leadsOn && (o.itself == "" || o.itself != deviceID)
}

// whereabouts says of a device and a port whether it was plugged in there when it got there, or only somewhere behind.
type whereabouts map[string]map[socket]bool

// somewhereBehind goes by what was known when the device got to the port, whatever that has turned into since. If nobody noted it,
// it goes by the port.
func (w whereabouts) somewhereBehind(deviceID string, p socket, there onPort) bool {
	if exact, known := w[deviceID][p]; known {
		return !exact
	}
	return there.somewhereBehind(deviceID)
}

func (s *Server) whereabouts(ctx context.Context, orgID string, ids ...string) (whereabouts, error) {
	rows, _ := s.pool.Query(ctx, `SELECT m.device_id, l.switch_device_id, l.port, bool_or(l.exact) FROM device_macs m JOIN locations l ON l.org_id = m.org_id AND l.mac = m.mac
		WHERE m.org_id = $1 AND m.device_id = ANY ($2) AND l.exact IS NOT NULL GROUP BY 1, 2, 3`, orgID, ids)
	out := whereabouts{}
	var id string
	var p socket
	var exact bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &p.device, &p.port, &exact}, func() error {
		if out[id] == nil {
			out[id] = map[socket]bool{}
		}
		out[id][p] = exact
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading whether devices are plugged in: %w", err)
	}
	return out, nil
}

// through is what a device on the port is connected through. It isn't itself, and it isn't one of the others either.
func (o onPort) through(deviceID string) *apiv1.Behind {
	if deviceID == "" || o.behind == nil {
		return o.behind
	}
	if o.behind.GetDevice().GetId() == deviceID {
		return nil
	}
	is := func(n *apiv1.Named) bool { return n.GetId() == deviceID }
	if !slices.ContainsFunc(o.behind.GetOtherAccessPoints(), is) {
		return o.behind
	}
	b := proto.CloneOf(o.behind)
	b.OtherAccessPoints = slices.DeleteFunc(b.GetOtherAccessPoints(), is)
	return b
}

// otherAccessPoints makes a list of the access points on a port, as [{"id", "name"}], besides the one that announces
// itself there. w is the switch, x has the port, and a is from announced_on_port. One that's polled has no location, and
// the switch has its address on the port.
const otherAccessPoints = `(SELECT coalesce(jsonb_agg(jsonb_build_object('id', o.id, 'name', o.name) ORDER BY o.name, o.id), '[]') FROM (
		SELECT i.device_id AS id, i.name FROM infrastructure_state s, jsonb_each(s.carries) c, infrastructure_devices i
			WHERE s.org_id = $1 AND s.infrastructure_device_id = w.infrastructure_device_id AND c.value ? x.port AND c.key IS DISTINCT FROM a.polled
				AND i.org_id = $1 AND i.infrastructure_device_id = c.key AND i.device_id IS NOT NULL AND is_access_point($1, c.key)
		UNION SELECT d.device_id, coalesce(` + calledName + `, '') FROM (SELECT DISTINCT m.device_id FROM locations l JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac
				AND (m.address_space_id = w.address_space_id OR m.address_space_id = '' AND NOT EXISTS (SELECT 1 FROM device_macs e WHERE e.org_id = $1 AND e.mac = l.mac AND e.address_space_id = w.address_space_id))
				JOIN device_types_now t ON t.org_id = $1 AND t.device_id = m.device_id AND t.type = 'WAP'
				WHERE l.org_id = $1 AND l.infrastructure_device_id = w.infrastructure_device_id AND l.port = x.port AND l.current AND m.device_id IS DISTINCT FROM a.device_id) h
			JOIN devices d ON d.org_id = $1 AND d.device_id = h.device_id) o)`

// behind returns what announces itself on these ports. The SQL function announced_on_port decides what counts, for
// everyone who has to know.
func (s *Server) behind(ctx context.Context, orgID string, places []socket) (map[socket]onPort, error) {
	if len(places) == 0 {
		return nil, nil
	}
	var devices, ports []string
	for _, p := range places {
		devices, ports = append(devices, p.device), append(ports, p.port)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT x.device, x.port, coalesce(a.how_many, 0), coalesce(a.device_id, ''), coalesce(a.name, ''), coalesce(t.type, ''), a.polled IS NOT NULL, coalesce(a.access_point, false),
			NOT EXISTS (SELECT 1 FROM forwarding_runs f WHERE f.org_id = $1 AND f.infrastructure_device_id = a.polled),
			CASE WHEN a.how_many = 1 AND a.access_point THEN `+otherAccessPoints+` ELSE '[]' END,
			coalesce(p.leads_on, false), coalesce(p.by_crowd, false)
		FROM (SELECT DISTINCT * FROM unnest($2::text[], $3::text[]) x (device, port)) x
		JOIN infrastructure_devices w ON w.org_id = $1 AND w.device_id = x.device
		LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = w.infrastructure_device_id AND p.name = x.port
		LEFT JOIN LATERAL announced_on_port($1, w.infrastructure_device_id, x.port, NULL) a ON true
		LEFT JOIN device_types_now t ON t.org_id = $1 AND t.device_id = a.device_id`, orgID, devices, ports)
	if err != nil {
		return nil, fmt.Errorf("reading what's on the ports: %w", err)
	}
	out := map[socket]onPort{}
	var p socket
	var many int
	var id, name, typ string
	var polled, accessPoint, silent, leadsOn, byCrowd bool
	var others []nameRow
	if _, err := pgx.ForEachRow(rows, []any{&p.device, &p.port, &many, &id, &name, &typ, &polled, &accessPoint, &silent, &others, &leadsOn, &byCrowd}, func() error {
		at := onPort{leadsOn: leadsOn, crowded: byCrowd, itself: id}
		switch {
		case many > 1:
			at.several = accessPoint
		case accessPoint || polled && id != "":
			at.behind = &apiv1.Behind{
				Device: &apiv1.Named{Id: id, Name: name}, Type: typ, TellsNobody: polled && silent, NotRead: !polled, AccessPoint: accessPoint, OtherAccessPoints: namedList(others),
			}
		}
		out[p] = at
		others = nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what's on the ports: %w", err)
	}
	return out, nil
}

// nameRow is a device in a list that a query makes.
type nameRow struct{ ID, Name string }

func namedList(list []nameRow) []*apiv1.Named {
	var out []*apiv1.Named
	for _, n := range list {
		out = append(out, &apiv1.Named{Id: n.ID, Name: n.Name})
	}
	return out
}

// notOurs returns which of these devices aren't the organization's.
func (s *Server) notOurs(ctx context.Context, orgID string, ids ...string) (map[string]bool, error) {
	rows, _ := s.pool.Query(ctx, `SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2) AND `+inventory.Stranger, orgID, ids)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("finding out which devices are the organization's: %w", err)
	}
	strange := map[string]bool{}
	for _, id := range list {
		strange[id] = true
	}
	return strange, nil
}

// placeHits says about the devices on a page of results what isn't in the index, because it depends on others.
func (s *Server) placeHits(ctx context.Context, orgID string, hits []*apiv1.Hit) error {
	if len(hits) == 0 {
		return nil
	}
	ids := make([]string, 0, len(hits))
	var places []socket
	for _, h := range hits {
		ids = append(ids, h.GetDeviceId())
		for _, l := range h.GetLocations() {
			places = append(places, socket{l.GetSwitch().GetId(), l.GetPort()})
		}
	}
	strange, err := s.notOurs(ctx, orgID, ids...)
	if err != nil {
		return err
	}
	through, err := s.behind(ctx, orgID, places)
	if err != nil {
		return err
	}
	where, err := s.whereabouts(ctx, orgID, ids...)
	if err != nil {
		return err
	}
	for _, h := range hits {
		h.NotOurs = strange[h.GetDeviceId()]
		for _, l := range h.GetLocations() {
			at := socket{l.GetSwitch().GetId(), l.GetPort()}
			l.Behind, l.SomewhereBehind = through[at].through(h.GetDeviceId()), where.somewhereBehind(h.GetDeviceId(), at, through[at])
		}
	}
	return nil
}
