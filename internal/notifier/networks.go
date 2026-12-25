package notifier

import (
	"context"
	"fmt"
	"net"

	"github.com/jackc/pgx/v5"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// maxNetworks is how many of a MAC address's networks an alert names one by one.
const maxNetworks = 10

// network is an address space that a MAC address is in.
type network struct {
	Space alert.Ref `json:"address_space"`
	// IP is an address that it has there, if any.
	IP string `json:"ip,omitempty"`
	// SeenBy is the eye or the switch that saw it there last.
	SeenBy *alert.Ref `json:"seen_by,omitempty"`
}

// inSeveralNetworks describes a MAC address that's in several address spaces at once. That can be fine, so it
// says what it can be instead of what's wrong.
func inSeveralNetworks(ctx context.Context, q db.Querier, orgID string, c *eventsv1.DeviceConflict, d *device, what *alert.Event) error {
	mac := net.HardwareAddr(c.GetMac()).String()
	rows, _ := q.Query(ctx, `
		SELECT w.id, coalesce(s.name, w.id), coalesce(host(b.ip), ''), coalesce(l.reporter, ''), coalesce(e.name, i.name, l.reporter, '')
		FROM unnest($3::text[]) WITH ORDINALITY w (id, n)
		LEFT JOIN address_spaces s ON s.org_id = $1 AND s.address_space_id = w.id
		LEFT JOIN LATERAL (SELECT ip FROM bindings WHERE org_id = $1 AND address_space_id = w.id AND mac = $2::text::macaddr AND closed_at IS NULL
			ORDER BY contested, family(ip), ip << 'fe80::/10', last_observed DESC, ip LIMIT 1) b ON true
		LEFT JOIN LATERAL (SELECT r ->> 'reporter' AS reporter FROM device_macs m, jsonb_array_elements(m.presence) p, jsonb_array_elements(coalesce(p -> 'sources', '[]')) r
			WHERE m.org_id = $1 AND m.mac = $2::text::macaddr AND p ->> 'space' = w.id ORDER BY (r ->> 'last')::timestamptz DESC, 1 LIMIT 1) l ON true
		LEFT JOIN eyes e ON e.org_id = $1 AND e.eye_id = l.reporter
		LEFT JOIN infrastructure_devices i ON i.org_id = $1 AND i.infrastructure_device_id = l.reporter
		ORDER BY w.n`, orgID, mac, c.GetAddressSpaceIds())
	networks, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (n network, err error) {
		var by alert.Ref
		err = row.Scan(&n.Space.ID, &n.Space.Name, &n.IP, &by.ID, &by.Name)
		if by.ID != "" {
			n.SeenBy = &by
		}
		return n, err
	})
	if err != nil {
		return fmt.Errorf("notifier: looking up the networks of a MAC address: %w", err)
	}
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: join(v...)})
	}
	who := alert.Say(value(mac))
	if d.Name != "" {
		who = alert.Say(alert.From(d.Name))
		fact("Device", who)
		fact("MAC address", value(mac))
	}
	what.Title = join("MAC address in several networks: ", who, " is in ", spaceNames(networks))
	for i, n := range networks {
		if i == maxNetworks {
			fact("Network", counted(len(networks)-i, "more", "more"))
			break
		}
		where := alert.Say(alert.From(n.Space.Name))
		if n.IP != "" {
			where = join(where, ", at ", value(n.IP))
		}
		if n.SeenBy != nil {
			where = join(where, ", last seen by ", alert.From(n.SeenBy.Name))
		}
		fact("Network", where)
	}
	fact("What it can be", "one machine that's in all of them, such as a server with a leg in each or a laptop that has just moved. Or several with the same address, such as a virtual machine and its copy")
	fact("What to do", "if they're several, give each of them a MAC address of its own. Until then, Panoptes takes them for one device")
	what.Details["mac"], what.Details["networks"] = mac, networks
	return nil
}

// spaceNames names two, and counts the others.
func spaceNames(all []network) alert.Text {
	switch len(all) {
	case 0:
		return alert.Say("several networks")
	case 1:
		return alert.Say(alert.From(all[0].Space.Name))
	case 2:
		return alert.Say(alert.From(all[0].Space.Name), " and ", alert.From(all[1].Space.Name))
	}
	return alert.Say(alert.From(all[0].Space.Name), ", ", alert.From(all[1].Space.Name), " and ", counted(len(all)-2, "more", "more"))
}
