package ingest

import (
	"context"
	"fmt"
	"net"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// itsNamed returns the devices that this gear is at the addresses that only the names of its interfaces say (see namedAddresses): those that are
// nothing but such an address, and those that are only known by a MAC of the gear's own interfaces there. gears is what was found where the gear
// is. All of these have to be so:
//
//  1. An interface that's up has the address in its name, in two readings in a row, and no other gear that's polled lists that address, names it
//     or is polled there. A router that has an address on an interface that's up answers for it itself, whoever is asked by way of it.
//  2. Nobody speaks against it: in 30 days, no MAC but the gear's own was seen there. The device has no name of its own, it's at the same site, and
//     no person has said that the two aren't one.
//  3. What a worker has found there isn't another machine's: neither another host key on the same port than where the gear surely is, nor another
//     SNMP engine. If something else has turned out to be there before, it takes the gear's host key.
//
// A switch that's down for a while, or whose names a reading doesn't have, loses nothing by that: what has turned out to be the gear stays that
// until something else answers there, see gone and strangers.
func (s *switches) itsNamed(ctx context.Context, p *polled, gears []look) ([]itself, error) {
	if p.readAt["interfaces_at"].IsZero() {
		return nil, nil
	}
	rows, _ := s.Query(ctx, `
		WITH macs AS MATERIALIZED (SELECT DISTINCT x.mac FROM infrastructure_interfaces x WHERE x.org_id = $1 AND x.infrastructure_device_id = $2 AND x.mac IS NOT NULL
			AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces y JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE y.org_id = $1 AND y.mac = x.mac AND y.infrastructure_device_id <> $2 AND `+inventory.InService("d")+`))
		SELECT o.device_id, n.address_space_id, n.ip, b.mac,
			ARRAY(SELECT a.service FROM active_services a WHERE a.org_id = $1 AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND `+asked+`),
			EXISTS (SELECT 1 FROM device_decisions d CROSS JOIN LATERAL jsonb_array_elements(d.because -> 'at') a
				WHERE d.org_id = $1 AND d.decided_by IS NULL AND d.kind = 'merge' AND d.device_id IN (SELECT $3::text UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $3)
					AND a ->> 'space' = n.address_space_id AND (a ->> 'ip')::inet = n.ip AND a ? 'left' AND NOT a ? 'same')
		FROM infrastructure_named_addresses n
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = n.address_space_id AND b.ip = n.ip AND b.closed_at IS NULL AND NOT b.contested AND b.device_id <> $3
			JOIN devices o ON o.org_id = $1 AND o.device_id = b.device_id AND o.status IN ('active', 'stale')
			JOIN devices g ON g.org_id = $1 AND g.device_id = $3 AND (g.site_id IS NULL OR o.site_id IS NULL OR g.site_id = o.site_id)
		WHERE n.org_id = $1 AND n.infrastructure_device_id = $2 AND n.up_since < $6
			AND (o.kind = 'provisional' AND b.mac IS NULL
				OR o.kind = 'mac' AND b.mac IN (SELECT mac FROM macs) AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = o.device_id AND (m.by_hand OR m.mac NOT IN (SELECT mac FROM macs))))
			AND NOT EXISTS (SELECT 1 FROM (`+listedOrNamed+`) x JOIN infrastructure_devices d USING (org_id, infrastructure_device_id)
				WHERE x.org_id = $1 AND x.address_space_id = n.address_space_id AND x.ip = n.ip AND x.infrastructure_device_id <> $2 AND `+inventory.InService("d")+`)
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices d WHERE d.org_id = $1 AND d.address_space_id = n.address_space_id AND d.address = n.ip AND d.infrastructure_device_id <> $2 AND d.same_as IS NULL)
			AND NOT EXISTS (SELECT 1 FROM bindings x WHERE x.org_id = $1 AND x.address_space_id = n.address_space_id AND x.ip = n.ip AND x.mac IS NOT NULL AND x.mac NOT IN (SELECT mac FROM macs) AND (x.closed_at IS NULL OR x.closed_at > $7::timestamptz - $8::interval))
			AND NOT EXISTS (SELECT 1 FROM binding_history x WHERE x.org_id = $1 AND x.address_space_id = n.address_space_id AND x.ip = n.ip AND x.mac IS NOT NULL AND x.mac NOT IN (SELECT mac FROM macs) AND x.closed_at > $7::timestamptz - $8::interval)
			AND NOT EXISTS (SELECT 1 FROM sightings x WHERE x.org_id = $1 AND x.address_space_id = n.address_space_id AND x.ip = n.ip AND x.mac IS NOT NULL AND x.mac NOT IN (SELECT mac FROM macs) AND x.seen_at > $7::timestamptz - $8::interval)
			AND NOT EXISTS (SELECT 1 FROM device_names x WHERE x.org_id = $1 AND x.device_id = o.device_id AND x.source NOT IN ('user', 'rdns')
				AND lower(split_part(x.name, '.', 1)) NOT IN (lower(split_part($4, '.', 1)), lower(split_part($5, '.', 1))))
			AND NOT `+takenBack+`
		ORDER BY n.address_space_id, n.ip`, s.org, p.ID, p.Device, p.system.Name, p.Name, p.readAt["interfaces_at"], s.evidence.batch.Now, maybeOff)
	type there struct {
		look
		mac  net.HardwareAddr
		left bool
	}
	var x there
	var services [][]byte
	var found []there
	if _, err := pgx.ForEachRow(rows, []any{&x.device, &x.at.Space, &x.at.IP, &x.mac, &services, &x.left}, func() error {
		x.run, x.keys = hardware.Run{}, nil
		for _, b := range services {
			if err := x.take(b); err != nil {
				return err
			}
		}
		found = append(found, x)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: looking for a polled device at the addresses in its interfaces' names: %w", err)
	}
	var out []itself
	another := map[string]bool{} // one with a MAC can be at several of the addresses, and nothing may speak against any
	for _, x := range found {
		key := ""
		for _, g := range gears {
			if g.own() && key == "" {
				key = x.keyOf(g)
			}
		}
		if x.left && key == "" || x.anothers(gears) {
			another[x.device] = true
			continue
		}
		at := inventory.At{Space: x.at.Space, IP: x.at.IP}
		if i := slices.IndexFunc(out, func(o itself) bool { return string(o.id) == x.device }); i >= 0 {
			out[i].because.At = append(out[i].because.At, at)
			continue
		}
		because := inventory.Because{Named: true, HostKey: key, At: []inventory.At{at}}
		if len(x.mac) > 0 {
			because.MAC = macOf(x.mac).String()
		}
		out = append(out, itself{identity.DeviceID(x.device), because})
	}
	out = slices.DeleteFunc(out, func(o itself) bool { return another[string(o.id)] })
	return out[:min(len(out), maxItself)], nil
}

// anothers says that what was found somewhere isn't the gear's: it has another host key on a port where the gear has one too, or another engine.
func (l look) anothers(gears []look) bool {
	return contradicts(gears, l.run) || slices.ContainsFunc(gears, func(g look) bool {
		if !g.own() {
			return false
		}
		if l.run.Engine != "" && g.run.Engine != "" && l.run.Engine != g.run.Engine {
			return true
		}
		return l.keyOf(g) == "" && slices.ContainsFunc(l.keys, func(k hostKey) bool {
			return slices.ContainsFunc(g.keys, func(o hostKey) bool { return o.port == k.port })
		})
	})
}
