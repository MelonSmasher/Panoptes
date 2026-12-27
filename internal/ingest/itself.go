package ingest

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Gear can be in the inventory a second time, although it's polled. An eye that has it for its gateway has seen its MAC at
// an address, and if the gear doesn't list that address, nobody can tell by the addresses that the two are one (see
// identity.Poll, row 5). Some only list the addresses of one of their virtual routers. And in networks where no eye is, each
// of its addresses that answers is a device without a MAC.
//
// The gear's word isn't enough for that: a wireless controller can list the MACs of its access points, and a computer those of
// its virtual machines. So both sides have to say the same. docs/decisions/20261223-ingest-whose-a-mac-is.md has the rule.
//
// What a worker has found at an address counts here by the fields that it has filled in itself, and never by the text of an answer:
// whoever answers writes that. A result from before there were such fields decides nothing.

// maxItself is how many devices become a part of the gear in one reading. The next one goes on. No other switch can be worked on for that long:
// with 30,000 devices, it's about a fifth of a second.
const maxItself = 5

// itself is a device that has turned out to be the gear, and why.
type itself struct {
	id      identity.DeviceID
	because inventory.Because
}

// engineMAC returns the MAC that's in an SNMP engine's ID, by the format that RFC 3411 has for that, or zero.
func engineMAC(id string) identity.MAC {
	b, err := hex.DecodeString(id)
	if err != nil || len(b) != 11 || b[0]&0x80 == 0 || b[4] != 3 {
		return identity.MAC{}
	}
	return macOf(net.HardwareAddr(b[5:]))
}

// engineIn is an SQL expression for an engine's ID in what a worker writes down of it (see internal/enrich/probe). It's only for finding
// where to look: the index active_services_engine has it.
const engineIn = `substring(%s.data FROM '(?n)^engine ID: ([0-9a-f]+)$')`

// look is what workers have found at an address that a device has.
type look struct {
	device string
	at     inventory.At
	// polled says that the device is polled there, and seen are those of its MACs that an eye has seen there. listed says that there's a MAC of
	// it at all, which can also be the device's own word.
	polled, listed bool
	seen           []identity.MAC
	// run is its SNMP engine, and keys are the host keys of its SSH servers. Those have proven that they have the private one.
	run  hardware.Run
	keys []hostKey
}

// hostKey is what an SSH server on a port has shown at a time.
type hostKey struct {
	key  string
	port uint32
	at   time.Time
}

// own says that this address surely is the device's. That it lists it isn't enough: two routers can list the same one, and the other one answers.
func (l look) own() bool { return l.polled || len(l.seen) > 0 }

// take adds a service that was found there.
func (l *look) take(service []byte) error {
	var s enrichv1.Service
	if err := proto.Unmarshal(service, &s); err != nil {
		return fmt.Errorf("ingest: reading what a worker has found: %w", err)
	}
	if e := s.GetSnmpEngine(); len(e.GetId()) > 0 {
		l.run = hardware.Run{Engine: hex.EncodeToString(e.GetId()), Boots: e.GetBoots(), At: s.GetObservedAt().AsTime()}
		if at := e.GetStartedAt(); at != nil {
			l.run.Started = at.AsTime()
		}
	}
	if k := s.GetSsh().GetFingerprint(); k != "" {
		l.keys = append(l.keys, hostKey{k, s.GetPort(), s.GetObservedAt().AsTime()})
	}
	return nil
}

func (l look) hasKey(key string) bool {
	return slices.ContainsFunc(l.keys, func(k hostKey) bool { return k.key == key })
}

// keyOf returns a host key that both have shown, or "".
func (l look) keyOf(o look) string {
	for _, k := range l.keys {
		if o.hasKey(k.key) {
			return k.key
		}
	}
	return ""
}

// is says that one device has given both looks. Neither the engine nor the host key is enough for that, see itsAddresses.
func (l look) is(o look) bool { return l.run.Is(o.run) && l.keyOf(o) != "" }

// asked is an SQL condition: that a is a service that such a look goes by.
const asked = `(a.transport = 'udp' AND a.port = 161 OR a.transport = 'tcp' AND a.protocol = 'ssh')`

// looks returns what workers have found where some devices are now, as far as it's an SNMP engine or an SSH server.
func (s *switches) looks(ctx context.Context, p *polled, devices ...string) (out []look, err error) {
	if len(devices) == 0 {
		return nil, nil
	}
	rows, _ := s.Query(ctx, `
		SELECT b.device_id, b.address_space_id, b.ip, b.address_space_id = $3 AND b.ip = $4, b.mac IS NOT NULL,
			ARRAY(SELECT i.mac FROM device_macs m JOIN interface_sightings i ON i.org_id = $1 AND i.mac = m.mac AND i.address_space_id = b.address_space_id AND i.ip = b.ip
				WHERE m.org_id = $1 AND m.device_id = b.device_id ORDER BY 1), a.service
		FROM bindings b JOIN active_services a ON a.org_id = $1 AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND `+asked+`
		WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND b.closed_at IS NULL AND NOT b.contested ORDER BY b.device_id, b.address_space_id, b.ip, a.transport, a.port`,
		s.org, devices, p.Space, p.Address)
	var x look
	var macs []net.HardwareAddr
	var service []byte
	if _, err := pgx.ForEachRow(rows, []any{&x.device, &x.at.Space, &x.at.IP, &x.polled, &x.listed, &macs, &service}, func() error {
		if n := len(out); n == 0 || out[n-1].device != x.device || !out[n-1].at.Is(x.at) {
			l := look{device: x.device, at: x.at, polled: x.polled, listed: x.listed}
			for _, m := range macs {
				l.seen = append(l.seen, macOf(m))
			}
			out = append(out, l)
		}
		return out[len(out)-1].take(service)
	}); err != nil {
		return nil, fmt.Errorf("ingest: reading how devices answer: %w", err)
	}
	return out, nil
}

// contradicts says that the gear and what answered in a run are surely two: it has shown another engine at an address of its own, or another
// start.
func contradicts(gears []look, r hardware.Run) bool {
	return slices.ContainsFunc(gears, func(l look) bool { return l.own() && l.run.IsNot(r) }) && !slices.ContainsFunc(gears, func(l look) bool { return l.own() && l.run.Is(r) })
}

// areTwo says the same of two devices, by all looks at addresses that are surely theirs.
func areTwo(a, b []look) bool {
	return slices.ContainsFunc(b, func(l look) bool { return l.own() && contradicts(a, l.run) }) && !slices.ContainsFunc(b, func(l look) bool {
		return l.own() && slices.ContainsFunc(a, func(o look) bool { return o.own() && o.run.Is(l.run) })
	})
}

// sameLook is how far apart the parts of one look can be.
const sameLook = time.Hour

// before returns the host key that the gear has had all along, if an address shows that another machine is there: it has another key on that port,
// and where the gear is polled, it still had its own after that. If the engine says at the same time that it's the gear, nobody knows.
func (l look) before(gears []look) string {
	for _, g := range gears {
		if !g.polled || l.keyOf(g) != "" {
			continue
		}
		for _, k := range l.keys {
			for _, o := range g.keys {
				if o.port == k.port && o.at.After(k.at) && (!l.run.Is(g.run) || l.run.At.Before(k.at.Add(-sameLook))) {
					return o.key
				}
			}
		}
	}
	return ""
}

// takenBack is an SQL condition: that somebody has said that the device o isn't the device $3, has taken it out of that, or has undone a merge of the
// two. A device without a MAC can be another one by now, at the same address, so that counts as well. What only had to be taken back
// for another one doesn't.
const takenBack = `EXISTS (SELECT 1 FROM device_decisions x WHERE x.org_id = $1 AND (x.kind IN ('apart', 'split') AND x.undone_at IS NULL OR x.kind = 'merge' AND x.undone_at IS NOT NULL AND NOT coalesce(x.because ? 'along', false))
	AND ((x.device_id = $3 OR x.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $3)) AND (x.other_device_id = o.device_id
			OR o.kind = 'provisional' AND EXISTS (SELECT 1 FROM jsonb_array_elements(CASE jsonb_typeof(x.had -> 'Addrs') WHEN 'array' THEN x.had -> 'Addrs' ELSE '[]' END) k
				JOIN bindings kb ON kb.org_id = $1 AND kb.device_id = o.device_id AND kb.closed_at IS NULL AND kb.address_space_id = k ->> 'Space' AND host(kb.ip) = k ->> 'IP'))
		OR x.device_id = o.device_id AND x.other_device_id = $3))`

// itsHosts returns the devices with a MAC that are this gear. gears is what was found where the gear is. All of these have to be so:
//
//  1. All of their MACs are on the gear's interfaces, and nothing contradicts that it's one piece of hardware. Its ports alone
//     don't do: most switches have one for the chassis as well, and that's what they announce and what's in their engine's ID.
//  2. What answers where an eye has seen such a MAC has an SNMP engine with that MAC in its ID.
//  3. Another polled device hears that MAC under the gear's own name, or the gear signs with that same engine.
//  4. Nothing speaks against it: no person's word, no name of its own, no other serial number, no other engine or start than the
//     gear's at the same time, or than another such host's, and no other MAC under the gear's name that isn't the gear's as well.
//     That a neighbor was taken for the gear by its name proves nothing here: two new switches of one model have the same one.
//
// The second alone only says who the host is, and the first is only the gear's word.
//
// This is done at each reading of the interfaces of each polled device, while no other switch can be worked on. So it starts from the
// few hosts whose MACs this reading has listed, and looks at the rest only for one that answers with its own MAC.
func (s *switches) itsHosts(ctx context.Context, p *polled, gears []look) ([]itself, error) {
	theirs, err := s.looks(ctx, p, p.notOwn...)
	if err != nil {
		return nil, err
	}
	by := map[string][]look{}
	for _, l := range theirs {
		by[l.device] = append(by[l.device], l)
	}
	theirs = slices.DeleteFunc(theirs, func(l look) bool { return areTwo(gears, by[l.device]) })
	var ids, macs, engines []string
	first := map[string]look{} // where each has answered with its own MAC
	for _, l := range theirs {
		m := engineMAC(l.run.Engine)
		if _, known := first[l.device]; known || m.IsZero() || !slices.Contains(l.seen, m) {
			continue
		}
		first[l.device] = l
		ids, macs, engines = append(ids, l.device), append(macs, m.String()), append(engines, l.run.Engine)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	rows, _ := s.Query(ctx, `
		WITH gear AS MATERIALIZED (SELECT h.port_macs || ARRAY(SELECT x.mac FROM infrastructure_interfaces x WHERE x.org_id = $1 AND x.infrastructure_device_id = $2 AND x.mac IS NOT NULL) AS macs,
				h.serial_numbers, encode(h.engine_id, 'hex') AS engine FROM (SELECT * FROM infrastructure_hardware
				WHERE org_id = $1 AND infrastructure_device_id = $2 ORDER BY first_at DESC LIMIT 1) h WHERE h.unclear_since IS NULL AND h.part_since IS NULL),
		told AS MATERIALIZED (SELECT n.mac, n.port_mac, n.infrastructure_device_id, n.remote_device_id, n.addresses, coalesce(n.med ->> 'serial', '') AS serial FROM infrastructure_neighbors n
			WHERE n.org_id = $1 AND $4 <> '' AND lower(split_part(n.system_name, '.', 1)) = lower(split_part($4, '.', 1)) AND n.current AND n.mac IS NOT NULL)
		SELECT o.device_id, m.mac::text, c.engine, coalesce(heard.by, '')
		FROM gear CROSS JOIN unnest($6::text[], $7::macaddr[], $8::text[]) c (device_id, mac, engine)
			JOIN device_macs m ON m.org_id = $1 AND m.device_id = c.device_id AND m.mac = c.mac AND m.mac = ANY (gear.macs)
			JOIN devices o ON o.org_id = $1 AND o.device_id = c.device_id AND o.kind = 'mac' AND o.status IN ('active', 'stale')
			JOIN devices g ON g.org_id = $1 AND g.device_id = $3 AND (g.site_id IS NULL OR o.site_id IS NULL OR g.site_id = o.site_id)
			CROSS JOIN LATERAL (SELECT min(told.infrastructure_device_id) AS by FROM told WHERE told.mac = m.mac AND told.infrastructure_device_id <> $2) heard
		WHERE (heard.by IS NOT NULL OR gear.engine = c.engine)
			AND NOT EXISTS (SELECT 1 FROM device_macs x WHERE x.org_id = $1 AND x.device_id = o.device_id AND (x.by_hand OR x.mac <> ALL (gear.macs)))
			AND NOT EXISTS (SELECT 1 FROM told WHERE told.mac <> ALL (gear.macs) AND coalesce(told.port_mac <> ALL (gear.macs), true)
				AND NOT coalesce(told.remote_device_id = $2 AND EXISTS (SELECT 1 FROM unnest(told.addresses) x WHERE host(x) = host($9::inet)), false))
			AND NOT EXISTS (SELECT 1 FROM told WHERE told.mac = m.mac AND told.serial <> '' AND cardinality(gear.serial_numbers) > 0 AND told.serial <> ALL (gear.serial_numbers))
			AND NOT EXISTS (SELECT 1 FROM device_names x WHERE x.org_id = $1 AND x.device_id = o.device_id AND x.source NOT IN ('user', 'rdns')
				AND lower(split_part(x.name, '.', 1)) NOT IN (lower(split_part($4, '.', 1)), lower(split_part($5, '.', 1))))
			AND NOT `+takenBack+`
		ORDER BY 1`, s.org, p.ID, p.Device, p.system.Name, p.Name, ids, macs, engines, p.Address)
	var out []itself
	var id, mac, engine, heardBy string
	if _, err := pgx.ForEachRow(rows, []any{&id, &mac, &engine, &heardBy}, func() error {
		out = append(out, itself{identity.DeviceID(id), inventory.Because{MAC: mac, Engine: engine, HeardBy: heardBy, At: alike(by[id], first[id])}})
		return nil
	}); err != nil {
		return nil, fmt.Errorf("ingest: looking for hosts that are a polled device: %w", err)
	}
	// If two of them are surely two devices, one isn't the gear, and nobody knows which.
	all := slices.Clone(out)
	out = slices.DeleteFunc(out, func(x itself) bool {
		return slices.ContainsFunc(all, func(o itself) bool { return o.id != x.id && areTwo(by[string(o.id)], by[string(x.id)]) })
	})
	return out[:min(len(out), maxItself)], nil
}

// alike returns the addresses where a host answers just as it does at the first one: with the same engine, or where that doesn't answer,
// with the same host key.
func alike(looks []look, first look) (at []inventory.At) {
	for _, l := range looks {
		if l.own() && (l.run.Engine == first.run.Engine && !l.run.IsNot(first.run) || l.run.Engine == "" && l.keyOf(first) != "") {
			at = append(at, l.at)
		}
	}
	return at
}

// itsAddresses returns the devices that are nothing but an address where this gear answers. gears is what was found where the gear is. All
// of these have to be so, by two looks of workers, one there and one at an address of the gear's own:
//
//  1. The engine is the same, and it has a MAC of the gear in its ID.
//  2. It has started equally often, and at the same moment.
//  3. An SSH server has the same host key. That's the only one of these that nobody can copy who only talks to the gear.
//
// Neither the engine nor the key is enough, and not both together: machines that were made from one image have both, and so does a switch with
// the configuration of another one.
func (s *switches) itsAddresses(ctx context.Context, p *polled, gears []look) (out []itself, err error) {
	var engines []string
	for _, l := range gears {
		if l.own() && !l.run.Started.IsZero() && len(l.keys) > 0 && !engineMAC(l.run.Engine).IsZero() && !slices.Contains(engines, l.run.Engine) {
			engines = append(engines, l.run.Engine)
		}
	}
	for _, engine := range engines { // there are none for most gear, so that costs next to nothing
		rows, _ := s.Query(ctx, `
			SELECT o.device_id, b.address_space_id, b.ip, ARRAY(SELECT a.service FROM active_services a WHERE a.org_id = $1 AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND `+asked+`)
			FROM active_services e
				JOIN bindings b ON b.org_id = $1 AND b.address_space_id = e.address_space_id AND b.ip = e.ip AND b.generation = e.generation AND b.mac IS NULL AND b.closed_at IS NULL AND NOT b.contested
				JOIN devices o ON o.org_id = $1 AND o.device_id = b.device_id AND o.kind = 'provisional' AND o.status IN ('active', 'stale')
				JOIN devices g ON g.org_id = $1 AND g.device_id = $3 AND (g.site_id IS NULL OR o.site_id IS NULL OR g.site_id = o.site_id)
			WHERE e.org_id = $1 AND e.transport = 'udp' AND e.port = 161 AND `+fmt.Sprintf(engineIn, "e")+` = $2
				AND EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $3 AND m.mac = $4::text::macaddr) AND NOT `+takenBack+`
			ORDER BY 1, 2, 3`, s.org, engine, p.Device, engineMAC(engine).String())
		var x look
		var services [][]byte
		if _, err := pgx.ForEachRow(rows, []any{&x.device, &x.at.Space, &x.at.IP, &services}, func() error {
			x.run, x.keys = hardware.Run{}, nil
			for _, b := range services {
				if err := x.take(b); err != nil {
					return err
				}
			}
			i := slices.IndexFunc(gears, func(l look) bool { return l.own() && l.is(x) })
			if i < 0 || len(out) == maxItself || slices.ContainsFunc(gears, func(l look) bool { return l.own() && l.run.IsNot(x.run) }) {
				return nil
			}
			out = append(out, itself{identity.DeviceID(x.device), inventory.Because{Engine: engine, HostKey: x.keyOf(gears[i]), At: []inventory.At{x.at}}})
			return nil
		}); err != nil {
			return nil, fmt.Errorf("ingest: looking for addresses of a polled device: %w", err)
		}
	}
	return out, nil
}

// gone lets go of the addresses without a MAC where something else answers by now than this gear. Routers can share an address that moves from
// one to the other, and a network can give it to somebody else. What isn't there or says too little changes nothing. What a person has merged stays.
//
// An address also goes if the MAC in the engine's ID isn't the gear's any more, because that was one of the reasons: a switch was replaced, or a
// stack has split, and the other part goes on with its MAC somewhere else.
func (s *switches) gone(ctx context.Context, p *polled, gears []look) error {
	for _, l := range gears {
		if l.listed || l.own() {
			continue
		}
		var key string
		if !contradicts(gears, l.run) {
			if key = l.before(gears); key == "" {
				continue
			}
		}
		if err := s.leave(ctx, p, l.at, key, false); err != nil {
			return err
		}
	}
	rows, _ := s.Query(ctx, `
		SELECT DISTINCT x ->> 'space', (x ->> 'ip')::inet FROM device_decisions d CROSS JOIN LATERAL jsonb_array_elements(d.because -> 'at') x
		WHERE d.org_id = $1 AND d.device_id IN (SELECT $2::text UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)
			AND d.decided_by IS NULL AND d.undone_at IS NULL AND NOT d.because ? 'mac' AND NOT d.because ? 'named' AND NOT x ? 'left'
			AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.device_id = $2 AND replace(m.mac::text, ':', '') = right(d.because ->> 'engine', 12)) -- see engineMAC
		ORDER BY 1, 2`, s.org, p.Device)
	alone, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (at inventory.At, err error) {
		err = row.Scan(&at.Space, &at.IP)
		return at, err
	})
	if err != nil {
		return fmt.Errorf("ingest: looking for addresses whose MAC a polled device has lost: %w", err)
	}
	for _, at := range alone {
		if err := s.leave(ctx, p, at, "", true); err != nil {
			return err
		}
	}
	return nil
}

// leave lets go of an address, if Panoptes has found out itself that it's the gear's. See leaves.
func (s *switches) leave(ctx context.Context, p *polled, at inventory.At, key string, same bool) error {
	left, err := s.leaves(ctx, at, key, same)
	if err != nil || !left {
		return err
	}
	st, err := s.engine.LoadDevices(ctx, s.Tx, identity.OrgID(s.org), identity.DeviceID(p.Device))
	if err != nil {
		return err
	}
	ch, err := s.engine.Leave(st, identity.DeviceID(p.Device), identity.AddrKey{Space: identity.SpaceID(at.Space), IP: at.IP}, s.evidence.batch.Now)
	if err != nil {
		return err
	}
	s.renamed = true
	return s.Write(ctx, ch)
}

// strangers looks at the addresses that had turned out to be this gear's, and that somebody else has by now: the gear was silent there for too long. If
// that isn't the gear again, people hear of it. Nobody has told them until now, see knowGears.
func (s *switches) strangers(ctx context.Context, p *polled, gears []look) error {
	rows, _ := s.Query(ctx, `
		SELECT b.device_id, b.address_space_id, b.ip, coalesce(d.because ->> 'engine', ''), coalesce(d.because ->> 'host_key', ''),
			ARRAY(SELECT a.service FROM active_services a WHERE a.org_id = $1 AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND `+asked+`),
			o.kind <> 'infrastructure' AND o.first_seen > d.decided_at AND NOT EXISTS (SELECT 1 FROM events v WHERE v.org_id = $1 AND v.device_id = b.device_id AND v.type = 'device.new' AND NOT v.baseline),
			d.because ? 'named' AND (b.mac IS NULL OR EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = $3 AND i.mac = b.mac))
		FROM device_decisions d CROSS JOIN LATERAL jsonb_array_elements(d.because -> 'at') x
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = x ->> 'space' AND b.ip = (x ->> 'ip')::inet AND b.closed_at IS NULL AND NOT b.contested AND b.device_id <> $2
			JOIN devices o ON o.org_id = $1 AND o.device_id = b.device_id
			-- Somebody has looked at all of it, so that nothing is something, too.
			JOIN enriched_addresses e ON e.org_id = $1 AND e.address_space_id = b.address_space_id AND e.ip = b.ip AND e.generation = b.generation AND e.first_looked_at IS NOT NULL
		WHERE d.org_id = $1 AND d.device_id IN (SELECT $2::text UNION ALL SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)
			AND d.decided_by IS NULL AND d.undone_at IS NULL AND NOT d.because ? 'mac' AND NOT x ? 'left' ORDER BY 1, 2, 3`, s.org, p.Device, p.ID)
	type stranger struct {
		look
		news bool
	}
	var found []stranger
	var x stranger
	var engine, key string
	var services [][]byte
	var named bool // by the gear's word it's still the gear, and nobody else's MAC was seen
	if _, err := pgx.ForEachRow(rows, []any{&x.device, &x.at.Space, &x.at.IP, &engine, &key, &services, &x.news, &named}, func() error {
		x.run, x.keys = hardware.Run{}, nil
		for _, b := range services {
			if err := x.take(b); err != nil {
				return err
			}
		}
		maybe := named || engine != "" && x.run.Engine == engine || x.hasKey(key) || slices.ContainsFunc(gears, func(l look) bool {
			return l.own() && (x.run.Engine != "" && l.run.Engine == x.run.Engine || l.keyOf(x.look) != "")
		})
		if contradicts(gears, x.run) || !maybe {
			found = append(found, x)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: looking for somebody else at a polled device's addresses: %w", err)
	}
	for _, x := range found {
		if _, err := s.leaves(ctx, x.at, "", false); err != nil {
			return err
		}
		if !x.news {
			continue
		}
		known, err := gearAnswers(ctx, s.Tx, s.org, x.look)
		if err != nil {
			return err
		}
		if known {
			continue
		}
		st, err := s.engine.LoadDevices(ctx, s.Tx, identity.OrgID(s.org), identity.DeviceID(x.device))
		if err != nil {
			return err
		}
		ch, err := s.engine.Announce(st, identity.DeviceID(x.device), identity.AddrKey{Space: identity.SpaceID(x.at.Space), IP: x.at.IP}, s.evidence.batch.Now)
		if err != nil {
			return err
		}
		if err := s.Write(ctx, ch); err != nil {
			return err
		}
	}
	return nil
}

// gearAnswers says whether what answered somewhere is gear that's polled: by its engine and its host key, at an address that surely is its own.
func gearAnswers(ctx context.Context, tx pgx.Tx, org string, x look) (bool, error) {
	if x.run.Started.IsZero() || len(x.keys) == 0 {
		return false, nil
	}
	rows, _ := tx.Query(ctx, `
		SELECT ARRAY(SELECT a.service FROM active_services a WHERE a.org_id = $1 AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND `+asked+`)
		FROM active_services e
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = e.address_space_id AND b.ip = e.ip AND b.generation = e.generation AND b.closed_at IS NULL AND NOT b.contested
			JOIN infrastructure_devices g ON g.org_id = $1 AND g.device_id = b.device_id AND g.poller_eye_id IS NOT NULL AND `+inventory.InService("g")+`
		WHERE e.org_id = $1 AND e.transport = 'udp' AND e.port = 161 AND `+fmt.Sprintf(engineIn, "e")+` = $2
			AND (b.address_space_id = g.address_space_id AND b.ip = g.address OR EXISTS (SELECT 1 FROM device_macs m JOIN interface_sightings i ON i.org_id = $1 AND i.mac = m.mac
				AND i.address_space_id = b.address_space_id AND i.ip = b.ip WHERE m.org_id = $1 AND m.device_id = b.device_id))`, org, x.run.Engine)
	var services [][]byte
	found := false
	if _, err := pgx.ForEachRow(rows, []any{&services}, func() error {
		var l look
		for _, b := range services {
			if err := l.take(b); err != nil {
				return err
			}
		}
		found = found || l.is(x)
		return nil
	}); err != nil {
		return false, fmt.Errorf("ingest: looking for the polled device that answers somewhere: %w", err)
	}
	return found, nil
}

// leaves writes down that what Panoptes has found out itself about an address doesn't hold any more, and says whether there was anything. With a
// host key, that's only for what went by that one. same says that what answers there is still what it was, see inventory.At.
func (s *switches) leaves(ctx context.Context, at inventory.At, key string, same bool) (bool, error) {
	tag, err := s.Exec(ctx, `UPDATE device_decisions d SET because = jsonb_set(d.because, '{at}', (SELECT jsonb_agg(CASE WHEN `+thatAddress+` THEN a || jsonb_build_object('left', $4::timestamptz) || CASE WHEN $6::boolean THEN '{"same": true}' ELSE '{}' END::jsonb ELSE a END ORDER BY n)
				FROM jsonb_array_elements(d.because -> 'at') WITH ORDINALITY x (a, n)))
		WHERE d.org_id = $1 AND d.decided_by IS NULL AND d.undone_at IS NULL AND NOT d.because ? 'mac' AND EXISTS (SELECT 1 FROM jsonb_array_elements(d.because -> 'at') a WHERE `+thatAddress+`)
			AND ($5::text = '' OR d.because ->> 'host_key' = $5 OR d.because ? 'named')`, s.org, at.Space, at.IP, s.evidence.batch.Now, key, same)
	if err != nil {
		return false, fmt.Errorf("ingest: noting that an address has left a polled device: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

const thatAddress = `(a ->> 'space' = $2 AND (a ->> 'ip')::inet = $3::inet AND NOT a ? 'left')`

// joinItself makes what has turned out to be this gear a part of it. The first of these brings the MAC along by which the
// others are known, and an address of the gear's own to compare them with. So they come right after it.
func (s *switches) joinItself(ctx context.Context, p *polled) error {
	if p.Device == "" || p.displaced || p.late || len(p.macs) == 0 { // without its MACs, nothing about this is new
		return nil
	}
	gears, err := s.looks(ctx, p, p.Device)
	if err != nil {
		return err
	}
	hosts, err := s.itsHosts(ctx, p, gears)
	if err != nil {
		return err
	}
	for _, x := range hosts {
		if err := s.Join(ctx, s.engine, identity.DeviceID(p.Device), x.id, x.because, s.evidence.batch.Now); err != nil {
			return err
		}
	}
	if len(hosts) > 0 { // it's at their addresses, too
		if gears, err = s.looks(ctx, p, p.Device); err != nil {
			return err
		}
	}
	if err := s.gone(ctx, p, gears); err != nil {
		return err
	}
	if err := s.strangers(ctx, p, gears); err != nil {
		return err
	}
	addresses, err := s.itsAddresses(ctx, p, gears)
	if err != nil {
		return err
	}
	named, err := s.itsNamed(ctx, p, gears)
	if err != nil {
		return err
	}
	for _, x := range named {
		if !slices.ContainsFunc(addresses, func(o itself) bool { return o.id == x.id }) && !slices.ContainsFunc(hosts, func(o itself) bool { return o.id == x.id }) {
			addresses = append(addresses, x)
		}
	}
	addresses = addresses[:min(len(addresses), maxItself-len(hosts))]
	for _, x := range addresses {
		for _, at := range x.because.At {
			// It was the gear's before, and has been silent for long since. For one that the gear names, that's no sign of anybody else.
			if _, err := s.leaves(ctx, at, "", x.because.Named); err != nil {
				return err
			}
		}
		if err := s.Join(ctx, s.engine, identity.DeviceID(p.Device), x.id, x.because, s.evidence.batch.Now); err != nil {
			return err
		}
	}
	if len(hosts)+len(addresses) == 0 {
		return nil
	}
	s.renamed = true
	return letGo(ctx, s.Tx, s.org, p.Device)
}

// joinedMACs are the MACs that came to a polled device like that, as long as nobody has taken it back.
func (s *switches) joinedMACs(ctx context.Context, p *polled) ([]identity.MAC, error) {
	rows, _ := s.Query(ctx, `SELECT DISTINCT m.mac FROM device_decisions x JOIN device_macs m ON m.org_id = x.org_id AND m.device_id = $2 AND m.mac::text = x.because ->> 'mac'
		WHERE x.org_id = $1 AND x.kind = 'merge' AND x.undone_at IS NULL AND x.decided_by IS NULL AND (x.device_id = $2 OR x.device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))`, s.org, p.Device)
	return macsIn(rows, "reading what has turned out to be a polled device")
}

// apart returns when a worker has seen that what answers with a MAC that came to a polled device like that isn't what answers where that's polled, or zero.
func apart(looks []look, m identity.MAC) time.Time {
	for _, g := range looks {
		if !g.polled {
			continue
		}
		var there []look
		var at time.Time
		for _, l := range looks {
			if !l.polled && slices.Contains(l.seen, m) {
				there, at = append(there, l), latestOf(at, l.run.At)
			}
		}
		if areTwo([]look{g}, there) {
			return latestOf(at, g.run.At)
		}
	}
	return time.Time{}
}

// foundItsOwn is an SQL query for the addresses where an eye has seen a MAC of gear, and what answered there turned out to be that
// gear (see itsHosts): address_space_id, ip and infrastructure_device_id. They're its own although it doesn't list them, for as long as
// it lists the MAC and has it, an eye has seen it there lately, and nobody has taken that back. Anywhere else, its MAC says nothing about an address:
// it can answer for others.
const foundItsOwn = `SELECT at ->> 'space' AS address_space_id, (at ->> 'ip')::inet AS ip, fd.infrastructure_device_id, fd.org_id
	FROM device_decisions f JOIN infrastructure_devices fd ON fd.org_id = f.org_id
		AND fd.device_id = coalesce((SELECT al.new_device_id FROM device_aliases al WHERE al.org_id = f.org_id AND al.old_device_id = f.device_id), f.device_id)
	CROSS JOIN LATERAL jsonb_array_elements(f.because -> 'at') at
	WHERE f.org_id = $1 AND f.kind = 'merge' AND f.decided_by IS NULL AND f.undone_at IS NULL AND f.because ->> 'mac' <> ''
		AND EXISTS (SELECT 1 FROM infrastructure_interfaces fi WHERE fi.org_id = fd.org_id AND fi.infrastructure_device_id = fd.infrastructure_device_id AND fi.mac::text = f.because ->> 'mac')
		AND EXISTS (SELECT 1 FROM device_macs fm WHERE fm.org_id = fd.org_id AND fm.device_id = fd.device_id AND fm.mac = (f.because ->> 'mac')::macaddr)
		AND EXISTS (SELECT 1 FROM interface_sightings fs WHERE fs.org_id = f.org_id AND fs.mac = (f.because ->> 'mac')::macaddr AND fs.address_space_id = at ->> 'space' AND fs.ip = (at ->> 'ip')::inet)`

// knowGears marks the answers at addresses that have turned out to be a polled device's, and where nobody sees a MAC. If the gear was silent
// there for long, whatever answers next is a device of its own until a worker has looked at it. That's no news to anybody until then, see strangers:
// so it's only like that while the gear is read. It's no news either if the address has gone from one polled device to another, or if it's still the
// same that answers there, and only the gear isn't that any more.
func (e *evidence) knowGears(ctx context.Context, tx pgx.Tx) error {
	var spaces []string
	var ips []netip.Addr
	at := map[identity.AddrKey][]int{}
	for i, o := range e.batch.Observations {
		if !o.MAC.IsZero() || !o.IP.IsValid() || o.Baseline {
			continue
		}
		k := identity.AddrKey{Space: o.Space, IP: o.IP}
		if at[k] == nil {
			spaces, ips = append(spaces, string(o.Space)), append(ips, o.IP)
		}
		at[k] = append(at[k], i)
	}
	if len(ips) == 0 {
		return nil
	}
	org := string(e.batch.Org)
	rows, _ := tx.Query(ctx, `
		WITH known AS MATERIALIZED (SELECT k.space, k.ip, bool_or(NOT a ? 'left') AS stands,
				coalesce(array_agg(concat_ws(' ', d.because ->> 'engine', d.because ->> 'host_key')) FILTER (WHERE a ? 'same'), '{}') AS was FROM device_decisions d CROSS JOIN LATERAL jsonb_array_elements(d.because -> 'at') a
				JOIN unnest($2::text[], $3::inet[]) k (space, ip) ON k.space = a ->> 'space' AND k.ip = (a ->> 'ip')::inet
			WHERE d.org_id = $1 AND d.decided_by IS NULL AND d.undone_at IS NULL AND NOT d.because ? 'mac'
				AND EXISTS (SELECT 1 FROM infrastructure_devices g WHERE g.org_id = $1 AND g.poller_eye_id IS NOT NULL AND `+inventory.InService("g")+`
					AND g.device_id = coalesce((SELECT l.new_device_id FROM device_aliases l WHERE l.org_id = $1 AND l.old_device_id = d.device_id), d.device_id))
			GROUP BY 1, 2)
		SELECT k.space, k.ip, k.stands, k.was, CASE WHEN NOT k.stands THEN ARRAY(SELECT a.service FROM active_services a WHERE a.org_id = $1 AND a.address_space_id = k.space AND a.ip = k.ip AND `+asked+`) END
		FROM known k WHERE k.stands OR NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = k.space AND b.ip = k.ip AND b.closed_at IS NULL)`, org, spaces, ips)
	var quiet []identity.AddrKey
	moved := map[identity.AddrKey]look{} // what a worker has found there last
	var k identity.AddrKey
	var stands bool
	var was []string
	var services [][]byte
	if _, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP, &stands, &was, &services}, func() error {
		if stands {
			quiet = append(quiet, k)
			return nil
		}
		var l look
		for _, b := range services {
			if err := l.take(b); err != nil {
				return err
			}
		}
		if slices.ContainsFunc(l.keys, func(h hostKey) bool { return slices.Contains(was, l.run.Engine+" "+h.key) }) {
			quiet = append(quiet, k)
			return nil
		}
		moved[k] = l
		return nil
	}); err != nil {
		return fmt.Errorf("ingest: reading which addresses are a polled device's: %w", err)
	}
	for k, l := range moved {
		is, err := gearAnswers(ctx, tx, org, l)
		if err != nil {
			return err
		}
		if is {
			quiet = append(quiet, k)
		}
	}
	for _, k := range quiet {
		for _, i := range at[k] {
			e.batch.Observations[i].Baseline = true
		}
	}
	return nil
}
