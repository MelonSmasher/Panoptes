package api

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// A switch that nobody reads can stand between two sites, and belong to neither. Both hear it, and that's all that shows how one gets from the
// one to the other. What else is connected to it, nobody knows: see between in pull.go for what that means if somebody pulls a cable.

// peopleTalk is the LLDP-MED class of what people talk with. Many desk phones only say that they bridge.
const peopleTalk = 3

// saysItsGear says whether a neighbor announces itself as a switch or a router. Phones and access points say that they bridge, too.
func saysItsGear(capabilities []string, medClass uint32) bool {
	is := func(c string) bool { return slices.Contains(capabilities, c) }
	return (is("bridge") || is("router")) && !is("telephone") && !is("wlan_access_point") && medClass != peopleTalk
}

// Names that gear comes with, besides those that every device can have. Both only count without the domain.
var (
	genericName = regexp.MustCompile(called.Reads())
	gearName    = regexp.MustCompile(`^(switch|router|gateway|bridge)([ _-]*[0-9]{1,2})?$`)
)

// ownMAC says whether a MAC address is one machine's alone: not a group's, not one that somebody made up, and not one that routers share.
func ownMAC(mac net.HardwareAddr) bool {
	if len(mac) != 6 || mac[0]&0x03 != 0 {
		return false
	}
	m := identity.MAC(mac)
	_, shared := identity.ParseVirtualGateway(m)
	return !m.IsZero() && !shared
}

// everywhereKey is what a switch or a router is recognised by at other sites, or "" if that can't be. Anybody can announce anything, and
// many come with the same name. So it takes the MAC address and the name, and both have to be its own.
func everywhereKey(mac net.HardwareAddr, name string, capabilities []string, medClass uint32) string {
	name = strings.TrimPrefix(calledIn(name, netip.Addr{}).name, ".")
	if !saysItsGear(capabilities, medClass) || !ownMAC(mac) || name == "" || genericName.MatchString(name) || gearName.MatchString(name) {
		return ""
	}
	return mac.String() + " " + name
}

func (t *mapTalker) everywhereKey() string {
	return everywhereKey(t.mac, t.name, t.capabilities, t.medClass)
}

// heardElsewhere returns the polled devices at other sites that hear the same unread switch or router now as somebody at this one does.
func heardElsewhere(ctx context.Context, q db.Querier, orgID, siteID string, now time.Time) ([]string, error) {
	var by, name string
	var mac net.HardwareAddr
	var capabilities []string
	var class uint32
	into := []any{&by, &mac, &name, &capabilities, &class}
	const unread = `SELECT n.infrastructure_device_id, n.mac, n.system_name, n.capabilities, coalesce((n.med ->> 'class')::integer, 0) FROM infrastructure_neighbors n
		JOIN infrastructure_devices d ON d.org_id = n.org_id AND d.infrastructure_device_id = n.infrastructure_device_id WHERE n.org_id = $1 AND n.current AND n.remote_device_id IS NULL AND `
	rows, _ := q.Query(ctx, unread+`n.mac IS NOT NULL AND d.site_id = $2 AND `+inventory.InService("d")+`
		UNION ALL SELECT '', n.mac, n.system_name, n.capabilities, 0 FROM eye_neighbors n JOIN eyes e USING (org_id, eye_id)
			WHERE n.org_id = $1 AND e.site_id = $2 AND n.mac IS NOT NULL AND n.last_seen > $3`, orgID, siteID, now.Add(-quietTalker))
	here := map[string]bool{}
	var macs []string
	if _, err := pgx.ForEachRow(rows, into, func() error {
		if key := everywhereKey(mac, name, capabilities, class); key != "" && !here[key] {
			here[key] = true
			macs = append(macs, mac.String())
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading what's heard at a site: %w", err)
	}
	if len(macs) == 0 {
		return nil, nil
	}
	rows, _ = q.Query(ctx, unread+`n.mac = ANY ($3::text[]::macaddr[]) AND d.site_id <> $2 AND `+inventory.InService("d")+` ORDER BY 1`, orgID, siteID, macs)
	var ids []string
	if _, err := pgx.ForEachRow(rows, into, func() error {
		if here[everywhereKey(mac, name, capabilities, class)] && !slices.Contains(ids, by) {
			ids = append(ids, by)
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading who else hears that: %w", err)
	}
	return ids, nil
}

// foundAt is for a site where nobody reads a switch. It returns the unread switches and routers that other sites hear and that are a device of this one,
// by their key, and who hears them.
func foundAt(ctx context.Context, q db.Querier, orgID, siteID string) (placed map[string]*apiv1.Named, by []string, err error) {
	rows, _ := q.Query(ctx, `
		SELECT n.infrastructure_device_id, d.address_space_id, n.mac, n.system_name, n.capabilities, coalesce((n.med ->> 'class')::integer, 0), ARRAY(SELECT host(a) FROM unnest(n.addresses) a)
		FROM infrastructure_neighbors n JOIN infrastructure_devices d ON d.org_id = n.org_id AND d.infrastructure_device_id = n.infrastructure_device_id AND `+inventory.InService("d")+`
		WHERE n.org_id = $1 AND n.current AND n.remote_device_id IS NULL AND n.mac IS NOT NULL AND n.capabilities && '{bridge,router}'
			AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.site_id = $2 AND `+inventory.InService("i")+`)
		ORDER BY n.last_seen DESC, 1`, orgID, siteID)
	type heard struct {
		by, key string
		announcer
	}
	var all []heard
	var h heard
	var mac net.HardwareAddr
	var name string
	var capabilities []string
	var class uint32
	if _, err := pgx.ForEachRow(rows, []any{&h.by, &h.space, &mac, &name, &capabilities, &class, &h.addresses}, func() error {
		if h.key, h.mac = everywhereKey(mac, name, capabilities, class), mac.String(); h.key != "" {
			all = append(all, h)
		}
		h.addresses = nil
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("reading what other sites hear: %w", err)
	}
	announcers := make([]announcer, len(all))
	for i, h := range all {
		announcers[i] = h.announcer
	}
	devices, err := whoAnnounces(ctx, q, orgID, announcers)
	if err != nil {
		return nil, nil, err
	}
	ids := []string{}
	for _, d := range devices {
		if d != nil {
			ids = append(ids, d.GetId())
		}
	}
	rows, _ = q.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND site_id = $2 AND device_id = ANY ($3)`, orgID, siteID, ids)
	here, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, fmt.Errorf("reading which of them are at a site: %w", err)
	}
	placed = map[string]*apiv1.Named{}
	for i, d := range devices {
		if d != nil && placed[all[i].key] == nil && slices.Contains(here, d.GetId()) {
			placed[all[i].key] = d
		}
	}
	for _, h := range all {
		if placed[h.key] != nil && !slices.Contains(by, h.by) {
			by = append(by, h.by)
		}
	}
	return placed, by, nil
}

// ours says whether a stranger is on this map by itself: somebody here hears it, or it's a device of this site.
func (m *mapMaker) ours(t *mapTalker) bool {
	return m.here[m.from(t)] || t.current && m.in.placed[t.everywhereKey()] != nil
}

// groups puts together what's heard from the same stranger. This site's own word says who is who. What other sites hear only joins what's
// certainly the same.
func (m *mapMaker) groups(heard []mapTalker) [][]mapTalker {
	var own, others []mapTalker
	for i := range heard {
		if t := &heard[i]; m.ours(t) {
			own = append(own, *t)
		} else if t.current && t.everywhereKey() != "" {
			others = append(others, *t)
		}
	}
	groups := sameDevices(own, func(t *mapTalker) []string {
		if !m.in.everywhere {
			return t.keys()
		}
		// These are several sites. What goes for one at another is only what's certainly the same.
		var keys []string
		for _, key := range t.keys() {
			keys = append(keys, m.devices[m.from(t)].siteID()+" "+key)
		}
		if key := t.everywhereKey(); key != "" && t.current {
			keys = append(keys, key)
		}
		return keys
	})
	if len(others) == 0 {
		return groups
	}
	in := map[string]int{}
	for i, g := range groups {
		for j := range g {
			if key := g[j].everywhereKey(); key != "" && g[j].current {
				in[key] = i
			}
		}
	}
	for _, t := range others {
		if i, ok := in[t.everywhereKey()]; ok {
			groups[i] = append(groups[i], t)
		}
	}
	return groups
}

// announcer is a switch or a router that announces itself, and that nobody reads.
type announcer struct {
	space, mac string
	addresses  []string
}

func (a announcer) key() string { return a.space + " " + a.mac + " " + strings.Join(a.addresses, " ") }

// whoAnnounces returns which devices of the inventory these are, in the same order, or nil for each that isn't in it. A switch often announces the
// MAC address of its chassis, and only has another one of its own in the network. Then it's the device at an address that it announces,
// if that one can be who said so, and isn't gear that's read itself.
func whoAnnounces(ctx context.Context, q db.Querier, orgID string, all []announcer) ([]*apiv1.Named, error) {
	found := make([]*apiv1.Named, len(all))
	same := map[string][]int{}
	var first, of []int // the first one of those that are the same, and the same for each address
	var spaces, macs, ofSpace, addresses []string
	for i, a := range all {
		if a.mac == "" {
			continue
		}
		key := a.key()
		if same[key] = append(same[key], i); len(same[key]) > 1 {
			continue
		}
		first, spaces, macs = append(first, i), append(spaces, a.space), append(macs, a.mac)
		for _, ip := range a.addresses {
			of, ofSpace, addresses = append(of, i), append(ofSpace, a.space), append(addresses, ip)
		}
	}
	if len(first) == 0 {
		return found, nil
	}
	rows, _ := q.Query(ctx, `
		WITH x AS MATERIALIZED (SELECT * FROM unnest($2::integer[], $3::text[], $4::text[]::macaddr[]) x (n, space, mac)),
		by_mac AS MATERIALIZED (SELECT DISTINCT ON (x.n) x.n, m.device_id FROM x JOIN device_macs m ON m.org_id = $1 AND m.mac = x.mac AND m.address_space_id IN ('', x.space)
			JOIN devices o ON o.org_id = $1 AND o.device_id = m.device_id AND o.status IN ('active', 'stale') ORDER BY x.n, m.address_space_id DESC),
		by_address AS MATERIALIZED (SELECT y.n, min(b.device_id) AS device_id, min(b.mac::text) AS mac FROM unnest($5::integer[], $6::text[], $7::text[]::inet[]) y (n, space, ip)
			JOIN bindings b ON b.org_id = $1 AND b.address_space_id = y.space AND b.ip = y.ip AND b.closed_at IS NULL AND NOT b.contested AND b.device_id IS NOT NULL
			WHERE NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = b.device_id AND `+inventory.InService("i")+`)
			GROUP BY y.n HAVING count(DISTINCT b.device_id) = 1)
		SELECT x.n, d.device_id, coalesce(`+calledName+`, ''), m.n IS NOT NULL, coalesce(a.mac, '')
		FROM x LEFT JOIN by_mac m ON m.n = x.n LEFT JOIN by_address a ON a.n = x.n
		JOIN devices d ON d.org_id = $1 AND d.device_id = coalesce(m.device_id, a.device_id)
		WHERE d.status IN ('active', 'stale')`, orgID, first, spaces, macs, of, ofSpace, addresses)
	var n int
	var id, name, has string
	var byMAC bool
	if _, err := pgx.ForEachRow(rows, []any{&n, &id, &name, &byMAC, &has}, func() error {
		if byMAC || has != "" && canHaveAnnounced(all[n].mac, has) {
			for _, i := range same[all[n].key()] {
				found[i] = &apiv1.Named{Id: id, Name: name}
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading which devices the neighbors are: %w", err)
	}
	return found, nil
}

// findAnnounced finds the devices of those on a map that aren't in the inventory by the MAC address that they announce. A switch can announce another
// address on each port, so it's looked for by each one's own.
func (in *mapInput) findAnnounced(ctx context.Context, q db.Querier, orgID string) error {
	here, keys := map[string]bool{}, map[string]bool{}
	for _, d := range in.devices {
		if d.site.GetId() == in.site.GetId() {
			here[d.id] = true
		}
	}
	for i := range in.talkers {
		if t := &in.talkers[i]; t.remote == "" && t.current && here[t.device] {
			keys[t.everywhereKey()] = true
		}
	}
	delete(keys, "")
	var all []announcer
	var of []int
	for i := range in.talkers {
		t := &in.talkers[i]
		if t.remote != "" || t.mac == nil || len(t.addresses) == 0 || !here[t.device] && (!t.current || !keys[t.everywhereKey()]) ||
			!saysItsGear(t.capabilities, t.medClass) || in.inventory[mapMAC{t.space, t.mac.String()}] != nil {
			continue
		}
		a := announcer{space: t.space, mac: t.mac.String()}
		for _, ip := range t.addresses {
			a.addresses = append(a.addresses, ip.String())
		}
		all, of = append(all, a), append(of, i)
	}
	found, err := whoAnnounces(ctx, q, orgID, all)
	for i, d := range found {
		in.talkers[of[i]].known = d
	}
	return err
}

// deviceOf returns the device that a stranger is, by what's heard of it. What this site hears counts before the word of others.
func (m *mapMaker) deviceOf(heard []mapTalker) *apiv1.Named {
	for i := range heard {
		if d := m.in.placed[heard[i].everywhereKey()]; d != nil {
			return d
		}
	}
	for _, here := range []bool{true, false} {
		for i := range heard {
			t := &heard[i]
			if m.here[m.from(t)] != here || t.mac == nil {
				continue
			}
			if d := m.in.inventory[mapMAC{t.space, t.mac.String()}]; d != nil {
				return d
			}
			if t.known != nil {
				return t.known
			}
		}
	}
	return nil
}
