// Package inventorytest makes up inventories for tests of what somebody sees who may only see some
// address spaces. That has to be exactly what's in an inventory that never had the others: so a test
// writes the same inventory twice, once in full and once without them, and compares.
package inventorytest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
)

// Now is when it's as it is. Nothing in it is newer.
var Now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// CVEs are the ones that its services can have. They have to be in the database first, and that
// takes the privileges of the role vulndata.
var CVEs = []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}

// Inventory is what's known of a few networks. Devices, their MAC addresses and the addresses that
// they use turn up in several address spaces.
type Inventory struct {
	// Spaces and Devices are IDs. Every address space has the same few IPs.
	Spaces, Devices, IPs []string

	sites     map[string][]string // by address space
	devices   []*device
	macs      []*mac
	switches  []*polled
	bindings  []binding
	names     []name
	passive   []passive
	active    []active
	dhcp      []dhcp
	locations []location
	claims    []claim
}

type device struct {
	id, kind, status, site string
	known                  bool
	tags                   []string
	userName               string
}

// presence is what's known of a MAC address in an address space, as in device_macs.
type presence struct {
	Space  string    `json:"space"`
	First  time.Time `json:"first_seen"`
	Last   time.Time `json:"last_seen"`
	Site   string    `json:"site,omitempty"`
	SiteAt time.Time `json:"site_at,omitzero"`
}

type mac struct {
	mac, vendor string
	madeUp      bool
	device      *device
	space       string // "" for all that no other row is about
	seen        []presence
	nowhere     bool // nobody has seen it: it's only known from the device itself
}

type polled struct {
	id, space, site string
	device          *device
	vrfs            []string
	at              time.Time
}

type lookup struct {
	Reporter string    `json:"reporter"`
	At       time.Time `json:"at"`
	Names    []string  `json:"names,omitempty"`
}

type binding struct {
	id, space, ip, mac  string
	device              *device
	generation          int
	from, held          time.Time
	reason              string // "" for an open one
	contested           bool
	lookups             []lookup
	reporter, reporter2 string
}

type name struct {
	device                             *device
	source, mac, space, name, reporter string
	at                                 time.Time
}

type passive struct {
	device                        *device
	protocol, space, ip, reporter string
	n                             int
}

type active struct {
	device     *device
	space, ip  string
	port       int
	transport  string
	protocol   string
	generation int
	cves       []string
}

type dhcp struct {
	mac, space, class, fingerprint string
	at                             time.Time
}

type location struct {
	mac    string
	vlan   int
	on     *polled
	port   string
	since  time.Time
	behind string
}

type claim struct {
	space, ip string
	ago       time.Duration
}

func pick[T any](rnd *rand.Rand, list []T) T { return list[rnd.IntN(len(list))] }

func (i *Inventory) ago(rnd *rand.Rand) time.Time {
	return Now.Add(-time.Duration(1+rnd.IntN(5000)) * time.Minute)
}

func eye(site string) string { return "eye-" + site }

func cpe(space string) string { return "cpe:2.3:a:example:" + space + ":1:*:*:*:*:*:*:*" }

// Random makes up an inventory.
func Random(rnd *rand.Rand) *Inventory {
	i := &Inventory{sites: map[string][]string{}}
	for n := range 2 + rnd.IntN(3) {
		space := fmt.Sprintf("s%d", n)
		i.Spaces = append(i.Spaces, space)
		for m := range 1 + rnd.IntN(2) {
			i.sites[space] = append(i.sites[space], fmt.Sprintf("%s-site%d", space, m))
		}
	}
	add := func(id, kind string) *device {
		d := &device{id: id, kind: kind, status: "active", known: rnd.IntN(4) == 0}
		if kind != "infrastructure" && rnd.IntN(3) == 0 {
			d.status = "stale"
		}
		if rnd.IntN(4) == 0 {
			d.userName = "called " + id
		}
		for _, tag := range []string{"iot", "office"} {
			if rnd.IntN(3) == 0 {
				d.tags = append(d.tags, tag)
			}
		}
		i.devices, i.Devices = append(i.devices, d), append(i.Devices, id)
		return d
	}
	for n := range 1 + rnd.IntN(3) {
		space := pick(rnd, i.Spaces)
		p := &polled{id: fmt.Sprintf("sw%d", n), space: space, site: pick(rnd, i.sites[space]), device: add(fmt.Sprintf("switch%d", n), "infrastructure"), at: i.ago(rnd)}
		for _, other := range i.Spaces {
			if other != space && rnd.IntN(3) == 0 {
				p.vrfs = append(p.vrfs, other)
			}
		}
		i.switches = append(i.switches, p)
	}
	for n := range 3 + rnd.IntN(5) {
		add(fmt.Sprintf("dev%d", n), "mac")
	}
	i.addMACs(rnd)
	guests := map[string][]*device{} // those without a MAC, by address space
	for n := range rnd.IntN(4) {
		d, space := add(fmt.Sprintf("guest%d", n), "provisional"), pick(rnd, i.Spaces)
		d.site = pick(rnd, i.sites[space])
		guests[space] = append(guests[space], d)
	}
	i.addBindings(rnd, guests)
	i.addSightings(rnd)
	for _, space := range i.Spaces {
		for n := range rnd.IntN(3) {
			i.claims = append(i.claims, claim{space, fmt.Sprintf("198.51.100.%d", 50+n), time.Duration(20+rnd.IntN(100)) * time.Minute})
		}
	}
	for n := range 3 {
		i.IPs = append(i.IPs, fmt.Sprintf("198.51.100.%d", 50+n))
	}
	return i
}

func (i *Inventory) addMACs(rnd *rand.Rand) {
	seen := func(space string) presence {
		p := presence{Space: space, Last: i.ago(rnd)}
		p.First = p.Last.Add(-time.Hour)
		if rnd.IntN(5) > 0 {
			p.Site, p.SiteAt = pick(rnd, i.sites[space]), p.Last
		}
		return p
	}
	for _, d := range slices.Clone(i.devices) {
		for range 1 + rnd.IntN(3) {
			n := len(i.macs)
			m := &mac{device: d, nowhere: rnd.IntN(8) == 0 || d.kind == "infrastructure" && rnd.IntN(2) == 0}
			switch rnd.IntN(4) {
			case 0:
				m.mac = fmt.Sprintf("52:54:00:00:53:%02x", n) // a virtual machine's
			case 1, 2:
				m.mac, m.madeUp = fmt.Sprintf("02:00:5e:00:53:%02x", n), true
			default:
				m.mac, m.vendor = fmt.Sprintf("00:00:5e:00:53:%02x", n), fmt.Sprint("Example ", rnd.IntN(4))
			}
			for _, space := range i.Spaces {
				if !m.nowhere && rnd.IntN(2) == 0 {
					m.seen = append(m.seen, seen(space))
				}
			}
			m.nowhere = len(m.seen) == 0
			i.macs = append(i.macs, m)
			// Somebody said that it's another device in one of the address spaces.
			if other := pick(rnd, i.devices); len(m.seen) > 1 && other != d && rnd.IntN(4) == 0 {
				last := len(m.seen) - 1
				i.macs = append(i.macs, &mac{mac: m.mac, vendor: m.vendor, madeUp: m.madeUp, device: other, space: m.seen[last].Space, seen: m.seen[last:]})
				m.seen = m.seen[:last]
			}
		}
	}
}

func (i *Inventory) addBindings(rnd *rand.Rand, guests map[string][]*device) {
	i.IPs = []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "2001:db8::1", "2001:db8::2"}
	for _, space := range i.Spaces {
		var hosts []*mac
		for _, m := range i.macs {
			if slices.ContainsFunc(m.seen, func(p presence) bool { return p.Space == space }) {
				hosts = append(hosts, m)
			}
		}
		for _, ip := range i.IPs {
			at := Now.Add(-time.Duration(50+rnd.IntN(50)) * time.Hour)
			for n := range rnd.IntN(4) {
				b := binding{id: fmt.Sprintf("%s %s %d", space, ip, n), space: space, ip: ip, generation: n + 1, from: at, held: at.Add(time.Duration(10+rnd.IntN(500)) * time.Minute)}
				at = b.held.Add(time.Hour)
				b.reporter, b.reporter2 = eye(pick(rnd, i.sites[space])), eye(pick(rnd, i.sites[space]))
				switch g := guests[space]; {
				case len(g) > 0 && rnd.IntN(3) == 0:
					b.device = pick(rnd, g)
				case len(hosts) > 0:
					m := pick(rnd, hosts)
					b.device, b.mac = m.device, m.mac
				default:
					continue
				}
				if n < 2 && rnd.IntN(3) > 0 {
					b.reason = pick(rnd, []string{"absent", "taken", "contested", "merged"})
				} else {
					b.contested = rnd.IntN(6) == 0
				}
				for _, by := range slices.Compact(slices.Sorted(slices.Values([]string{b.reporter, b.reporter2}))) {
					l := lookup{Reporter: by, At: i.ago(rnd)}
					for range rnd.IntN(3) {
						l.Names = append(l.Names, fmt.Sprintf("host%d.%s.example", rnd.IntN(20), space))
					}
					if rnd.IntN(2) == 0 {
						b.lookups = append(b.lookups, l)
					}
				}
				i.bindings = append(i.bindings, b)
				if b.reason == "" {
					break
				}
			}
		}
	}
	for _, d := range i.devices {
		if d.kind == "provisional" && !slices.ContainsFunc(i.bindings, func(b binding) bool { return b.device == d }) {
			d.site = "" // nobody has ever seen it
		}
	}
}

func (i *Inventory) addSightings(rnd *rand.Rand) {
	for _, m := range i.macs {
		for _, p := range m.seen {
			by := eye(pick(rnd, i.sites[p.Space]))
			for _, source := range []string{"dhcp", "mdns", "netbios"} {
				if rnd.IntN(3) == 0 {
					i.names = append(i.names, name{m.device, source, m.mac, p.Space, fmt.Sprintf("%s-%d.%s", source, rnd.IntN(20), p.Space), by, i.ago(rnd)})
				}
			}
			if rnd.IntN(3) == 0 {
				i.dhcp = append(i.dhcp, dhcp{m.mac, p.Space, "class of " + p.Space, fmt.Sprintf("1,3,%d", rnd.IntN(200)), i.ago(rnd)})
			}
			for _, sw := range i.switches {
				vlan := rnd.IntN(4)
				if sw.space == p.Space && rnd.IntN(2) == 0 && !slices.ContainsFunc(i.locations, func(l location) bool { return l.mac == m.mac && l.vlan == vlan }) {
					i.locations = append(i.locations, location{m.mac, vlan, sw, pick(rnd, []string{"0/1", "0/2"}), i.ago(rnd), ""})
				}
			}
		}
	}
	taken := map[string]bool{}
	for _, b := range i.bindings {
		for range rnd.IntN(3) {
			i.passive = append(i.passive, passive{b.device, pick(rnd, []string{"mdns", "upnp"}), b.space, b.ip, b.reporter, len(i.passive)})
		}
		for _, port := range []int{22, 80, 443} {
			a := active{device: b.device, space: b.space, ip: b.ip, port: port, transport: pick(rnd, []string{"tcp", "udp"}), generation: b.generation}
			// A database gives its device a tag.
			a.protocol = pick(rnd, []string{"http", "http", "http", "ssh", "postgresql"})
			if key := fmt.Sprint(a.space, a.ip, a.port, a.transport); rnd.IntN(2) == 0 && !taken[key] {
				taken[key] = true
				for _, cve := range CVEs {
					if rnd.IntN(3) == 0 {
						a.cves = append(a.cves, cve)
					}
				}
				i.active = append(i.active, a)
			}
		}
	}
}

// siteOf is where the device was seen last in the address spaces, as package identity has it.
func (i *Inventory) siteOf(d *device, has func(string) bool) *string {
	site, at := "", time.Time{}
	for _, m := range i.macs {
		for _, p := range m.seen {
			if m.device == d && has(p.Space) && p.Site != "" && (p.SiteAt.After(at) || p.SiteAt.Equal(at) && p.Site < site) {
				site, at = p.Site, p.SiteAt
			}
		}
	}
	for _, sw := range i.switches {
		if sw.device == d && has(sw.space) {
			site = sw.site
		}
	}
	for _, b := range i.bindings {
		if d.kind == "provisional" && b.device == d && has(b.space) {
			site = d.site
		}
	}
	if site == "" {
		return nil
	}
	return &site
}

// reverseName is the device's name from reverse DNS, as package identity picks it.
func (i *Inventory) reverseName(d *device, has func(string) bool) (lookup, bool) {
	best := func(b binding) (lookup, bool) {
		var named []lookup
		for _, l := range b.lookups {
			if len(l.Names) > 0 {
				named = append(named, l)
			}
		}
		slices.SortFunc(named, func(a, b lookup) int { return cmp.Or(b.At.Compare(a.At), cmp.Compare(a.Reporter, b.Reporter)) })
		if len(named) == 0 {
			return lookup{}, false
		}
		return named[0], true
	}
	var open, closed []binding
	for _, b := range i.bindings {
		switch {
		case b.device != d || !has(b.space) || b.reason == "contested":
		case b.reason == "":
			open = append(open, b)
		default:
			closed = append(closed, b)
		}
	}
	ip := func(b binding) netip.Addr { return netip.MustParseAddr(b.ip) }
	if len(open) == 0 && len(closed) > 0 {
		open = []binding{slices.MinFunc(closed, func(a, b binding) int {
			return cmp.Or(b.held.Compare(a.held), cmp.Compare(ip(a).BitLen(), ip(b).BitLen()), cmp.Compare(a.space, b.space), cmp.Compare(a.id, b.id))
		})}
	}
	open = slices.DeleteFunc(open, func(b binding) bool { _, ok := best(b); return !ok })
	if len(open) == 0 {
		return lookup{}, false
	}
	return best(slices.MinFunc(open, func(a, b binding) int {
		x, _ := best(a)
		y, _ := best(b)
		return cmp.Or(ip(a).Compare(ip(b)), slices.Compare(x.Names, y.Names), cmp.Compare(a.id, b.id))
	}))
}

// Write puts what there is in some address spaces into the database, for an organization that's
// there already, and has none yet. The devices are all there. They have no address space.
func (i *Inventory) Write(t testing.TB, pool *pgxpool.Pool, org string, spaces []string) {
	t.Helper()
	has := func(space string) bool { return slices.Contains(spaces, space) }
	batch := &pgx.Batch{}
	add := func(sql string, args ...any) { batch.Queue(sql, append([]any{org}, args...)...) }
	list := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) == "null" {
			return "[]"
		}
		return string(raw)
	}
	for _, space := range spaces {
		add(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, $2, 'Space ' || $2)`, space)
		for _, site := range i.sites[space] {
			add(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, $2, 'Site ' || $2, $3)`, site, space)
			add(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, $2, $3, 'Eye at ' || $3, $4)`, eye(site), site, space)
		}
		add(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ($1, 'annex of ' || $2, $3, $2, $4, 'routed', '198.51.100.0/24', '198.51.100.1')`,
			space, i.sites[space][0], eye(i.sites[space][0]))
	}
	for n, d := range i.devices {
		add(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, first_seen, last_seen, indexed_last_seen, known)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $6, $6, $10)`, d.id, n+1, d.kind, d.status, Now, i.madeUp(d, has), i.siteOf(d, has), Now.Add(-200*time.Hour), d.known)
		for _, tag := range d.tags {
			add(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ($1, $2, $3)`, d.id, tag)
		}
		if d.userName != "" {
			add(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ($1, $2, 'user', $3, $4, $4)`, d.id, d.userName, Now)
		}
		if l, ok := i.reverseName(d, has); ok {
			add(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES ($1, $2, 'rdns', $3, $4, $5, $5)`, d.id, l.Names[0], l.Reporter, l.At)
		}
	}
	for _, m := range i.macs {
		if i.there(m, has) {
			seen := slices.DeleteFunc(slices.Clone(m.seen), func(p presence) bool { return !has(p.Space) })
			add(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id, vendor, presence) VALUES ($1, $2::text::macaddr, $3, $4, $5, $6::text::jsonb)`,
				m.mac, m.space, m.device.id, m.vendor, list(seen))
		}
	}
	for n, sw := range i.switches {
		if !has(sw.space) {
			continue
		}
		add(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id, created_at)
			VALUES ($1, $2, 'Switch ' || $2, $3::text::inet, $4, $5, $6, $7, $8)`, sw.id, fmt.Sprintf("192.0.2.%d", 200+n), sw.site, sw.space, eye(sw.site), sw.device.id, Now)
		add(`INSERT INTO infrastructure_state (org_id, infrastructure_device_id, system_name, description, location, contact, answered_at) VALUES ($1, $2, $2, 'in ' || $3, 'rack', 'desk', $4)`,
			sw.id, sw.space, sw.at)
		add(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, capabilities, first_seen, last_seen, current)
			VALUES ($1, $2, '0/1', 'lldp', 'a', '1', 'phone on ' || $2, '{telephone}', $3, $3, true)`, sw.id, sw.at)
		add(`INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ($1, $2, $3)`, sw.id, sw.at)
		for _, space := range append([]string{sw.space}, sw.vrfs...) {
			if !has(space) {
				continue
			}
			if space != sw.space {
				add(`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ($1, $2, $3, $3)`, sw.id, space)
			}
			add(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ($1, $2, $3, $4::text::inet, 1, 24)`,
				sw.id, space, fmt.Sprintf("198.51.100.%d", n+2))
		}
	}
	for _, b := range i.bindings {
		if !has(b.space) {
			continue
		}
		var hw, reason *string
		var closed *time.Time
		if b.mac != "" {
			hw = &b.mac
		}
		if b.reason != "" {
			reason, closed = &b.reason, &b.held
		}
		add(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason, contested, last_bound, last_observed, source_interval, sources, lookups, relevant_until)
			VALUES ($1, $2, $3, $4::text::inet, $5::text::macaddr, $6, $7, $8, $9, $10, $11, $12, $12, '15 minutes', $13::text::jsonb, $14::text::jsonb, $9)`,
			b.id, b.space, b.ip, hw, b.device.id, b.generation, b.from, closed, reason, b.contested, b.held,
			list([]map[string]any{{"method": "arp_sweep", "reporter": b.reporter, "first": b.from, "last": b.held}}), list(b.lookups))
	}
	for _, n := range i.names {
		if has(n.space) {
			add(`INSERT INTO device_names (org_id, device_id, source, mac, address_space_id, name, reporter, first_seen, last_seen) VALUES ($1, $2, $3, $4::text::macaddr, $5, $6, $7, $8, $8)`,
				n.device.id, n.source, n.mac, n.space, n.name, n.reporter, n.at)
		}
	}
	for _, c := range i.dhcp {
		if has(c.space) {
			add(`INSERT INTO dhcp_clients (org_id, mac, address_space_id, vendor_class, vendor_class_at, fingerprint, fingerprint_at) VALUES ($1, $2::text::macaddr, $3, $4, $5, $6, $5)`,
				c.mac, c.space, c.class, c.at, c.fingerprint)
		}
	}
	for _, l := range i.locations {
		if has(l.on.space) {
			add(`INSERT INTO locations (org_id, mac, vlan, infrastructure_device_id, switch_device_id, port, since, last_seen, current) VALUES ($1, $2::text::macaddr, $3, $4, $5, $6, $7, $7, true)`,
				l.mac, l.vlan, l.on.id, l.on.device.id, l.port, l.since)
		}
	}
	for _, p := range i.passive {
		if has(p.space) {
			add(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
				VALUES ($1, $2, $3, 'udp', 5353, $4, $5, $6::text::inet, 'announced in ' || $5, $7, $8, $8)`, p.device.id, p.protocol, fmt.Sprint(p.n), p.space, p.ip, p.reporter, Now)
		}
	}
	for _, a := range i.active {
		if !has(a.space) {
			continue
		}
		service, err := proto.Marshal(&enrichv1.Service{
			Port: uint32(a.port), Protocol: a.protocol, Cpes: []string{cpe(a.space)}, Data: "found in " + a.space, //nolint:gosec // a port
		})
		if err != nil {
			t.Fatal(err)
		}
		add(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, cpes, service, worker_id, first_seen, since, last_seen)
			VALUES ($1, $2, $3::text::inet, $4, $5, $6, $7, $9, ARRAY[$10], $11, 'w1', $8, $8, $8)`, a.space, a.ip, a.transport, a.port, a.generation, a.device.id, Now, a.protocol, cpe(a.space), service)
		for _, cve := range a.cves {
			add(`INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, evidence, first_matched_at)
				VALUES ($1, $2, $3::text::inet, $4, $5, $6, 'likely', '{}', '', 'cpe', '{}', 'x', $7)`, a.space, a.ip, a.transport, a.port, cve, Now)
		}
	}
	for _, c := range i.claims {
		if has(c.space) {
			add(`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ($1, $2, $3::text::inet, $4, $5, $6)`,
				c.space, c.ip, Now.Add(-c.ago), Now.Add(-time.Minute), Now.Add(24*time.Hour-c.ago))
		}
	}
	queued := batch.QueuedQueries
	results := pool.SendBatch(context.Background(), batch)
	defer func() { _ = results.Close() }()
	for _, q := range queued {
		if _, err := results.Exec(); err != nil {
			t.Fatalf("%s %v: %v", q.SQL, q.Arguments, err)
		}
	}
}

// there says whether anybody would know of the MAC address. One that nobody has seen is known from
// the device it's in, if that's polled.
func (i *Inventory) there(m *mac, has func(string) bool) bool {
	if !m.nowhere {
		return slices.ContainsFunc(m.seen, func(p presence) bool { return has(p.Space) })
	}
	return !slices.ContainsFunc(i.switches, func(sw *polled) bool { return sw.device == m.device && !has(sw.space) })
}

func (i *Inventory) madeUp(d *device, has func(string) bool) bool {
	any, all := false, true
	for _, m := range i.macs {
		if m.device == d && i.there(m, has) {
			any, all = true, all && m.madeUp
		}
	}
	return any && all && d.kind == "mac"
}
