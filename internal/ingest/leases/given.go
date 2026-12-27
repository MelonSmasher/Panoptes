package leases

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

const (
	// givenMost is how many DNS servers or gateways of a network are kept.
	givenMost = 16
	// saidFor is how long it counts what a server has said that its devices are given. It says so once a day.
	saidFor = 7 * 24 * time.Hour
	// HeardFor is how long it counts what eyes have heard. A server's answers mostly go to one device alone, so they hear few.
	HeardFor = 30 * 24 * time.Hour
)

// given is what the devices of a network are given, as it's kept.
type given struct {
	Network    netip.Prefix `json:"network"`
	DNS        []netip.Addr `json:"dns"`
	Gateways   []netip.Addr `json:"gateways"`
	SomeDiffer bool         `json:"some_differ"`
}

// readGiven returns nil if the server doesn't say what the devices of a network are given, or not in a way that can be read. That's
// not the same as none. It never makes the rest of a post worthless.
func readGiven(network netip.Prefix, raw json.RawMessage) *given {
	var said struct {
		DNS, Gateways *[]string
		SomeDiffer    bool `json:"some_differ"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &said) != nil || said.DNS == nil || said.Gateways == nil {
		return nil
	}
	g := &given{Network: network, SomeDiffer: said.SomeDiffer}
	for _, l := range []struct {
		from []string
		to   *[]netip.Addr
	}{{*said.DNS, &g.DNS}, {*said.Gateways, &g.Gateways}} {
		*l.to = []netip.Addr{} // nil is NULL
		for _, text := range l.from {
			ip, err := netip.ParseAddr(text)
			if err != nil || !ip.Is4() {
				return nil
			}
			if CanBeGiven(ip) && !slices.Contains(*l.to, ip) && len(*l.to) < givenMost {
				*l.to = append(*l.to, ip)
			}
		}
	}
	return g
}

// CanBeGiven says whether an IPv4 address can be somebody's in a network. DHCP servers that aren't set up well name others too.
func CanBeGiven(ip netip.Addr) bool {
	return ip.Is4() && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && ip != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// keepGiven notes what a server says that its devices are given. Of the networks that it says nothing about, what it said before stays.
func keepGiven(ctx context.Context, tx pgx.Tx, org, server string, list []given, now time.Time) error {
	if len(list) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE dhcp_scopes c SET dns = x.dns, gateways = x.gateways, some_differ = x.some_differ, given_at = $4
		FROM jsonb_populate_recordset(NULL::dhcp_scopes, $3) x WHERE c.org_id = $1 AND c.server_id = $2 AND c.network = x.network`, org, server, list, now); err != nil {
		return fmt.Errorf("leases: noting what devices are given: %w", err)
	}
	return nil
}

// Given is what the devices of a network are given by DHCP.
type Given struct {
	Network       netip.Prefix
	DNS, Gateways []netip.Addr
	// SomeDiffer says that some devices there are given others.
	SomeDiffer bool
	// Servers are those that say so in their own lists, by name. If there are none, eyes have heard it from From.
	Servers []Server
	From    []netip.Addr
	At      time.Time
}

// Server is a DHCP server that sends its leases.
type Server struct{ ID, Name string }

// ReadGiven returns what DHCP gives to devices in an address space, by network: in all that overlap within, or in all if that's the zero
// prefix. Servers that say the same about a network are together. What a server says itself goes before what eyes hear, because they can
// have heard what only one device is given.
func ReadGiven(ctx context.Context, q db.Querier, org, space string, within netip.Prefix, now time.Time) ([]Given, error) {
	var in *netip.Prefix
	if within.IsValid() {
		in = &within
	}
	rows, _ := q.Query(ctx, `
		WITH said AS (
			SELECT c.network, c.dns, c.gateways, c.some_differ, c.given_at AS at, c.server_id, s.name FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id)
			WHERE c.org_id = $1 AND s.address_space_id = $2 AND c.active AND s.removed_at IS NULL AND c.given_at > $4 AND ($3::cidr IS NULL OR c.network && $3)
		), heard AS (
			SELECT g.network, g.server, array_agg(g.ip ORDER BY g.ip) FILTER (WHERE g.what = 'dns') AS dns, array_agg(g.ip ORDER BY g.ip) FILTER (WHERE g.what = 'gateway') AS gateways, max(g.given_on) AS day
			FROM dhcp_given g JOIN dhcp_servers d USING (org_id, eye_id, interface, server) JOIN dhcp_segments t USING (org_id, eye_id, interface)
			WHERE g.org_id = $1 AND d.allowed AND NOT t.learning AND g.given_on > ($5::timestamptz AT TIME ZONE 'UTC')::date AND ($3::cidr IS NULL OR g.network && $3)
				AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = g.eye_id AND r.interface = g.interface AND r.kind = 'attached' AND r.cidr = g.network AND r.address_space_id = $2)
				AND NOT EXISTS (SELECT 1 FROM said WHERE said.network && g.network)
			GROUP BY g.network, g.server, g.eye_id, g.interface
		)
		SELECT network, dns, gateways, some_differ, at, server_id, name, '' FROM said
		UNION ALL SELECT network, coalesce(dns, '{}'), coalesce(gateways, '{}'), false, day::timestamp AT TIME ZONE 'UTC', '', '', server FROM heard
		ORDER BY 1, 7, 6, 8`, org, space, in, now.Add(-saidFor), now.Add(-HeardFor))
	var list []Given
	var g Given
	var s Server
	var from string
	if _, err := pgx.ForEachRow(rows, []any{&g.Network, &g.DNS, &g.Gateways, &g.SomeDiffer, &g.At, &s.ID, &s.Name, &from}, func() error {
		i := slices.IndexFunc(list, func(o Given) bool {
			return o.Network == g.Network && o.SomeDiffer == g.SomeDiffer && same(o.DNS, g.DNS) && same(o.Gateways, g.Gateways)
		})
		if i < 0 {
			i, list = len(list), append(list, g)
		}
		if g.At.After(list[i].At) {
			list[i].At = g.At
		}
		if s.ID != "" {
			list[i].Servers = append(list[i].Servers, s)
		} else if ip, err := netip.ParseAddr(from); err == nil && !slices.Contains(list[i].From, ip) {
			list[i].From = append(list[i].From, ip)
		}
		g.DNS, g.Gateways = nil, nil
		return nil
	}); err != nil {
		return nil, fmt.Errorf("leases: reading what devices are given: %w", err)
	}
	return list, nil
}

// GivenIn returns which addresses of a network DHCP gives to devices as a gateway, and which ones as a DNS server, in whichever network those
// devices are. Unlike ReadGiven, it takes everything that servers say and that eyes have heard: an eye can know of one that only some devices
// are given.
func GivenIn(ctx context.Context, q db.Querier, org, space string, network netip.Prefix, now time.Time) (gateways, dns []netip.Addr, err error) {
	rows, _ := q.Query(ctx, `
		SELECT x.what, x.ip FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id)
			CROSS JOIN LATERAL (SELECT 'gateway' AS what, unnest(c.gateways) AS ip UNION ALL SELECT 'dns', unnest(c.dns)) x
			WHERE c.org_id = $1 AND s.address_space_id = $2 AND c.active AND s.removed_at IS NULL AND c.given_at > $4 AND x.ip <<= $3::cidr
		UNION SELECT g.what, g.ip FROM dhcp_given g JOIN dhcp_servers d USING (org_id, eye_id, interface, server)
			WHERE g.org_id = $1 AND d.allowed AND g.given_on > ($5::timestamptz AT TIME ZONE 'UTC')::date AND g.ip <<= $3::cidr
				AND EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = $1 AND r.eye_id = g.eye_id AND r.interface = g.interface AND r.kind = 'attached' AND r.cidr = g.network AND r.address_space_id = $2)
		ORDER BY 1, 2`, org, space, network, now.Add(-saidFor), now.Add(-HeardFor))
	var what string
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&what, &ip}, func() error {
		if what == "gateway" {
			gateways = append(gateways, ip)
		} else {
			dns = append(dns, ip)
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("leases: reading which addresses devices are given: %w", err)
	}
	return gateways, dns, nil
}

// Holders returns the device that has each address now, if just one does.
func Holders(ctx context.Context, q db.Querier, org, space string, ips []netip.Addr) (map[netip.Addr]string, error) {
	rows, _ := q.Query(ctx, `SELECT ip, min(device_id) FROM (
			SELECT ip, device_id, contested FROM bindings WHERE org_id = $1 AND address_space_id = $2 AND ip = ANY ($3::inet[]) AND closed_at IS NULL AND device_id IS NOT NULL
			UNION ALL SELECT a.ip, i.device_id, false FROM infrastructure_addresses a JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				WHERE a.org_id = $1 AND a.address_space_id = $2 AND a.ip = ANY ($3::inet[]) AND i.device_id IS NOT NULL AND `+inventory.InService("i")+`) h
		GROUP BY ip HAVING count(DISTINCT device_id) = 1 AND NOT bool_or(contested)`, org, space, ips)
	out := map[netip.Addr]string{}
	var ip netip.Addr
	var device string
	if _, err := pgx.ForEachRow(rows, []any{&ip, &device}, func() error { out[ip] = device; return nil }); err != nil {
		return nil, fmt.Errorf("leases: finding who has the addresses that devices are given: %w", err)
	}
	return out, nil
}

// same says whether two lists have the same addresses. Partners often name them in another order, so that not all devices ask the same one.
func same(a, b []netip.Addr) bool {
	return len(a) == len(b) && !slices.ContainsFunc(a, func(ip netip.Addr) bool { return !slices.Contains(b, ip) })
}
