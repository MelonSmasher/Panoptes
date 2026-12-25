package api

import (
	"cmp"
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// Each eye names the default gateway of its own network: the address, and the MAC address that its host has for that.
// Whoever answers for the address is the one that gets named, and in an attack that's not the gateway. So being named
// isn't enough:
//
//   - The first gateway that an eye names on an interface counts right away.
//   - Anybody else has to be named for settleFor without a break. That goes for another MAC address at the same address, and for
//     another address, because whoever hands out addresses can name any gateway. Until then, the old one stays the
//     gateway.
//   - A gateway that counts already does so at a new address of its own, too.
//
// So who takes over the gateway's address doesn't inherit what's known of the gateway, and doesn't take it away either.

const (
	settleFor = 7 * 24 * time.Hour
	// maxBreak is how long an eye can be silent in between.
	maxBreak = time.Hour
	// gatewaySaidEvery is how often it's written down that nothing has changed.
	gatewaySaidEvery = 10 * time.Minute
	// gatewayKept is how long an address is remembered that the eye doesn't name any more.
	gatewayKept = 30 * 24 * time.Hour
	// maxGateways is more than a host has.
	maxGateways = 8
	// maxKnownGateways is how many an eye can have at once, with those that it doesn't name any more. A host has one or
	// two, and a new one now and then.
	maxKnownGateways = 64
)

// gateway is a row of eye_gateways.
type gateway struct {
	iface     string
	ip        netip.Addr
	mac, next string // "": nobody
	nextSince time.Time
	saidAt    time.Time
	device    string
}

// namedGateways returns what a heartbeat says that makes sense. Link-local addresses are left out: no device is known by
// one.
func namedGateways(h *eyev1.Heartbeat) (all []gateway) {
	for _, g := range h.GetDefaultGateways() {
		ip, ok := netip.AddrFromSlice(g.GetIp())
		mac := net.HardwareAddr(g.GetMac())
		if ip = ip.Unmap(); !ok || !ip.IsGlobalUnicast() || len(mac) != 6 || mac[0]&1 != 0 || slices.Equal(mac, make([]byte, 6)) || !printable(g.GetInterface(), 64) {
			continue
		}
		said := gateway{iface: g.GetInterface(), ip: ip, mac: mac.String()}
		if len(all) < maxGateways && !slices.ContainsFunc(all, said.samePlace) {
			all = append(all, said)
		}
	}
	return all
}

func (g gateway) samePlace(o gateway) bool { return g.iface == o.iface && g.ip == o.ip }

// settle works out who counts as the gateway, from what was known and what the eye says now.
func settle(known, said []gateway, now time.Time) []gateway {
	out := slices.Clone(known)
	for _, s := range said {
		i := slices.IndexFunc(out, s.samePlace)
		if i < 0 {
			out = append(out, gateway{iface: s.iface, ip: s.ip})
			i = len(out) - 1
		}
		g := &out[i]
		first := !slices.ContainsFunc(known, func(o gateway) bool { return o.iface == s.iface && o.ip.Is4() == s.ip.Is4() })
		trusted := slices.ContainsFunc(known, func(o gateway) bool { return o.iface == s.iface && o.mac == s.mac })
		if s.mac != g.next || now.Sub(g.saidAt) > maxBreak || g.nextSince.After(now) {
			g.next, g.nextSince = s.mac, now
		}
		if first || trusted || now.Sub(g.nextSince) >= settleFor {
			g.mac, g.next, g.nextSince = s.mac, "", time.Time{}
		}
		g.saidAt = now
	}
	out = slices.DeleteFunc(out, func(g gateway) bool { return now.Sub(g.saidAt) > gatewayKept })
	if len(out) <= maxKnownGateways {
		return out
	}
	// Those that the eye names now stay in any case. Then those go first who never counted, and of these the ones that it
	// hasn't named for the longest time: whoever hands out addresses there can have it name any number of others, and that
	// mustn't make it forget the real one.
	slices.SortStableFunc(out, func(a, b gateway) int {
		rank := func(g gateway) int {
			switch {
			case slices.ContainsFunc(said, g.samePlace):
				return 0
			case g.mac != "":
				return 1
			}
			return 2
		}
		return cmp.Or(cmp.Compare(rank(a), rank(b)), b.saidAt.Compare(a.saidAt))
	})
	return out[:maxKnownGateways]
}

// storeGateways writes down the default gateways that a heartbeat names.
func storeGateways(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, now time.Time) error {
	rows, _ := tx.Query(ctx, `SELECT interface, ip, coalesce(mac::text, ''), coalesce(next_mac::text, ''), next_since, said_at, coalesce(device_id, '')
		FROM eye_gateways WHERE org_id = $1 AND eye_id = $2 ORDER BY interface, ip FOR UPDATE`, beat.OrgID, beat.EyeID)
	known, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (g gateway, err error) {
		var since *time.Time
		if err = row.Scan(&g.iface, &g.ip, &g.mac, &g.next, &since, &g.saidAt, &g.device); since != nil {
			g.nextSince = *since
		}
		return g, err
	})
	if err != nil {
		return fmt.Errorf("reading an eye's gateways: %w", err)
	}
	said := namedGateways(beat.Heartbeat)
	next := settle(known, said, now)
	var ifaces []string
	var ips []netip.Addr
	for _, k := range known {
		if !slices.ContainsFunc(next, k.samePlace) {
			ifaces, ips = append(ifaces, k.iface), append(ips, k.ip)
		}
	}
	if len(ips) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM eye_gateways g USING unnest($3::text[], $4::inet[]) AS x (interface, ip)
			WHERE g.org_id = $1 AND g.eye_id = $2 AND g.interface = x.interface AND g.ip = x.ip`, beat.OrgID, beat.EyeID, ifaces, ips); err != nil {
			return fmt.Errorf("forgetting an eye's gateways: %w", err)
		}
	}
	// The others stay as they were, except that their devices can be parts of others by now, or not have the MAC address any more.
	if slices.ContainsFunc(next, func(g gateway) bool { return g.device != "" && !slices.ContainsFunc(said, g.samePlace) }) {
		if _, err := tx.Exec(ctx, `UPDATE eye_gateways g SET device_id = (SELECT m.device_id FROM device_macs m JOIN device_aliases a ON a.org_id = m.org_id AND a.new_device_id = m.device_id
				WHERE m.org_id = $1 AND m.mac = g.mac AND a.old_device_id = g.device_id ORDER BY 1 LIMIT 1)
			WHERE g.org_id = $1 AND g.eye_id = $2 AND g.device_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.mac = g.mac AND m.device_id = g.device_id)`, beat.OrgID, beat.EyeID); err != nil {
			return fmt.Errorf("looking who an eye's gateways are now: %w", err)
		}
	}
	for _, g := range next {
		if !slices.ContainsFunc(said, g.samePlace) {
			continue
		}
		if g.device, err = gatewayDevice(ctx, tx, beat, g); err != nil {
			return err
		}
		i := slices.IndexFunc(known, g.samePlace)
		if i >= 0 && known[i].mac == g.mac && known[i].next == g.next && known[i].nextSince.Equal(g.nextSince) && known[i].device == g.device && g.saidAt.Sub(known[i].saidAt).Abs() < gatewaySaidEvery {
			continue
		}
		var since *time.Time
		if g.next != "" {
			since = &g.nextSince
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO eye_gateways (org_id, eye_id, interface, ip, mac, next_mac, next_since, said_at, device_id)
			VALUES ($1, $2, $3, $4, nullif($5, '')::macaddr, nullif($6, '')::macaddr, $7, $8, nullif($9, ''))
			ON CONFLICT (org_id, eye_id, interface, ip) DO UPDATE SET mac = EXCLUDED.mac, next_mac = EXCLUDED.next_mac, next_since = EXCLUDED.next_since,
				said_at = EXCLUDED.said_at, device_id = EXCLUDED.device_id`,
			beat.OrgID, beat.EyeID, g.iface, g.ip, g.mac, g.next, since, g.saidAt, g.device); err != nil {
			return fmt.Errorf("storing an eye's gateway: %w", err)
		}
	}
	return nil
}

// gatewayDevice returns the device that a gateway is. It has to have been seen with this MAC address at this address, in a
// range that the eye has on the interface: an eye has no say about other networks. Once it's known, it stays the
// gateway for as long as it has the MAC address, whoever is at the address by then.
func gatewayDevice(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, g gateway) (id string, err error) {
	if g.mac == "" {
		return "", nil
	}
	err = tx.QueryRow(ctx, `SELECT coalesce(
		(SELECT b.device_id FROM ranges r
			JOIN bindings b ON b.org_id = r.org_id AND b.address_space_id = r.address_space_id AND b.ip = $4 AND b.closed_at IS NULL
			JOIN device_macs m ON m.org_id = b.org_id AND m.device_id = b.device_id AND m.mac = $5::text::macaddr
			WHERE r.org_id = $1 AND r.eye_id = $2 AND r.kind = 'attached' AND r.interface = $3 AND $4 << r.cidr ORDER BY 1 LIMIT 1),
		(SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND m.mac = $5::text::macaddr
			AND (m.device_id = $6 OR m.device_id = (SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = $6)) ORDER BY 1 LIMIT 1), '')`,
		beat.OrgID, beat.EyeID, g.iface, g.ip, g.mac, g.device).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("looking for an eye's gateway: %w", err)
	}
	return id, nil
}
