package api

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

// maxOwnAddresses is as many as an eye reports.
const maxOwnAddresses = 1024

// ownAddress is an address that an eye says its own computer has.
type ownAddress struct {
	iface          string
	ip             netip.Addr
	length         int
	up, containers bool
}

// ownAddresses returns those in a heartbeat that can be true.
func ownAddresses(h *eyev1.Heartbeat) (all []ownAddress) {
	type place struct {
		iface string
		ip    netip.Addr
	}
	seen := map[place]bool{}
	for _, a := range h.GetHostAddresses() {
		ip, ok := netip.AddrFromSlice(a.GetIp())
		ip = ip.Unmap()
		at := place{a.GetInterface(), ip}
		if !ok || !printable(a.GetInterface(), 64) || int(a.GetPrefixLength()) > ip.BitLen() || seen[at] || len(all) == maxOwnAddresses || neverSwept(netip.PrefixFrom(ip, ip.BitLen())) != "" { //nolint:gosec // a number that's too large is refused either way
			continue
		}
		seen[at] = true
		all = append(all, ownAddress{at.iface, ip, int(a.GetPrefixLength()), a.GetUp(), a.GetContainers()}) //nolint:gosec // at most 128
	}
	return all
}

// storeOwnAddresses writes down which addresses an eye says its computer has. An eye that says nothing couldn't read
// them, or is too old to, so what it said before stays.
func storeOwnAddresses(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, received time.Time) error {
	all := ownAddresses(beat.Heartbeat)
	if len(all) == 0 {
		return nil
	}
	var ifaces []string
	var ips []netip.Addr
	var lengths []int32
	var up, containers []bool
	for _, a := range all {
		ifaces, ips, lengths = append(ifaces, a.iface), append(ips, a.ip), append(lengths, int32(a.length)) //nolint:gosec // at most 128
		up, containers = append(up, a.up), append(containers, a.containers)
	}
	// Nearly every time, there's nothing to write. A row that has changed goes, and comes back.
	const said = `unnest($3::text[], $4::inet[], $5::integer[], $6::boolean[], $7::boolean[]) s (interface, ip, prefix_length, up, containers)`
	if _, err := tx.Exec(ctx, `DELETE FROM eye_addresses a WHERE org_id = $1 AND eye_id = $2 AND NOT EXISTS (SELECT 1 FROM `+said+`
		WHERE (s.interface, s.ip, s.prefix_length, s.up, s.containers) = (a.interface, a.ip, a.prefix_length, a.up, a.containers))`,
		beat.OrgID, beat.EyeID, ifaces, ips, lengths, up, containers); err != nil {
		return fmt.Errorf("forgetting an eye's own addresses: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO eye_addresses (org_id, eye_id, interface, ip, prefix_length, up, containers, since)
		SELECT $1, $2, s.*, $8 FROM `+said+` WHERE NOT EXISTS (SELECT 1 FROM eye_addresses a WHERE a.org_id = $1 AND a.eye_id = $2 AND a.interface = s.interface AND a.ip = s.ip)
		ON CONFLICT DO NOTHING`, beat.OrgID, beat.EyeID, ifaces, ips, lengths, up, containers, received); err != nil {
		return fmt.Errorf("storing an eye's own addresses: %w", err)
	}
	return nil
}
