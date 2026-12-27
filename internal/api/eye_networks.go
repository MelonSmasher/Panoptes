package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"

	eyev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/eye/v1"
	"github.com/melonsmasher/panoptes/internal/eye/bus"
)

const (
	// maxNetworkReports is more than an eye has interfaces with networks on them.
	maxNetworkReports = 256
	// maxReportedGateways is as many as a config names for one network, and those that the host has now.
	maxReportedGateways = 12
)

var networkStates = map[eyev1.NetworkCheckState]string{
	eyev1.NetworkCheckState_NETWORK_CHECK_STATE_OWN: "own", eyev1.NetworkCheckState_NETWORK_CHECK_STATE_ANOTHER: "another", eyev1.NetworkCheckState_NETWORK_CHECK_STATE_NOT_KNOWN: "not_known",
}

// storeNetworks writes down whether an eye says that it's in its own networks. One that says nothing about a network any more has forgotten it, or
// was never told.
func storeNetworks(ctx context.Context, tx pgx.Tx, beat *bus.Heartbeat, received time.Time) error {
	type neighbor struct {
		IP  netip.Addr `json:"ip"`
		MAC string     `json:"mac"`
	}
	ids, ifaces, states, gateways := []string{}, []string{}, []string{}, []string{}
	since, members := []time.Time{}, []int32{}
	seen := map[string]bool{}
	for _, n := range beat.GetNetworks() {
		state := networkStates[n.GetState()]
		if state == "" || n.GetNetworkId() == "" || !printable(n.GetNetworkId(), 64) || !printable(n.GetInterface(), 64) || seen[n.GetNetworkId()] || len(ids) == maxNetworkReports {
			continue
		}
		seen[n.GetNetworkId()] = true
		there := []neighbor{}
		for _, g := range n.GetGateways() {
			if ip, ok := netip.AddrFromSlice(g.GetIp()); ok && len(g.GetMac()) == 6 && len(there) < maxReportedGateways {
				there = append(there, neighbor{ip.Unmap(), net.HardwareAddr(g.GetMac()).String()})
			}
		}
		raw, err := json.Marshal(there)
		if err != nil {
			return err
		}
		from := received
		if t := timeOf(n.GetSince()); t != nil && t.Before(received) {
			from = *t
		}
		ids, ifaces, states, gateways = append(ids, n.GetNetworkId()), append(ifaces, n.GetInterface()), append(states, state), append(gateways, string(raw))
		since, members = append(since, from), append(members, int32(min(n.GetMembersThere(), 1000))) //nolint:gosec // just limited
	}
	if _, err := tx.Exec(ctx, `DELETE FROM eye_network_reports WHERE org_id = $1 AND eye_id = $2 AND network_id <> ALL ($3)`, beat.OrgID, beat.EyeID, ids); err != nil {
		return fmt.Errorf("forgetting an eye's networks: %w", err)
	}
	if len(ids) == 0 {
		return nil
	}
	// Nearly every time, there's nothing to write. An eye that has restarted doesn't know how long something has been so.
	if _, err := tx.Exec(ctx, `INSERT INTO eye_network_reports AS n (org_id, eye_id, network_id, interface, state, since, members_there, gateways, recognized)
		SELECT $1, $2, s.id, s.interface, s.state, s.since, s.members, s.gateways::jsonb, p.range_id IS NOT NULL
		FROM unnest($3::text[], $4::text[], $5::text[], $6::timestamptz[], $7::integer[], $8::text[]) s (id, interface, state, since, members, gateways)
		LEFT JOIN eye_network_reports o ON o.org_id = $1 AND o.eye_id = $2 AND o.network_id = s.id
		LEFT JOIN eye_networks p ON p.org_id = $1 AND p.eye_id = $2 AND p.range_id = s.id AND p.told <> ''
		WHERE o.network_id IS NULL OR (NOT o.recognized AND p.range_id IS NOT NULL) OR (o.interface, o.state, o.members_there, o.gateways) IS DISTINCT FROM (s.interface, s.state, s.members, s.gateways::jsonb)
		ON CONFLICT (org_id, eye_id, network_id) DO UPDATE SET recognized = n.recognized OR EXCLUDED.recognized, interface = EXCLUDED.interface, state = EXCLUDED.state, members_there = EXCLUDED.members_there, gateways = EXCLUDED.gateways,
			since = CASE WHEN n.state = EXCLUDED.state THEN least(n.since, EXCLUDED.since) ELSE EXCLUDED.since END`,
		beat.OrgID, beat.EyeID, ids, ifaces, states, since, members, gateways); err != nil {
		return fmt.Errorf("storing whether an eye is in its networks: %w", err)
	}
	return nil
}
