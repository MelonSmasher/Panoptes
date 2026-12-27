package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/jackc/pgx/v5"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
)

// An eye that's carried into another network with the same addresses must send no login there. So its config says by whom it recognizes its own
// networks, and it looks for them before a login leaves. Ingest learns that from the eye's sweeps, in eye_networks.
//
// An eye keeps what it was told until it's told something else, also if a config doesn't mention the network any more.

// provenNetworks are the networks of an eye ($2) that it can recognize, with a hash of what there is to say about them. Three members are enough
// without a gateway, as in internal/ingest/networks and in the eye.
const provenNetworks = `SELECT n.range_id, r.interface, s.gateways, n.members, n.told, md5(jsonb_build_array(r.interface, s.gateways, n.members)::text) AS says
	FROM eye_networks n JOIN ranges r ON r.org_id = n.org_id AND r.range_id = n.range_id AND r.eye_id = n.eye_id AND r.kind = 'attached' AND n.cidr = r.cidr
	CROSS JOIN LATERAL (SELECT coalesce(jsonb_agg(jsonb_build_object('ip', g.it -> 'ip', 'mac', g.it -> 'mac') ORDER BY g.it ->> 'mac'), '[]') AS gateways
		FROM jsonb_array_elements(n.gateways) g (it) WHERE (g.it ->> 'sure')::boolean) s
	WHERE n.org_id = $1 AND n.eye_id = $2
		AND NOT EXISTS (SELECT 1 FROM eye_network_reports a WHERE a.org_id = n.org_id AND a.eye_id = n.eye_id AND a.state = 'another')
		AND (s.gateways <> '[]' OR jsonb_array_length(n.members) >= 3)`

// addNetworks says by whom the eye recognizes its networks.
func addNetworks(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	rows, _ := tx.Query(ctx, `SELECT range_id, interface, gateways, members FROM (`+provenNetworks+`) p ORDER BY range_id COLLATE "C"`, config.GetOrgId(), config.GetEyeId())
	var err error
	config.Networks, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*enrollv1.KnownNetwork, error) {
		n := &enrollv1.KnownNetwork{}
		var gateways, members []byte
		if err := row.Scan(&n.NetworkId, &n.Interface, &gateways, &members); err != nil {
			return nil, err
		}
		var problems [2]error
		n.Gateways, problems[0] = neighbors(gateways)
		n.Members, problems[1] = neighbors(members)
		return n, errors.Join(problems[:]...)
	})
	if err != nil {
		return err
	}
	// It says so for as long as the eye goes on about the network.
	rows, _ = tx.Query(ctx, `SELECT o.network_id FROM eye_network_reports o WHERE o.org_id = $1 AND o.eye_id = $2 AND `+isOver+` ORDER BY 1`, config.GetOrgId(), config.GetEyeId())
	over, err := pgx.CollectRows(rows, pgx.RowTo[string])
	for _, id := range over {
		config.Networks = append(config.Networks, &enrollv1.KnownNetwork{NetworkId: id, Over: true})
	}
	return err
}

// isOver is an SQL condition: the network that an eye reports in o isn't its own any more, because nobody has it look at that range there.
const isOver = `o.recognized AND o.state = 'own' AND NOT EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = o.org_id AND r.range_id = o.network_id AND r.eye_id = o.eye_id AND r.kind = 'attached')`

func neighbors(list []byte) (out []*enrollv1.KnownNetwork_Neighbor, err error) {
	var all []struct {
		IP  netip.Addr `json:"ip"`
		MAC string     `json:"mac"`
	}
	if err := json.Unmarshal(list, &all); err != nil {
		return nil, err
	}
	for _, n := range all {
		mac, err := net.ParseMAC(n.MAC)
		if err != nil {
			return nil, err
		}
		out = append(out, &enrollv1.KnownNetwork_Neighbor{Ip: n.IP.Unmap().AsSlice(), Mac: mac})
	}
	return out, nil
}

// noteNetworks notes what the config says about them.
func noteNetworks(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	var ids, over []string
	for _, n := range config.GetNetworks() {
		if n.GetOver() {
			over = append(over, n.GetNetworkId())
		} else {
			ids = append(ids, n.GetNetworkId())
		}
	}
	if len(ids) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE eye_networks n SET told = p.says FROM (`+provenNetworks+`) p
		WHERE n.org_id = $1 AND n.range_id = p.range_id AND n.range_id = ANY ($3) AND n.told <> p.says`, config.GetOrgId(), config.GetEyeId(), ids); err != nil {
			return fmt.Errorf("enroll: noting what eye %s knows of its networks: %w", config.GetEyeId(), err)
		}
	}
	if len(over) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE eye_network_reports SET told_over = true WHERE org_id = $1 AND eye_id = $2 AND network_id = ANY ($3) AND NOT told_over`, config.GetOrgId(), config.GetEyeId(), over); err != nil {
			return fmt.Errorf("enroll: noting which networks eye %s should forget: %w", config.GetEyeId(), err)
		}
	}
	return nil
}

// networksAgain writes a config for each eye whose networks are recognized by others than it was told.
func (f *Finisher) networksAgain(ctx context.Context) error {
	if !f.Configs.TellsNetworks {
		return nil
	}
	// Without a key, the config would lack the logins that the eye has already. Finish says so.
	if NewDeviceSecrets(f.Configs.Secrets).Usable() != nil {
		return nil //nolint:nilerr // see above
	}
	rows, _ := f.Pool.Query(ctx, `SELECT DISTINCT o.org_id, e.eye_id FROM organizations o
		CROSS JOIN LATERAL (SELECT n.eye_id FROM (SELECT org_id, eye_id FROM eye_networks UNION SELECT org_id, eye_id FROM eye_network_reports) n WHERE n.org_id = o.org_id
			AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = n.org_id AND k.eye_id = n.eye_id AND k.revoked_at IS NULL AND k.approved)) e ORDER BY 1, 2`)
	type one struct{ Org, Eye string }
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[one])
	if err != nil {
		return fmt.Errorf("enroll: looking for eyes with networks: %w", err)
	}
	var problems []error
	for _, e := range eyes {
		problems = append(problems, pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
			if err := LockSettings(ctx, tx, e.Org); err != nil {
				return err
			}
			var news bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM (`+provenNetworks+`) p WHERE p.told <> p.says)
				OR EXISTS (SELECT 1 FROM eye_network_reports o WHERE o.org_id = $1 AND o.eye_id = $2 AND NOT o.told_over AND `+isOver+`)`, e.Org, e.Eye).Scan(&news); err != nil || !news {
				return err
			}
			if _, err := f.Configs.Write(ctx, tx, e.Org, e.Eye, 0); err != nil && !errors.Is(err, ErrNotEnrolled) {
				return err
			}
			return nil
		}))
	}
	return errors.Join(problems...)
}
