package ingest

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/silence"
)

// answersKept is how long it's remembered that an address has answered.
const answersKept = 30 * 24 * time.Hour

// managedRow is a network where gear is managed, with the eyes that ask there.
type managedRow struct {
	ID, Space string
	Prefix    netip.Prefix
	Eyes      []string
}

func loadManaged(ctx context.Context, q db.Querier, org string) ([]managedRow, error) {
	rows, _ := q.Query(ctx, `SELECT m.management_network_id, m.address_space_id, m.cidr,
			ARRAY(SELECT e.eye_id FROM management_network_eyes e WHERE e.org_id = m.org_id AND e.management_network_id = m.management_network_id)
		FROM management_networks m WHERE m.org_id = $1`, org)
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[managedRow])
	if err != nil {
		return nil, fmt.Errorf("ingest: loading the management networks: %w", err)
	}
	return list, nil
}

// asks checks that an eye was to ask for engines in a network, and returns it in place of a range.
func (n *network) asks(o origin, t *envelopev1.RangeTarget) (rangeRow, error) {
	prefix, _ := prefixOf(t.GetPrefix())
	i := slices.IndexFunc(n.managed, func(m managedRow) bool {
		return m.ID == t.GetRangeId() && m.Space == t.GetAddressSpaceId() && m.Prefix == prefix && slices.Contains(m.Eyes, o.eye)
	})
	if i < 0 {
		return rangeRow{}, reject(ReasonUnassigned, "%q isn't a network where the eye asks for engines", t.GetRangeId())
	}
	return rangeRow{ID: n.managed[i].ID, Eye: o.eye, Space: n.managed[i].Space, Prefix: prefix}, nil
}

// asksThere is the same for a look at single addresses in a network.
func (n *network) asksThere(o origin, t *envelopev1.AddressesTarget) (rangeRow, error) {
	i := slices.IndexFunc(n.managed, func(m managedRow) bool {
		return m.ID == t.GetDiscoveryId() && m.Space == t.GetAddressSpaceId() && slices.Contains(m.Eyes, o.eye)
	})
	if i < 0 {
		return rangeRow{}, reject(ReasonUnassigned, "%q isn't a network where the eye asks for engines", t.GetDiscoveryId())
	}
	return rangeRow{ID: n.managed[i].ID, Eye: o.eye, Space: n.managed[i].Space, Prefix: n.managed[i].Prefix}, nil
}

// noteAnswers keeps who has answered. It never makes a device of it, and nobody is told: an answer isn't signed. An
// eye can only say this about the network that it was to ask in.
func (t *taking) noteAnswers(ctx context.Context, r *run) error {
	var ips []netip.Addr
	var engines [][]byte
	var boots []int64
	var started, answered []time.Time
	seen := map[netip.Addr]bool{}
	look := r.header.GetTarget().GetAddresses()
	for _, a := range r.rows.GetEngineDiscovery().GetRows() {
		ip, ok := netip.AddrFromSlice(a.GetIp())
		if !ok || !r.rng.Prefix.Contains(ip) || seen[ip] ||
			look != nil && !slices.ContainsFunc(look.GetAskedIps(), func(b []byte) bool { return slices.Equal(b, ip.AsSlice()) }) {
			continue
		}
		seen[ip] = true
		at, _ := hold(a.GetAnsweredAt().AsTime(), r.received)
		ips, engines, boots = append(ips, ip), append(engines, a.GetEngine().GetId()), append(boots, int64(a.GetEngine().GetBoots()))
		answered, started = append(answered, at), append(started, at.Add(-time.Duration(a.GetEngine().GetSeconds())*time.Second))
	}
	if len(ips) == 0 {
		return nil
	}
	if _, err := t.Exec(ctx, `INSERT INTO engine_answers AS a (org_id, address_space_id, ip, eye_id, engine_id, boots, started_at, first_at, answered_at)
		SELECT $1, $2, n.ip, $3, n.engine, n.boots, n.started, n.at, n.at FROM unnest($4::inet[], $5::bytea[], $6::bigint[], $7::timestamptz[], $8::timestamptz[]) AS n (ip, engine, boots, started, at)
		ON CONFLICT (org_id, address_space_id, ip, eye_id) DO UPDATE SET engine_id = EXCLUDED.engine_id, boots = EXCLUDED.boots, started_at = EXCLUDED.started_at, answered_at = EXCLUDED.answered_at
		WHERE a.answered_at < EXCLUDED.answered_at`, r.org, r.rng.Space, r.eye, ips, engines, boots, started, answered); err != nil {
		return fmt.Errorf("ingest: noting who has answered: %w", err)
	}
	return silence.Claims(ctx, t.Tx, r.org, r.rng.Space, ips, engines, answered, func(id string, at time.Time) {
		c := t.contact(id)
		c.maybe = latestOf(c.maybe, at)
	})
}
