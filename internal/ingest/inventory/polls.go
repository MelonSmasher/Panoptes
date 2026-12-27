package inventory

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// Polls loads a sequence of polls whose binding addresses can be
// determined together. Check it after the last poll and
// any planned router claims, before proceeding.
type Polls struct {
	*Tx
	// A newly inserted row stays true until a poll or claim needs it.
	rows map[identity.AddrKey]bool
}

// PlanPolls reserves the binding addresses of the given devices
// before LoadPoll takes the first device lock. Supply every explicit
// device ID and the MACs from Poll.OwnerMACs. PlanDeviceBindings follows
// aliases and owners of split MACs for both. Include any planned
// router claim changes in the same ordered lock pass.
func (t *Tx) PlanPolls(ctx context.Context, ids []identity.DeviceID, macs []identity.MAC, claims ...identity.AddrKey) (*Polls, error) {
	p := &Polls{Tx: t, rows: make(map[identity.AddrKey]bool)}
	if len(macs) != 0 {
		owners, err := t.PlanPollOwners(ctx, t.org, macs)
		if err != nil {
			return nil, err
		}
		ids = append(ids, owners...)
	}
	if len(ids) == 0 && len(claims) == 0 {
		return p, nil
	}
	rows, err := t.PlanDeviceBindings(ctx, ids)
	if err != nil || len(rows)+len(claims) == 0 {
		return p, err
	}
	for _, b := range rows {
		p.rows[b.Addr] = false
	}
	for _, k := range claims {
		p.rows[k] = false
	}
	var c columns
	for k := range p.rows {
		c.spaces, c.ips = append(c.spaces, string(k.Space)), append(c.ips, k.IP)
	}
	// PostgreSQL locks the conflicting row before testing WHERE. Mention
	// the key for a full UPDATE lock, but never rewrite the existing row.
	// This way existing and missing rows are taken in one sorted pass.
	added, err := t.Query(ctx, `INSERT INTO addresses (org_id, address_space_id, ip)
		SELECT $1::text, k.space, k.ip FROM unnest($2::text[], $3::inet[]) AS k (space, ip)
		ORDER BY k.space COLLATE "C", k.ip
		ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET ip = EXCLUDED.ip WHERE false
		RETURNING address_space_id, ip`, t.org, c.spaces, c.ips)
	created, err := collect(added, err, "the reserved addresses", func(row pgx.CollectableRow) (identity.AddrKey, error) {
		var k identity.AddrKey
		err := row.Scan((*string)(&k.Space), &k.IP)
		return k, err
	})
	if err != nil {
		return nil, err
	}
	for _, k := range created {
		p.rows[k] = true
	}
	return p, nil
}

// Addresses reads each poll afresh. If a MAC changed hands since the
// preview, restart before trying to lock any newly discovered address.
func (p *Polls) Addresses(ctx context.Context, keys identity.Keys) ([]identity.Address, error) {
	for _, k := range keys.Addrs {
		if _, ok := p.rows[k]; !ok {
			return nil, identity.ErrBindingsChanged
		}
		p.rows[k] = false
	}
	return p.Tx.Addresses(ctx, keys)
}

// Check abandons an overestimate that would leave blank rows behind.
// Claimed addresses have already been assigned by the verified write.
func (p *Polls) Check(claimed ...identity.AddrKey) error {
	for _, k := range claimed {
		if _, ok := p.rows[k]; !ok {
			return identity.ErrBindingsChanged
		}
		p.rows[k] = false
	}
	for _, unused := range p.rows {
		if unused {
			return identity.ErrBindingsChanged
		}
	}
	return nil
}
