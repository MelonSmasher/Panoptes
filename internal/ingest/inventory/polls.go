package inventory

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
)

// SplitNames carries the effects of earlier polls on a shared device.
// Use it only for distinct, already enrolled devices without interface
// MACs. ApplyPoll can update a sibling's reverse name, but never its
// ownership. No projected data goes into a write.
type SplitNames struct {
	after map[identity.DeviceID][]identity.Name
	Alias bool
}

// splitPreview is a read-only LoadPoll for one already enrolled
// device with no new interface MACs. Its possible second change is
// determined by the stored devices and their current bindings.
type splitPreview struct {
	*Tx
	owner  identity.DeviceID
	loaded []identity.DeviceID
	prior  *SplitNames
}

func (p *splitPreview) Devices(ctx context.Context, org identity.OrgID, macs []identity.MAC, ids []identity.DeviceID) ([]identity.Device, error) {
	if len(macs) > 0 {
		others, err := p.PlanPollOwners(ctx, org, macs)
		if err != nil {
			return nil, err
		}
		// LoadDevices keeps its first read in memory. If the owner
		// lost its last MAC before this pass, its stale copy could
		// appear to hold the same MAC as the new owner.
		if !slices.Contains(others, p.owner) {
			return nil, identity.ErrBindingsChanged
		}
		ids = append(ids, others...)
	}
	p.loaded = append(p.loaded, ids...)
	rows, err := p.existingDevices(ctx, org, texts(ids))
	if err != nil {
		return nil, err
	}
	for i, d := range rows {
		if d.MergedInto != "" {
			p.prior.Alias = true
		}
		if names, ok := p.prior.after[d.ID]; ok {
			rows[i].Names = names
		}
	}
	return rows, nil
}

func (splitPreview) Addresses(context.Context, identity.Keys) ([]identity.Address, error) {
	// LoadDevices supplies blank address records. With an explicit
	// owner and no interface MACs ApplyPoll never places an address.
	// The reverse names come from CurrentBindings, not these rows.
	return nil, nil
}

// ChangesSibling predicts whether this saved poll will also update a
// second device. It reports everyone read, including aliases, so a
// caller can detect when another poll may change the result. Nothing
// from the preview may be used for actual writes.
func (t *Tx) ChangesSibling(ctx context.Context, e *identity.Engine, p identity.Poll, now time.Time, prior *SplitNames) (bool, []identity.DeviceID, error) {
	if p.Device == "" || len(p.MACs) > 0 {
		return false, nil, identity.ErrBindingsChanged
	}
	preview := &splitPreview{Tx: t, owner: p.Device, prior: prior}
	st, err := e.LoadPoll(ctx, preview, p)
	if err != nil {
		return false, nil, err
	}
	owner, ch, err := e.ApplyPoll(st, p, now)
	if err != nil {
		return false, nil, err
	}
	if owner != p.Device {
		return false, nil, identity.ErrBindingsChanged
	}
	if prior.after == nil {
		prior.after = make(map[identity.DeviceID][]identity.Name)
	}
	for _, change := range ch.Devices {
		prior.after[change.Device.ID] = change.Device.Names
	}
	return len(ch.Devices) > 1, preview.loaded, nil
}

// Polls loads a sequence of polls whose binding addresses can be
// determined together. Check it after the last poll and
// any planned router claims, before proceeding.
type Polls struct {
	*Tx
	// A newly inserted row stays true until a poll or claim needs it.
	rows     map[identity.AddrKey]bool
	assigned []identity.AddrKey
	reading  bool
	cache    bool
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

// RequireExisting checks a preview before the first poll consumes any
// reservations. A deletion since the preview must not turn an address
// subject to admission into a known one through our own insert.
func (p *Polls) RequireExisting(keys []identity.AddrKey) error {
	for _, k := range keys {
		if created, ok := p.rows[k]; !ok || created {
			return identity.ErrBindingsChanged
		}
	}
	return nil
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

// PlanCacheAddresses adds the historical listings loaded by loadTables
// and the implicit addresses selected by Addresses. Read only keys here,
// leaving the actual row selection and all comparisons to correlation.
func (t *Tx) PlanCacheAddresses(ctx context.Context, keys identity.Keys) ([]identity.AddrKey, error) {
	tables := cachesOf(keys.Tables)
	var spaces []string
	var nets []netip.Prefix
	var since []time.Time
	for _, c := range keys.Chances {
		spaces = append(spaces, string(c.Space))
		nets = append(nets, c.Prefix)
		since = append(since, c.Since)
	}
	rows, _ := t.Query(ctx, `SELECT address_space_id, ip FROM addresses
      WHERE org_id = $1 AND claim_since IS NOT NULL AND claim_hold_until <= $2
      UNION ALL SELECT l.address_space_id, l.ip FROM unnest($3::text[], $4::text[], $5::timestamptz[]) AS k (router, context, since)
        JOIN router_listings l ON l.org_id = $1 AND l.infrastructure_device_id = k.router AND l.context = k.context AND (l.end_at IS NULL OR l.end_at > k.since)
      UNION ALL SELECT a.address_space_id, a.ip FROM unnest($6::text[], $7::cidr[], $8::timestamptz[]) AS c (space, net, since)
        JOIN addresses a ON a.org_id = $1 AND a.address_space_id = c.space AND a.ip <<= c.net AND a.claim_since <= c.since`,
		t.org, keys.DueBy, tables.routers, tables.contexts, tables.since, spaces, nets, since)
	var k identity.AddrKey
	_, err := pgx.ForEachRow(rows, []any{(*string)(&k.Space), &k.IP}, func() error {
		keys.Addrs = append(keys.Addrs, k)
		return nil
	})
	return keys.Addrs, err
}

// ExpectCache also permits tables and chances in the final checked read.
func (p *Polls) ExpectCache(assigned []identity.AddrKey) {
	p.cache = true
	p.ExpectLookups(assigned)
}

// ExpectLookups delays Check until the authoritative loader asks for
// the lookup keys. An abandoned plan cannot commit its blank rows.
func (p *Polls) ExpectLookups(assigned []identity.AddrKey) {
	p.assigned = assigned
	p.Tx.lookups = p
}

// PlannedLookups reads only the batch following a saved poll plan.
// The ordinary loader keeps its direct call to Addresses.
func (t *Tx) PlannedLookups(ctx context.Context, keys identity.Keys) ([]identity.Address, bool, error) {
	if t.lookups == nil {
		return nil, false, nil
	}
	t.lookups.reading = true
	rows, err := t.Addresses(ctx, keys)
	return rows, true, err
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
