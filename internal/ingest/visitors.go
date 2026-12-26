package ingest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// visitorsRow is a network that's marked as being for visitors.
type visitorsRow struct {
	ID, Space string
	Prefix    netip.Prefix
	VLANs     []int32
	Scan      bool // visitors are scanned there
}

// Keep each mark stable through the device writes, even on a retry.
// A removal is pending work too, but no longer places a visitor.
func (n *network) loadVisitorNetworks(ctx context.Context, q db.Querier, org string) error {
	rows, err := q.Query(ctx, `SELECT visitor_network_id,address_space_id,cidr,vlans,scan,removed_at IS NOT NULL,reviewed_at IS NULL
 FROM visitor_networks WHERE org_id=$1 ORDER BY visitor_network_id COLLATE "C" FOR SHARE`, org)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var v visitorsRow
		var removed, unreviewed bool
		if err := rows.Scan(&v.ID, &v.Space, &v.Prefix, &v.VLANs, &v.Scan, &removed, &unreviewed); err != nil {
			return err
		}
		n.pending = n.pending || removed || unreviewed
		if !removed {
			n.visitors = append(n.visitors, v)
		}
	}
	return rows.Err()
}

// besideRow is an IPv6 network, and an IPv4 address or network on the same interface of an eye or a router.
type besideRow struct {
	Space       string
	Prefix, IP4 netip.Prefix
}

func loadBeside(ctx context.Context, q db.Querier, org string) ([]besideRow, error) {
	rows, _ := q.Query(ctx, `
		SELECT r6.address_space_id, r6.cidr, r4.cidr FROM ranges r6 JOIN ranges r4 ON r4.org_id = r6.org_id AND r4.eye_id = r6.eye_id AND r4.address_space_id = r6.address_space_id AND r4.interface = r6.interface
			WHERE r6.org_id = $1 AND r6.kind = 'attached' AND r4.kind = 'attached' AND family(r6.cidr) = 6 AND family(r4.cidr) = 4
		UNION
		SELECT n.address_space_id, network(set_masklen(n.ip, n.prefix_length)), CASE WHEN i.prefix_length BETWEEN 1 AND 32 THEN network(set_masklen(i.ip, i.prefix_length)) ELSE network(i.ip) END FROM infrastructure_addresses n JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id, address_space_id, if_index)
			WHERE n.org_id = $1 AND family(n.ip) = 6 AND n.prefix_length BETWEEN 1 AND 127 AND NOT n.ip <<= 'fe80::/10' AND family(i.ip) = 4`, org)
	return pgx.CollectRows(rows, pgx.RowToStructByPos[besideRow])
}

// besideAt says what kind of network an IPv6 address is in, going by the IPv4 networks beside its own. If some of those
// are for visitors and others aren't, or a part of one is, it's mixed: then nobody knows, whatever else is configured.
// The SQL function place_beside says the same.
func (n *network) besideAt(space string, ip netip.Addr) (place identity.Place, mixed bool) {
	var marked *visitorsRow
	others, configured := false, true
	for _, b := range n.beside {
		if b.Space != space || !b.Prefix.Contains(ip) {
			continue
		}
		v := n.visitorsAt(space, b.IP4)
		switch {
		case v == nil && n.partMarked(space, b.IP4):
			return identity.Place{}, true
		case v == nil:
			others, configured = true, configured && len(n.covering(space, b.IP4.Addr())) > 0
		case marked == nil || marked.Scan && !v.Scan || marked.Scan == v.Scan && v.ID < marked.ID:
			marked = v // one where nobody may be scanned counts for all of them
		}
	}
	switch {
	case marked != nil && others:
		return identity.Place{}, true
	case marked != nil:
		return identity.Place{Visitors: identity.NetworkID(marked.ID)}, false
	}
	return identity.Place{Ordinary: others && configured}, false
}

// partMarked reports whether a network has a smaller one in it that's for visitors.
func (n *network) partMarked(space string, p netip.Prefix) bool {
	return slices.ContainsFunc(n.visitors, func(v visitorsRow) bool {
		return v.Space == space && v.Prefix.Bits() > p.Bits() && p.Contains(v.Prefix.Addr())
	})
}

// visitorsAt returns the smallest network for visitors that has all of a network in it, or nil.
func (n *network) visitorsAt(space string, p netip.Prefix) *visitorsRow {
	var best *visitorsRow
	for i, v := range n.visitors {
		if v.Space == space && v.Prefix.Bits() <= p.Bits() && v.Prefix.Contains(p.Addr()) && (best == nil || v.Prefix.Bits() > best.Prefix.Bits()) {
			best = &n.visitors[i]
		}
	}
	return best
}

// placeAt says in what kind of network an address is. The SQL functions visitor_network and ordinary_network say the same. A mark goes for
// everything in the network, and for the IPv6 networks beside it. An address that's in none that anybody has configured
// tells nothing.
func (n *network) placeAt(space identity.SpaceID, ip netip.Addr) identity.Place {
	if len(n.visitors) == 0 {
		return identity.Place{Ordinary: true} // as long as nobody has any, nobody is one
	}
	if v := n.visitorsAt(string(space), netip.PrefixFrom(ip, ip.BitLen())); v != nil {
		return identity.Place{Visitors: identity.NetworkID(v.ID)}
	}
	if ip.Is6() && !ip.IsLinkLocalUnicast() {
		if p, mixed := n.besideAt(string(space), ip); mixed || p != (identity.Place{}) {
			return p
		}
	}
	return identity.Place{Ordinary: slices.ContainsFunc(n.ranges, func(r rangeRow) bool { return r.Space == string(space) && r.Prefix.Contains(ip) })}
}

// placeOn says what kind of network an eye's interface is in, going by the ranges that it has there. If there are
// both kinds, it tells nothing.
func (n *network) placeOn(eye, iface, space string) identity.Place {
	if len(n.visitors) == 0 {
		return identity.Place{Ordinary: true}
	}
	var place identity.Place
	here := func(r rangeRow) bool { return r.Eye == eye && r.Attached && r.Interface == iface && r.Space == space }
	four := slices.ContainsFunc(n.ranges, func(r rangeRow) bool { return here(r) && r.Prefix.Addr().Is4() })
	for _, r := range n.ranges {
		if !here(r) {
			continue
		}
		v := n.visitorsAt(r.Space, r.Prefix)
		if v == nil && four && r.Prefix.Addr().Is6() {
			continue // people mark the IPv4 network beside it
		}
		if v == nil && !four && r.Prefix.Addr().Is6() {
			p, mixed := n.besideAt(space, r.Prefix.Addr())
			if mixed || p.Visitors != "" && place.Ordinary {
				return identity.Place{}
			}
			if p.Visitors != "" {
				place = p
				continue
			}
		}
		part := n.partMarked(r.Space, r.Prefix)
		switch {
		case v == nil && part: // only some of the range is
			return identity.Place{}
		case v == nil && place.Visitors != "", v != nil && place.Ordinary:
			return identity.Place{}
		case v == nil:
			place.Ordinary = true
		case place.Visitors == "":
			place.Visitors = identity.NetworkID(v.ID)
		}
	}
	return place
}

// hasBoth reports whether an eye's interface has a network for visitors and another one.
func (n *network) hasBoth(eye, iface string) bool {
	if len(n.visitors) == 0 {
		return false
	}
	var visitors, others bool
	for _, r := range n.ranges {
		if r.Eye != eye || !r.Attached || r.Interface != iface {
			continue
		}
		switch p := n.placeOn(eye, iface, r.Space); {
		case p.Visitors != "":
			visitors = true
		case p.Ordinary:
			others = true
		default:
			return true
		}
	}
	return visitors && others
}

// placeInVLAN says what kind of network a VLAN of a switch is. Any other VLAN than the visitors' is ordinary, but only
// once it's known of each of their networks in the address space which VLANs it has: otherwise, it could be that one's.
func (n *network) placeInVLAN(space string, vlan uint32) identity.Place {
	if vlan == 0 && len(n.visitors) > 0 {
		return identity.Place{} // the switch doesn't say
	}
	known := true
	for _, v := range n.visitors {
		if v.Space != space {
			continue
		}
		if slices.Contains(v.VLANs, int32(vlan)) { //nolint:gosec // it's at most 4094
			return identity.Place{Visitors: identity.NetworkID(v.ID)}
		}
		known = known && len(v.VLANs) > 0
	}
	return identity.Place{Ordinary: known}
}

// engineFor returns the engine as this organization has set it up.
func (i *Ingest) engineFor(n *network) *identity.Engine {
	return i.engine.With(n.macs).Visiting(n.placeAt, visitorExpiry)
}

// visitorExpiry is how long a visitor stays in the lists after it was last seen.
const visitorExpiry = 24 * time.Hour

const (
	// inVLANs are the VLANs that switches have had the device d in, as rows of its address space and the VLAN.
	inVLANs = `(SELECT i.address_space_id, l.vlan FROM device_macs m
			JOIN (SELECT org_id, mac, coalesce(last_known_vlan, vlan) AS vlan, infrastructure_device_id FROM locations UNION ALL SELECT org_id, mac, vlan, infrastructure_device_id FROM location_history
				UNION ALL SELECT org_id, mac, vlan, infrastructure_device_id FROM forwarding_runs) l ON l.org_id = m.org_id AND l.mac = m.mac
			JOIN infrastructure_devices i ON i.org_id = l.org_id AND i.infrastructure_device_id = l.infrastructure_device_id
		WHERE m.org_id = d.org_id AND m.device_id = d.device_id AND m.address_space_id IN ('', i.address_space_id) AND l.vlan > 0)`
	// atAddresses are the addresses that the device d has had, with the visitors' network that it was seen in there, if
	// that's still known.
	atAddresses = `(SELECT b.address_space_id, b.ip, b.visitor_network_id FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id
		UNION ALL SELECT h.address_space_id, h.ip, NULL FROM binding_history h WHERE h.org_id = d.org_id AND h.device_id = d.device_id)`
	// elsewhereToo is an SQL condition: that the device d has also been in a network that isn't for visitors. What tells
	// nothing about that is no evidence: an address in no network that anybody has configured, one in an IPv6 network
	// beside networks of both kinds, and a VLAN as long as those of the visitors aren't all known.
	elsewhereToo = `(EXISTS (SELECT 1 FROM ` + atAddresses + ` x WHERE ordinary_network(d.org_id, x.address_space_id, x.ip))
		OR EXISTS (SELECT 1 FROM ` + inVLANs + ` l WHERE NOT EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = d.org_id AND v.address_space_id = l.address_space_id
			AND v.removed_at IS NULL AND (l.vlan = ANY (v.vlans) OR v.vlans = '{}'))))`
	// amongVisitors is an SQL condition: that the device d has been in a network that's marked now. knownSomewhere is that
	// there's anything that could tell.
	amongVisitors = `(EXISTS (SELECT 1 FROM ` + atAddresses + ` x WHERE visitor_network(d.org_id, x.address_space_id, x.ip) IS NOT NULL
				OR EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = d.org_id AND v.visitor_network_id = x.visitor_network_id AND v.removed_at IS NULL)
					AND NOT ordinary_network(d.org_id, x.address_space_id, x.ip))
			OR EXISTS (SELECT 1 FROM ` + inVLANs + ` l JOIN visitor_networks v ON v.org_id = d.org_id AND v.address_space_id = l.address_space_id AND l.vlan = ANY (v.vlans) AND v.removed_at IS NULL))`
	knownSomewhere = `(EXISTS (SELECT 1 FROM ` + atAddresses + ` x) OR EXISTS (SELECT 1 FROM ` + inVLANs + ` l))`

	reviewedAtATime = 500
)

// becomeVisitors makes visitors of the devices that have only ever been in networks that are marked, one of them just
// now. One that has been a visitor before and was seen elsewhere since isn't any more.
// Lock one ordered batch across all marks, in the same order as inventory
// and deletion. If several marks fit a device, use the earliest one.
const becomeVisitors = `WITH batch AS MATERIALIZED (
 SELECT d.device_id, matched.marked_at FROM devices d
 CROSS JOIN LATERAL (
    SELECT v.marked_at FROM visitor_networks v
    WHERE v.org_id = $1 AND v.reviewed_at IS NULL AND v.removed_at IS NULL
        AND (EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = d.device_id AND visitor_network($1, b.address_space_id, b.ip) = v.visitor_network_id)
            OR EXISTS (SELECT 1 FROM ` + inVLANs + ` l WHERE l.address_space_id = v.address_space_id AND l.vlan = ANY (v.vlans)))
    ORDER BY v.marked_at LIMIT 1
 ) matched
 WHERE d.org_id = $1 AND d.visitor_since IS NULL AND d.joined_at IS NULL AND d.status <> 'merged' AND d.kind <> 'infrastructure'
    AND NOT ` + elsewhereToo + `
 ORDER BY d.device_id COLLATE "C" LIMIT $2 FOR NO KEY UPDATE OF d
)
UPDATE devices d SET visitor_since = batch.marked_at, unplaced = false, untold = false FROM batch
 WHERE d.org_id = $1 AND d.device_id = batch.device_id RETURNING d.device_id`

// nobodysVisitors makes ordinary devices of the visitors that only were some because of a mark that's gone, or that had
// the wrong VLANs. Those that had been hidden for being visitors are back, unless they'd be hidden by now like any other
// device: the mark can have been there for days.
var nobodysVisitors = `UPDATE devices d SET visitor_since = NULL, alerted_until = NULL, unplaced = false,
		status = CASE WHEN ` + backAgain + ` THEN 'stale' ELSE d.status END
	WHERE d.org_id = $1 AND d.device_id IN (SELECT d.device_id FROM devices d WHERE d.org_id = $1 AND d.visitor_since IS NOT NULL AND d.status <> 'merged'
		AND (` + elsewhereToo + ` OR ` + knownSomewhere + ` AND NOT ` + amongVisitors + `
			OR NOT EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = $1 AND v.removed_at IS NULL)) ORDER BY d.device_id COLLATE "C" LIMIT $2 FOR NO KEY UPDATE OF d)
	RETURNING d.device_id`

var backAgain = fmt.Sprintf(`d.kind = 'mac' AND d.status = 'retired' AND d.last_seen > $3::timestamptz - CASE WHEN d.randomized AND d.last_confirmed_alive IS NULL THEN interval '%d hours'
	WHEN d.randomized THEN interval '%d hours' ELSE interval '%d hours' END`, int(expiryUnconfirmed.Hours()), int(expiryRandomized.Hours()), int(expiry.Hours()))

// reviewVisitors goes through the devices again when somebody has marked a network as being for visitors, has said that
// it has other VLANs, or has taken the mark off. Nobody hears of that: it's no news about any of them.
func (i *Ingest) reviewVisitors(ctx context.Context, org string, now time.Time) error {
	var marked, removed int
	var alerted bool
	if err := i.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE removed_at IS NULL AND reviewed_at IS NULL), count(removed_at),
		EXISTS (SELECT 1 FROM devices WHERE org_id = $1 AND visitor_since IS NOT NULL AND status <> 'merged' AND (alerted_until <= $2 OR alerted_until IS NULL)) FROM visitor_networks WHERE org_id = $1`, org, now).Scan(&marked, &removed, &alerted); err != nil {
		return fmt.Errorf("ingest: looking for networks that were marked: %w", err)
	}
	if alerted {
		if err := i.forgetAlerted(ctx, org, now); err != nil {
			return err
		}
	}
	if marked+removed == 0 {
		return nil
	}
	for {
		revision, err := visitorRevision(ctx, i.pool, org)
		if err != nil {
			return err
		}
		if err = i.reviewRevision(ctx, org, now, revision); !errors.Is(err, errMarksChanged) {
			return err
		}
	}
}

var errMarksChanged = errors.New("visitor networks changed during review")

// Lock existing marks for one batch. A concurrent insert isn't in the revision,
// so the final acknowledgement must also be limited to the captured IDs.
func visitorRevision(ctx context.Context, q db.Querier, org string) (map[string]string, error) {
	var revision map[string]string
	err := q.QueryRow(ctx, `SELECT coalesce(jsonb_object_agg(visitor_network_id,version),'{}') FROM
    (SELECT visitor_network_id,xmin::text AS version FROM visitor_networks WHERE org_id=$1 ORDER BY visitor_network_id COLLATE "C" FOR UPDATE) v`, org).Scan(&revision)
	return revision, err
}

func (i *Ingest) reviewRevision(ctx context.Context, org string, now time.Time, revision map[string]string) error {
	idsInReview := slices.Collect(maps.Keys(revision))
	// First those that aren't any more, as long as the old mark is there.
	for _, find := range []string{nobodysVisitors, becomeVisitors} {
		args := []any{org, reviewedAtATime}
		if find == nobodysVisitors {
			args = append(args, now)
		}
		var clean, cleaned bool
		for more := true; more; {
			if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
				clean = false
				current, err := visitorRevision(ctx, tx, org)
				if err != nil {
					return err
				}
				if !maps.Equal(current, revision) {
					return errMarksChanged
				}
				rows, _ := tx.Query(ctx, find, args...)
				ids, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
				if err != nil {
					return fmt.Errorf("ingest: going through the devices of a network for visitors: %w", err)
				}
				for _, id := range ids {
					tx.Touch(id)
				}
				if find == becomeVisitors {
					if err := noteAlerted(ctx, tx, org, ids, now); err != nil {
						return err
					}
				}
				if more = len(ids) > 0; more {
					cleaned = false
					return nil
				}
				if find == becomeVisitors && !cleaned {
					more, clean = true, true // and then look once more
					return nil
				}
				if find == becomeVisitors {
					if _, err := tx.Exec(ctx, `WITH gone AS (
 DELETE FROM visitor_networks WHERE org_id = $1 AND removed_at IS NOT NULL AND visitor_network_id = ANY($2))
 UPDATE visitor_networks SET reviewed_at = $3 WHERE org_id = $1 AND reviewed_at IS NULL AND removed_at IS NULL AND visitor_network_id = ANY($2)`, org, idsInReview, now); err != nil {
						return fmt.Errorf("ingest: finishing the review of visitor networks: %w", err)
					}
				}
				return nil
			}); err != nil {
				return err
			}
			if clean {
				// What DHCP servers have said about visitors goes, also if they never send another list. This waits for the lists that
				// began before the mark was there, so nothing about it holds devices.
				if err := i.forgetVisitorLeases(ctx, org, true); err != nil {
					return err
				}
				cleaned = true
			}
		}
	}
	return nil
}

// comesAndGoes are the triggers of alerts that only say that a device is there or gone, or what it's called there.
// Before a network is marked, there's one about every guest.
var comesAndGoes = []string{string(alert.NewDevice), string(alert.DeviceGone), string(alert.IPChanged), string(alert.HostnameChanged),
	string(alert.MACMoved), string(alert.VLANChanged), string(alert.NewOnPort)}

const (
	// alertsProtect is for how long an alert keeps a device from being treated as a visitor: people may still be working
	// on it. package deletion has the same time.
	alertsProtect = 30 * 24 * time.Hour
	// alertsAgain is when to look again whether something without an end still protects one, such as a rule that matches.
	alertsAgain = 24 * time.Hour
)

const visitorAlerts = `WITH told AS (
			SELECT a.content -> 'event' -> 'device' ->> 'id' AS id, max(CASE WHEN a.created_at > $3::timestamptz - $5::interval THEN a.created_at + $5::interval ELSE $3::timestamptz + $6::interval END) AS until
				FROM alerts a WHERE a.org_id = $1 AND ($2::text[] IS NULL OR a.content -> 'event' -> 'device' ->> 'id' = ANY ($2)) AND NOT coalesce(a.content -> 'event' ->> 'trigger', '') = ANY ($4)
					AND (a.created_at > $3::timestamptz - $5::interval OR EXISTS (SELECT 1 FROM alert_deliveries y WHERE y.org_id = $1 AND y.alert_id = a.alert_id AND y.state = 'waiting')) GROUP BY 1
			UNION ALL SELECT i.content -> 'device' ->> 'id', $3::timestamptz + $6::interval FROM alert_digest_items i
				WHERE i.org_id = $1 AND i.alert_id IS NULL AND ($2::text[] IS NULL OR i.content -> 'device' ->> 'id' = ANY ($2)) AND NOT i.trigger = ANY ($4)
			UNION ALL SELECT m.device_id, $3::timestamptz + $6::interval FROM alert_rule_matches m WHERE m.org_id = $1 AND ($2::text[] IS NULL OR m.device_id = ANY ($2)) AND m.gone_at IS NULL)`

// noteAlerted writes down which of these visitors aren't treated as some for now, because of an alert about them from
// before their network was marked, one that's still on its way, or a rule that matches. Without any, they are.
func noteAlerted(ctx context.Context, tx *inventory.Tx, org string, ids []identity.DeviceID, now time.Time) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, visitorAlerts+`
        UPDATE devices d SET alerted_until = (SELECT max(until) FROM told WHERE told.id = d.device_id) WHERE d.org_id = $1 AND d.visitor_since IS NOT NULL AND d.device_id = ANY ($2)`,
		org, ids, now, comesAndGoes, alertsProtect, alertsAgain); err != nil {
		return fmt.Errorf("ingest: looking for alerts about visitors: %w", err)
	}
	return nil
}

// Recheck expired protection and pick up alerts that began after admission.
// Start with alert records so visitors with no alerts never fill a batch.
func (i *Ingest) forgetAlerted(ctx context.Context, org string, now time.Time) error {
	for more := true; more; {
		if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
			rows, _ := tx.Query(ctx, visitorAlerts+`
        SELECT device_id FROM devices d WHERE org_id = $1 AND visitor_since IS NOT NULL AND status <> 'merged' AND (alerted_until <= $3 OR
            alerted_until IS NULL AND device_id IN (SELECT id FROM told))
        ORDER BY device_id COLLATE "C" LIMIT $7 FOR NO KEY UPDATE`, org, nil, now, comesAndGoes, alertsProtect, alertsAgain, reviewedAtATime)
			ids, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
			if err != nil {
				return fmt.Errorf("ingest: looking for visitors with old alerts: %w", err)
			}
			for _, id := range ids {
				tx.Touch(id)
			}
			more = len(ids) == reviewedAtATime
			return noteAlerted(ctx, tx, org, ids, now)
		}); err != nil {
			return err
		}
	}
	return nil
}

// unsureFor is how long nobody hears of a new device that could be a visitor: see identity.Engine.Tell.
const unsureFor = 15 * time.Minute

// tellUnsure tells of the new devices of which nothing has said for long enough whether they're visitors.
func (i *Ingest) tellUnsure(ctx context.Context, org string, now time.Time) error {
	const atATime = 200
	for n := atATime; n == atATime; {
		if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
			rows, _ := tx.Query(ctx, `SELECT device_id FROM devices WHERE org_id = $1 AND untold AND status <> 'merged' AND first_seen <= $2 ORDER BY first_seen LIMIT $3`, org, now.Add(-unsureFor), atATime)
			ids, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
			if err != nil {
				return fmt.Errorf("ingest: finding devices that nobody has been told of: %w", err)
			}
			if n = len(ids); n == 0 {
				return nil
			}
			st, err := i.engine.LoadDevices(ctx, tx, identity.OrgID(org), ids...)
			if err != nil {
				return err
			}
			ch, err := i.engine.Tell(st, now)
			if err != nil {
				return err
			}
			return tx.Write(ctx, ch)
		}); err != nil {
			return err
		}
	}
	return nil
}
