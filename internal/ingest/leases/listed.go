package leases

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// excludedMost is how many parts of a network a server can leave out.
const excludedMost = 1000

// readExcluded returns what a server leaves out in a network, or nil if it doesn't say so in a way that can be read. Then it may give out
// everything from its first address to its last.
func readExcluded(network netip.Prefix, raw json.RawMessage) (firsts, lasts []netip.Addr) {
	var said []struct{ From, To string }
	if len(raw) == 0 || json.Unmarshal(raw, &said) != nil || said == nil || len(said) > excludedMost {
		return nil, nil
	}
	firsts, lasts = []netip.Addr{}, []netip.Addr{} // nil is NULL
	// In another order, it's still the same.
	slices.SortFunc(said, func(a, b struct{ From, To string }) int {
		return cmp.Or(strings.Compare(a.From, b.From), strings.Compare(a.To, b.To))
	})
	for _, s := range said {
		first, firstErr := netip.ParseAddr(s.From)
		last, lastErr := netip.ParseAddr(s.To)
		if firstErr != nil || lastErr != nil || !network.Contains(first) || !network.Contains(last) || last.Less(first) {
			return nil, nil
		}
		firsts, lasts = append(firsts, first), append(lasts, last)
	}
	return firsts, lasts
}

// setAside returns the addresses that a post says are kept for somebody. That's also so if nobody can tell for whom, such as for a
// client that goes by something else than a MAC address. It's nil if one of them can't be read, or if there's a lease of which nobody can tell
// whether it's one of them.
func setAside(p Post) []netip.Addr {
	out := []netip.Addr{}
	for _, l := range p.Leases {
		switch l.State {
		default:
			return nil
		case "", active:
		case reservedActive, reservedInactive:
			ip, err := netip.ParseAddr(l.IP)
			if err != nil || !ip.Is4() {
				return nil
			}
			out = append(out, ip)
		}
	}
	return out
}

// describes returns the networks whose range a post says.
func describes(scopes []scope) []netip.Prefix {
	out := make([]netip.Prefix, len(scopes)) // nil is NULL
	for i, s := range scopes {
		out[i] = s.Network
	}
	return out
}

// complete notes for each network of a server whether a whole list has said everything about it: its range, what it leaves out, and which
// addresses it sets aside. That has to be all of it from one list. Whatever is missing there makes what was said before no better, because
// something may have changed. So it's only complete if the list describes the network and could read its leases. since is when its first part
// was here.
func complete(ctx context.Context, tx pgx.Tx, org, server string, w whole, since time.Time) error {
	if _, err := tx.Exec(ctx, `
		WITH mine AS (SELECT network, $6 AND network = ANY ($4::cidr[]) AND network <> ALL ($5::cidr[]) AS whole FROM dhcp_scopes WHERE org_id = $1 AND server_id = $2),
		per AS (SELECT m.network, array_agg(DISTINCT i.ip ORDER BY i.ip) AS ips FROM unnest($3::inet[]) AS i (ip) CROSS JOIN (SELECT DISTINCT masklen(network) AS bits FROM mine) b
			JOIN mine m ON m.network = network(set_masklen(i.ip, b.bits)) GROUP BY m.network)
		UPDATE dhcp_scopes c SET kept = CASE WHEN m.whole THEN coalesce(p.ips, '{}') ELSE c.kept END, complete_at = CASE WHEN m.whole THEN $7::timestamptz END
		FROM mine m LEFT JOIN per p USING (network) WHERE c.org_id = $1 AND c.server_id = $2 AND c.network = m.network`,
		org, server, w.kept, w.described, append([]netip.Prefix{}, w.unread...), w.kept != nil && w.described != nil, since); err != nil {
		return fmt.Errorf("leases: noting which networks a list says everything about: %w", err)
	}
	return nil
}

// doubt takes back that what a server has said about networks is complete, because it couldn't read them now.
func doubt(ctx context.Context, tx pgx.Tx, org, server string, unread []netip.Prefix) error {
	if len(unread) == 0 {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE dhcp_scopes SET complete_at = NULL WHERE org_id = $1 AND server_id = $2 AND network = ANY ($3::cidr[])`, org, server, unread); err != nil {
		return fmt.Errorf("leases: doubting networks: %w", err)
	}
	return nil
}
