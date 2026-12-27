package leases

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

// Scope is a network that a server gives out addresses in, and how full it is.
type Scope struct {
	Network string
	// From and To are the first and the last address that it gives out.
	From, To string
	Active   bool
	// Failover says that it shares the network with another server, and that both count all of it.
	Failover bool
	// InUse, Free and Reserved are nil if the server couldn't say. Then what it said before stays.
	InUse    *int `json:"in_use"`
	Free     *int
	Reserved *int
	// Given is what its devices are given, and Excluded what the server leaves out between From and To. Each is read on its own: see
	// readGiven and readExcluded.
	Given    json.RawMessage
	Excluded json.RawMessage
}

const (
	// scopesMost is how many networks a server can have.
	scopesMost = 10000
	// fullFrom is from how many percent on a network is nearly full, and roomBelow below how many it has room again. They're
	// apart, or a network right at the limit would be news with every list.
	fullFrom, roomBelow = 90, 85
	// ScopeDaysKept is for how long it's known how full a network was each day.
	ScopeDaysKept = 400 * 24 * time.Hour
)

// scope is a network as it's kept.
type scope struct {
	Network  netip.Prefix `json:"network"`
	First    netip.Addr   `json:"first_ip"`
	Last     netip.Addr   `json:"last_ip"`
	Active   bool         `json:"active"`
	Paired   bool         `json:"paired"`
	InUse    int          `json:"in_use"`
	Free     int          `json:"free"`
	Reserved int          `json:"reserved"`
	// nil: it doesn't say what it leaves out.
	ExcludedFirsts []netip.Addr `json:"excluded_firsts"`
	ExcludedLasts  []netip.Addr `json:"excluded_lasts"`
}

// readScopes checks the networks of a post. all are those that the server has, also if it couldn't say how full one is. gives has those
// of which it says what their devices are given. What's wrong with one is about that one alone.
func readScopes(said []Scope) (list []scope, all []netip.Prefix, gives []given, err error) {
	if len(said) > scopesMost {
		return nil, nil, nil, errPost
	}
	seen := map[netip.Prefix]bool{}
	all = []netip.Prefix{} // nil is NULL, and nothing would be gone then
	for _, s := range said {
		n, err := netip.ParsePrefix(s.Network)
		if err != nil || !n.Addr().Is4() || n.Bits() == 0 || n != n.Masked() || seen[n] {
			continue
		}
		seen[n] = true
		all = append(all, n)
		if g := readGiven(n, s.Given); g != nil {
			gives = append(gives, *g)
		}
		first, firstErr := netip.ParseAddr(s.From)
		last, lastErr := netip.ParseAddr(s.To)
		if firstErr != nil || lastErr != nil || !n.Contains(first) || !n.Contains(last) || last.Less(first) || !count(s.InUse) || !count(s.Free) || !count(s.Reserved) {
			continue
		}
		firsts, lasts := readExcluded(n, s.Excluded)
		list = append(list, scope{n, first, last, s.Active, s.Failover, *s.InUse, *s.Free, *s.Reserved, firsts, lasts})
	}
	return list, all, gives, nil
}

// count says whether that can be a number of IPv4 addresses that a server gives out.
func count(n *int) bool { return n != nil && *n >= 0 && *n <= 1<<24 }

// takeScopes makes the networks of a post the server's word, notes how full they are today, and tells people of those that are nearly
// full, or have room again. Whoever calls it holds the server. The partner of a pair can be at the same networks, so all goes in their order.
func takeScopes(ctx context.Context, tx pgx.Tx, org, server, space string, list []scope, all []netip.Prefix, now time.Time) error {
	var known bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM dhcp_scopes WHERE org_id = $1 AND server_id = $2)`, org, server).Scan(&known); err != nil {
		return fmt.Errorf("leases: looking for networks: %w", err)
	}
	if list == nil {
		list = []scope{} // jsonb_populate_recordset expects an array
	}
	rows, _ := tx.Query(ctx, `DELETE FROM dhcp_scopes WHERE org_id = $1 AND server_id = $2 AND network <> ALL ($3::cidr[]) RETURNING network`, org, server, all)
	gone, err := pgx.CollectRows(rows, pgx.RowTo[netip.Prefix])
	if err != nil {
		return fmt.Errorf("leases: dropping networks: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dhcp_scopes (org_id, server_id, network, first_ip, last_ip, active, paired, in_use, free, reserved, excluded_firsts, excluded_lasts, read_at)
		SELECT $1, $2, x.network, x.first_ip, x.last_ip, x.active, x.paired, x.in_use, x.free, x.reserved, x.excluded_firsts, x.excluded_lasts, $4 FROM jsonb_populate_recordset(NULL::dhcp_scopes, $3) x
		ON CONFLICT (org_id, server_id, network) DO UPDATE SET first_ip = EXCLUDED.first_ip, last_ip = EXCLUDED.last_ip, active = EXCLUDED.active, paired = EXCLUDED.paired,
			in_use = EXCLUDED.in_use, free = EXCLUDED.free, reserved = EXCLUDED.reserved, excluded_firsts = EXCLUDED.excluded_firsts,
			excluded_lasts = EXCLUDED.excluded_lasts, read_at = EXCLUDED.read_at`, org, server, list, now); err != nil {
		return fmt.Errorf("leases: storing networks: %w", err)
	}
	read := make([]netip.Prefix, len(list))
	for i, s := range list {
		read[i] = s.Network
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dhcp_scope_days AS d (org_id, address_space_id, network, day, in_use, free)
		SELECT org_id, address_space_id, network, $4::date, in_use, free FROM dhcp_networks WHERE org_id = $1 AND address_space_id = $2 AND network = ANY ($3::cidr[]) ORDER BY network
		ON CONFLICT (org_id, address_space_id, network, day) DO UPDATE SET in_use = EXCLUDED.in_use, free = EXCLUDED.free WHERE EXCLUDED.in_use >= d.in_use`,
		org, space, read, now.Format(time.DateOnly)); err != nil {
		return fmt.Errorf("leases: noting how full networks are: %w", err)
	}
	return tellOfScopes(ctx, tx, org, space, append(read, gone...), !known, now)
}

// tellOfScopes tells people once when a network gets nearly full, and once when it has room again. One that nobody gives out addresses
// in any more is no news. first says that the server hasn't said anything about its networks before.
func tellOfScopes(ctx context.Context, tx pgx.Tx, org, space string, networks []netip.Prefix, first bool, now time.Time) error {
	const where = ` WHERE org_id = $1 AND address_space_id = $2 AND network = ANY ($3::cidr[])`
	// Not only this server's: if two partners drop a network in the same second, neither sees that the other one has. The next list does.
	if _, err := tx.Exec(ctx, `DELETE FROM dhcp_scopes_full WHERE (org_id, address_space_id, network) IN (SELECT f.org_id, f.address_space_id, f.network FROM dhcp_scopes_full f
		WHERE f.org_id = $1 AND f.address_space_id = $2 AND NOT EXISTS (SELECT 1 FROM dhcp_networks n WHERE n.org_id = f.org_id AND n.address_space_id = f.address_space_id AND n.network = f.network)
		FOR UPDATE SKIP LOCKED)`, org, space); err != nil {
		return fmt.Errorf("leases: forgetting full networks: %w", err)
	}
	var out outbox.Batch
	for _, full := range []bool{true, false} {
		change, limit := `INSERT INTO dhcp_scopes_full (org_id, address_space_id, network, since)
			SELECT org_id, address_space_id, network, $5 FROM dhcp_networks`+where+` AND in_use > 0 AND in_use * 100 >= (in_use + free) * $4 ORDER BY network ON CONFLICT DO NOTHING RETURNING network`, fullFrom
		if !full {
			change, limit = `DELETE FROM dhcp_scopes_full f USING (SELECT network AS its, in_use, free FROM dhcp_networks`+where+`) n
				WHERE f.org_id = $1 AND f.address_space_id = $2 AND f.network = n.its AND n.in_use * 100 < (n.in_use + n.free) * $4 RETURNING f.network`, roomBelow
		}
		args := []any{org, space, networks, limit}
		if full {
			args = append(args, now)
		}
		rows, _ := tx.Query(ctx, `WITH changed AS (`+change+`)
			SELECT n.network, n.in_use, n.free, coalesce(r.range_id, ''), coalesce(r.site_id, '') FROM changed JOIN dhcp_networks n USING (network)
			LEFT JOIN LATERAL (SELECT range_id, site_id FROM ranges r WHERE r.org_id = $1 AND r.address_space_id = $2 AND r.cidr && n.network
				ORDER BY r.cidr = n.network DESC, masklen(r.cidr) DESC, r.range_id LIMIT 1) r ON true
			WHERE n.org_id = $1 AND n.address_space_id = $2 ORDER BY n.network`, args...)
		var network netip.Prefix
		var inUse, free uint32
		var rangeID, site string
		var changed []*eventsv1.DhcpNetwork
		if _, err := pgx.ForEachRow(rows, []any{&network, &inUse, &free, &rangeID, &site}, func() error {
			changed = append(changed, &eventsv1.DhcpNetwork{AddressSpaceId: space, Network: network.String(), InUse: inUse, Free: free, RangeId: rangeID, SiteId: site})
			return nil
		}); err != nil {
			return fmt.Errorf("leases: looking for full networks: %w", err)
		}
		for _, n := range changed {
			ev := &eventsv1.Event{EventId: db.NewID(), OrgId: org, OccurredAt: timestamppb.New(now), Baseline: full && first, Detail: &eventsv1.Event_DhcpNetworkFreed{DhcpNetworkFreed: n}}
			if full {
				ev.Detail = &eventsv1.Event_DhcpNetworkFull{DhcpNetworkFull: n}
			}
			raw, err := proto.Marshal(ev)
			if err != nil {
				return fmt.Errorf("leases: %w", err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO events (org_id, event_id, occurred_at, type, baseline, event) VALUES ($1, $2, $3, $4, $5, $6)`, org, ev.GetEventId(), now, wire.EventType(ev), ev.GetBaseline(), raw); err != nil {
				return fmt.Errorf("leases: logging how full a network is: %w", err)
			}
			out.Event(ev)
		}
	}
	return out.Write(ctx, tx)
}
