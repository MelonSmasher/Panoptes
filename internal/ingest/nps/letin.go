package nps

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// SignedIn is a sign-in that proves that a device exists: a server has let it into the network, for an account that Windows has found.
type SignedIn struct {
	Server, MAC string
	At          time.Time
	// Number is the record's own, for the log.
	Number int64
	// Key is the account's SID.
	Key string
	// Computer is what the computer is called, by the newest sign-in with an account of its own, and NamedAt when that was.
	Computer string
	NamedAt  time.Time
	// Wireless says that it was to a Wi-Fi, and Wifi is that one's name, if the access point has said it.
	Wireless bool
	Wifi     string
	// NAS is the address of the access point or the switch that asked. It's the zero Addr if that isn't known.
	NAS netip.Addr
	// Space is the address space that the device was in last, if it's known already.
	Space string
}

// Unknown returns the newest such sign-in on each MAC address that no device has, among those that wait for one, in the order of the MAC
// addresses. It begins behind one of them, or with the first if that's "". next is where to go on, or "" if that's all.
func Unknown(ctx context.Context, q db.Querier, org, behind string, most int, now time.Time) (list []SignedIn, next string, err error) {
	// It reads each record once and stops after the last address, whatever Postgres expects. When many have just come, it doesn't know that yet.
	rows, _ := q.Query(ctx, `SELECT x.server_id, x.mac::text, x.record FROM (
			SELECT w.server_id, w.mac, w.record, w.ticks, w.number, dense_rank() OVER (ORDER BY w.mac) AS n FROM signin_waiting w
			WHERE w.org_id = $1 AND w.mac > coalesce(nullif($2, ''), '00:00:00:00:00:00')::macaddr AND w.expires > $3 AND w.record->>'Event' = '6272'
				AND NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = w.org_id AND m.mac = w.mac)) x
		WHERE x.n <= $4 ORDER BY x.mac, x.ticks DESC, x.number DESC`, org, behind, now, most)
	var server, mac string
	var r Record
	n := 0
	if _, err := pgx.ForEachRow(rows, []any{&server, &mac, &r}, func() error {
		if mac != next {
			next = mac
			n++
		}
		if s, ok := r.signedIn(server, mac); ok {
			if last := len(list) - 1; last < 0 || list[last].MAC != mac {
				list = append(list, s)
			} else if list[last].Computer == "" { // its user came after it, and doesn't say what it's called
				list[last].Computer, list[last].NamedAt = s.Computer, s.NamedAt
			}
		}
		r = Record{}
		return nil
	}); err != nil {
		return nil, "", fmt.Errorf("nps: finding devices that nobody knows: %w", err)
	}
	if n < most {
		next = ""
	}
	return list, next, nil
}

// StillUnknown returns which of the MAC addresses no device has.
func StillUnknown(ctx context.Context, q db.Querier, org string, macs []string) ([]string, error) {
	rows, _ := q.Query(ctx, `SELECT x.mac::text FROM unnest($2::text[]::macaddr[]) x (mac) WHERE NOT EXISTS (SELECT 1 FROM device_macs m WHERE m.org_id = $1 AND m.mac = x.mac)`, org, macs)
	list, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("nps: finding devices that nobody knows: %w", err)
	}
	return list, nil
}

// signedIn returns what a record says about the device, if it was let in and Windows has found the account.
func (r Record) signedIn(server, mac string) (SignedIn, bool) {
	kind, key := r.classify()
	if r.Event != 6272 || kind != "person" && kind != "computer" {
		return SignedIn{}, false
	}
	s := SignedIn{Server: server, MAC: mac, At: r.At, Number: r.Number, Key: key, Wireless: r.Port == "Wi-Fi", Wifi: r.wifi(), NAS: address(r.NASAddress)}
	if kind == "computer" {
		s.Computer, s.NamedAt = computer(r.Account), r.At
	}
	return s, true
}

func address(text string) netip.Addr {
	a, err := netip.ParseAddr(text)
	if err != nil || a.Zone() != "" || a.IsUnspecified() {
		return netip.Addr{}
	}
	return a.Unmap()
}

// computer returns what a computer is called, without its domain and the dollar at the end of its account.
func computer(account string) string {
	name, _ := directoryName(account)
	if _, local, ok := strings.Cut(name, `\`); ok {
		name = local
	}
	name, _, _ = strings.Cut(name, "@")
	return strings.TrimSuffix(name, "$")
}

// Again returns the newest sign-in on each device that nobody else sees: only sign-ins have ever shown it, or it counts as gone. Others
// needn't be told that they're there, and nobody goes by a sign-in where an eye or a switch can say more. It goes through them as Unknown
// does. If among isn't empty, it's only about those MAC addresses.
func Again(ctx context.Context, q db.Querier, org, behind string, among []string, most int, now time.Time) (list []SignedIn, next string, err error) {
	// Most of these devices have no newer sign-in, so the functions are only asked about those that have.
	rows, _ := q.Query(ctx, `WITH newer AS MATERIALIZED (
			SELECT DISTINCT ON (s.mac, d.device_id) s.org_id, s.server_id, s.mac, s.last_at, s.number, s.identity_key, s.port, s.nas_address, d.device_id, d.status, m.presence
			FROM signin_days s JOIN device_macs m ON m.org_id = s.org_id AND m.mac = s.mac JOIN devices d ON d.org_id = m.org_id AND d.device_id = m.device_id
			WHERE s.org_id = $1 AND s.last_at > $2 AND s.last_at > d.last_seen AND s.kind IN ('person', 'computer') AND d.kind = 'mac' AND d.status IN ('active', 'stale', 'retired')
				AND s.mac > coalesce(nullif($3, ''), '00:00:00:00:00:00')::macaddr AND (cardinality($4::text[]) = 0 OR s.mac = ANY ($4::text[]::macaddr[]))
			ORDER BY s.mac, d.device_id, s.last_at DESC),
		x AS (SELECT DISTINCT ON (n.mac) n.*, (SELECT p->>'space' FROM jsonb_array_elements(n.presence) p ORDER BY (p->>'last_seen')::timestamptz DESC LIMIT 1) AS space FROM newer n
			WHERE NOT is_visitor(n.org_id, n.device_id) AND (n.status <> 'active' OR only_signed_in(n.org_id, n.device_id))
				AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = n.org_id AND b.device_id = n.device_id AND b.closed_at IS NULL)
			ORDER BY n.mac, n.last_at DESC LIMIT $5)
		SELECT x.server_id, x.mac::text, x.last_at, x.number, x.identity_key, x.port = 'Wi-Fi', x.nas_address, coalesce(c.account, ''), coalesce(c.last_at, x.last_at), coalesce(x.space, '')
		FROM x LEFT JOIN LATERAL (SELECT c.account, c.last_at FROM signin_days c WHERE c.org_id = x.org_id AND c.mac = x.mac AND c.kind = 'computer' AND c.last_at > $2 ORDER BY c.last_at DESC LIMIT 1) c ON true
		ORDER BY x.mac`, org, now.Add(-day), behind, append([]string{}, among...), most)
	list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (s SignedIn, err error) {
		var account, nas string
		if err = row.Scan(&s.Server, &s.MAC, &s.At, &s.Number, &s.Key, &s.Wireless, &nas, &account, &s.NamedAt, &s.Space); account != "" {
			s.Computer = computer(account)
		}
		s.NAS = address(nas)
		return s, err
	})
	if err != nil {
		return nil, "", fmt.Errorf("nps: finding devices that only sign in: %w", err)
	}
	if len(list) == most {
		next = list[most-1].MAC
	}
	return list, next, nil
}
