package leases

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
)

const (
	// KeyPrefix is what the keys of these servers begin with.
	KeyPrefix = "dhcp_"
	// A post is packed. The first is what many proxies let through, and the second is what's in it at most.
	packedMost, unpackedMost = 1 << 20, 16 << 20
	// takesMost is how long taking in a post may last.
	takesMost = 30 * time.Second
	// between is how long a server has to wait after a whole list before the next one.
	between = time.Minute
	// PartsKept is how long the parts of a list wait for the others.
	PartsKept = time.Hour
	// olderFor is how long an older list is refused. After that, the server's clock has more likely been set back.
	olderFor = 24 * time.Hour
	// anHour is how many leases and networks a server can send in an hour, whether or not a list gets complete. It's twenty of
	// the longest lists.
	anHour = 20 * leasesMost
)

var (
	errBusy  = errors.New("leases: another post of this server is being worked in, or came just now")
	errOlder = errors.New("leases: there's been a newer list")
)

// tries is how often a post is taken in if others get in its way.
const tries = 5

// Import takes in a post. It returns pgx.ErrNoRows if nobody has the key, or not any more.
//
// It locks the networks for visitors, the server, then the devices in the order of their IDs, and then writes to dhcp_leases, lease_names and
// lease_parts, as a deletion does. Only leases of a device that it doesn't know any more can still be in both their ways.
func Import(ctx context.Context, pool *pgxpool.Pool, hash string, p Post, now time.Time) error {
	now = now.UTC().Truncate(time.Microsecond) // as Postgres keeps it
	list, unread, refused, err := read(p)
	if err != nil {
		return err
	}
	scopes, nets, gives, err := readScopes(p.Scopes)
	if err != nil {
		return err
	}
	for n := 1; ; n++ {
		err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
			return take(ctx, tx, hash, p, whole{list, unread, maps.Clone(refused), len(p.Leases), scopes, nets, gives, setAside(p), describes(scopes)}, now)
		})
		var pe *pgconn.PgError
		if n == tries || !errors.As(err, &pe) || pe.Code != "40P01" {
			return err
		}
	}
}

// whole is a list, or what there is of it.
type whole struct {
	list    []row
	unread  []netip.Prefix
	refused map[string]int
	all     int
	// How full the networks are that this part says something about, all networks of the server, and what it says that their devices are given.
	scopes []scope
	nets   []netip.Prefix
	gives  []given
	// kept are the addresses that are set aside for somebody, and described the networks whose range it says. nil: not all of them are known.
	kept      []netip.Addr
	described []netip.Prefix
}

func take(ctx context.Context, tx pgx.Tx, hash string, p Post, w whole, now time.Time) error {
	var org string
	if err := tx.QueryRow(ctx, `SELECT org_id FROM lease_servers WHERE key_hash = $1 AND removed_at IS NULL`, hash).Scan(&org); err != nil {
		return err
	}
	// Nobody changes a network for visitors until this is done. One that's new doesn't wait, but its review waits for the server.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM visitor_networks WHERE org_id = $1 ORDER BY visitor_network_id COLLATE "C" FOR SHARE`, org); err != nil {
		return fmt.Errorf("leases: holding the networks for visitors: %w", err)
	}
	// The row lets only one post of a server in at a time, and a key that's revoked meanwhile counts no more.
	var server, space string
	var heard, sent, hour *time.Time
	var taken int
	err := tx.QueryRow(ctx, `SELECT server_id, address_space_id, heard_at, sent_at, hour_began, hour_taken FROM lease_servers WHERE key_hash = $1 AND removed_at IS NULL FOR UPDATE NOWAIT`, hash).
		Scan(&server, &space, &heard, &sent, &hour, &taken)
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &pe) && pe.Code == "55P03":
		return errBusy
	case err != nil:
		return err
	case sent != nil && !p.SentAt.After(*sent) && now.Sub(*heard) < olderFor:
		return errOlder
	case heard != nil && now.Sub(*heard) < between:
		return errBusy
	}
	if hour == nil || now.Sub(*hour) >= time.Hour || now.Before(*hour) {
		hour, taken = &now, 0
	}
	if taken += 1 + w.all + len(w.unread) + len(p.Scopes); taken > anHour {
		return errBusy
	}
	if _, err := tx.Exec(ctx, `UPDATE lease_servers SET hour_began = $3, hour_taken = $4 WHERE org_id = $1 AND server_id = $2`, org, server, hour, taken); err != nil {
		return fmt.Errorf("leases: counting what a server sends: %w", err)
	}
	since := now
	if p.Parts > 1 {
		if last, err := part(ctx, tx, org, server, space, p, &w, now, &since); err != nil {
			return err
		} else if !last {
			if err := w.takeScopes(ctx, tx, org, server, space, p, now); err != nil {
				return err
			}
			return doubt(ctx, tx, org, server, w.unread)
		}
	}
	if err := finish(ctx, tx, org, server, space, p, w, heard, now); err != nil {
		return err
	}
	if err := w.takeScopes(ctx, tx, org, server, space, p, now); err != nil {
		return err
	}
	return complete(ctx, tx, org, server, w, since)
}

// takeScopes doesn't wait for the other parts: one of them has all networks.
func (w whole) takeScopes(ctx context.Context, tx pgx.Tx, org, server, space string, p Post, now time.Time) error {
	if p.Scopes == nil {
		return nil
	}
	if err := takeScopes(ctx, tx, org, server, space, w.scopes, w.nets, now); err != nil {
		return err
	}
	return keepGiven(ctx, tx, org, server, w.gives, now)
}

// part keeps a part until all are there. The last one isn't kept: it adds the others to w, and says so. They're only counted
// before that, or a long list would be read again with each of its parts. since is when the first one was here.
func part(ctx context.Context, tx pgx.Tx, org, server, space string, p Post, w *whole, now time.Time, since *time.Time) (last bool, err error) {
	old := now.Add(-PartsKept)
	var other bool
	var there, all, nets int
	if err := tx.QueryRow(ctx, `SELECT coalesce(bool_or(snapshot_id <> $3 AND sent_at > $5 OR snapshot_id = $3 AND (parts <> $4 OR sent_at <> $5)), false),
			count(*) FILTER (WHERE snapshot_id = $3 AND part <> $6), coalesce(sum(leases) FILTER (WHERE snapshot_id = $3 AND part <> $6), 0), coalesce(sum(cardinality(unread)) FILTER (WHERE snapshot_id = $3 AND part <> $6), 0),
			least(min(received_at) FILTER (WHERE snapshot_id = $3 AND part <> $6), $8)
		FROM lease_parts WHERE org_id = $1 AND server_id = $2 AND received_at >= $7`, org, server, p.Snapshot, p.Parts, p.SentAt, p.Part, old, now).Scan(&other, &there, &all, &nets, since); err != nil {
		return false, fmt.Errorf("leases: counting parts: %w", err)
	}
	switch {
	case other:
		return false, errOlder
	case all+w.all > leasesMost, nets+len(w.unread) > unreadMost:
		return false, errPost
	case there+1 < p.Parts:
		return false, keep(ctx, tx, org, server, space, p, *w, now)
	}
	rows, err := tx.Query(ctx, `SELECT refused, unread, known, kept, described FROM lease_parts WHERE org_id = $1 AND server_id = $2 AND snapshot_id = $3 AND part <> $4 AND received_at >= $5 ORDER BY part`,
		org, server, p.Snapshot, p.Part, old)
	if err != nil {
		return false, fmt.Errorf("leases: reading parts: %w", err)
	}
	seen := map[netip.Addr]bool{}
	for _, r := range w.list {
		seen[r.IP] = true
	}
	var reasons map[string]int
	var names []string
	var known []row
	half := w.kept == nil || w.described == nil
	var kept []netip.Addr
	var described []netip.Prefix
	if tag, err := pgx.ForEachRow(rows, []any{&reasons, &names, &known, &kept, &described}, func() error {
		for k, v := range reasons {
			w.refused[k] += v
		}
		for _, text := range names {
			n, err := netip.ParsePrefix(text)
			if err != nil {
				return err
			}
			w.unread = append(w.unread, n)
		}
		for _, r := range known {
			if seen[r.IP] {
				w.refused[twice]++
				continue
			}
			seen[r.IP] = true
			if r.MAC, err = identity.ParseMAC(r.HW); err != nil {
				return err
			}
			w.list = append(w.list, r)
		}
		if w.kept, w.described = append(w.kept, kept...), append(w.described, described...); kept == nil || described == nil {
			half = true
		}
		reasons, names, known, kept, described = nil, nil, nil, nil, nil
		return nil
	}); err != nil {
		return false, fmt.Errorf("leases: reading parts: %w", err)
	} else if tag.RowsAffected() != int64(there) {
		// Deletion or hourly cleanup can have discarded a part since the count.
		return false, errPost
	}
	if half {
		w.kept, w.described = nil, nil
	}
	if w.all += all; w.all == 0 && len(w.unread) == 0 {
		return false, errPost
	}
	return true, nil
}

// keep stores a part, without what isn't known. A newer list takes the place of one that never got complete.
func keep(ctx context.Context, tx pgx.Tx, org, server, space string, p Post, w whole, now time.Time) error {
	mine, away, err := known(ctx, tx, org, space, w.list)
	if err != nil {
		return err
	}
	if away > 0 {
		w.refused[visitors] += away
	}
	if _, err := tx.Exec(ctx, `DELETE FROM lease_parts WHERE org_id = $1 AND server_id = $2 AND (snapshot_id <> $3 AND sent_at <= $4 OR received_at < $5)`,
		org, server, p.Snapshot, p.SentAt, now.Add(-PartsKept)); err != nil {
		return fmt.Errorf("leases: dropping parts: %w", err)
	}
	if mine == nil {
		mine = []row{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO lease_parts (org_id, server_id, snapshot_id, part, parts, sent_at, received_at, leases, refused, unread, known, kept, described)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) ON CONFLICT (org_id, server_id, snapshot_id, part) DO UPDATE SET
			received_at = EXCLUDED.received_at, leases = EXCLUDED.leases, refused = EXCLUDED.refused, unread = EXCLUDED.unread, known = EXCLUDED.known, kept = EXCLUDED.kept, described = EXCLUDED.described`,
		org, server, p.Snapshot, p.Part, p.Parts, p.SentAt, now, w.all, w.refused, texts(w.unread), mine, w.kept, w.described); err != nil {
		return fmt.Errorf("leases: storing a part: %w", err)
	}
	return nil
}

// texts gives each network once.
func texts(nets []netip.Prefix) []string {
	nets = slices.Clone(nets)
	slices.SortFunc(nets, netip.Prefix.Compare)
	out := []string{}
	for _, n := range slices.Compact(nets) {
		out = append(out, n.String())
	}
	return out
}

// known returns the leases of devices that Panoptes knows in that address space, and how many are in networks for visitors.
// It holds these devices, so that nobody deletes one of them meanwhile.
//
// A device that could still turn out to be a visitor waits, and so does a MAC address that belongs to several devices:
// nobody can tell whose lease it is.
func known(ctx context.Context, tx pgx.Tx, org, space string, list []row) (mine []row, away int, err error) {
	macs := make([]string, len(list))
	for i, r := range list {
		macs[i] = r.HW
	}
	// In the order in which everybody else takes them.
	rows, err := tx.Query(ctx, `SELECT m.mac, d.unplaced OR d.untold OR is_visitor(d.org_id, d.device_id)
			OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(m.presence) p WHERE p ->> 'space' = $3)
			OR EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id)
		FROM device_macs m JOIN devices d USING (org_id, device_id)
		WHERE m.org_id = $1 AND m.mac = ANY ($2::text[]::macaddr[]) ORDER BY d.device_id COLLATE "C" FOR KEY SHARE OF d`, org, macs, space)
	if err != nil {
		return nil, 0, fmt.Errorf("leases: looking for the devices: %w", err)
	}
	theirs := map[identity.MAC]bool{}
	var mac net.HardwareAddr
	var no bool
	if _, err := pgx.ForEachRow(rows, []any{&mac, &no}, func() error {
		if len(mac) == len(identity.MAC{}) {
			m := identity.MAC(mac)
			was, had := theirs[m]
			theirs[m] = !no && (!had || was)
		}
		return nil
	}); err != nil {
		return nil, 0, fmt.Errorf("leases: looking for the devices: %w", err)
	}
	for _, r := range list {
		if theirs[r.MAC] {
			mine = append(mine, r)
		}
	}
	// Whoever is in a network for visitors now is one there, whatever else the device is.
	ips := make([]netip.Addr, len(mine))
	for i, r := range mine {
		ips[i] = r.IP
	}
	rows, err = tx.Query(ctx, `SELECT ip FROM unnest($3::inet[]) ip WHERE visitor_network($1, $2, ip) IS NOT NULL`, org, space, ips)
	if err != nil {
		return nil, 0, fmt.Errorf("leases: looking for visitors' networks: %w", err)
	}
	there := map[netip.Addr]bool{}
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&ip}, func() error { there[ip] = true; return nil }); err != nil {
		return nil, 0, fmt.Errorf("leases: looking for visitors' networks: %w", err)
	}
	out := mine[:0]
	for _, r := range mine {
		if !there[r.IP] {
			out = append(out, r)
		}
	}
	return out, len(there), nil
}

// finish makes a whole list the server's word. What's known is looked up for all of it, however many parts it came in: since
// the first one, a device can have been deleted, or turned out to be a visitor.
func finish(ctx context.Context, tx pgx.Tx, org, server, space string, p Post, w whole, before *time.Time, now time.Time) error {
	said, away, err := known(ctx, tx, org, space, w.list)
	if err != nil {
		return err
	}
	if away > 0 {
		w.refused[visitors] += away
	}
	// A mark can precede its review. Remove those IPv4 leases while we still
	// have their IPs, before an ordinary replacement can remember the names.
	// Wait to clear the names until all lease writes are done, as deletion does.
	rows, _ := tx.Query(ctx, `DELETE FROM dhcp_leases l USING visitor_networks v
		WHERE l.org_id = $1 AND l.server_id = $2 AND v.org_id = $1 AND v.address_space_id = $3
		AND v.removed_at IS NULL AND v.cidr >>= l.ip RETURNING l.mac::text, l.name`, org, server, space)
	marked, err := pgx.CollectRows(rows, pgx.RowToStructByPos[markedName])
	if err != nil {
		return fmt.Errorf("leases: clearing marked networks: %w", err)
	}
	was := map[netip.Addr]row{}
	rows, err = tx.Query(ctx, `SELECT ip, mac::text, name, state, until_at, changed_at, confirmed_at FROM dhcp_leases WHERE org_id = $1 AND server_id = $2`, org, server)
	if err != nil {
		return fmt.Errorf("leases: reading what there was: %w", err)
	}
	var r row
	if _, err := pgx.ForEachRow(rows, []any{&r.IP, &r.HW, &r.Name, &r.State, &r.Until, &r.Changed, &r.Confirmed}, func() (err error) {
		r.MAC, err = identity.ParseMAC(r.HW)
		was[r.IP] = r
		r = row{}
		return err
	}); err != nil {
		return fmt.Errorf("leases: reading what there was: %w", err)
	}
	put, gone, confirm := compare(was, said, w.unread, before)
	total := len(was) - len(gone)
	for _, r := range put {
		if _, had := was[r.IP]; !had {
			total++
		}
	}
	if total > leasesMost {
		return errPost // what stays because its network couldn't be read counts too, or that would have no end
	}
	if len(confirm) != 0 {
		if _, err := tx.Exec(ctx, `UPDATE dhcp_leases SET confirmed_at = $4 WHERE org_id = $1 AND server_id = $2 AND ip = ANY ($3::inet[])`, org, server, confirm, now); err != nil {
			return fmt.Errorf("leases: confirming unchanged leases: %w", err)
		}
	}
	if len(gone) != 0 || len(put) != 0 || len(marked) != 0 {
		if err := replaceLeases(ctx, tx, org, server, gone, put, marked, now, leasesMost); err != nil {
			return err
		}
	}
	// After the leases, in the order in which a deletion goes through these tables.
	if _, err := tx.Exec(ctx, `DELETE FROM lease_parts WHERE org_id = $1 AND server_id = $2 AND (snapshot_id = $3 OR sent_at <= $4)`, org, server, p.Snapshot, p.SentAt); err != nil {
		return fmt.Errorf("leases: dropping parts: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE lease_servers SET heard_at = $3, sent_at = $4, leases = $5, known = $6, refused = $7, unread = $8,
			sent_from_since = CASE WHEN sent_from IS DISTINCT FROM coalesce($9::inet, sent_from) THEN $3 ELSE sent_from_since END, sent_from = coalesce($9::inet, sent_from)
		WHERE org_id = $1 AND server_id = $2`,
		org, server, now, p.SentAt, w.all, len(said), w.refused, texts(w.unread), nps.Inet(p.From)); err != nil {
		return fmt.Errorf("leases: noting a list: %w", err)
	}
	return nil
}

type markedName struct {
	MAC  string `json:"mac"`
	Name string `json:"name"`
}

// A name can be in use on a device after its lease changes or ends. Remember the names
// of the rows we actually replaced, in case we left them out at the limit last time.
func replaceLeases(ctx context.Context, tx pgx.Tx, org, server string, gone []netip.Addr, put []row, marked []markedName, now time.Time, most int) error {
	if put == nil {
		put = []row{} // jsonb_populate_recordset expects an array
	}
	if _, err := tx.Exec(ctx, `WITH ended AS (
			DELETE FROM dhcp_leases WHERE org_id = $1 AND server_id = $2 AND ip = ANY ($3::inet[]) RETURNING mac, name
		), changed AS (
			INSERT INTO dhcp_leases (org_id, server_id, ip, mac, name, state, until_at, changed_at, confirmed_at)
			SELECT $1::text, $2::text, x.ip, x.mac, x.name, x.state, x.until_at, x.changed_at, $5 FROM jsonb_populate_recordset(NULL::dhcp_leases, $4) x
			ON CONFLICT (org_id, server_id, ip) DO UPDATE SET mac = EXCLUDED.mac, name = EXCLUDED.name, state = EXCLUDED.state, until_at = EXCLUDED.until_at, changed_at = EXCLUDED.changed_at, confirmed_at = EXCLUDED.confirmed_at
			RETURNING old.mac AS old_mac, old.name AS old_name, new.mac, new.name
		), names AS (
			SELECT mac, name FROM ended
			UNION SELECT old_mac, old_name FROM changed WHERE (old_mac, old_name) IS DISTINCT FROM (mac, name)
			UNION SELECT mac, name FROM changed WHERE (old_mac, old_name) IS DISTINCT FROM (mac, name)
		)
		INSERT INTO lease_names (org_id, server_id, mac, name)
		SELECT $1, $2, mac, name FROM names WHERE name <> '' ON CONFLICT DO NOTHING`, org, server, gone, put, now); err != nil {
		return fmt.Errorf("leases: storing leases: %w", err)
	}
	if len(marked) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM lease_names n USING jsonb_to_recordset($3) x(mac macaddr, name text)
			WHERE n.org_id = $1 AND n.server_id = $2 AND n.mac = x.mac AND n.name = x.name`, org, server, marked); err != nil {
			return fmt.Errorf("leases: clearing marked names: %w", err)
		}
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM lease_names WHERE org_id = $1 AND server_id = $2`, org, server).Scan(&count); err != nil {
		return fmt.Errorf("leases: counting names: %w", err)
	}
	if count <= most {
		return nil
	}
	if err := ForgetNames(ctx, tx, org, server); err != nil {
		return err
	}
	// Don't lose the origin of a name still on a device if there's no room left.
	var excess int
	if err := tx.QueryRow(ctx, `SELECT greatest(count(*) - $3, 0) FROM lease_names WHERE org_id = $1 AND server_id = $2`, org, server, most).Scan(&excess); err != nil {
		return fmt.Errorf("leases: counting names left: %w", err)
	}
	if excess > 0 {
		dropped, err := tx.Exec(ctx, `DELETE FROM lease_names n WHERE n.org_id = $1 AND n.server_id = $2 AND (n.mac, n.name) IN (
			SELECT mac, name FROM dhcp_leases WHERE org_id = $1 AND server_id = $2
			INTERSECT SELECT mac, name FROM lease_names WHERE org_id = $1 AND server_id = $2 ORDER BY mac, name LIMIT $3)`, org, server, excess)
		if err != nil {
			return fmt.Errorf("leases: dropping duplicate names: %w", err)
		}
		if dropped.RowsAffected() < int64(excess) {
			return errPost
		}
	}
	return nil
}

// ForgetNames drops the names that a server has given once, if neither one of its leases nor a device has them now. Whoever
// calls it holds the server.
func ForgetNames(ctx context.Context, tx pgx.Tx, org, server string) error {
	// A pair seen just once, in lease_names itself, has no other support.
	// Collect its row address in this statement only. Joining back by name
	// can repeat the whole comparison for each row before statistics catch up.
	// Scope the row addresses inside the array. Another server filter outside
	// would let Postgres scan the array once for every row of the server.
	if _, err := tx.Exec(ctx, `WITH names AS (
			SELECT ctid AS place, mac, name FROM lease_names WHERE org_id = $1 AND server_id = $2
			UNION ALL SELECT NULL, mac, name FROM dhcp_leases WHERE org_id = $1 AND server_id = $2
			UNION ALL SELECT NULL, mac, name FROM device_names WHERE org_id = $1 AND source = 'lease')
		DELETE FROM lease_names WHERE ctid = ANY (ARRAY(
			SELECT min(place) FROM names GROUP BY mac, name HAVING count(*) = 1 AND count(place) = 1))`, org, server); err != nil {
		return fmt.Errorf("leases: forgetting old names: %w", err)
	}
	return nil
}

// ForgetVisitors drops all that a server has said about visitors, and about networks for visitors. Whoever calls it holds the
// server, so no list with any of them can still be on its way.
func ForgetVisitors(ctx context.Context, tx pgx.Tx, org, server string) error {
	const guests = `WITH guests AS MATERIALIZED (SELECT m.mac FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE d.org_id = $1 AND d.visitor_since IS NOT NULL AND is_visitor($1, d.device_id)),
		space AS MATERIALIZED (SELECT address_space_id AS id FROM lease_servers WHERE org_id = $1 AND server_id = $2) `
	for _, sql := range []string{
		// The lease IP can be in a visitors' network even when the device itself isn't a visitor.
		guests + `, gone AS (DELETE FROM dhcp_leases l WHERE l.org_id = $1 AND l.server_id = $2
			AND (l.mac IN (SELECT mac FROM guests) OR visitor_network($1, (SELECT id FROM space), l.ip) IS NOT NULL) RETURNING mac, name),
			forgotten AS (DELETE FROM lease_names n WHERE n.org_id = $1 AND n.server_id = $2
				AND ((n.mac, n.name) IN (SELECT mac, name FROM gone) OR n.mac IN (SELECT mac FROM guests)))
			UPDATE lease_servers SET named_at = NULL WHERE org_id = $1 AND server_id = $2 AND EXISTS (SELECT 1 FROM gone WHERE name <> '')`,
		// The part stays without them, so that the list can still get complete.
		guests + `UPDATE lease_parts p SET known = (SELECT coalesce(jsonb_agg(x), '[]') FROM jsonb_array_elements(p.known) x
				WHERE NOT ((x ->> 'mac')::macaddr IN (SELECT mac FROM guests)) AND visitor_network($1, (SELECT id FROM space), (x ->> 'ip')::inet) IS NULL)
			WHERE p.org_id = $1 AND p.server_id = $2 AND EXISTS (SELECT 1 FROM jsonb_array_elements(p.known) x
				WHERE (x ->> 'mac')::macaddr IN (SELECT mac FROM guests) OR visitor_network($1, (SELECT id FROM space), (x ->> 'ip')::inet) IS NOT NULL)`,
	} {
		if _, err := tx.Exec(ctx, sql, org, server); err != nil {
			return fmt.Errorf("leases: forgetting visitors: %w", err)
		}
	}
	return ForgetNames(ctx, tx, org, server)
}

// Handler takes posts from DHCP servers. Nothing of a post is read before its key is known, and the answer only says whether it
// was taken: a stolen key tells nobody which devices are known here.
func Handler(pool *pgxpool.Pool, check nps.CheckKey, log *slog.Logger, now func() time.Time) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !strings.HasPrefix(token, KeyPrefix) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hash := nps.Hash(token)
		report := check(hash, r.RemoteAddr)
		if report == nil {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), takesMost)
		defer cancel()
		status, err := answer(ctx, pool, hash, w, r, now)
		report(err)
		if err != nil && log != nil { // only a few wrong keys get this far
			log.WarnContext(ctx, "a DHCP server's leases are refused", "status", status, "error", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]bool{"accepted": err == nil})
	}
}

func answer(ctx context.Context, pool *pgxpool.Pool, hash string, w http.ResponseWriter, r *http.Request, now func() time.Time) (int, error) {
	var has bool
	if err := pool.QueryRow(ctx, `SELECT true FROM lease_servers WHERE key_hash = $1 AND removed_at IS NULL`, hash).Scan(&has); errors.Is(err, pgx.ErrNoRows) {
		return http.StatusUnauthorized, err
	} else if err != nil {
		return http.StatusServiceUnavailable, err
	}
	var body io.Reader = http.MaxBytesReader(w, r.Body, packedMost)
	if r.Header.Get("Content-Encoding") == "gzip" {
		packed, err := gzip.NewReader(body)
		if err != nil {
			return http.StatusBadRequest, errPost
		}
		body = packed
	}
	text, err := io.ReadAll(io.LimitReader(body, unpackedMost+1))
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large) || len(text) > unpackedMost:
		return http.StatusRequestEntityTooLarge, errPost
	case err != nil:
		return http.StatusBadRequest, errPost
	}
	p, err := parse(text)
	// The task has checked its own read access. Its first post verifies only the key and address.
	// Keep the last complete list, pending parts, timestamps and rate limit untouched.
	if err == nil && p.Check {
		if p.Form != form || p.Snapshot != "" || p.Part != 0 || p.Parts != 0 || !p.SentAt.IsZero() || p.Unread != nil || p.Leases != nil || p.Scopes != nil {
			return http.StatusBadRequest, errPost
		}
		return http.StatusOK, nil
	}
	if err == nil {
		p.From = nps.Sender(r.RemoteAddr)
		err = Import(ctx, pool, hash, p, now())
	}
	switch {
	case err == nil:
		return http.StatusOK, nil
	case errors.Is(err, pgx.ErrNoRows):
		return http.StatusUnauthorized, err
	case errors.Is(err, errPost):
		return http.StatusBadRequest, err
	case errors.Is(err, errOlder):
		return http.StatusConflict, err
	case errors.Is(err, errBusy):
		return http.StatusTooManyRequests, err
	}
	return http.StatusServiceUnavailable, err
}
