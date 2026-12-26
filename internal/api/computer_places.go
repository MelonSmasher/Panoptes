package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/api/ownresolver"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Which device is a computer of a directory? If the computer has signed in to the network itself, itsDevice knows. For all others,
// this server's own DNS is asked for the computer's name. The device there is probably the computer if it's the only one at all of these
// addresses, and says the same name itself. Either alone proves nothing: DNS keeps old addresses, and anybody can give a laptop any name.
//
// A name that an eye got from reverse DNS isn't the device's own word. The computer has written that one there together with the address.

const (
	// placesLock lets only one server look at a time.
	placesLock int64 = 0x70616e6f_0000020a
	// placesEvery is how often it looks. Many computers are only on for a few hours, and what's found stays.
	placesEvery     = 4 * time.Hour
	placesLookEvery = time.Minute
	placesTime      = time.Hour
	// placesAskAgain is for a computer whose name no device says. Then DNS only serves to show an address.
	placesAskAgain = 20 * time.Hour
	placesPause    = 50 * time.Millisecond
	// placesGiveUp is after how many questions in a row without an answer DNS is left alone until the next time.
	placesGiveUp = 5
	// mostPlaces is how many addresses of a name count.
	mostPlaces = 8
	// placesKept is for how long one that has ended still shows that several computers use one adapter.
	placesKept = 90 * 24 * time.Hour
)

// deviceThere is the one device at all addresses that DNS has for a computer c. It needn't be the computer.
const deviceThere = `coalesce((SELECT min(b.device_id) FROM bindings b WHERE b.org_id = c.org_id AND b.ip = ANY (c.dns_ips) AND b.closed_at IS NULL
	HAVING count(DISTINCT b.device_id) = 1 AND count(DISTINCT b.ip) = cardinality(c.dns_ips) AND bool_and(b.device_id IS NOT NULL AND NOT b.contested)), '')`

// forgetPlaces forgets where computers were that no directory has any more, or that are disabled there.
func forgetPlaces(ctx context.Context, tx pgx.Tx, orgID string) error {
	if _, err := tx.Exec(ctx, `
		DELETE FROM directory_computer_places p WHERE p.org_id = $1
			AND NOT EXISTS (SELECT 1 FROM directory_computers c WHERE c.org_id = p.org_id AND c.object_id = p.object_id AND c.gone_at IS NULL AND c.disabled IS NOT TRUE)`, orgID); err != nil {
		return fmt.Errorf("forgetting where computers were: %w", err)
	}
	return nil
}

// watchComputerPlaces looks for the computers of all directories, soon after each read and every few hours.
func (s *Server) watchComputerPlaces(ctx context.Context) {
	t := time.NewTicker(placesLookEvery)
	defer t.Stop()
	for {
		if err := s.lookForComputers(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "couldn't look for the computers of a directory in the network", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) lookForComputers(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("a mistake in Panoptes: %T\n%s", p, debug.Stack())
		}
	}()
	return db.Alone(ctx, s.pool, placesLock, func(ctx context.Context) error {
		now := s.now()
		rows, _ := s.pool.Query(ctx, `
			SELECT org_id FROM directory_computer_sources WHERE enabled AND last_read_at IS NOT NULL
			GROUP BY org_id HAVING min(coalesce(placed_at, '-infinity')) <= $1 OR bool_or(failing_since IS NULL AND last_read_at > coalesce(placed_at, '-infinity')) ORDER BY org_id`, now.Add(-placesEvery))
		due, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fmt.Errorf("listing whose computers are due: %w", err)
		}
		for _, org := range due {
			// Written down first, so that a mistake doesn't ask DNS for all of them every minute.
			if _, err := s.pool.Exec(ctx, `UPDATE directory_computer_sources SET placed_at = $2 WHERE org_id = $1`, org, now); err != nil {
				return fmt.Errorf("beginning to look for computers: %w", err)
			}
			if err := s.placeComputers(ctx, org); err != nil {
				return err
			}
		}
		return nil
	})
}

// knownComputer is one that a directory has, and that isn't disabled there.
type knownComputer struct {
	ID, Host, Account string
	Windows           bool
	Asked             *time.Time
	At                []netip.Addr
}

// presentDevice is one that has an address right now.
type presentDevice struct {
	id string
	// full and short are the names that it says it has, in lower case.
	full, short map[string]bool
	// system is what it certainly runs.
	system string
	// apart is a gateway, network gear, a visitor, or an adapter that several computers use. None of them is anybody's computer.
	apart bool
}

// among reports whether one of the short names is a computer's.
func (c *knownComputer) among(short map[string]bool) bool {
	first, _, _ := strings.Cut(c.Host, ".")
	return slices.ContainsFunc([]string{strings.ToLower(first), strings.ToLower(c.Account)}, func(name string) bool {
		// NetBIOS cuts a name off after 15 letters.
		return name != "" && (short[name] || len(name) > 15 && short[name[:15]])
	})
}

// calls reports whether a device says that it's a computer, or that it's another one. Without any name, it's neither. A full name
// knows better than a short one, which another domain can have too.
func (d *presentDevice) calls(c *knownComputer) (same, another bool) {
	switch {
	case len(d.full) > 0:
		same = d.full[strings.ToLower(c.Host)]
	case len(d.short) > 0:
		same = c.among(d.short)
	default:
		return false, false
	}
	return same, !same
}

// cant reports whether a device certainly isn't a computer, by its system.
func (d *presentDevice) cant(c *knownComputer) bool {
	return d.apart || d.system != "" && c.Windows != (d.system == "windows")
}

// presence is who is where right now.
type presence struct {
	devices map[string]*presentDevice
	// at has the devices at an address, in all address spaces. A nil one stands for something that nobody can tell.
	at map[netip.Addr][]*presentDevice
	// macs are those with which a device is at an address, and by is whose a MAC address is.
	macs map[*presentDevice]map[netip.Addr]string
	by   map[string]*presentDevice
}

// holder returns the one device that has all of a computer's addresses, or nil.
func (n *presence) holder(c *knownComputer) *presentDevice {
	var one *presentDevice
	for _, ip := range c.At {
		there := n.at[ip]
		if len(there) != 1 || there[0] == nil || one != nil && there[0] != one {
			return nil
		}
		one = there[0]
	}
	return one
}

// computerPlace is a computer's at a MAC address.
type computerPlace struct{ ID, MAC string }

// settle says which computers are where, and which of the places from before have ended.
func (n *presence) settle(all []*knownComputer, before []computerPlace) (found, ended []computerPlace) {
	are := map[computerPlace]bool{}
	holders, claimed := map[string]*presentDevice{}, map[*presentDevice]int{}
	for _, c := range all {
		if d := n.holder(c); d != nil {
			holders[c.ID] = d
			claimed[d]++
		}
	}
	known := map[string]*knownComputer{}
	for _, c := range all {
		known[c.ID] = c
		d := holders[c.ID]
		// Two names lead to one device: one of them is old, and the device's own word says which, unless it's a dock.
		if d == nil || d.cant(c) {
			continue
		}
		if same, _ := d.calls(c); !same {
			continue
		}
		if claimed[d] > 1 && slices.ContainsFunc(all, func(o *knownComputer) bool {
			same, _ := d.calls(o)
			return o != c && holders[o.ID] == d && same
		}) {
			continue
		}
		for _, mac := range n.macs[d] {
			if p := (computerPlace{c.ID, mac}); !are[p] {
				are[p], found = true, append(found, p)
			}
		}
	}
	for _, p := range before {
		c, there := known[p.ID], n.by[p.MAC]
		if c == nil || are[p] {
			continue
		}
		if now := holders[c.ID]; now != nil && now != there {
			ended = append(ended, p) // its name leads to another device now
			continue
		}
		if there == nil {
			continue // it's off, and that says nothing
		}
		if _, another := there.calls(c); another || there.cant(c) {
			ended = append(ended, p)
		}
	}
	return found, ended
}

// placeComputers asks DNS for an organization's computers, and writes down which devices they probably are.
func (s *Server) placeComputers(ctx context.Context, org string) error {
	ctx, cancel := context.WithTimeout(ctx, placesTime)
	defer cancel()
	rows, _ := s.pool.Query(ctx, `
		SELECT DISTINCT ON (c.object_id) c.object_id, c.dns_host_name, c.account_name, c.is_windows, c.dns_asked_at, c.dns_ips
		FROM directory_computers c JOIN directory_computer_sources s USING (org_id, source_id)
		WHERE c.org_id = $1 AND s.enabled AND c.gone_at IS NULL AND c.disabled IS NOT TRUE AND c.dns_host_name <> ''
		ORDER BY c.object_id, c.last_read_at DESC, c.source_id`, org)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*knownComputer, error) {
		c := &knownComputer{}
		return c, row.Scan(&c.ID, &c.Host, &c.Account, &c.Windows, &c.Asked, &c.At)
	})
	if err != nil {
		return fmt.Errorf("listing the computers to look for: %w", err)
	}
	n, err := s.whoIsWhere(ctx, org)
	if err != nil {
		return err
	}
	if err := s.askForComputers(ctx, org, all, n); err != nil {
		return err
	}
	// That can take minutes, and people come and go meanwhile.
	if n, err = s.whoIsWhere(ctx, org); err != nil {
		return err
	}
	rows, _ = s.pool.Query(ctx, `SELECT object_id, mac::text FROM directory_computer_places WHERE org_id = $1 AND ended_at IS NULL`, org)
	before, err := pgx.CollectRows(rows, pgx.RowToStructByPos[computerPlace])
	if err != nil {
		return fmt.Errorf("listing where computers were: %w", err)
	}
	found, ended := n.settle(all, before)
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		now := s.now()
		ids, macs := columnsOf(found)
		if _, err := tx.Exec(ctx, `
			INSERT INTO directory_computer_places AS p (org_id, object_id, mac, first_at, last_at)
				SELECT $1, x.id, x.mac::macaddr, $4, $4 FROM unnest($2::text[], $3::text[]) AS x (id, mac) ORDER BY 2, 3
			ON CONFLICT (org_id, object_id, mac) DO UPDATE SET last_at = EXCLUDED.last_at, ended_at = NULL`, org, ids, macs, now); err != nil {
			return fmt.Errorf("writing down where computers are: %w", err)
		}
		ids, macs = columnsOf(ended)
		if _, err := tx.Exec(ctx, `
			UPDATE directory_computer_places p SET ended_at = $4 FROM unnest($2::text[], $3::text[]) AS x (id, mac)
			WHERE p.org_id = $1 AND p.object_id = x.id AND p.mac = x.mac::macaddr`, org, ids, macs, now); err != nil {
			return fmt.Errorf("writing down where computers aren't any more: %w", err)
		}
		trusted, err := inventory.Trusted(ctx, tx, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM directory_computer_places WHERE org_id = $1 AND ended_at < $2`, org, trusted.Add(-placesKept)); err != nil {
			return fmt.Errorf("forgetting where computers were: %w", err)
		}
		return forgetPlaces(ctx, tx, org)
	})
}

func columnsOf(all []computerPlace) (ids, macs []string) {
	for _, p := range all {
		ids, macs = append(ids, p.ID), append(macs, p.MAC)
	}
	return ids, macs
}

// askForComputers asks DNS, one name after the other: always for those whose name a device says, and once a day for the others.
func (s *Server) askForComputers(ctx context.Context, org string, all []*knownComputer, n *presence) error {
	type answer struct {
		ID string       `json:"id"`
		At []netip.Addr `json:"at"`
	}
	var answers []answer
	write := func() error {
		if len(answers) == 0 {
			return nil
		}
		raw, err := json.Marshal(answers)
		if err != nil {
			return fmt.Errorf("writing down what DNS says: %w", err)
		}
		answers = answers[:0]
		if _, err := s.pool.Exec(ctx, `
			UPDATE directory_computers c SET dns_asked_at = $3, dns_ips = ARRAY(SELECT i::inet FROM jsonb_array_elements_text(x.at) WITH ORDINALITY AS a (i, n) ORDER BY n)
			FROM jsonb_to_recordset($2::jsonb) AS x (id text, at jsonb) WHERE c.org_id = $1 AND c.object_id = x.id`, org, raw, s.now()); err != nil {
			return fmt.Errorf("writing down what DNS says: %w", err)
		}
		return nil
	}
	full, short := map[string]bool{}, map[string]bool{}
	for _, d := range n.devices {
		maps.Copy(full, d.full)
		maps.Copy(short, d.short)
	}
	silent := 0
	for _, c := range all {
		if c.Asked != nil && s.now().Sub(*c.Asked) < placesAskAgain && !full[strings.ToLower(c.Host)] && !c.among(short) {
			continue
		}
		at, err := s.cfg.addressesOf(ctx, c.Host)
		if errors.Is(err, ownresolver.ErrNone) {
			return nil // there's nobody to ask, and what DNS said before stays
		}
		if err != nil {
			if ctx.Err() != nil {
				return fmt.Errorf("asking DNS for computers: %w", ctx.Err())
			}
			// What it said before stays as well.
			if silent++; silent == placesGiveUp {
				s.log.WarnContext(ctx, "this server's DNS doesn't answer, so computers of a directory aren't looked for", "error", err)
				break
			}
			continue
		}
		silent = 0
		slices.SortFunc(at, netip.Addr.Compare)
		at = slices.Compact(at)
		c.At = at[:min(len(at), mostPlaces)]
		if answers = append(answers, answer{c.ID, append([]netip.Addr{}, c.At...)}); len(answers) == 200 {
			if err := write(); err != nil {
				return err
			}
		}
		select {
		case <-time.After(s.cfg.placesPause):
		case <-ctx.Done():
			return fmt.Errorf("asking DNS for computers: %w", ctx.Err())
		}
	}
	return write()
}

// whoIsWhere returns the devices that have an address right now, with what they call themselves.
func (s *Server) whoIsWhere(ctx context.Context, org string) (*presence, error) {
	n := &presence{devices: map[string]*presentDevice{}, at: map[netip.Addr][]*presentDevice{}, macs: map[*presentDevice]map[netip.Addr]string{}, by: map[string]*presentDevice{}}
	rows, _ := s.pool.Query(ctx, `
		SELECT DISTINCT b.ip, coalesce(b.device_id, ''), coalesce(b.mac::text, ''), b.contested OR b.device_id IS NULL, d.status IS DISTINCT FROM 'active'
				OR d.visitor_since IS NOT NULL AND is_visitor(d.org_id, d.device_id)
				OR d.device_id IN (SELECT i.device_id FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id IS NOT NULL)
				OR d.device_id IN (SELECT a.router_device_id FROM addresses a WHERE a.org_id = $1 AND a.router_device_id IS NOT NULL)
				OR d.device_id IN (SELECT w.device_id FROM device_whose w WHERE w.org_id = $1 AND w.use = 'adapter')
		FROM bindings b LEFT JOIN devices d ON d.org_id = b.org_id AND d.device_id = b.device_id WHERE b.org_id = $1 AND b.closed_at IS NULL`, org)
	var ip netip.Addr
	var id, mac, name, kind string
	var unclear, aside bool
	if _, err := pgx.ForEachRow(rows, []any{&ip, &id, &mac, &unclear, &aside}, func() error {
		if unclear {
			n.at[ip] = append(n.at[ip], nil)
			return nil
		}
		d := n.devices[id]
		if d == nil {
			d = &presentDevice{id: id, full: map[string]bool{}, short: map[string]bool{}, apart: aside}
			n.devices[id], n.macs[d] = d, map[netip.Addr]string{}
		}
		if !slices.Contains(n.at[ip], d) {
			n.at[ip] = append(n.at[ip], d)
		}
		if mac != "" {
			n.macs[d][ip], n.by[mac] = mac, d
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing who is where: %w", err)
	}
	// What SMB and RDP say before a login, since the device has the address, and what it called itself when it asked for that address.
	rows, _ = s.pool.Query(ctx, `
		SELECT b.device_id, x.kind, lower(rtrim(btrim(x.name), '.')) FROM bindings b
			JOIN active_services a ON a.org_id = b.org_id AND a.address_space_id = b.address_space_id AND a.ip = b.ip AND a.generation = b.generation AND a.protocol IN ('smb', 'rdp')
			CROSS JOIN LATERAL (VALUES ('full', substring(a.data FROM '(?:^|\n)dns name: ([^\n]+)')), ('short', substring(a.data FROM '(?:^|\n)computer: ([^\n]+)'))) AS x (kind, name)
			WHERE b.org_id = $1 AND b.closed_at IS NULL AND b.device_id IS NOT NULL AND a.data LIKE '%computer: %' AND x.name IS NOT NULL
		UNION SELECT b.device_id, 'short', lower(split_part(n.name, '.', 1)) FROM bindings b
			JOIN device_names n ON n.org_id = b.org_id AND n.device_id = b.device_id AND n.source IN ('dhcp', 'netbios') AND n.last_seen >= b.opened_at
				AND n.mac IN (b.mac, '00:00:00:00:00:00')
			WHERE b.org_id = $1 AND b.closed_at IS NULL`, org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &kind, &name}, func() error {
		if d := n.devices[id]; d != nil && name != "" {
			if kind == "full" && strings.Contains(name, ".") {
				d.full[name] = true
			} else {
				d.short[name] = true
			}
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing what devices call themselves: %w", err)
	}
	rows, _ = s.pool.Query(ctx, `SELECT device_id, value FROM device_facts_now WHERE org_id = $1 AND fact = 'os' AND NOT probably AND value <> ''`, org)
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		if d := n.devices[id]; d != nil {
			d.system = name
		}
		return nil
	}); err != nil {
		return nil, fmt.Errorf("listing what devices run: %w", err)
	}
	return n, nil
}
