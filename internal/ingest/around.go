package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/networks"
)

// maxAround is with how many answers a sweep is still looked at. A range can have 65,536 addresses, and its members are among the first ones.
const maxAround = 4096

// kindOf says how likely a device of a type stays where it is.
func kindOf(deviceType string) networks.Kind {
	switch deviceType {
	case "bridge", "broadband router", "firewall", "hub", "load balancer", "router", "switch", "WAP":
		return networks.Gear
	case "PBX", "power-device", "print server", "printer", "proxy server", "remote management", "security-misc", "storage-misc", "telecom-misc", "terminal server",
		"VoIP adapter", "VoIP phone", "webcam":
		return networks.Fixed
	case "phone", "PDA":
		return networks.Portable
	}
	return networks.Other
}

// sharedByMakers are the MAC addresses that a maker's devices take for a gateway that several of them share, besides those that
// identity.ParseVirtualGateway knows: FortiGate, Palo Alto Networks, and Cisco's ACI.
var sharedByMakers = [][]byte{{0x00, 0x09, 0x0f, 0x09}, {0xe0, 0x23, 0xff, 0xfc}, {0xe0, 0x23, 0xff, 0xfd}, {0xe0, 0x23, 0xff, 0xfe}, {0x00, 0x1b, 0x17, 0x00}, {0x00, 0x22, 0xbd, 0xf8, 0x19, 0xff}}

// saysNoPlace is whether others can have the same MAC address elsewhere, or take it along: made-up ones, those that several devices share, and
// those of virtual machines, which can be on the eye's own computer.
func saysNoPlace(m identity.MAC) bool {
	_, virtual := identity.ParseVirtualGateway(m)
	return virtual || m.IsZero() || m[0]&3 != 0 || identity.IsGuest(m) ||
		slices.ContainsFunc(sharedByMakers, func(p []byte) bool { return slices.Equal(m[:len(p)], p) })
}

// namedLately is how far from a sweep the word of an eye can be about which gateways its host has. It's written down every ten minutes. A sweep can
// have waited at the eye, and then the newest word can be about another network.
const namedLately = 20 * time.Minute

// learnWhoIsAround has a whole sweep of an eye say by whom one could recognize the network. Only its own answers count: what other eyes and
// routers see is no sign of where this one is. proxies are those that answer for others.
//
// It comes after the inventory is written, because a deletion takes devices before eye_networks too.
func learnWhoIsAround(ctx context.Context, tx pgx.Tx, log *slog.Logger, r *run, proxies func(identity.MAC) bool) error {
	fail := func(err error) error { return fmt.Errorf("ingest: learning who is around eye %s: %w", r.eye, err) }
	// A report of another network freezes the old evidence, even if the range
	// has been replaced or its learned record was deleted in the meantime.
	var away bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_network_reports WHERE org_id = $1 AND eye_id = $2 AND state = 'another')`, r.org, r.eye).Scan(&away); err != nil {
		return fail(err)
	}
	if away {
		return nil
	}
	var m networks.Mark
	var eye string
	var cidr netip.Prefix
	var gateways, members, known []byte
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT eye_id, cidr, gateways, members, known, counted, chosen, counted_at FROM eye_networks WHERE org_id = $1 AND range_id = $2 FOR UPDATE`, r.org, r.rng.ID).
		Scan(&eye, &cidr, &gateways, &members, &known, &m.Counted, &m.Chosen, &at)
	anew := errors.Is(err, pgx.ErrNoRows) || err == nil && (eye != r.eye || cidr != r.rng.Prefix)
	if err != nil && !anew {
		return fail(err)
	}
	if !anew {
		if at != nil {
			m.At = *at
		}
		if err := errors.Join(json.Unmarshal(gateways, &m.Gateways), json.Unmarshal(members, &m.Members), json.Unmarshal(known, &m.Known)); err != nil {
			// The next sweep would fail the same way, and nobody would hear any more of who is in this network.
			log.WarnContext(ctx, "couldn't read by whom an eye recognizes a network, so it's learned anew", "eye", r.eye, "range", r.rng.ID, "error", err)
			anew = true
		}
	}
	if anew {
		m = networks.Mark{}
		// A sweep of an eye that has been shut out since can still arrive. What it says there mustn't wait for the eye that gets new keys.
		var may bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_keys WHERE org_id = $1 AND eye_id = $2 AND revoked_at IS NULL AND enrolled_at <= $3)`, r.org, r.eye, r.received).Scan(&may); err != nil {
			return fail(err)
		}
		if !may {
			return nil
		}
	}
	if !r.started.After(m.At) {
		return nil // it's told once more, or was on its way for long
	}

	s, err := sweepAround(ctx, tx, r, proxies)
	if err != nil {
		return fail(err)
	}
	proven := m.Proves()
	if !proven || m.Holds(s) { // or what they are doesn't matter
		if err := addKinds(ctx, tx, r, &s, !proven || m.Asks(r.started)); err != nil {
			return fail(err)
		}
	}
	gateway, there := m.There(s)
	there = min(there, networks.MostMembers)
	counted, _ := m.Learn(s)
	column := "other_sweeps"
	switch {
	case !proven:
		column = "early_sweeps"
	case counted:
		column = "own_sweeps"
	case len(s.Answers) == 0:
		column = "silent_sweeps"
	}
	if anew {
		if _, err := tx.Exec(ctx, `INSERT INTO eye_networks AS n (org_id, range_id, eye_id, cidr, since) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, range_id) DO UPDATE SET eye_id = EXCLUDED.eye_id, cidr = EXCLUDED.cidr, since = EXCLUDED.since, own_sweeps = 0, other_sweeps = 0, silent_sweeps = 0, early_sweeps = 0,
				gateways = '[]', members = '[]', known = '[]', told = '', counted = '0', chosen = '0', counted_at = NULL,
				with_gateway = array_fill(0, ARRAY[33]), without_gateway = array_fill(0, ARRAY[33])`, r.org, r.rng.ID, r.eye, r.rng.Prefix, r.started); err != nil {
			return fail(err)
		}
	}
	list := "without_gateway"
	if gateway {
		list = "with_gateway"
	}
	set, args := column+" = "+column+" + 1", []any{r.org, r.rng.ID}
	if proven {
		args = append(args, there+1)
		set += ", " + list + "[$3] = " + list + "[$3] + 1"
	}
	if counted {
		for _, l := range []struct {
			column string
			list   any
		}{{"gateways", m.Gateways}, {"members", m.Members}, {"known", m.Known}} {
			raw, err := json.Marshal(l.list)
			if err != nil {
				return fail(err)
			}
			if string(raw) == "null" {
				raw = []byte("[]")
			}
			args = append(args, string(raw))
			set += fmt.Sprintf(", %s = $%d::jsonb", l.column, len(args))
		}
		args = append(args, m.Counted, m.Chosen, m.At)
		set += fmt.Sprintf(", counted = $%d, chosen = $%d, counted_at = $%d", len(args)-2, len(args)-1, len(args))
	}
	if _, err := tx.Exec(ctx, `UPDATE eye_networks SET `+set+` WHERE org_id = $1 AND range_id = $2`, args...); err != nil {
		return fail(err)
	}
	return nil
}

// sweepAround is what a sweep says about who is around the eye, without what each of them is.
func sweepAround(ctx context.Context, tx pgx.Tx, r *run, proxies func(identity.MAC) bool) (networks.Sweep, error) {
	s := networks.Sweep{Started: r.started}
	var err error
	rows, _ := tx.Query(ctx, `SELECT ip FROM eye_gateways WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND family(ip) = 4 AND said_at > $4 AND said_at < $5`,
		r.org, r.eye, r.rng.Interface, r.started.Add(-namedLately), r.finished.Add(namedLately))
	if s.Gateways, err = pgx.CollectRows(rows, pgx.RowTo[netip.Addr]); err != nil {
		return s, err
	}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT mac::text FROM eye_cards WHERE org_id = $1`, r.org)
	ours, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return s, err
	}
	for _, row := range r.rows.GetArpSweep().GetRows() {
		if len(s.Answers) == maxAround {
			break
		}
		a := networks.Answer{Neighbor: networks.Neighbor{IP: ipOf(row.GetIp()), MAC: macOf(row.GetMac())}}
		a.Common = saysNoPlace(a.MAC) || proxies(a.MAC) || slices.Contains(ours, a.MAC.String())
		s.Answers = append(s.Answers, a)
	}
	return s, nil
}

// addKinds adds what those are who have answered: all of them, or only those at a gateway's address.
func addKinds(ctx context.Context, tx pgx.Tx, r *run, s *networks.Sweep, all bool) error {
	about := map[string][]int{}
	for i, a := range s.Answers {
		if !a.Common && (all || slices.Contains(s.Gateways, a.IP)) {
			about[a.MAC.String()] = append(about[a.MAC.String()], i)
			s.Answers[i].Kind = networks.Other
		}
	}
	if len(about) == 0 {
		return nil
	}
	var mac, what string
	rows, _ := tx.Query(ctx, `SELECT m.mac, t.type FROM unnest($2::text[]) m (mac)
		CROSS JOIN LATERAL (SELECT x.device_id FROM device_macs x WHERE x.org_id = $1 AND x.mac = m.mac::macaddr AND x.address_space_id IN ($3, '') ORDER BY x.address_space_id DESC LIMIT 1) d
		CROSS JOIN LATERAL (SELECT n.type FROM device_types_now n WHERE n.org_id = $1 AND n.device_id = d.device_id LIMIT 1) t`, r.org, slices.Sorted(maps.Keys(about)), r.rng.Space)
	_, err := pgx.ForEachRow(rows, []any{&mac, &what}, func() error {
		for _, i := range about[mac] {
			s.Answers[i].Kind = kindOf(what)
		}
		return nil
	})
	return err
}
