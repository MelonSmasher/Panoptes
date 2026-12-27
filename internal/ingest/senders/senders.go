// Package senders says which devices the servers are that send their lists to Panoptes: DHCP servers their leases, and sign-in servers who has
// signed in. It goes by the address that the lists come from. The name that somebody has typed for a server only confirms it: the same name can
// fit several devices.
package senders

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Kind is what a server sends.
type Kind string

// The kinds of servers. One machine can be both.
const (
	DHCP   Kind = "dhcp"
	SignIn Kind = "sign-in"
)

// Why is the reason why nobody can say which device a server is.
type Why string

// The reasons, in the order in which they're looked for.
const (
	// NotYet: no list has come since Panoptes keeps where they come from.
	NotYet Why = "not yet"
	// Proxy: they come through a configured proxy that doesn't say from whom.
	Proxy Why = "a proxy"
	// Nobody has the address now, or several do.
	Nobody  Why = "nobody"
	Several Why = "several"
	// Later: whoever has it now only got it after the last list.
	Later Why = "later"
	// PassesOn: the device passes on what others send, such as a router that translates addresses.
	PassesOn Why = "passes on"
	// Shared: another server of the same kind sends from there too.
	Shared Why = "shared"
)

// Server is one that sends lists.
type Server struct {
	Kind     Kind
	ID, Name string
	// Device is the one that it is, or "", and then Why says why.
	Device string
	Why    Why
	// Confirmed says that more than the address speaks for it: the device has the server's name, or an eye has heard it give out addresses.
	Confirmed bool

	// From is the address that its last list came from, in the address space Space, or in any if that's "". It isn't valid if none has come since
	// that's kept. Heard is when that list came.
	Space string
	From  netip.Addr
	Heard time.Time
}

// SendsFrom is whether the server's lists come from an address, and nobody else's do as far as anybody knows: neither a proxy's nor what a device
// passes on for others. Nor may somebody else have got the address since.
func (s *Server) SendsFrom(ip netip.Addr) bool {
	return s.From.IsValid() && s.From == ip && !slices.Contains([]Why{Proxy, PassesOn, Shared, Several, Later}, s.Why)
}

// InSpace is whether the server's own addresses are in an address space, as far as anybody has said.
func (s *Server) InSpace(space string) bool { return s.Space == "" || s.Space == space }

// silentFor is how much longer than another one a server hasn't sent anything if it's no longer one that sends from the address. People set a
// server up anew under another name, and leave the old one there.
const silentFor = 7 * 24 * time.Hour

// holder is a device that has an address.
type holder struct {
	device, space string
	// since is zero if it's a switch or a router that says so itself.
	since     time.Time
	contested bool
}

// Find returns the servers of an organization that may send lists, each with its device if that's known. isProxy says which addresses are those of
// the configured proxies.
func Find(ctx context.Context, q db.Querier, org string, isProxy func(netip.Addr) bool) ([]Server, error) {
	rows, _ := q.Query(ctx, `SELECT 'dhcp', server_id, name, address_space_id, sent_from, heard_at FROM lease_servers WHERE org_id = $1 AND removed_at IS NULL AND key_hash IS NOT NULL
		UNION ALL SELECT 'sign-in', server_id, name, '', sent_from, heard FROM signin_servers WHERE org_id = $1 AND key_hash IS NOT NULL ORDER BY 1, 2`, org)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s Server, err error) {
		var from *netip.Addr
		var heard *time.Time
		if err = row.Scan(&s.Kind, &s.ID, &s.Name, &s.Space, &from, &heard); from != nil && heard != nil {
			s.From, s.Heard = *from, *heard
		}
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("senders: reading the servers: %w", err)
	}
	have, err := holders(ctx, q, org, list)
	if err != nil {
		return nil, err
	}
	var ids []string
	for i := range list {
		if list[i].locate(have[list[i].From], isProxy); list[i].Device != "" {
			ids = append(ids, list[i].Device)
		}
	}
	passing, names, err := devices(ctx, q, org, ids)
	if err != nil {
		return nil, err
	}
	giving, err := heardGiving(ctx, q, org, list)
	if err != nil {
		return nil, err
	}
	for i := range list {
		s := &list[i]
		if s.Device == "" {
			continue
		}
		switch {
		case passing[s.Device]:
			s.Device, s.Why = "", PassesOn
		case slices.ContainsFunc(list, func(o Server) bool {
			return o.Kind == s.Kind && o.ID != s.ID && o.From == s.From && (o.Space == s.Space || s.Kind == SignIn) && s.Heard.Sub(o.Heard) < silentFor
		}):
			s.Device, s.Why = "", Shared
		default:
			s.Confirmed = slices.ContainsFunc(names[s.Device], func(name string) bool { return sameName(s.Name, name) }) || giving[s.ID] && s.Kind == DHCP
		}
	}
	return list, nil
}

// locate finds the one device that has the server's address now, and had it when the last list came.
func (s *Server) locate(have []holder, isProxy func(netip.Addr) bool) {
	have = slices.DeleteFunc(slices.Clone(have), func(h holder) bool { return s.Space != "" && h.space != s.Space })
	switch {
	case !s.From.IsValid():
		s.Why = NotYet
	case isProxy(s.From):
		s.Why = Proxy
	case len(have) == 0:
		s.Why = Nobody
	case slices.ContainsFunc(have, func(h holder) bool { return h.contested || h.device != have[0].device }):
		s.Why = Several
	case !slices.ContainsFunc(have, func(h holder) bool { return !h.since.After(s.Heard) }):
		s.Why = Later
	default:
		s.Device = have[0].device
	}
}

// holders reads who has the servers' addresses now.
func holders(ctx context.Context, q db.Querier, org string, list []Server) (map[netip.Addr][]holder, error) {
	var ips []netip.Addr
	for _, s := range list {
		if s.From.IsValid() {
			ips = append(ips, s.From)
		}
	}
	have := map[netip.Addr][]holder{}
	if len(ips) == 0 {
		return have, nil
	}
	rows, _ := q.Query(ctx, `SELECT ip, device_id, address_space_id, opened_at, contested FROM bindings WHERE org_id = $1 AND ip = ANY ($2::inet[]) AND closed_at IS NULL AND device_id IS NOT NULL
		UNION ALL SELECT a.ip, i.device_id, a.address_space_id, NULL, false FROM infrastructure_addresses a JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
			WHERE a.org_id = $1 AND a.ip = ANY ($2::inet[]) AND i.device_id IS NOT NULL`, org, ips)
	var ip netip.Addr
	var h holder
	var since *time.Time
	if _, err := pgx.ForEachRow(rows, []any{&ip, &h.device, &h.space, &since, &h.contested}, func() error {
		one := h
		if since != nil {
			one.since = *since
		}
		have[ip.Unmap()] = append(have[ip.Unmap()], one)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("senders: finding who has the servers' addresses: %w", err)
	}
	return have, nil
}

// devices says which ones pass on what others send, and what they're all called.
func devices(ctx context.Context, q db.Querier, org string, ids []string) (passing map[string]bool, names map[string][]string, err error) {
	passing, names = map[string]bool{}, map[string][]string{}
	if len(ids) == 0 {
		return passing, names, nil
	}
	rows, _ := q.Query(ctx, `SELECT d.device_id, coalesce(t.type, ''), coalesce(f.value <> $3 AND (f.value <> '' OR cardinality(f.several) > 0), false),
			ARRAY(SELECT DISTINCT n.name FROM device_names n WHERE n.org_id = d.org_id AND n.device_id = d.device_id)
		FROM devices d LEFT JOIN device_types_now t USING (org_id, device_id) LEFT JOIN device_facts_now f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = $4
		WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, org, ids, classify.NoProxy, classify.ReverseProxy)
	var id, kind string
	var proxy bool
	var called []string
	if _, err := pgx.ForEachRow(rows, []any{&id, &kind, &proxy, &called}, func() error {
		passing[id], names[id], called = proxy || classify.PassesOn(kind), called, nil
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("senders: reading what the servers' devices are: %w", err)
	}
	return passing, names, nil
}

// heardGiving returns the DHCP servers whose address an eye has heard give out addresses, since the device has it that has it now.
func heardGiving(ctx context.Context, q db.Querier, org string, list []Server) (map[string]bool, error) {
	out := map[string]bool{}
	if !slices.ContainsFunc(list, func(s Server) bool { return s.Kind == DHCP && s.Device != "" }) {
		return out, nil
	}
	rows, _ := q.Query(ctx, `SELECT s.server_id FROM lease_servers s WHERE s.org_id = $1 AND EXISTS (
		SELECT 1 FROM dhcp_servers h JOIN ranges r ON r.org_id = h.org_id AND r.eye_id = h.eye_id AND r.interface = h.interface
		WHERE h.org_id = s.org_id AND h.server = host(s.sent_from) AND r.address_space_id = s.address_space_id AND h.last_seen >= coalesce((
			SELECT max(b.opened_at) FROM bindings b WHERE b.org_id = s.org_id AND b.address_space_id = s.address_space_id AND b.ip = s.sent_from AND b.closed_at IS NULL), h.last_seen))`, org)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("senders: finding who was heard giving out addresses: %w", err)
	}
	for _, id := range ids {
		out[id] = true
	}
	return out, nil
}

// sameName reports whether a typed name is one that a device has, with or without a domain. Two domains have to be the same.
func sameName(typed, name string) bool {
	typed, name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(typed), ".")), strings.ToLower(strings.TrimSuffix(name, "."))
	if typed == "" || name == "" {
		return false
	}
	short, rest, dotted := strings.Cut(typed, ".")
	first, domain, also := strings.Cut(name, ".")
	return short == first && (!dotted || !also || rest == domain)
}
