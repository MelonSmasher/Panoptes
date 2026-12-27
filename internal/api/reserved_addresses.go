package api

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/ownresolver"
	"github.com/melonsmasher/panoptes/internal/db"
)

// What people say about the addresses of a range: what they keep some for, which ones DHCP gives out, and that whoever had
// one is gone for good.

const (
	// mostReserved is how many addresses somebody can reserve at once, and mostReservations how many times in one
	// address space.
	mostReserved, mostReservations = 256, 5000
	// mostSpans is how many stretches of a range DHCP can give out.
	mostSpans = 20
	// mostNames is how many names of an address are shown.
	mostNames = 5
)

// readSaid reads what people have said about the addresses of a range.
func (r *listedRange) readSaid(ctx context.Context, tx pgx.Tx, orgID string) error {
	of := func(ip netip.Addr) *signsOf {
		if r.signs[ip] == nil {
			r.signs[ip] = &signsOf{}
		}
		return r.signs[ip]
	}
	rows, _ := tx.Query(ctx, `SELECT v.reservation_id, v.first, v.last, v.purpose, v.reserved_by, u.username, v.reserved_at
		FROM address_reservations v JOIN users u ON u.org_id = v.org_id AND u.user_id = v.reserved_by
		WHERE v.org_id = $1 AND v.address_space_id = $2 AND v.first <= $4 AND v.last >= $3 ORDER BY v.first, v.reservation_id`, orgID, r.space.id, r.net.Addr(), lastOf(r.net))
	var err error
	if r.reserved, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.Reservation, error) {
		v := &apiv1.Reservation{By: &apiv1.Named{}}
		var first, last netip.Addr
		var at time.Time
		if err := row.Scan(&v.ReservationId, &first, &last, &v.Purpose, &v.By.Id, &v.By.Name, &at); err != nil {
			return nil, err
		}
		v.First, v.Last, v.At = first.String(), last.String(), timestamp(&at)
		for ip := first; ip.Compare(last) <= 0; ip = ip.Next() {
			if r.net.Contains(ip) {
				of(ip).reserved = v
			}
		}
		return v, nil
	}); err != nil {
		return fmt.Errorf("reading which addresses are reserved: %w", err)
	}

	var firsts, lasts []netip.Addr
	part := &apiv1.DhcpPart{By: &apiv1.Named{}}
	var at time.Time
	switch err := tx.QueryRow(ctx, `SELECT p.firsts, p.lasts, p.said_by, u.username, p.said_at FROM dhcp_parts p JOIN users u ON u.org_id = p.org_id AND u.user_id = p.said_by
		WHERE p.org_id = $1 AND p.address_space_id = $2 AND p.cidr = $3`, orgID, r.space.id, r.net).Scan(&firsts, &lasts, &part.By.Id, &part.By.Name, &at); {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return fmt.Errorf("reading what DHCP gives out: %w", err)
	default:
		part.At = timestamp(&at)
		for i, first := range firsts {
			part.Spans = append(part.Spans, &apiv1.AddressSpan{First: first.String(), Last: lasts[i].String()})
			for ip := first; ip.Compare(lasts[i]) <= 0; ip = ip.Next() {
				of(ip).dhcp = true
			}
		}
		r.dhcpPart = part
	}
	// A range can get another address space or network, and then the same words are about something else.
	r.dhcpRevision = revisionOf(r.space.id, r.net, r.dhcpPart != nil, firsts, lasts)
	part.Revision = r.dhcpRevision

	rows, _ = tx.Query(ctx, `SELECT ip, let_go_at FROM addresses_let_go WHERE org_id = $1 AND address_space_id = $2 AND ip BETWEEN $3 AND $4`, orgID, r.space.id, r.net.Addr(), lastOf(r.net))
	var ip netip.Addr
	if _, err := pgx.ForEachRow(rows, []any{&ip, &at}, func() error { of(ip).letGo = at; return nil }); err != nil {
		return fmt.Errorf("reading which addresses were let go of: %w", err)
	}
	return nil
}

// dhcpHeard is the first and the last address that DHCP was heard giving out within the window.
func (r *listedRange) dhcpHeard() *apiv1.AddressSpan {
	var first, last netip.Addr
	for ip, s := range r.signs {
		if s.leased < dayOf(r.now)-day(r.window) || s.leased == 0 { //nolint:gosec // days
			continue
		}
		if !first.IsValid() || ip.Less(first) {
			first = ip
		}
		if !last.IsValid() || last.Less(ip) {
			last = ip
		}
	}
	if !first.IsValid() {
		return nil
	}
	return &apiv1.AddressSpan{First: first.String(), Last: last.String()}
}

// changeRange reads a range that somebody says something about, and keeps others from saying more about the same address
// space meanwhile.
func (s *Server) changeRange(ctx context.Context, id string, fn func(tx pgx.Tx, r *listedRange) error) error {
	orgID := caller(ctx).orgID
	// Whoever moves the range to another address space takes the settings first, too. So it's still in the one that's locked here.
	return s.change(ctx, orgID, func(tx pgx.Tx) error {
		r := s.newRange(id)
		if _, err := tx.Exec(ctx, `SELECT FROM address_spaces a JOIN ranges r USING (org_id, address_space_id) WHERE r.org_id = $1 AND r.range_id = $2 FOR UPDATE OF a`, orgID, id); err != nil {
			return fmt.Errorf("changing what's said about a range: %w", err)
		}
		if err := r.read(ctx, tx, orgID); err != nil {
			return err
		}
		return fn(tx, r)
	})
}

// span reads the first and the last address of some in a row, which have to be in the range. Without a last one, it's one.
func (r *listedRange) span(first, last string) (a, b netip.Addr, err error) {
	if strings.TrimSpace(last) == "" {
		last = first
	}
	for _, x := range []struct {
		to   *netip.Addr
		text string
	}{{&a, first}, {&b, last}} {
		ip, err := netip.ParseAddr(strings.TrimSpace(x.text))
		if err != nil || !r.net.Contains(ip) {
			return a, b, refuse(connect.CodeInvalidArgument, "%q isn't an address in %s", brief(x.text), r.net)
		}
		*x.to = ip
	}
	if b.Less(a) {
		return a, b, refuse(connect.CodeInvalidArgument, "%s comes after %s", a, b)
	}
	return a, b, nil
}

func spanText(first, last netip.Addr) string {
	if first == last {
		return first.String()
	}
	return first.String() + " to " + last.String()
}

// ReserveAddresses implements the service.
func (s addressService) ReserveAddresses(ctx context.Context, req *connect.Request[apiv1.ReserveAddressesRequest]) (*connect.Response[apiv1.ReserveAddressesResponse], error) {
	who, purpose := caller(ctx), strings.TrimSpace(req.Msg.GetPurpose())
	if !printable(purpose, 200) {
		return nil, refuse(connect.CodeInvalidArgument, "say in up to 200 characters what it's for")
	}
	v := &apiv1.Reservation{ReservationId: db.NewID(), Purpose: purpose, By: &apiv1.Named{Id: who.id}}
	err := s.changeRange(ctx, req.Msg.GetRangeId(), func(tx pgx.Tx, r *listedRange) error {
		first, last, err := r.span(req.Msg.GetFirst(), req.Msg.GetLast())
		if err != nil {
			return err
		}
		if n := after(first, mostReserved); r.net.Contains(n) && n.Compare(last) <= 0 {
			return refuse(connect.CodeInvalidArgument, "that's more than %d addresses", mostReserved)
		}
		for ip := first; ip.Compare(last) <= 0; ip = ip.Next() {
			switch now := r.at(ip); {
			case now.GetReservation() != nil:
				o := now.GetReservation()
				return refuse(connect.CodeAlreadyExists, "%s is reserved already, for %s, by %s since %s", ip, o.GetPurpose(), o.GetBy().GetName(), o.GetAt().AsTime().UTC().Format("January 2, 2006"))
			case now.GetNoHost():
				return refuse(connect.CodeFailedPrecondition, "%s is the first or the last address of its network, so no host can have it", ip)
			case now.GetState() == apiv1.AddressStretch_STATE_IN_USE:
				return refuse(connect.CodeFailedPrecondition, "%s is in use", ip)
			case now.GetDoubt() == apiv1.AddressStretch_DOUBT_GATEWAY:
				return refuse(connect.CodeFailedPrecondition, "%s is a gateway, by DHCP", ip)
			case now.GetDoubt() == apiv1.AddressStretch_DOUBT_DNS_SERVER:
				return refuse(connect.CodeFailedPrecondition, "%s is a DNS server, by DHCP", ip)
			}
		}
		var count int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM address_reservations WHERE org_id = $1 AND address_space_id = $2`, who.orgID, r.space.id).Scan(&count); err != nil {
			return fmt.Errorf("counting reservations: %w", err)
		}
		if count >= mostReservations {
			return refuse(connect.CodeFailedPrecondition, "there are %d reservations already; cancel some first", count)
		}
		at := s.now()
		if err := tx.QueryRow(ctx, `INSERT INTO address_reservations (org_id, reservation_id, address_space_id, first, last, purpose, reserved_by, reserved_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
			RETURNING (SELECT username FROM users WHERE org_id = $1 AND user_id = $7)`, who.orgID, v.GetReservationId(), r.space.id, first, last, purpose, who.id, at).Scan(&v.By.Name); err != nil {
			return fmt.Errorf("reserving addresses: %w", err)
		}
		v.First, v.Last, v.At = first.String(), last.String(), timestamp(&at)
		return s.record(ctx, tx, logged{"address.reserved", v.GetReservationId(), spanText(first, last), nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ReserveAddressesResponse{Reservation: v}), nil
}

// CancelReservation implements the service.
func (s addressService) CancelReservation(ctx context.Context, req *connect.Request[apiv1.CancelReservationRequest]) (*connect.Response[apiv1.CancelReservationResponse], error) {
	who := caller(ctx)
	err := s.write(ctx, func(tx pgx.Tx) error {
		var first, last netip.Addr
		err := tx.QueryRow(ctx, `DELETE FROM address_reservations WHERE org_id = $1 AND reservation_id = $2 RETURNING first, last`, who.orgID, req.Msg.GetReservationId()).Scan(&first, &last)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "that reservation isn't there any more")
		}
		if err != nil {
			return fmt.Errorf("canceling a reservation: %w", err)
		}
		return s.record(ctx, tx, logged{"address.reservation_canceled", req.Msg.GetReservationId(), spanText(first, last), nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CancelReservationResponse{}), nil
}

// SetDhcpPart implements the service.
func (s addressService) SetDhcpPart(ctx context.Context, req *connect.Request[apiv1.SetDhcpPartRequest]) (*connect.Response[apiv1.SetDhcpPartResponse], error) {
	who, spans := caller(ctx), req.Msg.GetSpans()
	if len(spans) > mostSpans || len(spans) > 0 && req.Msg.GetUnknown() {
		return nil, refuse(connect.CodeInvalidArgument, "say up to %d parts, or none", mostSpans)
	}
	err := s.changeRange(ctx, req.Msg.GetRangeId(), func(tx pgx.Tx, r *listedRange) error {
		if err := unchanged(req.Msg.GetRevision(), r.dhcpRevision); err != nil {
			return err
		}
		type pair struct{ first, last netip.Addr }
		var all []pair
		for _, p := range spans {
			first, last, err := r.span(p.GetFirst(), p.GetLast())
			if err != nil {
				return err
			}
			all = append(all, pair{first, last})
		}
		slices.SortFunc(all, func(a, b pair) int { return a.first.Compare(b.first) })
		firsts, lasts, texts := []netip.Addr{}, []netip.Addr{}, []string{}
		for i, p := range all {
			if i > 0 && p.first.Compare(all[i-1].last) <= 0 {
				return refuse(connect.CodeInvalidArgument, "%s is in two parts", p.first)
			}
			firsts, lasts, texts = append(firsts, p.first), append(lasts, p.last), append(texts, spanText(p.first, p.last))
		}
		said := func(known bool, texts []string) facts {
			switch {
			case !known:
				return facts{"dhcp": "unknown"}
			case len(texts) == 0:
				return facts{"dhcp": "none"}
			}
			return facts{"dhcp": strings.Join(texts, ", ")}
		}
		var before []string
		for _, p := range r.dhcpPart.GetSpans() {
			text := p.GetFirst()
			if p.GetLast() != text {
				text += " to " + p.GetLast()
			}
			before = append(before, text)
		}
		var err error
		if req.Msg.GetUnknown() {
			_, err = tx.Exec(ctx, `DELETE FROM dhcp_parts WHERE org_id = $1 AND address_space_id = $2 AND cidr = $3`, who.orgID, r.space.id, r.net)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO dhcp_parts (org_id, address_space_id, cidr, firsts, lasts, said_by, said_at) VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (org_id, address_space_id, cidr) DO UPDATE SET firsts = EXCLUDED.firsts, lasts = EXCLUDED.lasts, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at`,
				who.orgID, r.space.id, r.net, firsts, lasts, who.id, s.now())
		}
		if err != nil {
			return fmt.Errorf("saying what DHCP gives out: %w", err)
		}
		return s.recordChange(ctx, tx, "address.dhcp_part_set", r.id, r.net.String(), said(r.dhcpPart != nil, before), said(!req.Msg.GetUnknown(), texts))
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.SetDhcpPartResponse{}), nil
}

// LetGoOfAddress implements the service.
func (s addressService) LetGoOfAddress(ctx context.Context, req *connect.Request[apiv1.LetGoOfAddressRequest]) (*connect.Response[apiv1.LetGoOfAddressResponse], error) {
	who := caller(ctx)
	err := s.changeRange(ctx, req.Msg.GetRangeId(), func(tx pgx.Tx, r *listedRange) error {
		ip, _, err := r.span(req.Msg.GetIp(), "")
		if err != nil {
			return err
		}
		if now := r.at(ip); now.GetState() != apiv1.AddressStretch_STATE_HAD {
			return refuse(connect.CodeFailedPrecondition, "nobody had %s before, or somebody has it, or had it in the last %d days", ip, r.window)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO addresses_let_go (org_id, address_space_id, ip, let_go_by, let_go_at) VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (org_id, address_space_id, ip) DO UPDATE SET let_go_by = EXCLUDED.let_go_by, let_go_at = EXCLUDED.let_go_at`, who.orgID, r.space.id, ip, who.id, s.now()); err != nil {
			return fmt.Errorf("letting go of an address: %w", err)
		}
		return s.record(ctx, tx, logged{"address.let_go", ip.String(), ip.String(), nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.LetGoOfAddressResponse{}), nil
}

// LookUpNames implements the service.
func (s addressService) LookUpNames(ctx context.Context, req *connect.Request[apiv1.LookUpNamesRequest]) (*connect.Response[apiv1.LookUpNamesResponse], error) {
	r, err := s.readRange(ctx, caller(ctx).orgID, req.Msg.GetRangeId())
	if err != nil {
		return nil, err
	}
	ip, _, err := r.span(req.Msg.GetIp(), "")
	if err != nil {
		return nil, err
	}
	names, err := s.cfg.lookUp(ctx, ip)
	resp := &apiv1.LookUpNamesResponse{}
	switch {
	case errors.Is(err, ownresolver.ErrNone):
		resp.NobodyToAsk = true
	case err != nil:
		s.log.InfoContext(ctx, "DNS didn't say what an address is called", "error", err)
		resp.Unanswered = true
	}
	for _, n := range names {
		if n = strings.TrimSuffix(n, "."); printable(n, 255) && len(resp.Names) < mostNames {
			resp.Names = append(resp.Names, n)
		}
	}
	return connect.NewResponse(resp), nil
}
