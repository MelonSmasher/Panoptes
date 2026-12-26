package api

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/ingest/refusals"
	"github.com/melonsmasher/panoptes/internal/oui"
)

const (
	defaultRefusals = 50
	maxRefusals     = 200
)

// ListRefusals implements the service.
func (s networkSignInService) ListRefusals(ctx context.Context, req *connect.Request[apiv1.ListRefusalsRequest]) (*connect.Response[apiv1.ListRefusalsResponse], error) {
	r, org := req.Msg, caller(ctx).orgID
	size := int(min(r.GetPageSize(), maxRefusals))
	if size == 0 {
		size = defaultRefusals
	}
	where, args := "r.org_id = $1", []any{org}
	and := func(condition string, arg any) {
		args = append(args, arg)
		where += " AND " + strings.ReplaceAll(condition, "?", "$"+strconv.Itoa(len(args)))
	}
	if r.GetDeviceId() != "" {
		id, err := resolve(ctx, s.pool, org, r.GetDeviceId())
		if err != nil {
			return nil, err
		}
		// If another device has the address too, nobody can tell which of the two it was.
		and(`r.mac IN (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = ? AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = $1 AND o.mac = m.mac AND o.device_id <> m.device_id))`, id)
	}
	if text := r.GetMac(); text != "" {
		mac, err := net.ParseMAC(text)
		if err != nil || len(mac) != 6 {
			return nil, refuse(connect.CodeInvalidArgument, "%q isn't a MAC address", cutTo(text, 40))
		}
		and("r.mac = ?::text::macaddr", mac.String())
	}
	if id := r.GetAccountId(); id != "" {
		if !printable(id, 512) {
			return nil, refuse(connect.CodeInvalidArgument, "that isn't an account's ID")
		}
		and("r.kind = 'person' AND r.identity_key = ?", id)
	}
	if reasons := r.GetReasons(); len(reasons) > 0 {
		for _, reason := range reasons {
			if !slices.Contains(refusals.Words(), reason) {
				return nil, refuse(connect.CodeInvalidArgument, "%q isn't a reason. There's %s", cutTo(reason, 40), strings.Join(refusals.Words(), ", "))
			}
		}
		and("r.reason = ANY (?)", reasons)
	}
	if place := strings.TrimSpace(r.GetPlace()); place != "" {
		if !printable(place, 100) {
			return nil, refuse(connect.CodeInvalidArgument, "a place has up to 100 characters")
		}
		and("(position(lower(?) IN lower(r.nas)) > 0 OR position(lower(?) IN lower(r.wifi)) > 0 OR position(lower(?) IN r.nas_address) > 0)", place)
	}
	if who := strings.TrimSpace(r.GetWho()); who != "" {
		if !printable(who, 100) {
			return nil, refuse(connect.CodeInvalidArgument, "a name has up to 100 characters")
		}
		fits := `position(lower(?) IN lower(r.account)) > 0
			OR r.kind = 'person' AND r.identity_key IN (SELECT p.identity_key FROM directory_people p WHERE p.org_id = $1 AND position(lower(?) IN lower(p.full_name)) > 0)
			OR r.mac IN (SELECT m.mac FROM device_names n JOIN device_macs m USING (org_id, device_id) WHERE n.org_id = $1 AND position(lower(?) IN lower(n.name)) > 0)`
		if digits := partOfMAC(who); digits != "" {
			fits += ` OR position('` + digits + `' IN replace(r.mac::text, ':', '')) > 0`
		}
		and("("+fits+")", who)
	}
	if !r.GetComputers() && r.GetWho() == "" {
		where += " AND r.kind <> 'computer'"
	}
	first := r.GetCursor() == ""
	if !first {
		p, err := parsePosition(r.GetCursor())
		if err != nil {
			return nil, err
		}
		key, err := strconv.ParseInt(p.key, 10, 64)
		if err != nil {
			return nil, refuse(connect.CodeInvalidArgument, "that cursor isn't from this list")
		}
		and("r.last_at <= ?", p.at)
		at := len(args)
		and("(r.last_at, r.refusal_id) < ($"+strconv.Itoa(at)+", ?)", key)
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT r.refusal_id, r.kind, r.account, r.identity_key, r.mac::text, r.reason, r.code, s.name, r.port, r.nas, r.nas_address, r.wifi, r.nas_port, r.first_at, r.last_at, r.total, r.policy,
			(SELECT CASE WHEN count(DISTINCT m.device_id) = 1 THEN min(m.device_id) ELSE '' END FROM device_macs m WHERE m.org_id = r.org_id AND m.mac = r.mac),
			coalesce((SELECT p.full_name FROM directory_people p WHERE p.org_id = r.org_id AND p.identity_key = r.identity_key AND r.kind = 'person'), '')
		FROM signin_refusals r JOIN signin_servers s USING (org_id, server_id)
		WHERE `+where+` ORDER BY r.last_at DESC, r.refusal_id DESC LIMIT `+strconv.Itoa(size+1), args...)
	resp := &apiv1.ListRefusalsResponse{}
	var last position
	var named []*apiv1.Named
	for rows.Next() {
		one := &apiv1.Refusal{}
		var id int64
		var from, until time.Time
		var device string
		if err := rows.Scan(&id, &one.Kind, &one.Account, &one.AccountId, &one.Mac, &one.Reason, &one.Code, &one.Server, &one.Port, &one.Nas, &one.NasAddress, &one.Wifi, &one.NasPort, &from, &until, &one.Times, &one.Policy, &device, &one.FullName); err != nil {
			return nil, fmt.Errorf("reading who was refused: %w", err)
		}
		if len(resp.GetRefusals()) == size {
			resp.NextCursor = last.String()
			break
		}
		one.Id, one.First, one.Last = strconv.FormatInt(id, 10), timestamppb.New(from), timestamppb.New(until)
		last = position{until, one.GetId()}
		if device != "" {
			one.Device = &apiv1.Named{Id: device}
			named = append(named, one.GetDevice())
		}
		if mac, err := net.ParseMAC(one.GetMac()); err == nil {
			one.Vendor = oui.Embedded().Lookup([6]byte(mac)).Name
		}
		resp.Refusals = append(resp.Refusals, one)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading who was refused: %w", err)
	}
	if err := nameAll(ctx, s.pool, org, named); err != nil {
		return nil, err
	}
	if first && r.GetDeviceId() == "" && r.GetMac() == "" && r.GetAccountId() == "" && r.GetWho() == "" && len(r.GetReasons()) == 0 && r.GetPlace() == "" {
		kinds := []string{string(refusals.Person), string(refusals.Unknown)}
		if r.GetComputers() {
			kinds = append(kinds, string(refusals.Computer))
		}
		rows, _ := s.pool.Query(ctx, `SELECT coalesce(sum(counted), 0)::bigint FROM signin_refused_days WHERE org_id = $1 AND kind = ANY ($2)`, org, kinds)
		var err error
		if resp.OnlyCounted, err = pgx.CollectExactlyOneRow(rows, pgx.RowTo[uint64]); err != nil {
			return nil, fmt.Errorf("reading how many refusals were only counted: %w", err)
		}
	}
	return connect.NewResponse(resp), nil
}

// partOfMAC is what somebody typed as the digits of a MAC address or of a part of one, or "" if it isn't that.
func partOfMAC(text string) string {
	digits := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "", " ", "").Replace(text))
	if len(digits) < 4 || len(digits) > 12 || strings.Trim(digits, "0123456789abcdef") != "" {
		return ""
	}
	return digits
}
