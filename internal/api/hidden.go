package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// maxWords is how many words a search for hidden devices can have.
const maxWords = 5

// ListHiddenDevices implements the service. The search index doesn't have them, so that no search, rule, trend or
// file has to leave them out.
func (s deviceService) ListHiddenDevices(ctx context.Context, req *connect.Request[apiv1.ListHiddenDevicesRequest]) (*connect.Response[apiv1.ListHiddenDevicesResponse], error) {
	size, page := int(req.Msg.GetPageSize()), max(int(req.Msg.GetPage()), 1)
	if size == 0 {
		size = defaultPageSize
	}
	if size > maxPageSize {
		return nil, refuse(connect.CodeInvalidArgument, "a page has at most %d devices", maxPageSize)
	}
	words := strings.Fields(req.Msg.GetSearch())
	if len(words) > maxWords {
		return nil, refuse(connect.CodeInvalidArgument, "%d words are too many; the most is %d", len(words), maxWords)
	}
	args := []any{caller(ctx).orgID}
	where := "d.org_id = $1 AND d.status = 'retired'"
	for _, w := range words {
		where += " AND d.device_id IN (" + hiddenBy(w, &args) + ")"
	}
	resp := &apiv1.ListHiddenDevicesResponse{}
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE `+inventory.IsVisitor+`) FROM devices d WHERE `+where, args...).Scan(&resp.Total, &resp.Visitors); err != nil {
		return nil, fmt.Errorf("counting hidden devices: %w", err)
	}
	if req.Msg.Visitors != nil {
		if req.Msg.GetVisitors() {
			resp.Total, where = resp.GetVisitors(), where+" AND "+inventory.IsVisitor
		} else {
			resp.Total, where = resp.GetTotal()-resp.GetVisitors(), where+" AND NOT "+inventory.IsVisitor
		}
	}
	resp.LastPage = lastPage(resp.GetTotal(), size)
	if page > int(resp.GetLastPage()) {
		return connect.NewResponse(resp), nil
	}
	args = append(args, size, (page-1)*size)
	rows, _ := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT d.device_id, coalesce(`+calledName+`, ''), d.randomized, d.last_seen, d.status_at, coalesce(m.mac, ''), coalesce(m.vendor, ''), coalesce(host(b.ip), ''), b.address_space_id, coalesce(s.name, b.address_space_id), `+inventory.IsVisitor+`
		FROM (SELECT * FROM devices d WHERE `+where+` ORDER BY d.status_at DESC, d.device_id LIMIT $%d OFFSET $%d) d
		LEFT JOIN LATERAL (`+called.MAC+`) m ON true
		LEFT JOIN LATERAL (SELECT b.ip, b.address_space_id FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id AND b.close_reason IS DISTINCT FROM 'contested'
			ORDER BY b.last_held DESC, family(b.ip), b.ip LIMIT 1) b ON true
		LEFT JOIN address_spaces s ON s.org_id = d.org_id AND s.address_space_id = b.address_space_id
		ORDER BY d.status_at DESC, d.device_id`, len(args)-1, len(args)), args...)
	var err error
	resp.Devices, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.HiddenDevice, error) {
		h := &apiv1.HiddenDevice{Device: &apiv1.Named{}}
		var seen, hidden time.Time
		var spaceID, space *string
		if err := row.Scan(&h.Device.Id, &h.Device.Name, &h.Randomized, &seen, &hidden, &h.Mac, &h.Vendor, &h.LastIp, &spaceID, &space, &h.Visitor); err != nil {
			return nil, err
		}
		h.LastSeenAt, h.HiddenAt = timestamp(&seen), timestamp(&hidden)
		if spaceID != nil {
			h.AddressSpace = &apiv1.Named{Id: *spaceID, Name: *space}
		}
		return h, nil
	})
	if err != nil {
		return nil, fmt.Errorf("listing hidden devices: %w", err)
	}
	return connect.NewResponse(resp), nil
}

// hiddenBy is a query for the devices that a word fits, in any way that it can be meant. It adds its arguments to args.
//
// Each table is gone through once, whatever the number of devices is. For an address there's an index.
func hiddenBy(word string, args *[]any) string {
	arg := func(v any) string {
		*args = append(*args, v)
		return fmt.Sprintf("$%d", len(*args))
	}
	// The dot is what stands in front of the end of a MAC address in a name.
	word = strings.TrimPrefix(word, "·")
	ways := []string{`SELECT n.device_id FROM device_names n WHERE n.org_id = $1 AND position(lower(` + arg(word) + `) IN lower(n.name)) > 0`}
	if digits := strings.ToLower(strings.NewReplacer(":", "", "-", "", ".", "").Replace(word)); len(digits) >= 4 && len(digits) <= 12 {
		if _, err := hex.DecodeString(digits + strings.Repeat("0", len(digits)%2)); err == nil {
			ways = append(ways, `SELECT m.device_id FROM device_macs m WHERE m.org_id = $1 AND position(`+arg(digits)+` IN replace(m.mac::text, ':', '')) > 0`)
		}
	}
	if net, ok := network(word); ok {
		ways = append(ways, `SELECT b.device_id FROM address_spaces s JOIN bindings b ON b.org_id = s.org_id AND b.address_space_id = s.address_space_id
			WHERE s.org_id = $1 AND b.ip BETWEEN `+arg(net.Addr())+` AND `+arg(lastOf(net))+` AND b.device_id IS NOT NULL AND b.close_reason IS DISTINCT FROM 'contested'`)
	}
	return strings.Join(ways, " UNION ALL ")
}

// network reads an IP address, or the first two or three numbers of one.
func network(word string) (netip.Prefix, bool) {
	if ip, err := netip.ParseAddr(word); err == nil && ip.Zone() == "" {
		return netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()), true
	}
	start := strings.TrimSuffix(word, ".")
	if n := strings.Count(start, "."); n == 1 || n == 2 {
		if ip, err := netip.ParseAddr(start + strings.Repeat(".0", 3-n)); err == nil {
			return netip.PrefixFrom(ip, 8*(n+1)), true
		}
	}
	return netip.Prefix{}, false
}
