package api

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// The DHCP servers that belong on each segment. Ingest puts those there that it hears first, and sends
// dhcp.rogue_server about any other. See dhcpServer in internal/ingest.

const (
	// maxAllowed is how many servers people can put on one segment's list. Hardly any has more than a few.
	maxAllowed = 100
	// strangersShown is how many of a segment's servers are listed that don't belong there. A device can make
	// up new ones every day.
	strangersShown = 50
	// maxDUID is how long a DUID can be, with its type: RFC 8415, section 11.1.
	minDUID, maxDUID = 3, 130
)

const segmentsQuery = `
	SELECT e.eye_id, e.name, i.site_id, i.name, t.interface, coalesce(d.learning, true), coalesce(d.refused, 0), d.last_refused_at,
		ARRAY(SELECT r.cidr FROM ranges r WHERE r.org_id = $1 AND r.eye_id = t.eye_id AND r.kind = 'attached' AND r.interface = t.interface ORDER BY r.cidr)
	FROM (SELECT eye_id, interface FROM dhcp_segments WHERE org_id = $1
		UNION SELECT eye_id, interface FROM ranges WHERE org_id = $1 AND kind = 'attached') t
	JOIN eyes e ON e.org_id = $1 AND e.eye_id = t.eye_id
	JOIN sites i ON i.org_id = $1 AND i.site_id = e.site_id
	LEFT JOIN dhcp_segments d ON d.org_id = $1 AND d.eye_id = t.eye_id AND d.interface = t.interface
	WHERE $2 = '' OR t.eye_id = $2 AND t.interface = $3
	ORDER BY lower(e.name), e.eye_id, t.interface`

type segmentKey struct{ eye, iface string }

func listSegments(ctx context.Context, q db.Querier, orgID string, only segmentKey) ([]*apiv1.DhcpSegment, error) {
	rows, _ := q.Query(ctx, segmentsQuery, orgID, only.eye, only.iface)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DhcpSegment, error) {
		g := &apiv1.DhcpSegment{Eye: &apiv1.Named{}, Site: &apiv1.Named{}}
		var networks []netip.Prefix
		var refused *time.Time
		err := row.Scan(&g.Eye.Id, &g.Eye.Name, &g.Site.Id, &g.Site.Name, &g.Interface, &g.Learning, &g.Refused, &refused, &networks)
		g.LastRefusedAt = timestamp(refused)
		for _, n := range networks {
			g.Cidrs = append(g.Cidrs, n.String())
		}
		return g, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the segments of DHCP servers: %w", err)
	}
	return list, nil
}

// ListDhcpServers implements the service.
func (s settingsService) ListDhcpServers(ctx context.Context, _ *connect.Request[apiv1.ListDhcpServersRequest]) (*connect.Response[apiv1.ListDhcpServersResponse], error) {
	orgID, resp := caller(ctx).orgID, &apiv1.ListDhcpServersResponse{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) (err error) {
		if resp.Segments, err = listSegments(ctx, tx, orgID, segmentKey{}); err != nil {
			return err
		}
		segments := map[segmentKey]*apiv1.DhcpSegment{}
		for _, g := range resp.GetSegments() {
			segments[segmentKey{g.GetEye().GetId(), g.GetInterface()}] = g
		}
		var k segmentKey
		var name string
		var allowed bool
		var first, last *time.Time
		var strangers uint32
		rows, _ := tx.Query(ctx, `SELECT eye_id, interface, server, allowed, first_seen, last_seen, strangers FROM (
				SELECT *, count(*) FILTER (WHERE NOT allowed) OVER (PARTITION BY eye_id, interface) AS strangers,
					row_number() OVER (PARTITION BY eye_id, interface, allowed ORDER BY last_seen DESC, server COLLATE "C") AS place
				FROM dhcp_servers WHERE org_id = $1) d
			WHERE allowed OR place <= $2 ORDER BY eye_id, interface, allowed DESC, last_seen DESC NULLS LAST, server COLLATE "C"`, orgID, strangersShown)
		_, err = pgx.ForEachRow(rows, []any{&k.eye, &k.iface, &name, &allowed, &first, &last, &strangers}, func() error {
			g := segments[k] // every server refers to one
			g.Servers = append(g.Servers, &apiv1.DhcpServer{Server: name, Allowed: allowed, FirstHeardAt: timestamp(first), LastHeardAt: timestamp(last)})
			g.More = max(strangers, strangersShown) - strangersShown
			return nil
		})
		if err != nil {
			return fmt.Errorf("listing the DHCP servers: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(resp), nil
}

// parseDHCPServer reads what identifies a server, and returns it the way that ingest writes it.
func parseDHCPServer(text string) (string, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return "", refuse(connect.CodeInvalidArgument, "enter the server's address, or for DHCPv6, its DUID")
	}
	if ip, err := netip.ParseAddr(text); err == nil {
		ip = ip.Unmap()
		switch {
		case !ip.Is4():
			return "", refuse(connect.CodeInvalidArgument, "a DHCPv6 server goes by its DUID, not by its address")
		case ip.IsUnspecified() || ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
			return "", refuse(connect.CodeInvalidArgument, "%s can't be a server's address", ip)
		}
		return ip.String(), nil
	}
	duid, err := hex.DecodeString(strings.NewReplacer(":", "", "-", "", " ", "").Replace(text))
	switch {
	case err != nil:
		return "", refuse(connect.CodeInvalidArgument, "that's neither an IPv4 address nor a DUID, which is written in hexadecimal")
	case len(duid) < minDUID || len(duid) > maxDUID:
		return "", refuse(connect.CodeInvalidArgument, "a DUID has %d to %d bytes, and this one has %d", minDUID, maxDUID, len(duid))
	}
	return hex.EncodeToString(duid), nil
}

// segmentOf finds a segment that somebody has named, and keeps ingest from changing it meanwhile.
func segmentOf(ctx context.Context, tx pgx.Tx, orgID string, k segmentKey) (*apiv1.DhcpSegment, error) {
	missing := refuse(connect.CodeNotFound, "there's no such eye, or it has no network on that interface")
	g, err := only(k.eye, missing, func() ([]*apiv1.DhcpSegment, error) { return listSegments(ctx, tx, orgID, k) })
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, orgID, k.eye, k.iface); err != nil {
		return nil, fmt.Errorf("adding a segment: %w", err)
	}
	if _, err := tx.Exec(ctx, `SELECT FROM dhcp_segments WHERE org_id = $1 AND eye_id = $2 AND interface = $3 FOR UPDATE`, orgID, k.eye, k.iface); err != nil {
		return nil, fmt.Errorf("locking a segment: %w", err)
	}
	return g, nil
}

func dhcpServerFacts(g *apiv1.DhcpSegment, server string) facts {
	return facts{"server": server, "eye": g.GetEye().GetName(), "interface": g.GetInterface()}
}

// AllowDhcpServer implements the service.
func (s settingsService) AllowDhcpServer(ctx context.Context, req *connect.Request[apiv1.AllowDhcpServerRequest]) (*connect.Response[apiv1.AllowDhcpServerResponse], error) {
	who, r := caller(ctx), req.Msg
	k := segmentKey{r.GetEyeId(), r.GetInterface()}
	server, err := parseDHCPServer(r.GetServer())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.AllowDhcpServerResponse{Server: &apiv1.DhcpServer{Server: server, Allowed: true}}
	err = s.write(ctx, func(tx pgx.Tx) error {
		g, err := segmentOf(ctx, tx, who.orgID, k)
		if err != nil {
			return err
		}
		var already bool
		var others int
		if err := tx.QueryRow(ctx, `SELECT coalesce(bool_or(server = $4), false), count(*) FROM dhcp_servers WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND allowed`,
			who.orgID, k.eye, k.iface, server).Scan(&already, &others); err != nil {
			return fmt.Errorf("looking at a segment's list: %w", err)
		}
		if !already && others >= maxAllowed {
			return refuse(connect.CodeFailedPrecondition, "there are %d servers on this list already; remove one that isn't there any more", others)
		}
		var first, last *time.Time
		if err := tx.QueryRow(ctx, `INSERT INTO dhcp_servers AS d (org_id, eye_id, interface, server, allowed, times_seen) VALUES ($1, $2, $3, $4, true, 0)
			ON CONFLICT (org_id, eye_id, interface, server) DO UPDATE SET allowed = true RETURNING first_seen, last_seen`,
			who.orgID, k.eye, k.iface, server).Scan(&first, &last); err != nil {
			return fmt.Errorf("allowing a DHCP server: %w", err)
		}
		resp.Server.FirstHeardAt, resp.Server.LastHeardAt = timestamp(first), timestamp(last)
		// Whoever says that knows what belongs there. While ingest is learning, any other server that's heard would get on
		// the list without a word.
		learned, err := tx.Exec(ctx, `UPDATE dhcp_segments SET learning = false, learned_at = $4 WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND learning`,
			who.orgID, k.eye, k.iface, s.now())
		if err != nil {
			return fmt.Errorf("ending what a segment learns: %w", err)
		}
		if already && learned.RowsAffected() == 0 {
			leaveOut(ctx)
			return nil
		}
		return s.record(ctx, tx, logged{"dhcp_server.allowed", server, server, compare(nil, dhcpServerFacts(g, server))})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "allowed a DHCP server", "server", server, "eye", k.eye, "interface", k.iface, "by", who.id)
	return connect.NewResponse(resp), nil
}

// RemoveDhcpServer implements the service.
func (s settingsService) RemoveDhcpServer(ctx context.Context, req *connect.Request[apiv1.RemoveDhcpServerRequest]) (*connect.Response[apiv1.RemoveDhcpServerResponse], error) {
	who, r := caller(ctx), req.Msg
	k := segmentKey{r.GetEyeId(), r.GetInterface()}
	server, err := parseDHCPServer(r.GetServer())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.RemoveDhcpServerResponse{}
	err = s.write(ctx, func(tx pgx.Tx) error {
		g, err := segmentOf(ctx, tx, who.orgID, k)
		if err != nil {
			return err
		}
		// One that was heard is still known, but it's a stranger. There's an event the next time, even if there was one
		// lately.
		var heard bool
		err = tx.QueryRow(ctx, `UPDATE dhcp_servers SET allowed = first_seen IS NULL, alerted_at = NULL
			WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND server = $4 AND allowed RETURNING first_seen IS NOT NULL`,
			who.orgID, k.eye, k.iface, server).Scan(&heard)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "%s isn't on this list", server)
		} else if err != nil {
			return fmt.Errorf("removing a DHCP server: %w", err)
		}
		if !heard {
			if _, err := tx.Exec(ctx, `DELETE FROM dhcp_servers WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND server = $4`, who.orgID, k.eye, k.iface, server); err != nil {
				return fmt.Errorf("removing a DHCP server: %w", err)
			}
		}
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM dhcp_servers WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND allowed)`,
			who.orgID, k.eye, k.iface).Scan(&resp.WasLast); err != nil {
			return fmt.Errorf("looking at a segment's list: %w", err)
		}
		return s.record(ctx, tx, logged{"dhcp_server.removed", server, server, compare(dhcpServerFacts(g, server), nil)})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed a DHCP server from the list", "server", server, "eye", k.eye, "interface", k.iface, "by", who.id)
	return connect.NewResponse(resp), nil
}
