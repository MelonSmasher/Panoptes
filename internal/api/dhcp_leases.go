package api

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/senders"
)

// maxLeaseServers is how many DHCP servers can send their leases.
const maxLeaseServers = 200

type dhcpLeaseService struct{ *Server }

// ListLeaseServers implements the service.
func (s dhcpLeaseService) ListLeaseServers(ctx context.Context, _ *connect.Request[apiv1.ListLeaseServersRequest]) (*connect.Response[apiv1.ListLeaseServersResponse], error) {
	rows, _ := s.pool.Query(ctx, `SELECT s.server_id, s.name, s.address_space_id, a.name, s.heard_at, s.leases, s.known, s.refused, s.unread, coalesce(u.username, '')
		FROM lease_servers s JOIN address_spaces a USING (org_id, address_space_id) LEFT JOIN users u ON u.org_id = s.org_id AND u.user_id = s.created_by WHERE s.org_id = $1 AND s.removed_at IS NULL ORDER BY lower(s.name), s.server_id`, caller(ctx).orgID)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.LeaseServer, error) {
		v := &apiv1.LeaseServer{AddressSpace: &apiv1.Named{}}
		var heard *time.Time
		err := row.Scan(&v.ServerId, &v.Name, &v.AddressSpace.Id, &v.AddressSpace.Name, &heard, &v.Leases, &v.Known, &v.Refused, &v.Unread, &v.AddedBy)
		v.HeardAt = timestamp(heard)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing the DHCP servers that send leases: %w", err)
	}
	are, err := s.whereServersAre(ctx, senders.DHCP)
	if err != nil {
		return nil, err
	}
	for _, v := range list {
		if on, ok := are[v.GetServerId()]; ok {
			v.Device, v.DeviceProbably = on.device, on.probably
		}
	}
	return connect.NewResponse(&apiv1.ListLeaseServersResponse{Servers: list}), nil
}

// serverDevice is the device that a server is.
type serverDevice struct {
	device   *apiv1.Named
	probably bool
}

// whereServersAre returns the devices that the servers of a kind are, by the servers' IDs, as far as that's known.
func (s *Server) whereServersAre(ctx context.Context, kind senders.Kind) (map[string]serverDevice, error) {
	org := caller(ctx).orgID
	list, err := senders.Find(ctx, s.pool, org, s.cfg.Proxies.has)
	if err != nil {
		return nil, err
	}
	out := map[string]serverDevice{}
	var named []*apiv1.Named
	for _, one := range list {
		if one.Kind == kind && one.Device != "" {
			d := &apiv1.Named{Id: one.Device}
			named, out[one.ID] = append(named, d), serverDevice{d, !one.Confirmed}
		}
	}
	return out, nameAll(ctx, s.pool, org, named)
}

// CreateLeaseServer implements the service.
func (s dhcpLeaseService) CreateLeaseServer(ctx context.Context, req *connect.Request[apiv1.CreateLeaseServerRequest]) (*connect.Response[apiv1.CreateLeaseServerResponse], error) {
	name := strings.TrimSpace(req.Msg.GetName())
	if !printable(name, 100) {
		return nil, refuse(connect.CodeInvalidArgument, "give the DHCP server a name of up to 100 characters")
	}
	id, secret := db.NewID(), newSecret(leases.KeyPrefix)
	err := s.write(ctx, func(tx pgx.Tx) error {
		org := caller(ctx).orgID
		var space string
		err := tx.QueryRow(ctx, `SELECT name FROM address_spaces WHERE org_id = $1 AND address_space_id = $2`, org, req.Msg.GetAddressSpaceId()).Scan(&space)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeInvalidArgument, "there is no such address space")
		} else if err != nil {
			return err
		}
		var there int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM lease_servers WHERE org_id = $1`, org).Scan(&there); err != nil {
			return err
		}
		if there >= maxLeaseServers {
			return refuse(connect.CodeResourceExhausted, "there are %d DHCP servers already", there)
		}
		_, err = tx.Exec(ctx, `INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash, created_by) VALUES ($1, $2, $3, $4, $5, $6)`, org, id, name, req.Msg.GetAddressSpaceId(), nps.Hash(secret), caller(ctx).id)
		var conflict *pgconn.PgError
		if errors.As(err, &conflict) && conflict.Code == "23505" {
			return refuse(connect.CodeAlreadyExists, "another DHCP server has that name")
		} else if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"lease_server.created", id, name, map[string]any{"address_space": space}})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CreateLeaseServerResponse{ServerId: id, Secret: secret}), nil
}

// DeleteLeaseServer implements the service. Ingest does the rest: names belong to devices, and only it changes those.
func (s dhcpLeaseService) DeleteLeaseServer(ctx context.Context, req *connect.Request[apiv1.DeleteLeaseServerRequest]) (*connect.Response[apiv1.DeleteLeaseServerResponse], error) {
	id := req.Msg.GetServerId()
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `UPDATE lease_servers SET removed_at = now(), key_hash = NULL WHERE org_id = $1 AND server_id = $2 AND removed_at IS NULL RETURNING name`,
			caller(ctx).orgID, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there is no such DHCP server")
		} else if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"lease_server.deleted", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.DeleteLeaseServerResponse{}), nil
}

// ListDeviceLeases implements the service. Of a pair that both have the same lease, the one that was heard last counts, and a
// server's lease that has run out isn't one any more, also if the server is silent. As in ingest, there's nothing about
// visitors or their networks, or by a MAC address that several devices have.
func (s dhcpLeaseService) ListDeviceLeases(ctx context.Context, req *connect.Request[apiv1.ListDeviceLeasesRequest]) (*connect.Response[apiv1.ListDeviceLeasesResponse], error) {
	org := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, org, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	rows, _ := s.pool.Query(ctx, `
		SELECT host(x.ip), x.mac::text, x.address_space_id, x.space, x.server_id, x.name, x.until_at, x.state <> 'active', x.state <> 'reserved_inactive' FROM (
			SELECT DISTINCT ON (s.address_space_id, l.ip) l.ip, l.mac, l.state, l.until_at, s.address_space_id, a.name AS space, s.server_id, s.name
			FROM device_macs m JOIN dhcp_leases o ON o.org_id = m.org_id AND o.mac = m.mac
			JOIN lease_servers t ON t.org_id = o.org_id AND t.server_id = o.server_id
			JOIN dhcp_leases l ON l.org_id = o.org_id AND l.ip = o.ip
			JOIN lease_servers s ON s.org_id = l.org_id AND s.server_id = l.server_id AND s.address_space_id = t.address_space_id AND s.removed_at IS NULL
			JOIN address_spaces a ON a.org_id = s.org_id AND a.address_space_id = s.address_space_id
			WHERE m.org_id = $1 AND m.device_id = $2 AND (l.until_at IS NULL OR l.until_at > $3)
				AND m.address_space_id IN ('', s.address_space_id) AND NOT is_visitor($1, $2) AND visitor_network($1, s.address_space_id, l.ip) IS NULL
				AND NOT EXISTS (SELECT 1 FROM device_macs e WHERE e.org_id = $1 AND e.mac = m.mac AND e.device_id <> $2)
			ORDER BY s.address_space_id, l.ip, l.changed_at DESC NULLS LAST, s.heard_at DESC, s.server_id) x
		WHERE x.mac IN (SELECT mac FROM device_macs WHERE org_id = $1 AND device_id = $2) AND NOT EXISTS (SELECT 1 FROM device_macs e WHERE e.org_id = $1 AND e.mac = x.mac AND e.device_id <> $2)
		ORDER BY x.state = 'reserved_inactive', x.ip LIMIT 100`, org, id, s.now())
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.DeviceLease, error) {
		v := &apiv1.DeviceLease{AddressSpace: &apiv1.Named{}, Server: &apiv1.Named{}}
		var until *time.Time
		err := row.Scan(&v.Ip, &v.Mac, &v.AddressSpace.Id, &v.AddressSpace.Name, &v.Server.Id, &v.Server.Name, &until, &v.Reserved, &v.InUse)
		v.Until = timestamp(until)
		return v, err
	})
	if err != nil {
		return nil, fmt.Errorf("reading a device's leases: %w", err)
	}
	return connect.NewResponse(&apiv1.ListDeviceLeasesResponse{Leases: list}), nil
}
