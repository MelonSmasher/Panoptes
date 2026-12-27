package api

import (
	"context"
	"errors"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/nps"
	"github.com/melonsmasher/panoptes/internal/ingest/senders"
)

type networkSignInService struct{ *Server }

func (s networkSignInService) CreateSignInServer(ctx context.Context, req *connect.Request[apiv1.CreateSignInServerRequest]) (*connect.Response[apiv1.CreateSignInServerResponse], error) {
	name := strings.TrimSpace(req.Msg.GetName())
	if !printable(name, 100) {
		return nil, refuse(connect.CodeInvalidArgument, "give the sign-in server a name of up to 100 characters")
	}
	id, secret := db.NewID(), newSecret("nps_")
	err := s.write(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO signin_servers(org_id,server_id,name,key_hash,created_by) VALUES($1,$2,$3,$4,$5)`, caller(ctx).orgID, id, name, nps.Hash(secret), caller(ctx).id)
		var conflict *pgconn.PgError
		if errors.As(err, &conflict) && conflict.Code == "23505" {
			return refuse(connect.CodeAlreadyExists, "a sign-in server already has that name")
		}
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"signin_server.created", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.CreateSignInServerResponse{ServerId: id, Secret: secret}), nil
}

func (s networkSignInService) RevokeSignInServer(ctx context.Context, req *connect.Request[apiv1.RevokeSignInServerRequest]) (*connect.Response[apiv1.RevokeSignInServerResponse], error) {
	id := req.Msg.GetServerId()
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		var name string
		err := tx.QueryRow(ctx, `UPDATE signin_servers SET key_hash=NULL WHERE org_id=$1 AND server_id=$2 AND key_hash IS NOT NULL RETURNING name`, caller(ctx).orgID, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there is no such sign-in server")
		}
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"signin_server.revoked", id, name, nil})
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.RevokeSignInServerResponse{}), nil
}

// signedInThrough is the condition for reindex: that a device d is on a Wi-Fi because the server $2 says so.
const signedInThrough = `EXISTS (SELECT 1 FROM signin_wifi w JOIN device_macs m ON m.org_id = w.org_id AND m.mac = w.mac
	WHERE w.org_id = d.org_id AND w.server_id = $2 AND m.device_id = d.device_id)`

func (s networkSignInService) DeleteSignInServer(ctx context.Context, req *connect.Request[apiv1.DeleteSignInServerRequest]) (*connect.Response[apiv1.DeleteSignInServerResponse], error) {
	id := req.Msg.GetServerId()
	err := s.writeAgain(ctx, func(tx pgx.Tx) error {
		var name string
		// The search has the Wi-Fi of these devices from this server.
		if err := reindex(ctx, tx, caller(ctx).orgID, signedInThrough, id); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `DELETE FROM signin_servers WHERE org_id=$1 AND server_id=$2 RETURNING name`, caller(ctx).orgID, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return refuse(connect.CodeNotFound, "there is no such sign-in server")
		}
		if err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"signin_server.deleted", id, name, nil})
	})
	if err != nil {
		return nil, tooManySignIns(err)
	}
	s.whoseSoon() // what followed from its records goes with them
	s.wifiSoon()
	return connect.NewResponse(&apiv1.DeleteSignInServerResponse{}), nil
}

// tooManySignIns says what to do if deleting a server took too long. Then it's still there, with everything.
func tooManySignIns(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return refuse(connect.CodeDeadlineExceeded, "this server has so many sign-ins that deleting them took too long, so nothing was deleted. Revoke its key instead, which keeps them, or try again when less is going on")
	}
	return err
}

func (s networkSignInService) ListSignInServers(ctx context.Context, _ *connect.Request[apiv1.ListSignInServersRequest]) (*connect.Response[apiv1.ListSignInServersResponse], error) {
	rows, err := s.pool.Query(ctx, `SELECT s.server_id,s.name,s.silent,s.revoked,s.clock_ahead_at,CASE WHEN s.limited_at>=now()-interval '1 day' THEN s.limited_at END,s.heard,s.oldest,s.received,s.stored,s.refused,
 (SELECT coalesce(sum(coalesce((w.record->>'Times')::bigint,1)),0)::bigint FROM signin_waiting w WHERE w.org_id=s.org_id AND w.server_id=s.server_id AND expires>now()),
 -- Those since the last run aren't in signin_seen yet, and for a new server that's all of them.
 (SELECT count(DISTINCT m.device_id) FROM (SELECT mac FROM signin_seen WHERE org_id=$1 AND server_id=s.server_id AND kind<>'hint'
  UNION SELECT mac FROM signin_days WHERE org_id=$1 AND server_id=s.server_id AND kind<>'hint'
   AND last_at>=coalesce((SELECT seen_at-interval '1 day' FROM whose_runs WHERE org_id=$1),'-infinity')) x JOIN device_macs m ON m.org_id=$1 AND m.mac=x.mac),
 coalesce((SELECT u.username FROM signin_servers v JOIN users u ON u.org_id=v.org_id AND u.user_id=v.created_by WHERE v.org_id=$1 AND v.server_id=s.server_id),''),
 g.since,g.until_at FROM (SELECT * FROM signin_status WHERE org_id=$1 ORDER BY name LIMIT 100) s LEFT JOIN LATERAL (
 SELECT since,until_at FROM signin_gaps WHERE org_id=s.org_id AND server_id=s.server_id
 ORDER BY since DESC,until_at DESC LIMIT 100
 ) g ON true
 WHERE s.org_id=$1 ORDER BY s.name,g.since DESC`, caller(ctx).orgID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := &apiv1.ListSignInServersResponse{}
	var current *apiv1.SignInServer
	for rows.Next() {
		server := &apiv1.SignInServer{}
		var ahead, limited, heard, oldest, since, until *time.Time
		if err = rows.Scan(&server.ServerId, &server.Name, &server.Silent, &server.Revoked, &ahead, &limited, &heard, &oldest, &server.Received, &server.Stored, &server.Refused, &server.Waiting, &server.Devices, &server.AddedBy, &since, &until); err != nil {
			return nil, err
		}
		if current == nil || current.ServerId != server.ServerId {
			if ahead != nil {
				server.ClockAheadAt = timestamppb.New(*ahead)
			}
			if limited != nil {
				server.LimitedAt = timestamppb.New(*limited)
			}
			if heard != nil {
				server.Heard = timestamppb.New(*heard)
			}
			if oldest != nil {
				server.Oldest = timestamppb.New(*oldest)
			}
			result.Servers = append(result.Servers, server)
			current = server
		}
		if since != nil {
			current.Gaps = append(current.Gaps, &apiv1.SignInGap{Since: timestamppb.New(*since), Until: timestamppb.New(*until)})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	are, err := s.whereServersAre(ctx, senders.SignIn)
	if err != nil {
		return nil, err
	}
	for _, v := range result.GetServers() {
		if on, ok := are[v.GetServerId()]; ok {
			v.Device, v.DeviceProbably = on.device, on.probably
		}
	}
	return connect.NewResponse(result), nil
}

func (s networkSignInService) ListDeviceSignIns(ctx context.Context, req *connect.Request[apiv1.ListDeviceSignInsRequest]) (*connect.Response[apiv1.ListDeviceSignInsResponse], error) {
	org := caller(ctx).orgID
	id, err := resolve(ctx, s.pool, org, req.Msg.GetDeviceId())
	if err != nil {
		return nil, err
	}
	entries, err := nps.Device(ctx, s.pool, org, id)
	if err != nil {
		return nil, err
	}
	result := &apiv1.ListDeviceSignInsResponse{}
	if err = s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM signin_status WHERE org_id=$1 AND silent)`, org).Scan(&result.ReportsMissing); err != nil {
		return nil, err
	}
	if len(entries) > 0 {
		var since, until time.Time
		switch err = s.pool.QueryRow(ctx, `SELECT since,until_at FROM signin_gaps WHERE org_id=$1 ORDER BY until_at DESC,since LIMIT 1`, org).Scan(&since, &until); {
		case err == nil:
			result.Gap = &apiv1.SignInGap{Since: timestamppb.New(since), Until: timestamppb.New(until)}
		case !errors.Is(err, pgx.ErrNoRows):
			return nil, err
		}
	}
	for _, e := range entries {
		result.Entries = append(result.Entries, &apiv1.NetworkSignIn{Kind: e.Kind, Account: e.Account, Last: timestamppb.New(e.Last), Days: e.Days, FullName: e.FullName})
	}
	return connect.NewResponse(result), nil
}

// A cached key skips the guessing limit only. Import always checks the
// current hash under the row lock so revocation takes effect immediately.
func (s *Server) networkSignInAttempt(hash, remote string) func(error) {
	client := clientKey(remote)
	good := s.goodKeys.has(hash, s.now())
	if !good {
		if _, ok := s.scriptTries.take(client, 1); !ok {
			return nil
		}
	}
	return func(result error) {
		if errors.Is(result, pgx.ErrNoRows) {
			s.goodKeys.drop(hash)
			return
		}
		if !good {
			s.scriptTries.giveBack(client, 1)
		}
		if result == nil {
			s.goodKeys.add(hash, s.now())
		}
	}
}
