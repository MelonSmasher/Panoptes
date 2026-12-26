package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

type userService struct{ *Server }

// timestamp is for columns that can be NULL.
func timestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil || t.IsZero() {
		return nil
	}
	return timestamppb.New(*t)
}

const userColumns = `user_id, username, role, created_at, last_signed_in_at, disabled_at IS NOT NULL, owner, coalesce(link_issuer, ''), linked_at, ` + shutOutByProvider + `, ` + pausedOf + `, role_by = 'group', ` + waitingForAdmin + `,
	` + groupsThere

func scanUser(row pgx.Row) (*apiv1.User, error) {
	u := &apiv1.User{}
	var role string
	var created time.Time
	var signedIn, linked *time.Time
	var issuer string
	err := row.Scan(&u.UserId, &u.Username, &role, &created, &signedIn, &u.Disabled, &u.Owner, &issuer, &linked, &u.ShutOut, &u.Paused, &u.RoleByGroup, &u.TakeAdmin, &u.GroupsThere)
	u.Link = linkOf(issuer, linked)
	u.Role, u.CreatedAt, u.LastSignedInAt = roleNames[role], timestamp(&created), timestamp(signedIn)
	u.Revision = roleRevision(role, u.RoleByGroup)
	return u, err
}

func roleRevision(role string, byGroup bool) string { return revisionOf(role, byGroup) }

// ListUsers implements the service.
func (s userService) ListUsers(ctx context.Context, _ *connect.Request[apiv1.ListUsersRequest]) (*connect.Response[apiv1.ListUsersResponse], error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+userColumns+` FROM users WHERE org_id = $1 AND removed_at IS NULL ORDER BY disabled_at IS NOT NULL, lower(username), user_id`, caller(ctx).orgID)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	users, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*apiv1.User, error) { return scanUser(row) })
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	waiting, err := s.waitingPeople(ctx, caller(ctx).orgID)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.ListUsersResponse{Users: users, Waiting: waiting}), nil
}

// CreateUser implements the service.
func (s userService) CreateUser(ctx context.Context, req *connect.Request[apiv1.CreateUserRequest]) (*connect.Response[apiv1.CreateUserResponse], error) {
	r, who := req.Msg, caller(ctx)
	name, err := checkUsername(r.GetUsername())
	if err != nil {
		return nil, err
	}
	u := user{orgID: who.orgID, id: db.NewID(), name: name}
	if u.role = roleCalled(r.GetRole()); u.role == "" {
		return nil, errNoRole
	}
	if err := checkNew(r.GetPassword()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	hash, err := s.passwords.hash(ctx, r.GetPassword())
	if err != nil {
		return nil, err
	}
	now := s.now()
	if err := s.writeUsers(ctx, "", func(tx pgx.Tx) error {
		if err := addUser(ctx, tx, u, hash, now); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"user.created", u.id, u.name, compare(nil, facts{"role": u.role})})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "created a user", "user", u.id, "role", u.role, "by", who.id)
	return connect.NewResponse(&apiv1.CreateUserResponse{User: &apiv1.User{
		UserId: u.id, Username: u.name, Role: roleNames[u.role], CreatedAt: timestamp(&now),
	}}), nil
}

var (
	errNoUser = refuse(connect.CodeNotFound, "there's no such user")
	errNoRole = refuse(connect.CodeInvalidArgument, "a user has to be a viewer, an editor or an administrator")
	// Or an administrator by group could stay one after they've left it.
	errOwnRole = refuse(connect.CodeFailedPrecondition, "your groups in the directory decide about your role, and only another administrator can change that")
	errOwner   = refuse(connect.CodeFailedPrecondition, "this is the owner, whom only the command panoptes owner-password on the server can change")
)

// writeUsers is write for a change to the users. All of an organization's take turns. It locks one user on
// top of the administrators, whoever that is.
func (s *Server) writeUsers(ctx context.Context, userID string, fn func(tx pgx.Tx) error) error {
	return s.writeLocked(ctx, func(tx pgx.Tx) error { return s.lockUsers(ctx, tx, userID) }, fn)
}

// lockUsers locks all of the administrators, because whether one may go depends on the others, and one user.
func (s *Server) lockUsers(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := tx.Exec(ctx, `
		SELECT 1 FROM users WHERE org_id = $1 AND (role = 'admin' AND disabled_at IS NULL OR user_id = $2)
		ORDER BY user_id FOR NO KEY UPDATE`, caller(ctx).orgID, userID); err != nil {
		return fmt.Errorf("looking up a user: %w", err)
	}
	return nil
}

// forgetAnswers is for whenever somebody decides about a user: what a directory said before doesn't count any more, and
// neither does an answer that's still on its way.
func forgetAnswers(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	if err := forgetAnswer(ctx, tx, orgID, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET decided = decided + 1 WHERE org_id = $1 AND user_id = $2`, orgID, userID); err != nil {
		return fmt.Errorf("noting a decision about a user: %w", err)
	}
	return nil
}

// other returns a user to change, who has to be among those who can sign in, and can't be the owner.
func other(ctx context.Context, tx pgx.Tx, orgID, userID string) (*user, error) {
	u, disabled, _, err := anyOther(ctx, tx, orgID, userID)
	if err == nil && disabled {
		return nil, errNoUser
	}
	return u, err
}

// anyOther is other for somebody who may be disabled. shutOut means that the provider did that.
func anyOther(ctx context.Context, tx pgx.Tx, orgID, userID string) (u *user, disabled, shutOut bool, err error) {
	u = &user{orgID: orgID, id: userID}
	err = tx.QueryRow(ctx, `SELECT username, role, owner, coalesce(link_issuer, ''), disabled_at IS NOT NULL, `+shutOutByProvider+` FROM users WHERE org_id = $1 AND user_id = $2 AND removed_at IS NULL`, orgID, userID).
		Scan(&u.name, &u.role, &u.owner, &u.issuer, &disabled, &shutOut)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, false, false, errNoUser
	case err != nil:
		return nil, false, false, fmt.Errorf("looking up a user: %w", err)
	case u.owner:
		return nil, false, false, errOwner
	}
	return u, disabled, shutOut, nil
}

// notTheLast makes sure that there's another administrator.
func notTheLast(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	var others int
	if err := tx.QueryRow(ctx, `
		SELECT count(*) FROM users WHERE org_id = $1 AND role = 'admin' AND disabled_at IS NULL AND user_id <> $2`,
		orgID, userID).Scan(&others); err != nil {
		return fmt.Errorf("counting administrators: %w", err)
	}
	if others == 0 {
		return refuse(connect.CodeFailedPrecondition, "this is the only administrator")
	}
	return nil
}

// SetUserRole implements the service.
func (s userService) SetUserRole(ctx context.Context, req *connect.Request[apiv1.SetUserRoleRequest]) (*connect.Response[apiv1.SetUserRoleResponse], error) {
	who, id, role := caller(ctx), req.Msg.GetUserId(), roleCalled(req.Msg.GetRole())
	if req.Msg.GetByGroup() {
		return s.leaveRoleToGroups(ctx, id, req.Msg.GetRevision())
	}
	if role == "" {
		return nil, errNoRole
	}
	resp := &apiv1.SetUserRoleResponse{}
	err := s.writeUsers(ctx, id, func(tx pgx.Tx) error {
		was, err := other(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		// Taking rights away never asks. The other way round, they'd be there for longer than this session.
		// And whoever has it by group keeps it after this, whatever becomes of the group.
		var by string
		if err := tx.QueryRow(ctx, `SELECT role_by FROM users WHERE org_id = $1 AND user_id = $2`, who.orgID, id).Scan(&by); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		if err := unchanged(req.Msg.GetRevision(), roleRevision(was.role, by == "group")); err != nil {
			return err
		}
		if by == "group" && id == who.id {
			return errOwnRole
		}
		if err := s.asksIf(ctx, levels[role] > levels[was.role] || by == "group", "deciding about somebody's role"); err != nil {
			return err
		}
		if was.role == roleAdmin && role != roleAdmin {
			if err := notTheLast(ctx, tx, who.orgID, id); err != nil {
				return err
			}
		}
		if resp.User, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET role = $3, role_by = 'hand', role_group = NULL WHERE org_id = $1 AND user_id = $2 RETURNING `+userColumns, who.orgID, id, role)); err != nil {
			return fmt.Errorf("changing a user's role: %w", err)
		}
		// What their groups said before doesn't count any more.
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if role == roleAdmin {
			if n, err := regainAdmin(ctx, tx, who.orgID, id); err != nil {
				return err
			} else if n > 0 {
				if err := s.record(ctx, tx, logged{"user.keys_resumed", id, was.name, compare(nil, facts{"keys": number(n)})}); err != nil {
					return err
				}
			}
		}
		if resp.Left, err = s.revokeAccess(ctx, tx, who.orgID, id, req.Msg.GetRevokeIds()); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "user.role_changed", id, was.name, facts{"role": was.role, "by": by}, facts{"role": role, "by": "hand"})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "changed a user's role", "user", id, "role", role, "by", who.id)
	return connect.NewResponse(resp), nil
}

func endSessions(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE org_id = $1 AND user_id = $2`, orgID, userID); err != nil {
		return fmt.Errorf("ending a user's sessions: %w", err)
	}
	return nil
}

// ResetPassword implements the service.
func (s userService) ResetPassword(ctx context.Context, req *connect.Request[apiv1.ResetPasswordRequest]) (*connect.Response[apiv1.ResetPasswordResponse], error) {
	who, id := caller(ctx), req.Msg.GetUserId()
	if err := checkNew(req.Msg.GetNewPassword()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	hash, err := s.passwords.hash(ctx, req.Msg.GetNewPassword())
	if err != nil {
		return nil, err
	}
	err = s.writeUsers(ctx, id, func(tx pgx.Tx) error {
		u, err := other(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if u.issuer != "" {
			return errNoPassword
		}
		if err := s.record(ctx, tx, logged{"user.password_reset", id, u.name, nil}); err != nil {
			return err
		}
		if err := setPassword(ctx, tx, who.orgID, id, hash); err != nil {
			return err
		}
		return endSessions(ctx, tx, who.orgID, id)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "reset a password", "user", id, "by", who.id)
	return connect.NewResponse(&apiv1.ResetPasswordResponse{}), nil
}

// RemoveLink implements the service.
func (s userService) RemoveLink(ctx context.Context, req *connect.Request[apiv1.RemoveLinkRequest]) (*connect.Response[apiv1.RemoveLinkResponse], error) {
	who, id := caller(ctx), req.Msg.GetUserId()
	if err := checkNew(req.Msg.GetNewPassword()); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	hash, err := s.passwords.hash(ctx, req.Msg.GetNewPassword())
	if err != nil {
		return nil, err
	}
	resp := &apiv1.RemoveLinkResponse{}
	err = s.writeUsers(ctx, id, func(tx pgx.Tx) error {
		// Also of somebody who's disabled, and they stay that. Without the link, no provider could let them in
		// again, so it's up to an administrator from now on.
		u, disabled, _, err := anyOther(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if u.issuer == "" {
			return refuse(connect.CodeFailedPrecondition, "this user signs in with a password already")
		}
		if err := s.roleWithoutGroups(ctx, tx, u, roleCalled(req.Msg.GetRole()), req.Msg.GetRevision()); err != nil {
			return err
		}
		if err := s.record(ctx, tx, logged{"user.link_removed", id, u.name, compare(nil, facts{"provider": link(u.issuer)})}); err != nil {
			return err
		}
		if err := setPassword(ctx, tx, who.orgID, id, hash); err != nil {
			return err
		}
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET shut_out_at = NULL WHERE org_id = $1 AND user_id = $2 AND shut_out_at IS NOT NULL`, who.orgID, id); err != nil {
			return fmt.Errorf("removing a link: %w", err)
		}
		// Of somebody who's disabled, they go on once they're enabled.
		if !disabled {
			if err := s.goOnWithoutDirectory(ctx, tx, who.orgID, id, u.name); err != nil {
				return err
			}
		}
		if err := endSessions(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if resp.User, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE org_id = $1 AND user_id = $2`, who.orgID, id)); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed a link", "user", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// roleWithoutGroups gives somebody the role that an administrator has chosen for them, now that no group decides about it.
func (s *Server) roleWithoutGroups(ctx context.Context, tx pgx.Tx, u *user, role, revision string) error {
	var byGroup bool
	if err := tx.QueryRow(ctx, `SELECT role_by = 'group' FROM users WHERE org_id = $1 AND user_id = $2`, u.orgID, u.id).Scan(&byGroup); err != nil {
		return fmt.Errorf("looking up a user: %w", err)
	}
	if err := unchanged(revision, roleRevision(u.role, byGroup)); err != nil {
		return err
	}
	switch {
	case byGroup && u.id == caller(ctx).id:
		return errOwnRole
	case byGroup && role == "":
		return refuse(connect.CodeInvalidArgument, "their role came from a group; choose the one that they have from now on")
	case !byGroup && role != "":
		return refuse(connect.CodeInvalidArgument, "their role doesn't come from a group; change it by itself")
	case !byGroup:
		return nil
	}
	if err := s.asksIf(ctx, levels[role] > levels[u.role], "giving somebody more rights"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET role = $3, role_by = 'hand', role_group = NULL WHERE org_id = $1 AND user_id = $2`, u.orgID, u.id, role); err != nil {
		return fmt.Errorf("changing a user's role: %w", err)
	}
	return s.recordChange(ctx, tx, "user.role_changed", u.id, u.name, facts{"role": u.role, "by": "group"}, facts{"role": role, "by": "hand"})
}

// DisableUser implements the service.
func (s userService) DisableUser(ctx context.Context, req *connect.Request[apiv1.DisableUserRequest]) (*connect.Response[apiv1.DisableUserResponse], error) {
	who, id := caller(ctx), req.Msg.GetUserId()
	resp := &apiv1.DisableUserResponse{}
	err := s.writeUsers(ctx, id, func(tx pgx.Tx) error {
		// If the provider has shut them out already, it's the administrator's doing from now on: the provider
		// can't let them in again.
		u, disabled, shutOut, err := anyOther(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if disabled && !shutOut {
			return errNoUser
		}
		if err := s.record(ctx, tx, logged{"user.disabled", id, u.name, nil}); err != nil {
			return err
		}
		if u.role == roleAdmin && !disabled {
			if err := notTheLast(ctx, tx, who.orgID, id); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET disabled_at = coalesce(disabled_at, $3), shut_out_at = NULL WHERE org_id = $1 AND user_id = $2`, who.orgID, id, s.now()); err != nil {
			return fmt.Errorf("disabling a user: %w", err)
		}
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if resp.Left, err = s.revokeAccess(ctx, tx, who.orgID, id, req.Msg.GetRevokeIds()); err != nil {
			return err
		}
		return endSessions(ctx, tx, who.orgID, id)
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "disabled a user", "user", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// EnableUser implements the service.
func (s userService) EnableUser(ctx context.Context, req *connect.Request[apiv1.EnableUserRequest]) (*connect.Response[apiv1.EnableUserResponse], error) {
	who, id := caller(ctx), req.Msg.GetUserId()
	var u *apiv1.User
	err := s.writeUsers(ctx, id, func(tx pgx.Tx) (err error) {
		if u, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE org_id = $1 AND user_id = $2 AND removed_at IS NULL`, who.orgID, id)); err != nil {
			return err
		}
		if !u.GetDisabled() {
			leaveOut(ctx)
			return nil
		}
		if !isDirectory(u.GetLink().GetIssuer()) {
			if err := s.goOnWithoutDirectory(ctx, tx, who.orgID, id, u.GetUsername()); err != nil {
				return err
			}
		}
		if u, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET disabled_at = NULL, shut_out_at = NULL WHERE org_id = $1 AND user_id = $2 RETURNING `+userColumns, who.orgID, id)); err != nil {
			return err
		}
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.record(ctx, tx, logged{"user.enabled", id, u.GetUsername(), compare(nil, facts{"role": roleCalled(u.GetRole())})})
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, errNoUser
	case isDuplicate(err):
		return nil, refuse(connect.CodeAlreadyExists, "somebody else has that username by now; disable that user first")
	case err != nil:
		return nil, fmt.Errorf("enabling a user: %w", err)
	}
	s.log.InfoContext(ctx, "enabled a user", "user", id, "by", who.id)
	return connect.NewResponse(&apiv1.EnableUserResponse{User: u}), nil
}

// removedName is what the name of somebody ends with who was removed. No username can have a space, so nobody else is called that.
const removedName = " (removed)"

// RemoveUser implements the service.
func (s userService) RemoveUser(ctx context.Context, req *connect.Request[apiv1.RemoveUserRequest]) (*connect.Response[apiv1.RemoveUserResponse], error) {
	who, id := caller(ctx), req.Msg.GetUserId()
	err := s.writeUsers(ctx, id, func(tx pgx.Tx) error {
		u, disabled, _, err := anyOther(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if !disabled {
			return refuse(connect.CodeFailedPrecondition, "%s can still sign in; disable the account first", u.name)
		}
		// A row for each, and all of them count as the one change below: there can be thousands.
		part := func(ctx context.Context, tx pgx.Tx, r logged) error {
			return s.writeLogged(ctx, tx, who.orgID, "user", who.id, ctx.Value(progressKey{}).(*inProgress).client, r)
		}
		// Nobody who's disabled makes any more, so this comes to an end.
		left, err := userAccess(ctx, tx, who.orgID, id)
		for err == nil && len(left) > 0 {
			var ids []string
			for _, a := range left[:min(len(left), maxRevoked)] {
				ids = append(ids, a.GetId())
			}
			left, err = s.revokeWith(ctx, tx, who.orgID, id, ids, part)
		}
		if err != nil {
			return err
		}
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if err := endSessions(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		// Nobody else could ever see these, and no alert rule goes by one.
		if _, err := tx.Exec(ctx, `DELETE FROM saved_searches WHERE org_id = $1 AND owner_id = $2 AND NOT shared`, who.orgID, id); err != nil {
			return fmt.Errorf("deleting the searches of a user: %w", err)
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET removed_at = $3, username = username || $4, password_hash = NULL, link_issuer = NULL, link_subject = NULL, linked_at = NULL, shut_out_at = NULL,
				role_by = 'hand', role_group = NULL WHERE org_id = $1 AND user_id = $2`, who.orgID, id, s.now(), removedName); err != nil {
			return fmt.Errorf("removing a user: %w", err)
		}
		return s.record(ctx, tx, logged{"user.removed", id, u.name, nil})
	})
	if err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "removed a user", "user", id, "by", who.id)
	return connect.NewResponse(&apiv1.RemoveUserResponse{}), nil
}
