package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
)

const (
	// confirmedFor is how long it counts that somebody has confirmed who they are.
	confirmedFor = 10 * time.Minute
	// clocksApart is how much the clocks of two servers can differ. What's further ahead was written while a
	// clock was wrong, and could count for years.
	clocksApart = 10 * time.Second
	// providerAhead is how much the clock of the provider can be ahead of this one. That one isn't ours.
	providerAhead = time.Minute
)

// confirmed reports whether whoever makes this request has just confirmed who they are.
func (u user) confirmed(now time.Time) bool {
	since := now.Sub(u.confirmedAt)
	return since < confirmedFor && since >= -clocksApart
}

// confirmationNeeded is what a call answers if they haven't. why is what they're doing.
func (u user) confirmationNeeded(why string) error {
	with, takes := apiv1.ConfirmationNeeded_WITH_PASSWORD, "your password again"
	switch {
	case isDirectory(u.issuer):
		with, takes = apiv1.ConfirmationNeeded_WITH_DIRECTORY, "your password in the directory again"
	case u.issuer != "":
		with, takes = apiv1.ConfirmationNeeded_WITH_PROVIDER, "a fresh sign-in at "+strings.TrimPrefix(link(u.issuer).host(), "https://")
	}
	err := connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%s takes %s", why, takes))
	if detail, problem := connect.NewErrorDetail(&apiv1.ConfirmationNeeded{With: with}); problem == nil {
		err.AddDetail(detail)
	}
	return err
}

var errWrongPassword = refuse(connect.CodePermissionDenied, "the current password is wrong")

// checkPassword checks the password of whoever is signed in, and returns the hash that it was checked
// against. A session that somebody left open mustn't be a way to guess it, so wrong ones count as they do for
// signing in, and are in the log. They count for the session: whoever has stolen one could use up the tries of
// its owner otherwise, who couldn't even change the password then. giveBack is for when everything has worked.
func (s *Server) checkPassword(ctx context.Context, client, password string) (stored string, giveBack func(), err error) {
	who := caller(ctx)
	if who.issuer != "" {
		return "", nil, errNoPassword
	}
	if password == "" {
		return "", nil, refuse(connect.CodeInvalidArgument, "it takes the current password")
	}
	if giveBack, err = s.try(client, "session "+who.sessionID); err != nil {
		s.failed.add(map[account]int{{who.orgID, who.id, who.name, true}: 1}, 0)
		return "", nil, err
	}
	if err := s.pool.QueryRow(ctx, `SELECT coalesce(password_hash, '') FROM users WHERE org_id = $1 AND user_id = $2`, who.orgID, who.id).Scan(&stored); err != nil {
		return "", nil, fmt.Errorf("looking up a user: %w", err)
	}
	ok, _, err := s.passwords.verify(ctx, password, stored)
	if err != nil {
		return "", nil, fmt.Errorf("checking a password: %w", err)
	}
	if !ok {
		s.log.WarnContext(ctx, "somebody who's signed in doesn't know the password", "from", client, "user", who.id)
		s.signInFailed(ctx, account{who.orgID, who.id, who.name, true}, client)
		return "", nil, errWrongPassword
	}
	return stored, giveBack, nil
}

// nowConfirmed notes that somebody at this session has just confirmed who they are. It counts for whoever gets
// the cookie that it returns, and not for others who have the session's: a copy of that one may be with a
// thief, who only has to wait.
func (s *Server) nowConfirmed(ctx context.Context, tx pgx.Tx, orgID, sessionID string, at time.Time) (*http.Cookie, error) {
	token, hash := newToken()
	done, err := tx.Exec(ctx, `UPDATE sessions SET confirmed_at = $3, confirmed_by = $4 WHERE org_id = $1 AND session_id = $2`, orgID, sessionID, at, hash)
	if err != nil {
		return nil, fmt.Errorf("noting who has confirmed who they are: %w", err)
	}
	if done.RowsAffected() == 0 {
		return nil, errSignedOut // in another tab, for one, since this call began
	}
	return cookie(confirmedCookie, token, confirmedFor), nil
}

// confirmedWith notes that whoever is signed in has just confirmed who they are, with a password that
// checkPassword has checked. stored is what it returned. The cookie is for them.
func (s *Server) confirmedWith(ctx context.Context, stored string) (c *http.Cookie, err error) {
	who := caller(ctx)
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		if err := lockPassword(ctx, tx, who.orgID, who.id, stored); err != nil {
			return err
		}
		c, err = s.nowConfirmed(ctx, tx, who.orgID, who.sessionID, s.now())
		return err
	})
	if errors.Is(err, errOldPassword) {
		return nil, errWrongPassword
	}
	return c, err
}

// Confirm implements the service.
func (s sessionService) Confirm(ctx context.Context, req *connect.Request[apiv1.ConfirmRequest]) (*connect.Response[apiv1.ConfirmResponse], error) {
	if who := caller(ctx); isDirectory(who.issuer) {
		c, err := s.confirmInDirectory(ctx, who, clientKey(req.Peer().Addr), req.Msg.GetCurrentPassword())
		if err != nil {
			return nil, err
		}
		resp := connect.NewResponse(&apiv1.ConfirmResponse{})
		setCookies(resp.Header(), c)
		return resp, nil
	}
	stored, giveBack, err := s.checkPassword(ctx, clientKey(req.Peer().Addr), req.Msg.GetCurrentPassword())
	if err != nil {
		return nil, err
	}
	c, err := s.confirmedWith(ctx, stored)
	if err != nil {
		return nil, err
	}
	giveBack()
	resp := connect.NewResponse(&apiv1.ConfirmResponse{})
	setCookies(resp.Header(), c)
	return resp, nil
}

// confirmInDirectory is confirming for somebody whose password is in a directory. It only counts if they're still linked
// to the same one by the time that it has answered.
func (s *Server) confirmInDirectory(ctx context.Context, who user, client, password string) (c *http.Cookie, err error) {
	p, err := s.provesAgain(ctx, who, client, password)
	if err != nil {
		return nil, err
	}
	less := false
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := p.d.still(ctx, tx); err != nil {
			return err
		}
		var same, byGroup bool
		var role string
		if err := tx.QueryRow(ctx, `SELECT coalesce(link_issuer = $3, false) AND disabled_at IS NULL, role_by = 'group', role FROM users WHERE org_id = $1 AND user_id = $2 FOR NO KEY UPDATE`, who.orgID, who.id, p.d.issuer).Scan(&same, &byGroup, &role); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		if !same {
			return errSignedOut
		}
		// The directory has just said that they have less by now. Confirming would let them do something that lasts longer than
		// that role, such as making another administrator.
		if byGroup && p.role.clear && levels[p.role.role] < levels[role] {
			less = true
			// With their password, there's no clearer answer, so it doesn't take a second one as when nobody is there. It counts in
			// every browser and for every key, as in confirmThere.
			now := user{orgID: who.orgID, id: who.id, name: who.name, role: role}
			if p.role.role == "" {
				return s.shutOutUser(ctx, tx, &now, true, s.now(), inNoGroup, p.d.issuer, doer{"user", who.id, client})
			}
			if err := s.giveRole(ctx, tx, &now, p.role, "user", who.id, client); err != nil {
				return err
			}
			return endSessions(ctx, tx, who.orgID, who.id)
		}
		c, err = s.nowConfirmed(ctx, tx, who.orgID, who.sessionID, s.now())
		return err
	})
	if err == nil && less {
		s.log.WarnContext(ctx, "somebody's groups in the directory give them less than they have here, so they can't confirm anything and have to sign in again", "user", who.id)
		return nil, refuse(connect.CodeFailedPrecondition, "your groups in the directory give you fewer rights by now; sign in again, and you have those")
	}
	return c, err
}

var (
	errHasPassword   = refuse(connect.CodeFailedPrecondition, "you sign in with a password here, so confirm it with that")
	errCantConfirm   = refuse(connect.CodeFailedPrecondition, "your provider can't ask again who you are, so this takes a password here; another administrator can give you one under People")
	errOtherProvider = refuse(connect.CodeFailedPrecondition, "you sign in through a provider that isn't in the settings here any more; the owner or an administrator can give you a password")
)

// StartConfirm implements the service.
func (s sessionService) StartConfirm(ctx context.Context, req *connect.Request[apiv1.StartConfirmRequest]) (*connect.Response[apiv1.StartConfirmResponse], error) {
	who := caller(ctx)
	if who.issuer == "" || isDirectory(who.issuer) {
		return nil, errHasPassword
	}
	p, err := s.signOnAt(ctx, who.issuer)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, errOtherProvider
	}
	if p.settings != nil && !p.settings.confirms() {
		return nil, errCantConfirm
	}
	address, c, err := s.setOut(ctx, clientKey(req.Peer().Addr), pathHere(req.Msg.GetReturnTo()), toConfirm, who, p)
	if err != nil {
		return nil, err
	}
	resp := connect.NewResponse(&apiv1.StartConfirmResponse{Url: address})
	setCookies(resp.Header(), c)
	return resp, nil
}

// longAgo is when somebody confirmed who they are if nobody knows when, or if it can't be true.
var longAgo = time.Unix(0, 0)

// provedAt returns when somebody has proved to the provider who they are. That isn't when they come back:
// whoever is signed in there can come back without being asked for anything.
func provedAt(id *signon.Identity, now time.Time) time.Time {
	switch ahead := id.SignedInAt.Sub(now); {
	case id.SignedInAt.IsZero(), ahead > providerAhead:
		return longAgo
	case ahead > 0:
		return now
	}
	return id.SignedInAt
}

// confirmThere notes that whoever began a trip has just proved to the provider who they are. It takes the
// same person, and a provider that says when that was. The cookie is for the browser that has come back, which
// is the one that went.
func (s *Server) confirmThere(ctx context.Context, t trip, id *signon.Identity, client string, p *signOn) (end string, c *http.Cookie, err error) {
	now, said := s.now(), p.role(id)
	at := provedAt(id, now)
	who := account{org: t.orgID, signedIn: true}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		if err := p.still(ctx, tx); err != nil {
			return err
		}
		var same, byGroup bool
		var role string
		err = tx.QueryRow(ctx, `
			SELECT u.role_by = 'group', u.role, u.user_id, u.username, u.link_issuer IS NOT DISTINCT FROM $5 AND u.link_subject IS NOT DISTINCT FROM $6
			FROM sessions s JOIN users u USING (org_id, user_id) WHERE s.org_id = $1 AND s.session_id = $2 AND s.expires_at > $3 AND s.last_used_at > $4 AND u.disabled_at IS NULL FOR NO KEY UPDATE OF u`,
			t.orgID, t.sessionID, now, now.Add(-sessionIdle), id.Issuer, id.Subject).Scan(&byGroup, &role, &who.id, &who.name, &same)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			end = endSignedOut
			return nil
		case err != nil:
			return fmt.Errorf("looking up a session: %w", err)
		case !same:
			end = endAnother
			return nil
		case byGroup && said.mapped && !said.clear:
			end = endUnclear // as at a sign-in
			return nil
		case byGroup && said.clear && said.role == "":
			end = endNoGroup
			return s.shutOutUser(ctx, tx, &user{orgID: t.orgID, id: who.id, name: who.name, role: role}, true, now, inNoGroup, id.Issuer, doer{"user", who.id, client})
		case byGroup && said.clear && levels[said.role] < levels[role]:
			// Nobody can ask a provider later. So this counts right away, in every session and for every key, whether they've just signed in
			// there or not. Confirming would let them do something that lasts longer than their role.
			end = endFewer
			if err := s.giveRole(ctx, tx, &user{orgID: t.orgID, id: who.id, name: who.name, role: role}, said, "user", who.id, client); err != nil {
				return err
			}
			return endSessions(ctx, tx, t.orgID, who.id)
		case now.Sub(at) >= confirmedFor:
			end = endNotFresh
			return nil
		}
		end = endConfirmed
		c, err = s.nowConfirmed(ctx, tx, t.orgID, t.sessionID, at)
		return err
	})
	if errors.Is(err, errSignedOut) {
		return endSignedOut, nil, nil
	}
	if err != nil {
		return "", nil, err
	}
	switch end {
	case endAnother:
		s.log.WarnContext(ctx, "somebody who's signed in came back from the provider as somebody else", "from", client, "user", who.id)
		s.signInFailed(ctx, who, client)
	case endUnclear:
		s.log.WarnContext(ctx, "the provider didn't say which groups somebody is in, so they can't confirm who they are: their role is by group", "from", client, "user", who.id)
	case endNoGroup, endFewer:
		s.log.WarnContext(ctx, "somebody's groups at the provider give them less than they had here, so they have less now and have to sign in again", "from", client, "user", who.id)
	case endNotFresh:
		why := "it let them through without asking who they are, though it was told to ask"
		switch {
		case id.SignedInAt.IsZero():
			why = "it doesn't say when they signed in: its ID tokens have no auth_time"
		case at.Equal(longAgo):
			why = "it says that they signed in at a time that's still ahead: one of the clocks is wrong"
		}
		s.log.WarnContext(ctx, "the provider doesn't show that somebody has just signed in there, so they can't confirm who they are", "why", why, "from", client, "user", who.id)
	}
	return end, c, nil
}
