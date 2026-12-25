package api

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Asking directories about the people who are linked to them, without their passwords. Whoever is disabled there, has
// expired or is gone is out here as well: with their sessions, and with the keys and tokens that they've made.

const (
	// askEvery is how often everybody is asked about, and lookEvery how often there's a look whether it's time.
	askEvery, lookEvery = 15 * time.Minute, time.Minute
	// inARow is how old an answer can be so that another one still counts as the second.
	inARow = 4 * askEvery
	// checksLock lets one of our servers ask at a time. Two at once would count as two answers in a row.
	checksLock int64 = 0x70616e6f_00000203
	// checkTime is how long asking a directory about everybody can take.
	checkTime = 5 * time.Minute
)

// watchDirectories asks for as long as the server runs.
func (s *Server) watchDirectories(ctx context.Context) {
	t := time.NewTicker(lookEvery)
	defer t.Stop()
	for {
		if err := s.checkDirectories(ctx); err != nil && ctx.Err() == nil {
			s.log.ErrorContext(ctx, "couldn't ask the directories about people", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) checkDirectories(ctx context.Context) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("a mistake in Panoptes: %T\n%s", p, debug.Stack())
		}
	}()
	return db.Alone(ctx, s.pool, checksLock, s.checkDue)
}

// checkDue asks the directories whose turn it is.
func (s *Server) checkDue(ctx context.Context) error {
	rows, _ := s.pool.Query(ctx, `SELECT `+directoryColumns+` FROM sign_on_providers WHERE kind = 'ldap' AND off_since IS NULL AND removed_at IS NULL AND (asked_at IS NULL OR asked_at <= $1) ORDER BY provider_id`, s.now().Add(-askEvery))
	due, err := pgx.CollectRows(rows, scanDirectory)
	if err != nil {
		return fmt.Errorf("listing the directories: %w", err)
	}
	for _, d := range due {
		if err := s.checkDirectory(ctx, d); err != nil {
			return err
		}
	}
	return nil
}

// linkedPerson is somebody to ask about. Decided is how often an administrator had decided about them by then.
type linkedPerson struct {
	UserID, Subject string
	Decided         int64
	ByGroup         bool
}

// checkDirectory asks one directory about everybody who has a session, a key or a token, or whose keys pause.
func (s *Server) checkDirectory(ctx context.Context, d *liveDirectory) error {
	ctx, cancel := context.WithTimeout(ctx, checkTime)
	defer cancel()
	began := s.now()
	rows, _ := s.pool.Query(ctx, `
		SELECT u.user_id, u.link_subject, u.decided, u.role_by = 'group' FROM users u WHERE u.org_id = $1 AND u.link_issuer = $2 AND u.disabled_at IS NULL AND (
			-- They could come back at a moment when nobody can say which groups they're in.
			u.role = 'admin' AND u.role_by = 'group' OR
			EXISTS (SELECT 1 FROM sessions s WHERE s.org_id = u.org_id AND s.user_id = u.user_id AND s.expires_at > $3)
			OR EXISTS (SELECT 1 FROM lookup_keys k WHERE k.org_id = u.org_id AND k.created_by = u.user_id AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > $3))
			OR EXISTS (SELECT 1 FROM enrollment_tokens t WHERE t.org_id = u.org_id AND t.created_by = u.user_id AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > $3)
			OR EXISTS (SELECT 1 FROM worker_tokens t WHERE t.org_id = u.org_id AND t.created_by = u.user_id AND t.revoked_at IS NULL AND t.used_at IS NULL AND t.expires_at > $3))
		ORDER BY u.user_id`, d.orgID, d.issuer, began)
	people, err := pgx.CollectRows(rows, pgx.RowToStructByPos[linkedPerson])
	if err != nil {
		return fmt.Errorf("listing who's linked to a directory: %w", err)
	}
	unclear, err := s.askAbout(ctx, d, people, began)
	if errors.Is(err, errChanged) {
		return nil // the next look asks the way it is by then
	}
	if err != nil && ctx.Err() != nil && len(people) == 0 {
		return err
	}
	if err != nil {
		// It throws nobody out. The page and the doctor say since when.
		s.log.WarnContext(ctx, "a directory can't be asked about people, so nobody is shut out here if they are there", "directory", d.name, "error", err)
	}
	if _, err := s.pool.Exec(context.WithoutCancel(ctx), `UPDATE sign_on_providers SET asked_at = $3, unasked_since = CASE WHEN $4 THEN NULL ELSE coalesce(unasked_since, $3) END WHERE org_id = $1 AND provider_id = $2 AND revision = $5`,
		d.orgID, d.id, began, err == nil && unclear == 0, d.revision); err != nil {
		return fmt.Errorf("writing down that a directory was asked: %w", err)
	}
	return nil
}

func (s *Server) askAbout(ctx context.Context, d *liveDirectory, people []linkedPerson, began time.Time) (unclear int, err error) {
	session, err := s.openDirectory(ctx, d)
	if err != nil {
		return 0, err
	}
	defer session.Close()
	for _, p := range people {
		person, err := session.ByID(ctx, p.Subject)
		switch why := directory.WhyOf(err); {
		case err == nil && person.Off:
			err = s.isOut(ctx, d, p, began, "disabled")
		case err == nil:
			var by groupRole
			if p.ByGroup {
				by = s.roleThere(ctx, session, d, person)
			}
			if !person.Known || by.mapped && !by.clear {
				unclear++ // nobody may read whether they're disabled, or which groups they're in
			}
			if by.clear && by.role == "" {
				if err = s.isOut(ctx, d, p, began, inNoGroup); err != nil {
					break
				}
			}
			// Whoever is in none has less than before, too. That counts together with a lower role, before or after it.
			if person.Known || by.clear && by.role == "" {
				err = s.isIn(ctx, d, p, began, person, by)
			}
		case why == directory.NoEntry:
			// A service account that has lost a right gets this too. So the same question has to find anybody else.
			var others bool
			if others, err = session.AnybodyElse(ctx, p.Subject); err != nil {
				return unclear, err
			}
			if others {
				err = s.isOut(ctx, d, p, began, "gone")
			} else {
				unclear++
			}
		case why == directory.NoID, why == directory.NoRight:
			unclear, err = unclear+1, nil
		}
		if err != nil {
			return unclear, err
		}
	}
	return unclear, nil
}

// settle does something about what a directory has said about somebody, if it still counts: not if they've signed in
// since it was asked, if somebody has changed their link, disabled or enabled them, or if the directory is another by now.
func (s *Server) settle(ctx context.Context, d *liveDirectory, p linkedPerson, asked time.Time, do func(tx pgx.Tx, name, role string) error) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The directory first, and then the administrators in the order that every change to users locks them in.
		if err := d.still(ctx, tx); errors.Is(err, errNoDirectory) {
			return errStale
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE org_id = $1 AND (role = 'admin' AND disabled_at IS NULL OR user_id = $2) ORDER BY user_id FOR NO KEY UPDATE`, d.orgID, p.UserID); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		var name, role string
		err := tx.QueryRow(ctx, `SELECT username, role FROM users WHERE org_id = $1 AND user_id = $2 AND link_issuer = $3 AND link_subject = $4 AND disabled_at IS NULL AND NOT owner AND (last_signed_in_at IS NULL OR last_signed_in_at < $5) AND decided = $6`,
			d.orgID, p.UserID, d.issuer, p.Subject, asked, p.Decided).Scan(&name, &role)
		if errors.Is(err, pgx.ErrNoRows) {
			return errStale
		}
		if err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		return do(tx, name, role)
	})
	if errors.Is(err, errStale) {
		return nil
	}
	return err
}

var errStale = errors.New("something else has happened since")

// isIn is for a clear yes. Only that has paused keys go on. If their groups give less than before, that takes two answers
// in a row as well. More comes with the next sign-in, and not here.
func (s *Server) isIn(ctx context.Context, d *liveDirectory, p linkedPerson, asked time.Time, now *directory.Person, by groupRole) error {
	return s.settle(ctx, d, p, asked, func(tx pgx.Tx, name, role string) error {
		if by.clear && levels[by.role] < levels[role] {
			// Already at the first one, what pauses goes on pausing: that they're there isn't a yes to the role.
			if err := s.hasLess(ctx, tx, d, p, asked, &user{orgID: d.orgID, id: p.UserID, name: name, role: role}, by); err != nil {
				return err
			}
			return s.newPasswordThere(ctx, tx, d, p, asked, now)
		}
		if by.mapped && !by.clear {
			return s.newPasswordThere(ctx, tx, d, p, asked, now) // nobody knows which role they'd have
		}
		if by.clear && by.role == role {
			if err := s.giveRole(ctx, tx, &user{orgID: d.orgID, id: p.UserID, name: name, role: role}, by, "host", "", ""); err != nil {
				return err // it can be another group that gives it
			}
		}
		if err := forgetAnswer(ctx, tx, d.orgID, p.UserID); err != nil {
			return err
		}
		n, err := goOn(ctx, tx, d.orgID, p.UserID, role)
		if err != nil {
			return err
		}
		if n > 0 {
			if err := s.writeLogged(ctx, tx, d.orgID, "host", "", "", logged{"user.keys_resumed", p.UserID, name, compare(nil, facts{"keys": number(n), "provider": link(d.issuer)})}); err != nil {
				return err
			}
		}
		return s.newPasswordThere(ctx, tx, d, p, asked, now)
	})
}

// newPasswordThere ends what began before somebody's password was changed in the directory.
func (s *Server) newPasswordThere(ctx context.Context, tx pgx.Tx, d *liveDirectory, p linkedPerson, asked time.Time, now *directory.Person) error {
	changed := now.Changed
	if now.Reset {
		// It doesn't say since when. So it's since the first time that we've seen it, or whoever still gets in there would
		// be thrown out here every time.
		if err := tx.QueryRow(ctx, `
			INSERT INTO sign_on_resets AS r (org_id, user_id, subject, seen_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (org_id, user_id) DO UPDATE SET subject = $3, seen_at = CASE WHEN r.subject = $3 THEN r.seen_at ELSE $4 END
			RETURNING seen_at`, d.orgID, p.UserID, p.Subject, asked).Scan(&changed); err != nil {
			return fmt.Errorf("writing down that a password was reset: %w", err)
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM sign_on_resets WHERE org_id = $1 AND user_id = $2`, d.orgID, p.UserID); err != nil {
		return fmt.Errorf("forgetting that a password was reset: %w", err)
	}
	if changed.IsZero() {
		return nil
	}
	// A password that was changed there ends what began with the old one.
	done, err := tx.Exec(ctx, `DELETE FROM sessions WHERE org_id = $1 AND user_id = $2 AND created_at < $3`, d.orgID, p.UserID, changed)
	if err != nil {
		return fmt.Errorf("ending sessions after a new password: %w", err)
	}
	if done.RowsAffected() > 0 {
		s.log.InfoContext(ctx, "ended sessions, because the password in the directory was changed", "user", p.UserID)
	}
	return nil
}

// hasLess is for an answer that gives somebody a lower role than they have. Two in a row count, for as much as both of them
// say: a viewer and then an editor are two that say "no administrator". What the last one says beyond that is the first again.
func (s *Server) hasLess(ctx context.Context, tx pgx.Tx, d *liveDirectory, p linkedPerson, asked time.Time, u *user, by groupRole) error {
	if by.role != "" {
		// They're there, and in a group. So an answer that they're out isn't followed by another one.
		if _, err := tx.Exec(ctx, `DELETE FROM sign_on_checks WHERE org_id = $1 AND user_id = $2`, d.orgID, p.UserID); err != nil {
			return fmt.Errorf("forgetting an answer: %w", err)
		}
	}
	var before groupRole
	err := tx.QueryRow(ctx, `SELECT role, group_name, group_id FROM sign_on_lower_roles WHERE org_id = $1 AND user_id = $2 AND subject = $3 AND provider_id = $4 AND revision = $5 AND said_at >= $6 AND said_at <= $7`,
		d.orgID, p.UserID, p.Subject, d.id, d.revision, asked.Add(-inARow), asked.Add(-askEvery/2)).Scan(&before.role, &before.group, &before.id)
	second := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("looking up an answer: %w", err)
	}
	if both := before; second {
		if levels[by.role] >= levels[before.role] {
			both = by
		}
		// If both say that they're in none, isOut has shut them out.
		if both.role != "" && levels[both.role] < levels[u.role] {
			if err := s.giveRole(ctx, tx, u, both, "host", "", ""); err != nil {
				return err
			}
			s.log.WarnContext(ctx, "somebody has fewer rights, because of their groups in the directory", "user", p.UserID, "role", both.role)
		}
		if both.role == by.role {
			return forgetLower(ctx, tx, d.orgID, p.UserID)
		}
	}
	// One within the same round is the same answer again: the lock can be lost while somebody still asks.
	if _, err := tx.Exec(ctx, `
		INSERT INTO sign_on_lower_roles AS l (org_id, user_id, said_at, role, subject, provider_id, revision, group_id, group_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $9, $10)
		ON CONFLICT (org_id, user_id) DO UPDATE SET said_at = $3, role = $4, subject = $5, provider_id = $6, revision = $7, group_id = $9, group_name = $10
			WHERE l.said_at <= $8 OR (l.subject, l.provider_id, l.revision) IS DISTINCT FROM ($5, $6, $7)`,
		d.orgID, p.UserID, asked, by.role, p.Subject, d.id, d.revision, asked.Add(-askEvery/2), by.id, by.group); err != nil {
		return fmt.Errorf("writing down an answer: %w", err)
	}
	return nil
}

func forgetLower(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_lower_roles WHERE org_id = $1 AND user_id = $2`, orgID, userID); err != nil {
		return fmt.Errorf("forgetting an answer: %w", err)
	}
	return nil
}

// forgetAnswer forgets whatever a directory has said that takes something from somebody.
func forgetAnswer(ctx context.Context, tx pgx.Tx, orgID, userID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_checks WHERE org_id = $1 AND user_id = $2`, orgID, userID); err != nil {
		return fmt.Errorf("forgetting an answer: %w", err)
	}
	return forgetLower(ctx, tx, orgID, userID)
}

// isOut is for a clear no. The second one in a row counts.
func (s *Server) isOut(ctx context.Context, d *liveDirectory, p linkedPerson, asked time.Time, why string) error {
	return s.settle(ctx, d, p, asked, func(tx pgx.Tx, name, role string) error {
		var first time.Time
		if err := tx.QueryRow(ctx, `
			INSERT INTO sign_on_checks AS c (org_id, user_id, out_since, subject, provider_id, revision) VALUES ($1, $2, $3, $5, $6, $7) ON CONFLICT (org_id, user_id) DO UPDATE SET
				out_since = CASE WHEN c.out_since < $4 OR (c.subject, c.provider_id, c.revision) IS DISTINCT FROM ($5, $6, $7) THEN $3 ELSE c.out_since END, subject = $5, provider_id = $6, revision = $7
			RETURNING out_since`, d.orgID, p.UserID, asked, asked.Add(-inARow), p.Subject, d.id, d.revision).Scan(&first); err != nil {
			return fmt.Errorf("writing down an answer: %w", err)
		}
		// The lock can be lost while somebody still asks. Then there are two answers at once, which are one.
		if asked.Sub(first) < askEvery/2 {
			return nil
		}
		if err := forgetAnswer(ctx, tx, d.orgID, p.UserID); err != nil {
			return err
		}
		return s.shutOutUser(ctx, tx, &user{orgID: d.orgID, id: p.UserID, name: name, role: role}, p.ByGroup, asked, why, d.issuer, doer{kind: "host"})
	})
}

// doer is who the log says has done something: the host, or somebody with their address.
type doer struct{ kind, id, client string }

// shutOutUser is for a clear answer that somebody is out where they come from. Their sessions end, and what they've made pauses, until a
// sign-in lets them back in. The caller has locked them.
func (s *Server) shutOutUser(ctx context.Context, tx pgx.Tx, u *user, byGroup bool, at time.Time, why, issuer string, who doer) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled_at = $3, shut_out_at = $3 WHERE org_id = $1 AND user_id = $2`, u.orgID, u.id, at); err != nil {
		return fmt.Errorf("shutting out a user: %w", err)
	}
	// The version before would let them in again as what they were, without a look at any group. So whoever is an administrator
	// by group isn't one from here on, and is again once a sign-in says so.
	if byGroup && u.role == roleAdmin {
		if err := s.giveRole(ctx, tx, u, groupRole{role: roleViewer}, who.kind, who.id, who.client); err != nil {
			return err
		}
	}
	n, err := pauseKeys(ctx, tx, u.orgID, u.id)
	if err != nil {
		return err
	}
	if err := endSessions(ctx, tx, u.orgID, u.id); err != nil {
		return err
	}
	s.log.WarnContext(ctx, "shut somebody out, because they're out where they sign in", "user", u.id, "why", why, "keys_paused", n)
	return s.writeLogged(ctx, tx, u.orgID, who.kind, who.id, who.client, logged{"user.shut_out", u.id, u.name, compare(nil, facts{"why": why, "keys": number(n), "provider": link(issuer)})})
}
