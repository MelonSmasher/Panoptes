package api

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"golang.org/x/term"

	"github.com/melonsmasher/panoptes/internal/roles"
)

// person is a user, as the command for the owner sees them.
type person struct {
	OrgID, Organization, ID, Name, Role string
	// Issuer is the provider through which they sign in, or empty for a password.
	Issuer          string
	Disabled, Owner bool
}

const personColumns = `u.org_id, o.name, u.user_id, u.username, u.role, coalesce(u.link_issuer, ''), u.disabled_at IS NOT NULL, u.owner FROM users u JOIN organizations o USING (org_id)`

// OwnerPassword is the command that gives the owner another password, or makes somebody else the owner.
// It's for when the owner can't get in any more, or has left. It takes no proof of who's asking: whoever
// can run it can change anything in the database anyway.
//
// name is the username or the ID of whoever is to be the owner, or empty for the one that there is. The
// password comes from in, which shows nothing of it if it's a terminal.
func OwnerPassword(ctx context.Context, env *roles.Env, name string, in io.Reader, out io.Writer) error {
	pool, err := env.DB()
	if err != nil {
		return err
	}
	s, err := New(Config{Pool: pool, Log: env.Log})
	if err != nil {
		return err
	}
	return s.ownerPassword(ctx, name, in, out)
}

func (s *Server) ownerPassword(ctx context.Context, name string, in io.Reader, out io.Writer) error {
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(out, format+"\n", args...) }
	next, before, err := s.nextOwner(ctx, name)
	if err != nil {
		return err
	}
	switch {
	case next.Owner:
		say("%s owns %s.", next.Name, next.Organization)
	case before != nil:
		say("%s will own %s, and %s won't any more. %s stays an administrator.", next.Name, next.Organization, before.Name, before.Name)
	default:
		say("%s will own %s, which has no owner now.", next.Name, next.Organization)
	}
	if next.Disabled {
		say("They're disabled, and can sign in again after this.")
	}
	if next.Issuer != "" {
		say("They sign in through %s now, and with a password after this.", next.Issuer)
	}
	if next.Role != roleAdmin {
		say("They become an administrator.")
	}
	say("The owner types their password here. It needs at least %d characters.", minPassword)
	password, err := readPassword(in, out)
	if err != nil {
		return err
	}
	hash, err := s.passwords.hash(ctx, password)
	if err != nil {
		return err
	}
	var notLogged error
	var revoked int
	if err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) (err error) {
		revoked, notLogged, err = s.becomeOwner(ctx, tx, *next, before, hash)
		return err
	}); err != nil {
		if isFull(err) {
			return fmt.Errorf("the disk with the database is full; make room first, and run this again: %w", err)
		}
		return err
	}
	say("Done. %s can sign in with the new password, and everybody who was signed in as them isn't any more.", next.Name)
	if revoked > 0 {
		say("The directory had shut them out, or hadn't been asked about them yet, so %d of the keys and tokens that they had made paused. These are revoked now. Look at the others too, under Settings.", revoked)
	}
	if notLogged != nil {
		say("This isn't in the log of changes: %v", notLogged)
	}
	return nil
}

// nextOwner finds who's to be the owner, and who is now.
func (s *Server) nextOwner(ctx context.Context, name string) (next, before *person, err error) {
	rows, _ := s.pool.Query(ctx, `SELECT `+personColumns+` WHERE u.removed_at IS NULL ORDER BY u.org_id, u.disabled_at IS NOT NULL, u.user_id`)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[person])
	if err != nil {
		return nil, nil, fmt.Errorf("looking for the owner: %w", err)
	}
	if len(all) == 0 {
		return nil, nil, errors.New("this installation has no users yet; open the web UI to set it up")
	}
	pick := func(is func(person) bool) (found []person) {
		for _, p := range all {
			if is(p) {
				found = append(found, p)
			}
		}
		return found
	}
	var found []person
	if name = strings.TrimSpace(name); name == "" {
		if found = pick(func(p person) bool { return p.Owner }); len(found) == 0 {
			return nil, nil, errors.New("there's no owner; say who it's to be with --user")
		}
	} else if found = pick(func(p person) bool { return !p.Disabled && strings.EqualFold(p.Name, name) }); len(found) == 0 {
		found = pick(func(p person) bool { return p.ID == name || strings.EqualFold(p.Name, name) })
	}
	switch len(found) {
	case 0:
		return nil, nil, fmt.Errorf("there's no user called %q", name)
	case 1:
	default:
		var ids []string
		for _, p := range found {
			ids = append(ids, p.ID)
		}
		return nil, nil, fmt.Errorf("that could be any of %d users; use one of these IDs with --user: %s", len(found), strings.Join(ids, ", "))
	}
	if i := slices.IndexFunc(all, func(p person) bool { return p.OrgID == found[0].OrgID && p.Owner }); i >= 0 {
		before = &all[i]
	}
	return &found[0], before, nil
}

var errMeanwhile = errors.New("somebody changed the users in the meantime, so nothing was done; run it again")

// becomeOwner makes somebody the owner, with a password, as long as the users are what they were when
// whoever runs the command was told what it does. If the log of changes can't be written, that's no reason
// not to do it, and notLogged says why.
//
// Whatever pauses of what they've made is revoked, and how many these are is returned. Nothing would have it go on, and
// whoever runs this may be cleaning up after somebody else has got in.
func (s *Server) becomeOwner(ctx context.Context, tx pgx.Tx, next person, before *person, hash string) (revoked int, notLogged, err error) {
	ids := []string{next.ID}
	if before != nil && before.ID != next.ID {
		ids = append(ids, before.ID)
	}
	// In the order that the web UI's changes lock them in.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE org_id = $1 AND (role = 'admin' AND disabled_at IS NULL OR user_id = ANY ($2)) ORDER BY user_id FOR NO KEY UPDATE`, next.OrgID, ids); err != nil {
		return 0, nil, fmt.Errorf("looking up users: %w", err)
	}
	rows, _ := tx.Query(ctx, `SELECT `+personColumns+` WHERE u.org_id = $1 AND (u.user_id = ANY ($2) OR u.owner)`, next.OrgID, ids)
	now, err := pgx.CollectRows(rows, pgx.RowToStructByPos[person])
	if err != nil {
		return 0, nil, fmt.Errorf("looking up users: %w", err)
	}
	was := []person{next}
	if len(ids) > 1 {
		was = append(was, *before)
	}
	byID := func(a, b person) int { return cmp.Compare(a.ID, b.ID) }
	slices.SortFunc(now, byID)
	slices.SortFunc(was, byID)
	if !slices.Equal(now, was) {
		return 0, nil, errMeanwhile
	}
	for _, sql := range []string{
		`UPDATE users SET owner = false WHERE org_id = $1 AND user_id <> $2 AND owner AND $3 <> ''`,
		`UPDATE users SET owner = true, role = 'admin', role_by = 'hand', role_group = NULL, disabled_at = NULL, shut_out_at = NULL, password_hash = $3, link_issuer = NULL, link_subject = NULL, linked_at = NULL WHERE org_id = $1 AND user_id = $2`,
	} {
		_, err := tx.Exec(ctx, sql, next.OrgID, next.ID, hash)
		var pe *pgconn.PgError
		switch {
		case errors.As(err, &pe) && pe.ConstraintName == "users_username":
			return 0, nil, fmt.Errorf("somebody else is called %s by now; disable that user first", next.Name)
		case errors.As(err, &pe) && pe.ConstraintName == "users_owner":
			return 0, nil, errMeanwhile // there's an owner now, and there wasn't
		case err != nil:
			return 0, nil, fmt.Errorf("changing the owner: %w", err)
		}
	}
	for _, id := range ids {
		if err := endSessions(ctx, tx, next.OrgID, id); err != nil {
			return 0, nil, err
		}
	}
	if revoked, err = revokePaused(ctx, tx, next.OrgID, next.ID, s.now()); err != nil {
		return 0, nil, err
	}
	r, about := logged{"user.password_reset", next.ID, next.Name, nil}, facts{}
	if revoked > 0 {
		about["keys_revoked"] = number(revoked)
	}
	if !next.Owner {
		r.action = "user.made_owner"
		if before != nil {
			about["before"] = before.Name
		}
	}
	if len(about) > 0 {
		r.details = compare(nil, about)
	}
	return revoked, s.writeIfPossible(ctx, tx, next.OrgID, "host", "", "", r), nil
}

// readPassword asks for a new password. On a terminal, it asks twice and shows nothing. Otherwise it
// takes the first line.
func readPassword(in io.Reader, out io.Writer) (string, error) {
	f, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) { //nolint:gosec // a file descriptor
		line, err := bufio.NewReader(io.LimitReader(in, 4<<10)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		return line, checkNew(line)
	}
	ask := func(what string) (string, error) {
		_, _ = fmt.Fprint(out, what+": ")
		typed, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // a file descriptor
		_, _ = fmt.Fprintln(out)
		if err != nil {
			return "", fmt.Errorf("reading the password: %w", err)
		}
		return string(typed), nil
	}
	first, err := ask("New password")
	if err != nil {
		return "", err
	}
	if err := checkNew(first); err != nil {
		return "", err
	}
	second, err := ask("Again")
	if err != nil {
		return "", err
	}
	if first != second {
		return "", errors.New("those were two different passwords, so nothing was done")
	}
	return first, nil
}
