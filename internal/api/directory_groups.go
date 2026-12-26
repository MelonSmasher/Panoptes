package api

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Roles that come from a directory's groups. Somebody has one by hand or by group. By hand wins, and nothing here
// touches it. By group, a sign-in can give more or less, and the check in between only less. An answer that isn't clear
// does neither.

// groupRole is what a directory's groups say about somebody.
type groupRole struct {
	// mapped means that any group gives a role there, and clear that the directory has said which of them somebody is in.
	mapped, clear bool
	// role is the highest that these give, and group and id say which one does. All are empty if none does.
	role, group, id string
}

// givesRole reports whether a group gives its role. For administrators, it takes a switch of its own.
func givesRole(m directory.Mapping) bool { return m.Role != roleAdmin || m.Administrators }

func highest(all []directory.Mapping, in []string) (role, group, id string) {
	for _, m := range all {
		if givesRole(m) && slices.Contains(in, m.ID) && (role == "" || levels[m.Role] > levels[role]) {
			role, group, id = m.Role, m.Name, m.ID
		}
	}
	return role, group, id
}

// roleThere asks which role somebody's groups give.
func (s *Server) roleThere(ctx context.Context, session *directory.Session, d *liveDirectory, p *directory.Person) groupRole {
	if len(d.config.Groups) == 0 {
		return groupRole{}
	}
	ids := make([]string, len(d.config.Groups))
	for i, m := range d.config.Groups {
		ids[i] = m.ID
	}
	in, err := session.In(ctx, p, ids)
	if err != nil {
		s.log.WarnContext(ctx, "a directory doesn't say clearly which groups somebody is in, so their role stays as it is", "directory", d.name, "person", p.ID, "error", err)
		return groupRole{mapped: true}
	}
	r := groupRole{mapped: true, clear: true}
	r.role, r.group, r.id = highest(d.config.Groups, in)
	return r
}

// letInByGroup makes a user of somebody who's new here, because they're in a group that gives a role.
func (s *Server) letInByGroup(ctx context.Context, tx pgx.Tx, orgID string, id *signon.Identity, r groupRole, client string) (user, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, peopleLock); err != nil {
		return user{}, fmt.Errorf("waiting for a turn: %w", err)
	}
	var known, owned bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE link_issuer = $1 AND link_subject = $2 AND org_id = $3), EXISTS (SELECT 1 FROM users WHERE owner AND org_id = $3)`, id.Issuer, id.Subject, orgID).Scan(&known, &owned); err != nil {
		return user{}, fmt.Errorf("looking up a user: %w", err)
	}
	if known {
		return user{}, errAgain
	}
	if !owned {
		return user{}, errors.New("there's no owner, who could always get in with a password")
	}
	name, err := freeName(ctx, tx, &apiv1.Identity{Username: id.Username, Name: id.Name, Email: id.Email})
	if err != nil {
		return user{}, err
	}
	u := user{orgID: orgID, id: db.NewID(), name: name, role: r.role}
	_, err = tx.Exec(ctx, `INSERT INTO users (org_id, user_id, username, role, role_by, role_group, link_issuer, link_subject, linked_at, created_at) VALUES ($1, $2, $3, $4, 'group', $8, $5, $6, $7, $7)`, orgID, u.id, name, r.role, id.Issuer, id.Subject, s.now(), r.id)
	if isLinkTaken(err) || isDuplicate(err) {
		return user{}, errAgain
	}
	if err != nil {
		return user{}, fmt.Errorf("letting somebody in by a group: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sign_on_waiting WHERE issuer = $1 AND subject = $2`, id.Issuer, id.Subject); err != nil {
		return user{}, fmt.Errorf("taking somebody off the list of those who wait: %w", err)
	}
	return u, s.writeLogged(ctx, tx, orgID, "user", u.id, client, logged{"user.let_in", u.id, name, compare(nil, facts{"role": r.role, "group": r.group, "provider": link(id.Issuer)})})
}

// giveRole changes the role of somebody who has it by group. Their keys pause if they aren't an administrator any more.
func (s *Server) giveRole(ctx context.Context, tx pgx.Tx, u *user, r groupRole, by, byID, client string) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET role_group = nullif($3, '') WHERE org_id = $1 AND user_id = $2 AND role_group IS DISTINCT FROM nullif($3, '')`, u.orgID, u.id, r.id); err != nil {
		return fmt.Errorf("writing down which group gives a role: %w", err)
	}
	if u.role == r.role {
		return nil
	}
	was, now := facts{"role": u.role}, facts{"role": r.role}
	if r.group != "" {
		now["group"] = r.group
	}
	if u.role == roleAdmin {
		n, err := loseAdmin(ctx, tx, u.orgID, u.id)
		if err != nil {
			return err
		}
		if n > 0 {
			now["keys_paused"] = number(n)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET role = $3 WHERE org_id = $1 AND user_id = $2`, u.orgID, u.id, r.role); err != nil {
		return fmt.Errorf("changing a role by a group: %w", err)
	}
	u.role = r.role
	return s.writeLogged(ctx, tx, u.orgID, by, byID, client, logged{"user.role_changed", u.id, u.name, compare(was, now)})
}

// lostGroups is about people whose role comes from groups that don't give it any more, because somebody has changed which do.
//
// Whoever was an administrator by a group that doesn't make anybody one now is a viewer right away, and their keys pause: it
// may have been the wrong group. Without any group left, all others keep what they have, by hand. If there are still some, their
// next sign-in or check says what they have. The caller has locked everybody concerned.
func (s *Server) lostGroups(ctx context.Context, tx pgx.Tx, orgID, issuer string, groups []directory.Mapping) error {
	type one struct {
		ID, Name, Role string
		Loses          bool
	}
	rows, _ := tx.Query(ctx, `SELECT user_id, username, role, `+losesAdmin+` FROM users WHERE org_id = $1 AND link_issuer = $2 AND role_by = 'group' ORDER BY user_id`, orgID, issuer, makeAdmins(groups))
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[one])
	if err != nil {
		return fmt.Errorf("looking up a directory's people: %w", err)
	}
	by := "group"
	if len(groups) == 0 {
		// Whoever the directory has shut out stays out: from now on, it's an administrator's word, as when a link is removed. The next
		// sign-in would let them in otherwise, and no group would say no any more.
		if _, err := tx.Exec(ctx, `UPDATE users SET shut_out_at = NULL WHERE org_id = $1 AND link_issuer = $2 AND role_by = 'group' AND shut_out_at IS NOT NULL`, orgID, issuer); err != nil {
			return fmt.Errorf("keeping people out: %w", err)
		}
		by = "hand"
	}
	c := ctx.Value(progressKey{}).(*inProgress)
	for _, u := range all {
		if !u.Loses && by == "group" {
			continue
		}
		role, now := u.Role, facts{"by": by}
		if u.Loses {
			role = roleViewer
			n, err := loseAdmin(ctx, tx, orgID, u.ID)
			if err != nil {
				return err
			}
			if n > 0 {
				now["keys_paused"] = number(n)
			}
		}
		now["role"] = role
		if _, err := tx.Exec(ctx, `UPDATE users SET role = $3, role_by = $4, role_group = NULL, decided = decided + 1 WHERE org_id = $1 AND user_id = $2`, orgID, u.ID, role, by); err != nil {
			return fmt.Errorf("changing a role: %w", err)
		}
		if err := forgetAnswer(ctx, tx, orgID, u.ID); err != nil {
			return err
		}
		// A row for each, and all of them count as the one change that the caller records: there can be thousands.
		if err := s.writeLogged(ctx, tx, orgID, "user", c.who.id, c.client, logged{"user.role_changed", u.ID, u.Name, compare(facts{"role": u.Role, "by": "group"}, now)}); err != nil {
			return err
		}
	}
	return nil
}

// losesAdmin is SQL for whether a user is an administrator by a group that isn't among $3, which make one. Without a group,
// nobody has looked yet which one that is: an administrator has just left their role to the groups. Then it's up to the next look.
const losesAdmin = `(role = 'admin' AND role_by = 'group' AND role_group IS NOT NULL AND NOT role_group = ANY ($3::text[]))`

func makeAdmins(groups []directory.Mapping) []string {
	ids := []string{}
	for _, m := range groups {
		if m.Role == roleAdmin && givesRole(m) {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

// otherClient says how many people sign in with another client ID than a draft's.
func (s *Server) otherClient(ctx context.Context, d *draft, out *apiv1.SignInDraft) error {
	if d.sso == nil {
		return nil
	}
	var was string
	if p := s.cfg.SignOn; p != nil && p.Issuer() == d.sso.Issuer {
		was = p.ClientID() // the one from files, unless one from the page has taken its place
	}
	var people int64
	if err := s.pool.QueryRow(ctx, `SELECT coalesce((SELECT config->>'client_id' FROM sign_on_providers WHERE org_id = $1 AND issuer = $2 AND kind = 'oidc' AND NOT from_files AND removed_at IS NULL), $3), (SELECT count(*) FROM users WHERE org_id = $1 AND link_issuer = $2)`,
		caller(ctx).orgID, d.sso.Issuer, was).Scan(&was, &people); err != nil {
		return fmt.Errorf("looking which client ID a provider had: %w", err)
	}
	if was != "" && was != d.sso.ClientID {
		out.OtherClient = uint32(people) //nolint:gosec // a number of people
	}
	return nil
}

// foresee says what becomes of people if a draft takes the place of the directory that it's based on.
func (s *Server) foresee(ctx context.Context, d *draft, out *apiv1.SignInDraft) error {
	if err := s.otherClient(ctx, d, out); err != nil {
		return err
	}
	if d.providerID == nil {
		return nil
	}
	who := caller(ctx)
	var byGroup, lose int64
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*), count(*) FILTER (WHERE `+losesAdmin+`), coalesce(bool_or(`+losesAdmin+` AND user_id = $4), false)
		FROM users WHERE org_id = $1 AND link_issuer = (SELECT issuer FROM sign_on_providers WHERE org_id = $1 AND provider_id = $2) AND role_by = 'group' AND disabled_at IS NULL`,
		who.orgID, *d.providerID, makeAdmins(d.groups()), who.id).Scan(&byGroup, &lose, &out.YouLoseAdmin); err != nil {
		return fmt.Errorf("looking who has a role by group: %w", err)
	}
	out.ByGroup, out.LoseAdmin = uint32(byGroup), uint32(lose) //nolint:gosec // numbers of people
	return nil
}

// ---------------------------------------------------------------- back from an administrator's word

// theirRoleNow asks what the groups of somebody who's here give them right now.
func (s *Server) theirRoleNow(ctx context.Context, orgID, userID string) (by groupRole, err error) {
	var issuer, subject string
	var owner bool
	err = s.pool.QueryRow(ctx, `SELECT coalesce(link_issuer, ''), coalesce(link_subject, ''), owner FROM users WHERE org_id = $1 AND user_id = $2 AND disabled_at IS NULL`, orgID, userID).Scan(&issuer, &subject, &owner)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return by, errNoUser
	case err != nil:
		return by, fmt.Errorf("looking up a user: %w", err)
	case owner:
		return by, errOwner
	case !isDirectory(issuer):
		return by, errOnlyThere
	}
	d, err := s.directoryWhere(ctx, orgID, "issuer", issuer)
	if err != nil {
		return by, err
	}
	if len(d.config.Groups) == 0 {
		return by, errNoGroups
	}
	ctx, cancel := context.WithTimeout(ctx, directoryTime)
	defer cancel()
	session, err := s.openDirectory(ctx, d)
	if errors.Is(err, errChanged) {
		return by, refuse(connect.CodeAborted, "somebody has changed the directory in the meantime; look again")
	}
	if err != nil {
		s.log.ErrorContext(ctx, "couldn't ask a directory about somebody's groups", "directory", d.name, "error", err)
		return by, errDirectoryDown
	}
	defer session.Close()
	person, err := session.ByID(ctx, subject)
	switch {
	case directory.WhyOf(err) == directory.NoEntry:
		return by, refuse(connect.CodeFailedPrecondition, "the directory doesn't find them any more")
	case err != nil:
		s.log.ErrorContext(ctx, "couldn't ask a directory about somebody's groups", "directory", d.name, "error", err)
		return by, errDirectoryDown
	}
	if by = s.roleThere(ctx, session, d, person); !by.clear {
		return by, refuse(connect.CodeUnavailable, "the directory doesn't say which groups they're in; the server's log says why")
	}
	return by, nil
}

var errNoGroups = refuse(connect.CodeFailedPrecondition, "they don't sign in through a directory where groups give roles")

// errOnlyThere means that somebody comes from a provider that only says something about them when they sign in.
var errOnlyThere = errors.New("the provider can't be asked")

// groupsThere is SQL for whether a user comes from a directory or a provider that's on, and where groups give roles.
const groupsThere = `EXISTS (SELECT 1 FROM sign_on_providers p WHERE p.org_id = users.org_id AND p.issuer = users.link_issuer AND p.off_since IS NULL AND p.removed_at IS NULL AND jsonb_array_length(coalesce(p.config->'groups', '[]')) > 0)`

// GetRoleByGroup implements the service.
func (s userService) GetRoleByGroup(ctx context.Context, req *connect.Request[apiv1.GetRoleByGroupRequest]) (*connect.Response[apiv1.GetRoleByGroupResponse], error) {
	by, err := s.theirRoleNow(ctx, caller(ctx).orgID, req.Msg.GetUserId())
	if errors.Is(err, errOnlyThere) {
		var there bool
		if err := s.pool.QueryRow(ctx, `SELECT `+groupsThere+` FROM users WHERE org_id = $1 AND user_id = $2`, caller(ctx).orgID, req.Msg.GetUserId()).Scan(&there); err != nil {
			return nil, fmt.Errorf("looking up a user: %w", err)
		}
		if !there {
			return nil, errNoGroups
		}
		return connect.NewResponse(&apiv1.GetRoleByGroupResponse{AtSignIn: true}), nil
	}
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&apiv1.GetRoleByGroupResponse{Role: roleNames[by.role], Group: by.group}), nil
}

// leaveRoleToGroups has the groups decide about somebody again. Their role stays as it is until they sign in the next time, or
// until the directory was asked about them twice.
func (s userService) leaveRoleToGroups(ctx context.Context, id, revision string) (*connect.Response[apiv1.SetUserRoleResponse], error) {
	who, resp := caller(ctx), &apiv1.SetUserRoleResponse{}
	if err := s.writeLocked(ctx, func(tx pgx.Tx) error {
		// The directories before the users, as everywhere.
		if _, err := tx.Exec(ctx, `SELECT FROM sign_on_providers WHERE org_id = $1 ORDER BY provider_id FOR SHARE`, who.orgID); err != nil {
			return fmt.Errorf("waiting for the directories: %w", err)
		}
		return s.lockUsers(ctx, tx, id)
	}, func(tx pgx.Tx) error {
		was, err := other(ctx, tx, who.orgID, id)
		if err != nil {
			return err
		}
		if resp.User, err = scanUser(tx.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE org_id = $1 AND user_id = $2`, who.orgID, id)); err != nil {
			return fmt.Errorf("looking up a user: %w", err)
		}
		if err := unchanged(revision, resp.User.GetRevision()); err != nil {
			return err
		}
		if !resp.User.GetGroupsThere() {
			return errNoGroups
		}
		if resp.User.GetRoleByGroup() {
			leaveOut(ctx)
			return nil
		}
		// Whoever looks after the groups decides from now on, and can make them an administrator. So it always asks.
		if err := s.asksIf(ctx, true, "leaving somebody's role to their groups"); err != nil {
			return err
		}
		if err := forgetAnswers(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		if resp.User, err = scanUser(tx.QueryRow(ctx, `UPDATE users SET role_by = 'group' WHERE org_id = $1 AND user_id = $2 RETURNING `+userColumns, who.orgID, id)); err != nil {
			return fmt.Errorf("leaving a role to groups: %w", err)
		}
		if resp.Left, err = userAccess(ctx, tx, who.orgID, id); err != nil {
			return err
		}
		return s.recordChange(ctx, tx, "user.role_changed", id, was.name, facts{"role": was.role, "by": "hand"}, facts{"role": was.role, "by": "group"})
	}); err != nil {
		return nil, err
	}
	s.log.InfoContext(ctx, "left a user's role to their groups", "user", id, "by", who.id)
	return connect.NewResponse(resp), nil
}

// ---------------------------------------------------------------- in the test of a draft

// groups finds the groups that give a role, and writes down which they are.
func (t *signInTest) groups(ctx context.Context, session *directory.Session) {
	t.found = slices.Clone(t.d.Groups)
	seen := make([]*directory.Group, len(t.found))
	for i := range t.found {
		m := &t.found[i]
		name := "Find the group " + m.Name
		var g *directory.Group
		var err error
		if m.ID != "" {
			g, err = session.GroupByID(ctx, m.ID)
		} else {
			g, err = session.FindGroup(ctx, m.Name)
		}
		switch {
		case directory.WhyOf(err) == directory.OnlyMail:
			t.fail(name, "It's a group for mail only, which gives nobody any rights. It takes a security group.")
		case directory.WhyOf(err) == directory.OtherGroup:
			t.fail(name, "It's a "+g.Class+". Panoptes only knows groups that say who's in them with the attribute member, such as groupOfNames.")
		case directory.WhyOf(err) == directory.NoEntry && m.ID != "":
			t.fail(name, "It isn't there any more, or the service account may not see it. A group that was made again under the same name is another one: take this one out, and enter it anew.")
		case directory.WhyOf(err) == directory.NoEntry && t.d.Kind == directory.ActiveDirectory:
			t.fail(name, "There's none with this name in this domain, more than one, or the service account may not see it. Groups of another domain can't be used, not even through the Global Catalog. If there are several, its distinguished name says which one is meant.")
		case directory.WhyOf(err) == directory.NoEntry:
			t.fail(name, "There's none with this name that says who's in it with the attribute member, there's more than one, or the service account may not see it. If there are several, its distinguished name says which one is meant.")
		case err != nil:
			t.fail(name, directoryProblem(err, "The service account may not read the permanent ID of the group."))
		case slices.ContainsFunc(t.found[:i], func(o directory.Mapping) bool { return o.ID == g.ID }):
			t.fail(name, "It's the same group as another one here. Take one of the two out.")
		case !g.Seen:
			t.fail(name, "It's empty, or the service account doesn't get to see who's in it (member). Then nobody could tell who has lost their role. It's "+g.DN+".")
		default:
			m.ID, m.Name, seen[i] = g.ID, g.Name, g
		}
	}
	many := t.withMostPeople(ctx, session)
	for i, g := range seen {
		if g == nil {
			continue
		}
		m := t.found[i]
		name, is := "Find the group "+m.Name, " It's "+g.DN+"."
		switch most := slices.Contains(many, g.ID); {
		case g.Everybody && m.Role == roleAdmin && givesRole(m):
			t.fail(name, "Everybody is normally in it, so it can't make administrators."+is+" Choose a group that only has those in it who run Panoptes.")
		case g.Everybody && givesRole(m):
			t.warn(name, "Everybody is normally in it, and would be "+roleWords[m.Role]+" here."+is)
		case most && m.Role == roleAdmin && givesRole(m):
			// That can be right: often it's mostly administrators who use this.
			t.warn(name, "Most of those who have signed in here are in it, and would be administrators. Look whether it's the right one."+is)
		case !givesRole(m):
			t.warn(name, "It gives no role: nobody has allowed that whoever manages this group decides who's an administrator here."+is)
		default:
			t.good(name, "Whoever is in it is "+roleWords[m.Role]+"."+is)
		}
	}
}

const (
	// enoughPeople is how many have to have signed in before it says anything that most of them are in a group. The first few
	// are often those who run Panoptes.
	enoughPeople = 10
	// asksAbout is how many of them it's asked about, those who came last.
	asksAbout = 20
)

// withMostPeople returns the groups that more than half of the people are in who have signed in through this directory. It's
// only for a hint.
func (t *signInTest) withMostPeople(ctx context.Context, session *directory.Session) (many []string) {
	var ids []string
	for _, m := range t.found {
		if m.ID != "" {
			ids = append(ids, m.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, _ := t.pool.Query(ctx, `SELECT link_subject FROM users WHERE org_id = $1 AND link_issuer = $2 AND last_signed_in_at IS NOT NULL AND disabled_at IS NULL ORDER BY last_signed_in_at DESC LIMIT $3`, t.orgID, directoryIssuer+t.root, asksAbout)
	people, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.log.WarnContext(ctx, "couldn't look who has signed in", "error", err)
		return nil
	}
	if len(people) < enoughPeople {
		return nil
	}
	in, asked := map[string]int{}, 0
	for _, id := range people {
		p, err := session.ByID(ctx, id)
		if err != nil {
			continue
		}
		theirs, err := session.In(ctx, p, ids)
		if err != nil {
			continue
		}
		asked++
		for _, one := range theirs {
			in[one]++
		}
	}
	for id, n := range in {
		if asked >= enoughPeople && 2*n > asked {
			many = append(many, id)
		}
	}
	return many
}

var roleWords = map[string]string{roleViewer: "a viewer", roleMember: "an editor", roleAdmin: "an administrator"}

// theirGroups says which role the person who signs in would get.
func (t *signInTest) theirGroups(ctx context.Context, session *directory.Session, p *directory.Person) {
	const name = "Look which groups they're in"
	if len(t.found) == 0 {
		return
	}
	ids := make([]string, len(t.found))
	for i, m := range t.found {
		ids[i] = m.ID
	}
	in, err := session.In(ctx, p, ids)
	switch role, group, _ := highest(t.found, in); {
	case directory.WhyOf(err) == directory.NoRight && t.d.Kind == directory.ActiveDirectory:
		t.fail(name, "The service account may not read that (tokenGroups). In Active Directory, the group Windows Authorization Access Group gives that right. In a forest with several domains, it also takes a server that is a Global Catalog.")
	case directory.WhyOf(err) == directory.NoRight:
		t.fail(name, "The service account doesn't get to see who's in the groups (member), or one of them is empty. Then Panoptes couldn't tell who has lost a role.")
	case err != nil:
		t.fail(name, directoryProblem(err, ""))
	case role == "":
		t.warn(name, "They're in none that gives a role. Somebody like that waits until an administrator lets them in.")
	default:
		t.good(name, "They'd be "+roleWords[role]+", because of the group "+group+".")
	}
}
