//go:build integration

package api

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

const (
	adminsID  = "aaaaaaaa-0000-0000-0000-000000000001"
	editorsID = "aaaaaaaa-0000-0000-0000-000000000002"
	viewersID = "aaaaaaaa-0000-0000-0000-000000000003"

	samsDN   = "uid=sam,dc=example,dc=com"
	robinsDN = "uid=robin,dc=example,dc=com"
)

// newClub is a staffroom where groups give roles. Robin is in all of them, so that they're never empty.
func newClub(t *testing.T, sams ...string) *staffroom {
	t.Helper()
	o := newStaffroom(t)
	o.d.set(func() {
		o.d.groups = map[string]*aGroup{
			adminsID: {name: "Admins", members: []string{robinsDN}}, editorsID: {name: "Editors", members: []string{robinsDN}}, viewersID: {name: "Viewers", members: []string{robinsDN}},
		}
	})
	o.sam(sams...)
	o.changes(func(s *apiv1.LdapSettings) {
		s.Groups = []*apiv1.LdapGroup{{Name: "viewers", Role: apiv1.Role_ROLE_VIEWER}, {Name: "admins", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}, {Name: "Editors", Role: apiv1.Role_ROLE_MEMBER}}
	})
	return o
}

// sam is in just these groups from now on.
func (o *staffroom) sam(groups ...string) {
	o.d.set(func() {
		for id, g := range o.d.groups {
			g.members = slices.DeleteFunc(g.members, func(m string) bool { return m == samsDN })
			if slices.Contains(groups, id) {
				g.members = append(g.members, samsDN)
			}
		}
	})
}

func (o *staffroom) sams() *apiv1.User {
	o.t.Helper()
	for _, u := range call(o.t, o.as("acme-admin").users().ListUsers, &apiv1.ListUsersRequest{}).GetUsers() {
		if u.GetUsername() == "sam" {
			return u
		}
	}
	o.t.Fatal("there's no Sam")
	return nil
}

func (o *staffroom) hasRole(what string, want apiv1.Role) {
	o.t.Helper()
	if u := o.sams(); u.GetRole() != want {
		o.t.Errorf("%s: Sam is %v, want %v\n%s", what, u.GetRole(), want, o.log)
	}
}

func TestIntegrationRolesByGroup(t *testing.T) {
	t.Parallel()
	o := newClub(t, viewersID, editorsID)
	// Whoever is in one comes in at once, with the highest role.
	b, end, err := o.comes("sam", samsPassword)
	if err != nil || end != "" || b.who() != "sam" {
		t.Fatalf("Sam ends at %q, %v\n%s", end, err, o.log)
	}
	if u := o.sams(); u.GetRole() != apiv1.Role_ROLE_MEMBER || !u.GetRoleByGroup() {
		t.Errorf("Sam is %v", u)
	}
	if got := o.text(`SELECT concat(actor_kind, ' ', details::text) FROM audit_log WHERE action = 'user.let_in'`); !strings.Contains(got, "Editors") || !strings.HasPrefix(got, "user") {
		t.Errorf("the log says %s", got)
	}
	if got := o.text(`SELECT details->>'groups_of_administrators' FROM audit_log WHERE action = 'directory.changed'`); !strings.Contains(got, "Admins") {
		t.Errorf("about who decides who's an administrator, the log says %s", got)
	}
	// More comes with a sign-in only.
	o.sam(adminsID)
	o.asks()
	o.asks()
	o.hasRole("in between", apiv1.Role_ROLE_MEMBER)
	o.clock.advance(time.Second)
	b, _, _ = o.comes("sam", samsPassword)
	o.hasRole("after signing in", apiv1.Role_ROLE_ADMIN)

	// Less takes two answers in a row, and the keys of an administrator pause.
	o.lan()
	key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	works := func() bool {
		_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
		return err == nil
	}
	o.sam(viewersID)
	o.asks()
	o.hasRole("after one answer", apiv1.Role_ROLE_ADMIN)
	o.sam(adminsID)
	o.asks()
	o.sam(viewersID)
	o.asks()
	o.hasRole("after two that aren't in a row", apiv1.Role_ROLE_ADMIN)
	if !works() {
		t.Error("the key pauses too early")
	}
	o.asks()
	o.hasRole("after two in a row", apiv1.Role_ROLE_VIEWER)
	if works() || b.who() != "sam" {
		t.Errorf("the key works: %t, and signed in is %q", works(), b.who())
	}
	// The session goes on, with fewer rights.
	refused(t, "an administrator's call in the same session", b.users().ListUsers, &apiv1.ListUsersRequest{}, connect.CodePermissionDenied, "")
	// That Sam is still there is no yes to the key, and neither is a role below.
	o.asks()
	o.sam(editorsID)
	o.clock.advance(time.Second)
	_, _, _ = o.comes("sam", samsPassword)
	o.hasRole("in another group", apiv1.Role_ROLE_MEMBER)
	if works() {
		t.Error("the key goes on without the role")
	}
	o.sam(adminsID)
	o.clock.advance(time.Second)
	_, _, _ = o.comes("sam", samsPassword)
	if !works() {
		t.Error("the key pauses with the role")
	}

	// In none, Sam doesn't get in, and is out after two answers.
	o.sam()
	o.clock.advance(time.Second)
	if b, end, err := o.comes("sam", samsPassword); err != nil || end != endNoGroup || b.who() != "" {
		t.Errorf("in none, Sam ends at %q, %v", end, err)
	}
	o.asks()
	o.asks()
	if got := o.state(); !strings.HasPrefix(got, "out 0 sessions 1") {
		t.Errorf("in none, after two answers, Sam is %q\n%s", got, o.log)
	}
	o.clock.advance(time.Second)
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != endNoGroup {
		t.Errorf("shut out, Sam ends at %q, %v", end, err)
	}
	o.sam(viewersID)
	o.clock.advance(time.Second)
	if b, end, err := o.comes("sam", samsPassword); err != nil || end != "" || b.who() != "sam" {
		t.Errorf("back in a group, Sam ends at %q, %v", end, err)
	}
	o.hasRole("back in a group", apiv1.Role_ROLE_VIEWER)
	if works() {
		t.Error("the key goes on for a viewer")
	}
}

// Whoever is in none waits, as without groups. And a group for administrators gives nothing until that's allowed.
func TestIntegrationNoRoleByGroup(t *testing.T) {
	t.Parallel()
	o := newClub(t)
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != endWaiting {
		t.Errorf("in none, Sam ends at %q, %v", end, err)
	}
	o.sam(adminsID)
	o.changes(func(s *apiv1.LdapSettings) { s.Groups[1].Administrators = false })
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != endWaiting {
		t.Errorf("in one that isn't allowed to, Sam ends at %q, %v", end, err)
	}
	// Once Sam is in one that counts, nobody waits any more.
	o.sam(viewersID)
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("in one, Sam ends at %q, %v", end, err)
	}
	if n := len(call(t, o.as("acme-admin").users().ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()); n != 0 {
		t.Errorf("%d people still wait", n)
	}
}

// The service account loses its right to see who's in the groups. That takes nothing from anybody, and gives nothing.
func TestIntegrationGroupsThatNobodySees(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	b, _, _ := o.comes("sam", samsPassword)
	o.d.set(func() { o.d.hidden = true })
	for range 3 {
		o.asks()
	}
	o.hasRole("without an answer", apiv1.Role_ROLE_ADMIN)
	if b.who() != "sam" {
		t.Error("Sam is thrown out")
	}
	if one := call(t, o.as("acme-admin").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories()[0]; one.GetUnaskedSince() == nil {
		t.Error("the page doesn't say that nobody could be asked about")
	}
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("signing in without an answer ends at %q, %v", end, err)
	}
	if _, end, err := o.comes("robin", "Robin's"); err != nil || end != endWaiting {
		t.Errorf("somebody new ends at %q, %v", end, err)
	}
	// Whoever is out stays out as well.
	o.d.set(func() { o.d.hidden = false })
	o.sam()
	o.asks()
	o.asks()
	o.d.set(func() { o.d.hidden = true })
	o.sam(adminsID)
	if b, _, err := o.comes("sam", samsPassword); connect.CodeOf(err) != connect.CodeUnavailable || b.who() != "" {
		t.Errorf("without an answer, somebody who's out gets in: %v", err)
	}
}

// By hand wins, and stays.
func TestIntegrationRolesByHand(t *testing.T) {
	t.Parallel()
	o := newClub(t, viewersID)
	_, _, _ = o.comes("sam", samsPassword)
	users := o.as("acme-admin").users()
	id := o.sams().GetUserId()
	if u := call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_MEMBER}).GetUser(); u.GetRoleByGroup() {
		t.Error("it's still by group")
	}
	o.sam()
	o.asks()
	o.asks()
	o.clock.advance(time.Second)
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("by hand and in none, Sam ends at %q, %v", end, err)
	}
	o.hasRole("by hand", apiv1.Role_ROLE_MEMBER)
	refused(t, "a role with the link", o.as("acme-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: id, NewPassword: "another password", Role: apiv1.Role_ROLE_ADMIN}, connect.CodeInvalidArgument, "doesn't come from a group")
}

// key makes one as whoever is signed in there, and returns a function that says whether it works.
func (o *staffroom) key(b *browser) (works func() bool) {
	o.t.Helper()
	secret := call(o.t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	return func() bool {
		_, err := o.srv.lookupKey(o.t.Context(), "Bearer "+secret)
		return err == nil
	}
}

// From the groups to an administrator's word is a decision, also if the role stays the same. Nobody takes it for themselves.
func TestIntegrationTheSameRoleByHand(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	b, _, _ := o.comes("sam", samsPassword)
	id := o.sams().GetUserId()
	same := &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_ADMIN}
	refused(t, "for oneself", b.users().SetUserRole, same, connect.CodeFailedPrecondition, "only another administrator")
	users := o.as("acme-admin").users()
	o.clock.advance(confirmedFor + time.Minute)
	refused(t, "long after the sign-in", users.SetUserRole, same, connect.CodeFailedPrecondition, "deciding about somebody's role")
	if u := call(t, o.as("acme-admin").users().SetUserRole, same).GetUser(); u.GetRoleByGroup() {
		t.Errorf("Sam is %v", u)
	}
	if got := o.text(`SELECT details::text FROM audit_log WHERE action = 'user.role_changed'`); !strings.Contains(got, `["group", "hand"]`) {
		t.Errorf("the log says %s", got)
	}
}

// Back from an administrator's word to the groups'. The page says before which role these give, and the next sign-in brings it.
func TestIntegrationBackToTheGroups(t *testing.T) {
	t.Parallel()
	o := newClub(t, viewersID)
	_, _, _ = o.comes("sam", samsPassword)
	id := o.sams().GetUserId()
	users := o.as("acme-admin").users()
	call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_ADMIN})
	if u := o.sams(); u.GetRoleByGroup() || !u.GetGroupsThere() {
		t.Fatalf("Sam is %v", u)
	}
	now := func() string {
		r := call(t, users.GetRoleByGroup, &apiv1.GetRoleByGroupRequest{UserId: id})
		return r.GetRole().String() + " " + r.GetGroup()
	}
	if got := now(); got != "ROLE_VIEWER Viewers" {
		t.Errorf("the groups give %q", got)
	}
	back := &apiv1.SetUserRoleRequest{UserId: id, ByGroup: true}
	if u := call(t, users.SetUserRole, back).GetUser(); u.GetRole() != apiv1.Role_ROLE_ADMIN || !u.GetRoleByGroup() {
		t.Errorf("right after that, Sam is %v", u)
	}
	if got := o.text(`SELECT details::text FROM audit_log WHERE action = 'user.role_changed' ORDER BY at DESC, entry_id DESC LIMIT 1`); !strings.Contains(got, `["hand", "group"]`) {
		t.Errorf("the log says %s", got)
	}
	o.asks()
	o.hasRole("after one answer", apiv1.Role_ROLE_ADMIN)
	o.asks()
	o.hasRole("after two", apiv1.Role_ROLE_VIEWER)

	users = o.as("acme-admin").users()
	call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_VIEWER})
	o.sam()
	if got := now(); got != "ROLE_UNSPECIFIED " {
		t.Errorf("in none, the groups give %q", got)
	}
	o.d.set(func() { o.d.hidden = true })
	refused(t, "without an answer", users.GetRoleByGroup, &apiv1.GetRoleByGroupRequest{UserId: id}, connect.CodeUnavailable, "")
	o.d.set(func() { o.d.hidden = false })
	refused(t, "somebody with a password", users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: "acme-member", ByGroup: true}, connect.CodeFailedPrecondition, "groups give roles")
	o.clock.advance(confirmedFor + time.Minute)
	refused(t, "long after the sign-in", users.SetUserRole, back, connect.CodeFailedPrecondition, "leaving somebody's role")
	// With the directory off, there's nobody who'd decide.
	call(t, o.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
	refused(t, "with the directory off", o.as("acme-admin").users().SetUserRole, back, connect.CodeFailedPrecondition, "groups give roles")
}

// Somebody corrects which group makes administrators. Whoever was one by the old one isn't any more, right away.
func TestIntegrationTheWrongGroup(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		edit                func(*apiv1.LdapSettings)
		sam, robin          string
		byGroup, loseAdmins uint32
	}{
		"no group is left":           {func(s *apiv1.LdapSettings) { s.Groups = nil }, "viewer hand", "member hand", 2, 1},
		"another one is taken out":   {func(s *apiv1.LdapSettings) { s.Groups = s.GetGroups()[1:] }, "admin group", "member group", 2, 0},
		"that one is taken out":      {func(s *apiv1.LdapSettings) { s.Groups = append(s.GetGroups()[:1:1], s.GetGroups()[2:]...) }, "viewer group", "member group", 2, 1},
		"that one isn't allowed to":  {func(s *apiv1.LdapSettings) { s.GetGroups()[1].Administrators = false }, "viewer group", "member group", 2, 1},
		"that one makes editors now": {func(s *apiv1.LdapSettings) { s.GetGroups()[1].Role = apiv1.Role_ROLE_MEMBER }, "viewer group", "member group", 2, 1},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newClub(t, adminsID)
			o.lan()
			o.d.set(func() {
				o.d.groups[adminsID].members = []string{samsDN} // Robin tests, and is only an editor
				o.d.people["33333333-3333-3333-3333-333333333333"] = &entry{uid: "kim", password: "Kim's"}
				o.d.groups[adminsID].members = append(o.d.groups[adminsID].members, "uid=nobody,dc=example,dc=com")
			})
			b, _, _ := o.comes("sam", samsPassword)
			_, _, _ = o.comes("robin", "Robin's")
			works := o.key(b)
			o.changes(tt.edit)
			roleOf := func(name string) string {
				return o.text(`SELECT concat(role, ' ', role_by) FROM users WHERE username = $1`, name)
			}
			if sam, robin := roleOf("sam"), roleOf("robin"); sam != tt.sam || robin != tt.robin {
				t.Errorf("Sam is %q, want %q, and Robin is %q, want %q", sam, tt.sam, robin, tt.robin)
			}
			if lost := tt.loseAdmins > 0; works() == lost {
				t.Errorf("Sam's key works: %t", works())
			} else if got := o.text(`SELECT count(*)::text FROM audit_log WHERE action = 'user.role_changed' AND object_name = 'sam'`); (got == "1") != lost {
				t.Errorf("the log has %s rows about Sam", got)
			}
			if got := o.text(`SELECT role FROM users WHERE owner`); got != "admin" {
				t.Errorf("the owner is %s", got)
			}
		})
	}
	t.Run("the page says before", func(t *testing.T) {
		t.Parallel()
		o := newClub(t, adminsID)
		b, _, _ := o.comes("sam", samsPassword)
		_, _, _ = o.comes("robin", "Robin's")
		draft := call(t, b.signInSettings().EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
		says := func() *apiv1.SignInDraft {
			return call(t, b.signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts()[0]
		}
		if d := says(); d.GetByGroup() != 2 || d.GetLoseAdmin() != 0 || d.GetYouLoseAdmin() {
			t.Errorf("before a change, it says %v", d)
		}
		s := draft.GetSettings()
		s.GetLdap().Groups = nil
		call(t, b.signInSettings().UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Settings: s})
		if d := says(); d.GetByGroup() != 2 || d.GetLoseAdmin() != 2 || !d.GetYouLoseAdmin() {
			t.Errorf("without groups, it says %v", d)
		}
	})
}

// Sam isn't in the group any more, and confirms before the check has found out. The directory's answer counts.
func TestIntegrationConfirmingWithLess(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	b, _, _ := o.comes("sam", samsPassword)
	o.clock.advance(confirmedFor + time.Minute)
	confirm := func() error {
		_, err := b.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: samsPassword}))
		return err
	}
	if err := confirm(); err != nil {
		t.Fatalf("with the group: %v", err)
	}
	// Without a clear answer, it's as before.
	o.d.set(func() { o.d.hidden = true })
	if err := confirm(); err != nil {
		t.Errorf("without a clear answer: %v", err)
	}
	o.d.set(func() { o.d.hidden = false })
	o.sam(viewersID)
	if err := confirm(); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "fewer rights") || b.who() != "" {
		t.Errorf("with less, it's %v, and signed in is %q", err, b.who())
	}
	// It counts for whatever else they have here, too: another browser, and a key.
	o.lan()
	for _, tt := range []struct {
		group string
		role  apiv1.Role
		out   bool
	}{{viewersID, apiv1.Role_ROLE_VIEWER, false}, {"", apiv1.Role_ROLE_VIEWER, true}} {
		o.sam(adminsID)
		o.clock.advance(time.Second)
		b, _, _ = o.comes("sam", samsPassword)
		other, _, _ := o.comes("sam", samsPassword)
		works := o.key(b)
		o.clock.advance(confirmedFor + time.Minute)
		if tt.group == "" {
			o.sam()
		} else {
			o.sam(tt.group)
		}
		if err := confirm(); err == nil || b.who() != "" || other.who() != "" || works() {
			t.Errorf("in %q: %v, signed in are %q and %q, and the key works: %t", tt.group, err, b.who(), other.who(), works())
		}
		if o.hasRole("in "+tt.group, tt.role); strings.HasPrefix(o.state(), "out") != tt.out {
			t.Errorf("in %q, Sam is %s", tt.group, o.state())
		}
	}
}

// An administrator by group who has neither a session nor a key is asked about too. Otherwise they'd be one again at a moment
// when nobody can say which groups they're in.
func TestIntegrationAdministratorsWhoAreAway(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	_, _, _ = o.comes("sam", samsPassword)
	o.exec(`DELETE FROM sessions WHERE user_id = $1`, o.sams().GetUserId())
	o.sam(viewersID)
	o.asks()
	o.asks()
	o.hasRole("without a session", apiv1.Role_ROLE_VIEWER)
}

// Each answer is another one, and all of them take Administrator away. Two in a row count, for as much as both say.
func TestIntegrationLessAndLess(t *testing.T) {
	t.Parallel()
	const viewer, editor, admin = apiv1.Role_ROLE_VIEWER, apiv1.Role_ROLE_MEMBER, apiv1.Role_ROLE_ADMIN
	for what, tt := range map[string]struct {
		answers []string
		want    []apiv1.Role
	}{
		"viewer, then editor":             {[]string{viewersID, editorsID}, []apiv1.Role{admin, editor}},
		"editor, then viewer, and viewer": {[]string{editorsID, viewersID, viewersID}, []apiv1.Role{admin, editor, viewer}},
		"none, then viewer":               {[]string{"", viewersID}, []apiv1.Role{admin, viewer}},
		"viewer, then none, and none":     {[]string{viewersID, "", ""}, []apiv1.Role{admin, viewer, viewer}},
		"viewer, admin, viewer":           {[]string{viewersID, adminsID, viewersID}, []apiv1.Role{admin, admin, admin}},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newClub(t, adminsID)
			_, _, _ = o.comes("sam", samsPassword)
			for i, group := range tt.answers {
				o.sam(group)
				o.asks()
				o.hasRole("after "+strings.Join(tt.answers[:i+1], ", "), tt.want[i])
			}
			if out := strings.HasPrefix(o.state(), "out"); out != strings.HasSuffix(what, "none") {
				t.Errorf("Sam is %q", o.state())
			}
		})
	}
}

// The service account loses its right to one of the groups. That says nothing about anybody's role.
func TestIntegrationOneGroupThatNobodySees(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID, viewersID)
	b, _, _ := o.comes("sam", samsPassword)
	o.d.set(func() { o.d.groups[adminsID].hidden = true })
	for range 3 {
		o.asks()
	}
	o.hasRole("with one that nobody sees", apiv1.Role_ROLE_ADMIN)
	if b.who() != "sam" {
		t.Error("Sam is thrown out")
	}
}

// step3sResume is what the version before does as soon as the directory says that somebody is still there.
const step3sResume = `UPDATE lookup_keys SET secret_hash = paused_hash, paused_hash = NULL WHERE created_by = $1 AND paused_hash IS NOT NULL AND revoked_at IS NULL`

// The version before runs next to this one during an upgrade, and is there again after going back. It knows nothing of roles by
// group, and mustn't give anybody's keys back.
func TestIntegrationTheVersionBeforeAndLostKeys(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	o.lan()
	b, _, _ := o.comes("sam", samsPassword)
	works := o.key(b)
	id := o.sams().GetUserId()
	o.sam(viewersID)
	o.asks()
	o.asks()
	before := func(what string, sql string) {
		t.Helper()
		o.exec(sql, id)
		if works() {
			t.Errorf("%s, the key works", what)
		}
	}
	before("after the version before heard that Sam is there", step3sResume)
	before("after it has them pause", `UPDATE lookup_keys SET paused_hash = secret_hash, secret_hash = sha256(gen_random_uuid()::text::bytea) WHERE created_by = $1 AND paused_hash IS NULL`)
	before("and go on again", step3sResume)
	// With the role, it's the real one again, whatever happened in between.
	o.sam(adminsID)
	o.clock.advance(time.Second)
	_, _, _ = o.comes("sam", samsPassword)
	if !works() {
		t.Error("with the role, the key doesn't work")
	}
	// Both kinds of pause at once, and they end one after the other.
	o.sam(viewersID)
	o.asks()
	o.asks()
	o.exec(`UPDATE lookup_keys SET paused_hash = secret_hash, secret_hash = sha256(gen_random_uuid()::text::bytea) WHERE created_by = $1 AND paused_hash IS NULL`, id)
	o.clock.advance(time.Second)
	_, _, _ = o.comes("sam", samsPassword)
	if works() || o.sams().GetTakeAdmin() != 1 || o.sams().GetPaused() != 0 {
		t.Errorf("as a viewer who's there, the key works: %t, and Sam is %v", works(), o.sams())
	}

	// Going back in the database: these keys are over, also for the version before.
	version := versionOf(t, "api_directory_groups")
	sqlDB := stdlib.OpenDBFromPool(o.base.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), version-1); err != nil {
		t.Fatal(err)
	}
	o.exec(step3sResume, id)
	if got := o.text(`SELECT count(*)::text FROM lookup_keys WHERE created_by = $1 AND revoked_at IS NULL`, id); got != "0" {
		t.Errorf("after going back, %s keys are still open", got)
	}
}

// Taking the last group out is about all of a directory's people, and whoever does it. They're locked together, by their IDs, as
// every other change to users does. One after the other, two changes could wait for each other.
func TestIntegrationPeopleAndCallerInOneOrder(t *testing.T) {
	t.Parallel()
	o := newClub(t, viewersID)
	_, _, _ = o.comes("sam", samsPassword)
	admin := o.as("acme-admin").signInSettings()
	draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	s := draft.GetSettings()
	s.GetLdap().Groups = nil
	call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Settings: s})
	call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 2, Username: "robin", Password: "Robin's"})
	owner := o.base.Owner(t)
	tx, err := owner.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
	// Sam's ID comes before the caller's.
	var mine, id string
	if err := tx.QueryRow(t.Context(), `SELECT user_id FROM users WHERE username = 'sam' FOR UPDATE`).Scan(&id); err != nil || id >= "acme-admin" {
		t.Fatalf("Sam is %q, %v", id, err)
	}
	if err := tx.QueryRow(t.Context(), `SELECT pg_current_xact_id()::xid::text`).Scan(&mine); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := admin.TurnOnDirectory(t.Context(), connect.NewRequest(&apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 2}))
		done <- err
	}()
	waits := false
	for began := time.Now(); !waits && time.Since(began) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
		if err := owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND transactionid = $1::text::xid)`, mine).Scan(&waits); err != nil {
			t.Fatal(err)
		}
	}
	if !waits {
		t.Error("it doesn't lock the directory's people")
	} else if _, err := tx.Exec(t.Context(), `SELECT FROM users WHERE user_id = 'acme-admin' FOR UPDATE NOWAIT`); err != nil {
		t.Errorf("it has locked the caller before Sam: %v", err)
	}
	_ = tx.Rollback(context.WithoutCancel(t.Context()))
	if err := <-done; err != nil {
		t.Errorf("turning it on: %v", err)
	}
}

// Whoever is out, for whatever reason, isn't an administrator by group any more. Otherwise the version before could let them in
// again as one, because it only asks whether they're there.
func TestIntegrationTheVersionBeforeAndWhoeverIsOut(t *testing.T) {
	t.Parallel()
	for what, out := range map[string]func(*staffroom){
		"in none of the groups": func(o *staffroom) { o.sam() },
		"disabled":              func(o *staffroom) { o.d.set(func() { o.d.people[samsID].disabled = true }) },
		"gone":                  func(o *staffroom) { o.d.set(func() { delete(o.d.people, samsID) }) },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newClub(t, adminsID)
			o.lan()
			b, _, _ := o.comes("sam", samsPassword)
			works, id, sam := o.key(b), o.sams().GetUserId(), o.d.people[samsID]
			out(o)
			o.asks()
			o.asks()
			if got := o.state(); !strings.HasPrefix(got, "out 0 sessions") {
				t.Fatalf("Sam is %q\n%s", got, o.log)
			}
			// What the version before does when Sam signs in there: no mark any more, and the keys go on.
			o.exec(`UPDATE users SET disabled_at = NULL, shut_out_at = NULL WHERE user_id = $1`, id)
			o.exec(step3sResume, id)
			if o.hasRole("in the version before", apiv1.Role_ROLE_VIEWER); works() {
				t.Error("in the version before, the key works")
			}
			// Here, a sign-in that says so gives both back.
			o.d.set(func() { sam.disabled = false; o.d.people[samsID] = sam })
			o.sam(adminsID)
			o.clock.advance(time.Second)
			_, _, _ = o.comes("sam", samsPassword)
			if o.hasRole("back in the group", apiv1.Role_ROLE_ADMIN); !works() {
				t.Error("back in the group, the key doesn't work")
			}
		})
	}
}

// An administrator has just left somebody's role to their groups, and nobody has looked yet which one gives it. An edit of the
// settings that has nothing to do with that takes nothing from them.
func TestIntegrationNotLookedYet(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	_, _, _ = o.comes("sam", samsPassword)
	id, users := o.sams().GetUserId(), o.as("acme-admin").users()
	call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_ADMIN})
	call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, ByGroup: true})
	o.changes(func(s *apiv1.LdapSettings) { s.QuietMinutes = 45 })
	o.hasRole("after an edit of something else", apiv1.Role_ROLE_ADMIN)
	// Once somebody has looked, it's known which group that is.
	o.asks()
	o.changes(func(s *apiv1.LdapSettings) { s.GetGroups()[1].Administrators = false })
	o.hasRole("after the group went", apiv1.Role_ROLE_VIEWER)
}

// Whoever the directory has shut out because of the groups stays out once there are no groups any more.
func TestIntegrationOutWithoutGroups(t *testing.T) {
	t.Parallel()
	o := newClub(t, editorsID)
	_, _, _ = o.comes("sam", samsPassword)
	o.sam()
	o.asks()
	o.asks()
	if got := o.state(); !strings.HasPrefix(got, "out ") {
		t.Fatalf("Sam is %q", got)
	}
	o.changes(func(s *apiv1.LdapSettings) { s.Groups = nil })
	if b, end, err := o.comes("sam", samsPassword); err != nil || end != endDisabled || b.who() != "" {
		t.Errorf("without groups, Sam ends at %q, %v", end, err)
	}
	if got := o.state(); !strings.HasPrefix(got, "disabled ") {
		t.Errorf("Sam is %q", got)
	}
}

// More people than anybody can change at once have a role by group, and the last group goes.
func TestIntegrationManyPeopleWithoutGroups(t *testing.T) {
	t.Parallel()
	o := newClub(t)
	o.exec(`INSERT INTO users (org_id, user_id, username, role, role_by, role_group, link_issuer, link_subject, linked_at) SELECT 'acme', 'p' || i, 'p' || i, 'viewer', 'group', $2, 'ldap:' || $1, 'p' || i, now() FROM generate_series(1, $3::int) i`, rootsID, viewersID, maxChanges+1)
	o.changes(func(s *apiv1.LdapSettings) { s.Groups = nil })
	if got := o.text(`SELECT concat((SELECT count(*) FROM users WHERE role_by = 'group'), ' ', (SELECT count(*) FROM audit_log WHERE action = 'user.role_changed'))`); got != fmt.Sprintf("0 %d", maxChanges+1) {
		t.Errorf("still by group, and rows in the log: %s", got)
	}
}

// The first of two answers was in a backup. After a restore, it isn't the first of anything.
func TestIntegrationLowerRolesAfterARestore(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	_, _, _ = o.comes("sam", samsPassword)
	o.sam(viewersID)
	o.asks()
	if got := o.text(`SELECT count(*)::text FROM sign_on_lower_roles`); got != "1" {
		t.Fatalf("there are %s first answers", got)
	}
	if _, err := o.base.Owner(t).Exec(t.Context(), afterRestoring(t)); err != nil {
		t.Fatal(err)
	}
	if got := o.text(`SELECT count(*)::text FROM sign_on_lower_roles`); got != "0" {
		t.Errorf("after a restore, there are %s", got)
	}
}

// Two administrators test the same draft, and in between the group is made again. What one of them has seen isn't what the other
// one turns on.
func TestIntegrationTwoWhoTestGroups(t *testing.T) {
	t.Parallel()
	o := newClub(t, editorsID)
	admin := o.as("acme-admin").signInSettings()
	s := ldapSettings("Draft", o.d.server)
	s.GetLdap().Ca, s.GetLdap().Groups = o.d.ca, []*apiv1.LdapGroup{{Name: "editors", Role: apiv1.Role_ROLE_MEMBER}}
	draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
	test := &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "sam", Password: samsPassword}
	first := call(t, admin.TestSignInDraft, test).GetDraft()
	if first.GetRevision() != 2 || !first.GetPassed() || !first.GetSignedIn() {
		t.Fatalf("after a test that has found the group, the draft is %v", first)
	}
	refused(t, "the other one, with what they saw before", admin.TestSignInDraft, test, connect.CodeAborted, "")
	refused(t, "turning on what was there before", admin.TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 1}, connect.CodeAborted, "")
	// Nothing new was found, so it's still that draft.
	test.Revision = 2
	if again := call(t, admin.TestSignInDraft, test).GetDraft(); again.GetRevision() != 2 {
		t.Errorf("after the same test again, it's %v", again)
	}
}

// Most of those who have signed in are in one group. That can be right, if it's mostly administrators who use this. So it's only
// a hint.
func TestIntegrationAGroupWithEverybody(t *testing.T) {
	t.Parallel()
	o := newClub(t, viewersID)
	admin := o.as("acme-admin").signInSettings()
	n := 0
	test := func(administrators bool) (bool, string) {
		t.Helper()
		n++
		s := ldapSettings("Draft "+strings.Repeat("x", n), o.d.server)
		s.GetLdap().Ca, s.GetLdap().Groups = o.d.ca, []*apiv1.LdapGroup{{Name: "viewers", Role: apiv1.Role_ROLE_ADMIN, Administrators: administrators}}
		draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
		r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1})
		return r.GetDraft().GetPassed(), steps(r)
	}
	people := func(from, to int, inIt bool) {
		o.d.set(func() {
			for i := from; i < to; i++ {
				id, uid := fmt.Sprintf("44444444-4444-4444-4444-%012d", i), fmt.Sprintf("p%d", i)
				o.d.people[id] = &entry{uid: uid}
				if inIt {
					o.d.groups[viewersID].members = append(o.d.groups[viewersID].members, "uid="+uid+",dc=example,dc=com")
				}
			}
		})
		o.exec(`INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at, last_signed_in_at)
			SELECT 'acme', 'p' || i, 'p' || i, 'viewer', 'ldap:' || $1, '44444444-4444-4444-4444-' || lpad(i::text, 12, '0'), now(), now() FROM generate_series($2::int, $3::int) i`, rootsID, from, to-1)
	}
	people(0, enoughPeople-1, true)
	const hint = "Most of those who have signed in here are in it"
	if ok, said := test(true); !ok || strings.Contains(said, hint) {
		t.Errorf("with only a few people:\n%s", said)
	}
	people(enoughPeople-1, enoughPeople, true)
	if ok, said := test(true); !ok || !strings.Contains(said, hint) || !strings.Contains(said, "It's cn=Viewers,dc=example,dc=com.") {
		t.Errorf("with everybody:\n%s", said)
	}
	people(enoughPeople, 2*enoughPeople, false)
	if ok, said := test(true); !ok || strings.Contains(said, hint) {
		t.Errorf("with half of the people:\n%s", said)
	}
}

// Without the link, no group decides. So the administrator does, in the same step.
func TestIntegrationRolesWithoutALink(t *testing.T) {
	t.Parallel()
	o := newClub(t, adminsID)
	_, _, _ = o.comes("sam", samsPassword)
	id := o.sams().GetUserId()
	users := o.as("acme-admin").users()
	refused(t, "without a role", users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: id, NewPassword: "another password"}, connect.CodeInvalidArgument, "came from a group")
	if u := call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: id, NewPassword: "another password", Role: apiv1.Role_ROLE_VIEWER}).GetUser(); u.GetRole() != apiv1.Role_ROLE_VIEWER || u.GetRoleByGroup() || u.GetLink() != nil {
		t.Errorf("Sam is %v", u)
	}
}

// The test finds the groups, and says which role somebody would get. They're known by their IDs from then on.
func TestIntegrationTestingGroups(t *testing.T) {
	t.Parallel()
	o := newClub(t, editorsID)
	admin := o.as("acme-admin").signInSettings()
	n := 0
	test := func(groups ...*apiv1.LdapGroup) *apiv1.TestSignInDraftResponse {
		t.Helper()
		n++
		s := ldapSettings("Draft "+strings.Repeat("x", n), o.d.server)
		s.GetLdap().Ca, s.GetLdap().Groups = o.d.ca, groups
		draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
		return call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "sam", Password: samsPassword})
	}
	viewers, editors := &apiv1.LdapGroup{Name: "viewers", Role: apiv1.Role_ROLE_VIEWER}, &apiv1.LdapGroup{Name: "editors", Role: apiv1.Role_ROLE_MEMBER}
	r := test(viewers, editors)
	if !r.GetDraft().GetPassed() || !r.GetDraft().GetSignedIn() || !strings.Contains(steps(r), "They'd be an editor, because of the group Editors.") {
		t.Errorf("the test:\n%s", steps(r))
	}
	if g := r.GetDraft().GetSettings().GetLdap().GetGroups(); len(g) != 2 || g[1].GetGroupId() != editorsID || g[1].GetName() != "Editors" {
		t.Errorf("the groups are %v", g)
	}
	if r := test(viewers); !r.GetDraft().GetPassed() || !strings.Contains(steps(r), "They're in none that gives a role") {
		t.Errorf("in none:\n%s", steps(r))
	}
	for says, group := range map[string]*apiv1.LdapGroup{
		"There's none with this name": {Name: "nobody", Role: apiv1.Role_ROLE_VIEWER},
		"It isn't there any more":     {Name: "Viewers", GroupId: "aaaaaaaa-0000-0000-0000-00000000000f", Role: apiv1.Role_ROLE_VIEWER},
		"It's the same group":         {Name: "x", GroupId: editorsID, Role: apiv1.Role_ROLE_VIEWER},
	} {
		if r := test(editors, group); r.GetDraft().GetPassed() || !strings.Contains(steps(r), says) {
			t.Errorf("%s:\n%s", says, steps(r))
		}
	}
	if r := test(&apiv1.LdapGroup{Name: "admins", Role: apiv1.Role_ROLE_ADMIN}); !r.GetDraft().GetPassed() || !strings.Contains(steps(r), "gives no role") {
		t.Errorf("a group for administrators that isn't allowed to:\n%s", steps(r))
	}
	o.d.set(func() { o.d.hidden = true })
	if r := test(viewers); r.GetDraft().GetPassed() || r.GetDraft().GetSignedIn() || !strings.Contains(steps(r), "doesn't get to see who's in it") {
		t.Errorf("without the right to see who's in them:\n%s", steps(r))
	}
	// A group is renamed: it's still that one.
	o.d.set(func() { o.d.hidden = false; o.d.groups[editorsID].name = "Writers" })
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("after a new name for the group, Sam ends at %q, %v", end, err)
	}
	o.hasRole("after a new name for the group", apiv1.Role_ROLE_MEMBER)
}
