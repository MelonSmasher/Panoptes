//go:build integration

package api

import (
	"context"
	"io/fs"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationRolesOfUsers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	admin := f.as("acme-admin").users()
	set := func(id string, role apiv1.Role) *apiv1.SetUserRoleRequest {
		return &apiv1.SetUserRoleRequest{UserId: id, Role: role}
	}
	b := f.as("acme-member")
	private := b.save("Mine", "port:22", false)
	shared := b.save("Ours", "port:80", true)

	// It counts right away, and for whoever is signed in.
	if u := call(t, admin.SetUserRole, set("acme-member", apiv1.Role_ROLE_VIEWER)).GetUser(); u.GetRole() != apiv1.Role_ROLE_VIEWER || u.GetUsername() != "acme-member" || u.GetOwner() {
		t.Errorf("a new viewer: %v", u)
	}
	if got := call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSession(); got.GetRole() != apiv1.Role_ROLE_VIEWER {
		t.Errorf("their session: %v", got)
	}
	// Viewers have searches of their own, and nothing else. What they had shared before isn't theirs to
	// change any more.
	editable := map[string]bool{}
	for _, s := range call(t, b.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches() {
		editable[s.GetSettings().GetName()] = s.GetEditable()
	}
	if len(editable) != 2 || !editable["Mine"] || editable["Ours"] {
		t.Errorf("which searches a viewer can change: %v", editable)
	}
	settings := func(name string, shared bool) *apiv1.SavedSearchSettings {
		return &apiv1.SavedSearchSettings{Name: name, Query: "port:23", Shared: shared}
	}
	call(t, b.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: private, Settings: settings("Mine", false)})
	own := call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: settings("Another", false)}).GetSearch().GetSavedSearchId()
	call(t, b.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: own})
	refused(t, "sharing a new one", b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: settings("Another", true)}, connect.CodePermissionDenied, "sharing")
	refused(t, "sharing their own", b.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: private, Settings: settings("Mine", true)}, connect.CodePermissionDenied, "sharing")
	for _, on := range []bool{true, false} {
		refused(t, "changing one that's shared", b.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: shared, Settings: settings("Ours", on)}, connect.CodePermissionDenied, "administrator")
	}
	refused(t, "deleting one that's shared", b.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: shared}, connect.CodePermissionDenied, "administrator")

	refused(t, "no role", admin.SetUserRole, set("acme-member", apiv1.Role_ROLE_UNSPECIFIED), connect.CodeInvalidArgument, "viewer")
	refused(t, "a role that there isn't", admin.SetUserRole, set("acme-member", 99), connect.CodeInvalidArgument, "viewer")
	refused(t, "somebody who isn't there", admin.SetUserRole, set("x", apiv1.Role_ROLE_ADMIN), connect.CodeNotFound, "user")
	refused(t, "somebody else's", admin.SetUserRole, set("other-member", apiv1.Role_ROLE_ADMIN), connect.CodeNotFound, "user")
	refused(t, "the last administrator", admin.SetUserRole, set("acme-admin", apiv1.Role_ROLE_MEMBER), connect.CodeFailedPrecondition, "only administrator")
	call(t, admin.SetUserRole, set("acme-member", apiv1.Role_ROLE_ADMIN))
	call(t, admin.SetUserRole, set("acme-admin", apiv1.Role_ROLE_MEMBER))
	refused(t, "whoever isn't one any more", admin.SetUserRole, set("acme-member", apiv1.Role_ROLE_MEMBER), connect.CodePermissionDenied, "administrator")
}

// Whoever becomes a viewer while they're sharing something doesn't share it.
func TestIntegrationSharingWhileBecomingAViewer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-member")
	private, shared := b.save("Mine", "port:22", false), b.save("Ours", "port:80", true)
	settings := &apiv1.SavedSearchSettings{Name: "New", Query: "port:23", Shared: true}
	for what, fn := range map[string]func() error{
		"a new one": func() error {
			_, err := b.saved().CreateSavedSearch(t.Context(), connect.NewRequest(&apiv1.CreateSavedSearchRequest{Settings: settings}))
			return err
		},
		"their own": func() error {
			_, err := b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: private, Settings: settings}))
			return err
		},
		"what's there": func() error {
			_, err := b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: shared, Settings: settings}))
			return err
		},
		"deleting it": func() error {
			_, err := b.saved().DeleteSavedSearch(t.Context(), connect.NewRequest(&apiv1.DeleteSavedSearchRequest{SavedSearchId: shared}))
			return err
		},
	} {
		f.exec(`UPDATE users SET role = 'member' WHERE user_id = 'acme-member'`)
		wantCode(t, f.meanwhile(`UPDATE users SET role = 'viewer' WHERE user_id = 'acme-member'`, nil, fn), connect.CodePermissionDenied, what)
	}
}

// Nobody can shut the owner out, or become the owner here.
func TestIntegrationOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	b := f.browser()
	call(t, b.session().SetUp, &apiv1.SetUpRequest{Code: f.srv.setupCode, Organization: "Example", Username: "founder", Password: password})
	founder := call(t, b.users().ListUsers, &apiv1.ListUsersRequest{}).GetUsers()[0]
	if !founder.GetOwner() || !call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSession().GetOwner() {
		t.Errorf("whoever sets up isn't the owner: %v", founder)
	}
	second := call(t, b.users().CreateUser, &apiv1.CreateUserRequest{Username: "second", Password: password, Role: apiv1.Role_ROLE_ADMIN}).GetUser()
	if second.GetOwner() {
		t.Error("there are two owners")
	}
	for _, who := range []*browser{f.as("second"), b} { // not even they themselves
		u, id := who.users(), founder.GetUserId()
		refused(t, "resetting", u.ResetPassword, &apiv1.ResetPasswordRequest{UserId: id, NewPassword: "the thief's password"}, connect.CodeFailedPrecondition, "owner")
		refused(t, "disabling", u.DisableUser, &apiv1.DisableUserRequest{UserId: id}, connect.CodeFailedPrecondition, "owner")
		refused(t, "demoting", u.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_MEMBER}, connect.CodeFailedPrecondition, "owner")
	}
	if _, err := f.browser().signIn("founder", password); err != nil {
		t.Errorf("the owner can't sign in any more: %v", err)
	}
	call(t, b.session().ChangePassword, &apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: "another password"})
	call(t, b.users().DisableUser, &apiv1.DisableUserRequest{UserId: second.GetUserId()})

	// Whatever the program does wrong: the database doesn't take an owner who can't get in, or two.
	for what, sql := range map[string]string{
		"disabled": `UPDATE users SET disabled_at = now() WHERE owner`, "another role": `UPDATE users SET role = 'member' WHERE owner`, "no password": `UPDATE users SET password_hash = NULL WHERE owner`,
		"a disabled one": `UPDATE users SET owner = true WHERE username = 'second'`, "two": `UPDATE users SET owner = true, disabled_at = NULL WHERE username = 'second'`,
	} {
		if _, err := f.pool.Exec(t.Context(), sql); err == nil {
			t.Errorf("the owner can be %s", what)
		}
	}
}

// An installation from before there were owners gets one.
func TestIntegrationFirstOwner(t *testing.T) {
	t.Parallel()
	files, err := fs.Glob(db.Migrations(), "*_api_viewers_and_owner.sql")
	if err != nil || len(files) != 1 {
		t.Fatalf("the migration is %v, %v", files, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), files[0])
	if err != nil {
		t.Fatal(err)
	}
	up, down, _ := strings.Cut(string(raw), "-- +goose Down")
	d := dbtest.New(t)
	owner := d.Owner(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := owner.Exec(context.WithoutCancel(t.Context()), sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	const add = `INSERT INTO users (org_id, user_id, username, role, password_hash, created_at, last_signed_in_at, disabled_at)
		VALUES ($1, $2::text, $1 || $2, $3, '$argon2id$x', now() - make_interval(days => $4), now() - make_interval(days => $5), CASE WHEN $6 THEN now() END)`
	for _, org := range []string{"a", "b", "c", "d"} {
		exec(`INSERT INTO organizations (org_id, name) VALUES ($1, $1)`, org)
	}
	exec(add, "a", "gone", "admin", 900, 100, false)  // the oldest, and hasn't been there for long
	exec(add, "a", "shut-out", "admin", 800, 1, true) // disabled
	exec(add, "a", "member", "member", 700, 1, false)
	exec(add, "a", "right", "admin", 600, 80, false)
	exec(add, "a", "newer", "admin", 500, 1, false)
	exec(add, "b", "never", "admin", 5, nil, false)
	exec(add, "b", "older", "admin", 9, 200, false) // none has been there, so it's the oldest
	exec(add, "c", "shut-out", "admin", 9, 1, true)
	exec(add, "c", "member", "member", 9, 1, false)
	exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, created_at) SELECT 'd', id, 'd' || id, 'admin', '$argon2id$x', '2026-01-01' FROM unnest(ARRAY['y', 'x', 'z']) id`)
	exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('d', 'v', 'v', 'viewer', '$argon2id$x')`)
	exec(down)
	exec(up)
	rows, _ := d.App.Query(t.Context(), `SELECT org_id || ' ' || user_id FROM users WHERE owner ORDER BY 1`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if want := "a right, b older, d x"; strings.Join(got, ", ") != want {
		t.Errorf("the owners are %q, want %q", got, want)
	}
	// Going back a version doesn't let viewers do more.
	var disabled bool
	if err := d.App.QueryRow(t.Context(), `SELECT disabled_at IS NOT NULL FROM users WHERE user_id = 'v'`).Scan(&disabled); err != nil || !disabled {
		t.Errorf("a viewer got to be something else: %v", err)
	}
}
