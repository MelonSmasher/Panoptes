//go:build integration

package api

import (
	"context"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Somebody who's disabled can be removed for good. Nothing lets them in again, and what they did still says that it was them.
func TestIntegrationRemoveAUser(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	f.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'sam'`)
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'home', 'Home')`)
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'home')`)
	f.device("acme", "dev", "active")
	sam := f.signedIn("acme", "sam")
	call(t, sam.devices().UpdateDevice, &apiv1.UpdateDeviceRequest{DeviceId: "dev", Name: new("Till")})
	for _, name := range []string{"DNS server", "Firewall"} {
		call(t, sam.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: name, AddressSpaceIds: []string{"home"}})
	}
	call(t, sam.scripts().CreateScriptKey, &apiv1.CreateScriptKeyRequest{Name: "Report"})
	call(t, sam.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "NPS East"})
	call(t, sam.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP East", AddressSpaceId: "home"})
	for name, shared := range map[string]bool{"Mine": false, "Ours": true} {
		call(t, sam.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: name, Query: "port:22", Shared: shared}})
	}

	users := f.as("acme-admin").users()
	remove := func(id string) *apiv1.RemoveUserRequest { return &apiv1.RemoveUserRequest{UserId: id} }
	refused(t, "somebody who can sign in", users.RemoveUser, remove("sam"), connect.CodeFailedPrecondition, "disable the account first")
	refused(t, "the owner", users.RemoveUser, remove("acme-admin"), connect.CodeFailedPrecondition, "owner")
	refused(t, "nobody", users.RemoveUser, remove("x"), connect.CodeNotFound, "")

	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"})
	// However much they made, it's one change.
	usual := f.srv.changed
	f.srv.changed = newLimiter(1, time.Hour, f.clock.now)
	call(t, users.RemoveUser, remove("sam"))
	f.srv.changed = usual
	var goOn bool
	rows := f.logOf("acme")
	if last := strings.Join(rows[len(rows)-4:], "\n"); strings.Count(last, "lookup_key.revoked") != 2 || !strings.Contains(last, "script_key.revoked") || !strings.HasSuffix(last, "user.removed sam Sam") {
		t.Errorf("the log ends with\n%s", last)
	}
	if left := call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "sam"}).GetAccess(); len(left) != 0 {
		t.Errorf("there's still %v", left)
	}
	// The servers that they added go on reporting, and it still says whose they were.
	signIns := call(t, f.as("acme-admin").networkSignIns().ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()
	leases := call(t, f.as("acme-admin").dhcpLeases().ListLeaseServers, &apiv1.ListLeaseServersRequest{}).GetServers()
	if len(signIns) != 1 || signIns[0].GetRevoked() || signIns[0].GetAddedBy() != "Sam (removed)" || len(leases) != 1 || leases[0].GetAddedBy() != "Sam (removed)" {
		t.Errorf("the servers are %v and %v", signIns, leases)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) = 1 FROM lease_servers WHERE key_hash IS NOT NULL`).Scan(&goOn); err != nil || !goOn {
		t.Errorf("the key of the DHCP server still works: %v, %v", goOn, err)
	}
	names := func() (all []string) {
		for _, u := range call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetUsers() {
			all = append(all, u.GetUsername())
		}
		return all
	}
	if got := names(); slices.ContainsFunc(got, func(n string) bool { return strings.HasPrefix(n, "Sam") }) {
		t.Errorf("the users are %v", got)
	}
	var is string
	if err := f.pool.QueryRow(t.Context(), `SELECT concat_ws('|', username, coalesce(password_hash, '-'), coalesce(link_issuer, '-'), coalesce(link_subject, '-'), removed_at = $1) FROM users WHERE user_id = 'sam'`, f.clock.now()).Scan(&is); err != nil || is != "Sam (removed)|-|-|-|t" {
		t.Errorf("what's left of them is %q, %v", is, err)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT string_agg(name, ' ') FROM saved_searches WHERE owner_id = 'sam'`).Scan(&is); err != nil || is != "Ours" {
		t.Errorf("of their searches, there's still %q, %v", is, err)
	}

	// Nobody can do anything else with them, not even the version before, or the command for the owner.
	refused(t, "a second time", users.RemoveUser, remove("sam"), connect.CodeNotFound, "")
	refused(t, "enabling", users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"}, connect.CodeNotFound, "")
	refused(t, "disabling", users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"}, connect.CodeNotFound, "")
	refused(t, "a password", users.ResetPassword, &apiv1.ResetPasswordRequest{UserId: "sam", NewPassword: password + "x"}, connect.CodeNotFound, "")
	refused(t, "a password instead of the link", users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: password + "x"}, connect.CodeNotFound, "")
	refused(t, "another role", users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: "sam", Role: apiv1.Role_ROLE_MEMBER}, connect.CodeNotFound, "")
	if _, err := f.pool.Exec(context.WithoutCancel(t.Context()), `UPDATE users SET disabled_at = NULL WHERE user_id = 'sam'`); err == nil {
		t.Error("the version before can enable them")
	}
	if next, _, err := f.srv.nextOwner(t.Context(), "sam"); err == nil {
		t.Errorf("%v can be made the owner", next)
	}

	// What they did says who it was, and the name is free.
	call(t, users.CreateUser, &apiv1.CreateUserRequest{Username: "Sam", Password: password, Role: apiv1.Role_ROLE_VIEWER})
	by := map[string]string{}
	for _, e := range call(t, f.as("acme-admin").audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{UserId: "sam"}).GetEntries() {
		by[e.GetAction()] = e.GetUser().GetName()
	}
	if by["device.changed"] != "Sam (removed)" || by["lookup_key.created"] != "Sam (removed)" {
		t.Errorf("the log says that it was %v", by)
	}

	// Whoever comes back with the same identity is somebody new, and waits.
	b := f.browser()
	if end := b.back(l.visit(b.start("/"), "sub-1", "Sam")); end != "/sign-in?result="+endWaiting || b.who() != "" {
		t.Errorf("coming back ends at %s, as %q", end, b.who())
	}
	waiting := call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()
	if len(waiting) != 1 {
		t.Fatalf("those who wait are %v", waiting)
	}
	in := call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: waiting[0].GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}).GetUser()
	if in.GetUserId() == "sam" || in.GetUsername() != "Sam-2" {
		t.Errorf("they come back as %v", in)
	}
}

// If somebody goes back to the version before, those who were removed are disabled there.
func TestIntegrationRemovedUsersInTheVersionBefore(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	refused(t, "somebody of another organization", s.admin.users().RemoveUser, &apiv1.RemoveUserRequest{UserId: "other-member"}, connect.CodeNotFound, "")
	call(t, s.admin.users().RemoveUser, &apiv1.RemoveUserRequest{UserId: "leaver"})
	list, err := fs.Glob(db.Migrations(), "*_api_removed_users.sql")
	if err != nil || len(list) != 1 {
		t.Fatalf("looking for the migration: %v, %v", list, err)
	}
	raw, err := fs.ReadFile(db.Migrations(), list[0])
	if err != nil {
		t.Fatal(err)
	}
	_, down, _ := strings.Cut(string(raw), "-- +goose Down")
	if _, err := s.db.Owner(t).Exec(t.Context(), down); err != nil {
		t.Fatal(err)
	}
	var is string
	if err := s.pool.QueryRow(t.Context(), `SELECT concat_ws('|', username, disabled_at IS NOT NULL, password_hash) FROM users WHERE user_id = 'leaver'`).Scan(&is); err != nil || is != "leaver (removed)|t|$argon2id$none" {
		t.Errorf("there, they're %q, %v", is, err)
	}
}
