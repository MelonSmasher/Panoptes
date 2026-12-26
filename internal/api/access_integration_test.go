//go:build integration

package api

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db"
)

// Keys and tokens outlive whoever made them. Whoever shuts somebody out sees which ones, and takes along
// what they choose.
func TestIntegrationWhatSomebodyLeavesBehind(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	second := s.as("second")
	key := func(b *browser, name string) *apiv1.CreateLookupKeyResponse {
		return call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: name, AddressSpaceIds: []string{"lan"}})
	}
	token := func(b *browser, r *apiv1.CreateEnrollmentTokenRequest) string {
		return call(t, b.eyes().CreateEnrollmentToken, r).GetToken().GetTokenId()
	}
	firewall, dns := key(second, "Firewall"), key(second, "DNS server")
	old := key(second, "Old one")
	script := func(name string) string {
		return call(t, second.scripts().CreateScriptKey, &apiv1.CreateScriptKeyRequest{Name: name}).GetKey().GetKeyId()
	}
	report := script("Report")
	call(t, second.scripts().RevokeScriptKey, &apiv1.RevokeScriptKeyRequest{KeyId: script("Old report")})
	call(t, second.keys().RevokeLookupKey, &apiv1.RevokeLookupKeyRequest{KeyId: old.GetKey().GetKeyId()})
	forSite := token(second, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}})
	forEye := token(second, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: "east"}})
	revoked := token(second, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_SiteId{SiteId: "hq"}})
	call(t, second.eyes().RevokeEnrollmentToken, &apiv1.RevokeEnrollmentTokenRequest{TokenId: revoked})
	call(t, second.workers().CreateWorkerToken, &apiv1.CreateWorkerTokenRequest{WorkerId: "w-lan"})
	signIns := call(t, second.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "NPS East"}).GetServerId()
	call(t, second.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP East", AddressSpaceId: "lan"})
	gone := call(t, second.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "Deleted", AddressSpaceId: "lan"}).GetServerId()
	call(t, second.dhcpLeases().DeleteLeaseServer, &apiv1.DeleteLeaseServerRequest{ServerId: gone})
	call(t, s.admin.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "The other one's", AddressSpaceId: "lan"})
	s.exec(`UPDATE enrollment_tokens SET used_at = now(), used_by_eye_id = 'east' WHERE token_id = $1`, token(second, &apiv1.CreateEnrollmentTokenRequest{For: &apiv1.CreateEnrollmentTokenRequest_EyeId{EyeId: "east"}}))
	mine := key(s.admin, "The other one's")

	lookup := func(secret string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.web.URL+"/api/v1/lookup/10.0.0.9", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		resp, err := s.web.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := lookup(firewall.GetSecret()); got != http.StatusOK {
		t.Fatalf("a lookup says %d", got)
	}
	says := func(list []*apiv1.UserAccess) string {
		var out []string
		for _, a := range list {
			line := fmt.Sprintf("%s %s", strings.TrimPrefix(a.GetKind().String(), "KIND_"), a.GetName())
			if a.GetCreatedAt() == nil || a.GetId() == "" || (a.GetExpiresAt() != nil) != (a.GetKind() != apiv1.UserAccess_KIND_LOOKUP_KEY && a.GetKind() != apiv1.UserAccess_KIND_SCRIPT_KEY) {
				t.Errorf("something is missing in %v", a)
			}
			if a.GetLastUsedAt() != nil {
				line += " (used)"
			}
			out = append(out, line)
		}
		slices.Sort(out)
		return strings.Join(out, ", ")
	}
	users := s.admin.users()
	list := call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "second"}).GetAccess()
	if got, want := says(list), "EYE_TOKEN acme East, EYE_TOKEN acme HQ, LOOKUP_KEY DNS server, LOOKUP_KEY Firewall (used), SCRIPT_KEY Report, WORKER_TOKEN Scanner lan"; got != want {
		t.Fatalf("they have made %s, want %s", got, want)
	}
	if got := says(call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "acme-member"}).GetAccess()); got != "" {
		t.Errorf("a member has made %s", got)
	}
	refused(t, "nobody", users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "x"}, connect.CodeNotFound, "")
	refused(t, "somebody of another organization", users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "other-admin"}, connect.CodeNotFound, "")

	// Somebody else's isn't theirs, and then nothing happens at all.
	s.entries()
	for what, ids := range map[string][]string{"another's key": {firewall.GetKey().GetKeyId(), mine.GetKey().GetKeyId()}, "one that isn't there": {"x"}, "a server": {signIns}, "too many": make([]string, maxRevoked+1)} {
		code := connect.CodeNotFound
		if len(ids) > maxRevoked {
			code = connect.CodeInvalidArgument
		}
		refused(t, what, users.DisableUser, &apiv1.DisableUserRequest{UserId: "second", RevokeIds: ids}, code, "")
	}
	if second.who() != "second" || lookup(firewall.GetSecret()) != http.StatusOK || len(s.entries()) != 0 {
		t.Error("what was refused has done something")
	}

	// They aren't an administrator any more, and one of the keys goes.
	left := call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: "second", Role: apiv1.Role_ROLE_MEMBER, RevokeIds: []string{firewall.GetKey().GetKeyId(), report}}).GetLeft()
	if got, want := says(left), "EYE_TOKEN acme East, EYE_TOKEN acme HQ, LOOKUP_KEY DNS server, WORKER_TOKEN Scanner lan"; got != want {
		t.Errorf("as a member, there's still %s, want %s", got, want)
	}
	if lookup(firewall.GetSecret()) != http.StatusUnauthorized || lookup(dns.GetSecret()) != http.StatusOK {
		t.Error("the wrong key was revoked")
	}
	// Then they go. What's gone already, and what's there twice, doesn't matter.
	ids := []string{firewall.GetKey().GetKeyId(), forEye, forEye, old.GetKey().GetKeyId()}
	for _, a := range left {
		if a.GetKind() == apiv1.UserAccess_KIND_WORKER_TOKEN {
			ids = append(ids, a.GetId())
		}
	}
	left = call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "second", RevokeIds: ids}).GetLeft()
	if got, want := says(left), "EYE_TOKEN acme HQ, LOOKUP_KEY DNS server (used)"; got != want || left[1].GetId() != forSite {
		t.Errorf("once they're gone, there's still %s, want %s", got, want)
	}
	want := []string{
		`user.role_changed user second "second" {"role": ["admin", "member"]}`, `lookup_key.revoked lookup_key * "Firewall" {}`, `script_key.revoked script_key * "Report" {}`,
		`user.disabled user second "second" {}`, `enrollment_token.revoked enrollment_token * "" {}`, `worker.token_revoked worker w-lan "Scanner lan" {}`,
	}
	got := s.entries()
	for i := range got {
		got[i] = anID.ReplaceAllString(got[i], "*")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the log has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := says(call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "second"}).GetAccess()); n != "EYE_TOKEN acme HQ, LOOKUP_KEY DNS server (used)" {
		t.Errorf("somebody who's disabled has made %s", n)
	}
	// The servers that they added go on, and it says so.
	if got := call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "second"}).GetServers(); !slices.Equal(got, []string{"DHCP East", "NPS East"}) {
		t.Errorf("the servers that they added are %v", got)
	}
	// A token that has expired opens nothing.
	s.owner(`UPDATE enrollment_tokens SET created_at = now() - interval '3 hours', expires_at = now() - interval '1 second' WHERE token_id = '` + forSite + `'`)
	if n := says(call(t, users.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "second"}).GetAccess()); n != "LOOKUP_KEY DNS server (used)" {
		t.Errorf("after an hour, there's %s", n)
	}
}

// Somebody makes a key at the moment that they're shut out. Whoever does that gets to see it, because
// nothing can come after it.
func TestIntegrationAKeyInTheLastMoment(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	var left []*apiv1.UserAccess
	if err := s.meanwhile(`WITH u AS (SELECT FROM users WHERE user_id = 'second' FOR SHARE) INSERT INTO lookup_keys (org_id, key_id, name, secret_hash, per_minute, created_by, created_at)
		SELECT 'acme', 'late', 'Late', sha256('x'), 60, 'second', $1 FROM (SELECT count(*) FROM u) c`, []any{time.Now()}, func() error {
		resp, err := s.admin.users().DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: "second"}))
		if err == nil {
			left = resp.Msg.GetLeft()
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].GetId() != "late" {
		t.Errorf("what's left is %v", left)
	}
}

// User IDs are unique only within an organization.
func TestIntegrationSameUserIDInTwoOrganizations(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`INSERT INTO users (org_id,user_id,username,role,password_hash)
 SELECT 'other',user_id,'another-member',role,password_hash FROM users WHERE org_id='acme' AND user_id='acme-member'`)
	f.exec(`INSERT INTO lookup_keys (org_id,key_id,name,secret_hash,per_minute,created_by,created_at)
 VALUES ('other','theirs','Theirs',sha256('x'),60,'acme-member',now())`)
	admin := f.as("acme-admin").users()
	if got := call(t, admin.ListUserAccess, &apiv1.ListUserAccessRequest{UserId: "acme-member"}).GetAccess(); len(got) != 0 {
		t.Errorf("listed %d keys from another organization", len(got))
	}
	call(t, admin.SetUserRole, &apiv1.SetUserRoleRequest{UserId: "acme-member", Role: apiv1.Role_ROLE_VIEWER})
	var role string
	if err := f.pool.QueryRow(t.Context(), `SELECT role FROM users WHERE org_id='other' AND user_id='acme-member'`).Scan(&role); err != nil || role != roleMember {
		t.Errorf("the other member's role is %q, %v", role, err)
	}
}

// For servers from before anybody wrote down who added them, the log of changes knows.
func TestIntegrationWhoAddedServersBefore(t *testing.T) {
	t.Parallel()
	d := before(t, "api_who_made_server_keys")
	old := &fixture{t: t, pool: d.Owner(t), clock: newClock()}
	old.owned()
	old.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'home', 'Home')`)
	old.exec(`INSERT INTO signin_servers (org_id, server_id, name, key_hash) VALUES ('acme', 'east', 'East', 'a'), ('acme', 'west', 'West', 'b')`)
	old.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, key_hash) VALUES ('acme', 'east', 'East', 'home', 'c'), ('acme', 'west', 'West', 'home', 'd')`)
	old.exec(`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, action, object_kind, object_id) VALUES
		('acme', '1', now(), 'user', 'acme-admin', 'signin_server.created', 'signin_server', 'east'),
		('acme', '2', now(), 'user', 'acme-admin', 'lease_server.created', 'lease_server', 'west'),
		('acme', '3', now(), 'user', 'acme-admin', 'signin_server.revoked', 'signin_server', 'west'),
		('acme', '4', now(), 'user', 'nobody-here', 'lease_server.created', 'lease_server', 'east')`)
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	const by = `SELECT (SELECT string_agg(concat(server_id, ' ', created_by), ', ' ORDER BY server_id) FROM signin_servers) || '; ' || (SELECT string_agg(concat(server_id, ' ', created_by), ', ' ORDER BY server_id) FROM lease_servers)`
	if got, want := old.text(by), "east acme-admin, west ; east , west acme-admin"; got != want {
		t.Errorf("they were added by %s, want %s", got, want)
	}
}
