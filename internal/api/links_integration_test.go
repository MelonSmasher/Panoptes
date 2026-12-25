//go:build integration

package api

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// linked adds a member without a password, who signs in through a provider.
func (f *fixture) linked(org, id, name, issuer, subject string) {
	f.t.Helper()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at) VALUES ($1, $2, $3, 'member', $4, $5, $6)`, org, id, name, issuer, subject, noon)
}

// signedIn gives somebody a session, as if they had come from their provider.
func (f *fixture) signedIn(org, id string) *browser {
	f.t.Helper()
	b := f.browser()
	tx, err := f.pool.Begin(f.t.Context())
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.t.Context()) }()
	cookies, err := f.srv.startSession(f.t.Context(), tx, org, id, signOnLife, f.clock.now())
	if err != nil {
		f.t.Fatal(err)
	}
	if err := tx.Commit(f.t.Context()); err != nil {
		f.t.Fatal(err)
	}
	u, err := url.Parse(f.web.URL)
	if err != nil {
		f.t.Fatal(err)
	}
	b.Jar.SetCookies(u, cookies)
	return b
}

const provider = "https://login.example.com/realms/acme"

func TestIntegrationAccountsWithoutAPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.linked("acme", "sam", "Sam", provider, "sub-1")
	admin := f.as("acme-admin")
	users := admin.users()

	// No password gets them in, and it says the same as for somebody who doesn't exist.
	_, nobody := f.browser().signIn("nobody", password)
	for _, typed := range []string{"", password, "$argon2id$", provider, "sub-1"} {
		if _, err := f.browser().signIn("sam", typed); connect.CodeOf(err) != connect.CodeUnauthenticated || err.Error() != nobody.Error() {
			t.Errorf("with %q: %v, and for nobody: %v", typed, err, nobody)
		}
		f.clock.advance(time.Hour)
	}
	b := f.signedIn("acme", "sam")
	want := &apiv1.Link{Issuer: provider, LinkedAt: timestamppb.New(noon)}
	got := call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSession()
	if diff := cmp.Diff(want, got.GetLink(), protocmp.Transform()); diff != "" || got.GetUsername() != "Sam" {
		t.Errorf("the session is %v", got)
	}
	if got := call(t, admin.session().GetSession, &apiv1.GetSessionRequest{}).GetSession(); got.GetLink() != nil {
		t.Errorf("an administrator with a password has the link %v", got.GetLink())
	}
	for _, u := range call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetUsers() {
		if diff := cmp.Diff(map[bool]*apiv1.Link{true: want}[u.GetUserId() == "sam"], u.GetLink(), protocmp.Transform()); diff != "" {
			t.Errorf("%s has the link %v", u.GetUsername(), u.GetLink())
		}
	}
	call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password}) // some time has passed
	// There's nothing to change, not even by an administrator.
	refused(t, "changing a password", b.session().ChangePassword, &apiv1.ChangePasswordRequest{NewPassword: "another password"}, connect.CodeFailedPrecondition, "has no password here")
	refused(t, "resetting a password", users.ResetPassword, &apiv1.ResetPasswordRequest{UserId: "sam", NewPassword: "another password"}, connect.CodeFailedPrecondition, "has no password here")
	if b.who() != "Sam" {
		t.Error("Sam was signed out")
	}

	// Disabled and enabled again, they're linked as before.
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"})
	if u := call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"}).GetUser(); u.GetLink().GetIssuer() != provider {
		t.Errorf("once they're back, they have the link %v", u.GetLink())
	}

	// An administrator takes the link away.
	b = f.signedIn("acme", "sam")
	refused(t, "a short password", users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "short"}, connect.CodeInvalidArgument, "at least")
	refused(t, "somebody with a password", users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "acme-member", NewPassword: "another password"}, connect.CodeFailedPrecondition, "already")
	refused(t, "a member", f.as("acme-member").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "another password"}, connect.CodePermissionDenied, "")
	refused(t, "somebody of another organization", f.as("other-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "another password"}, connect.CodeNotFound, "")
	if u := call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "another password"}).GetUser(); u.GetLink() != nil || u.GetUsername() != "Sam" {
		t.Errorf("without the link, it's %v", u)
	}
	if b.who() != "" {
		t.Error("their session goes on")
	}
	if s, err := f.browser().signIn("sam", "another password"); err != nil || s.GetLink() != nil {
		t.Errorf("signing in with the password: %v, %v", s, err)
	}
}

// Whoever is to be the owner gets a password, and the link goes.
func TestIntegrationTheOwnerHasNoLink(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'ACME')`)
	f.linked("acme", "sam", "Sam", provider, "sub-1")
	b := f.signedIn("acme", "sam")
	var out bytes.Buffer
	if err := f.srv.ownerPassword(t.Context(), "sam", strings.NewReader("another password"), &out); err != nil || !strings.Contains(out.String(), "through "+provider) {
		t.Fatalf("%v\n%s", err, &out)
	}
	if b.who() != "" {
		t.Error("the session goes on")
	}
	s, err := f.browser().signIn("sam", "another password")
	if err != nil || !s.GetOwner() || s.GetLink() != nil {
		t.Errorf("the owner is %v, %v", s, err)
	}
	for what, sql := range map[string]string{
		"a link for the owner":        `UPDATE users SET password_hash = NULL, link_issuer = 'x', link_subject = 'x', linked_at = now()`,
		"both":                        `UPDATE users SET link_issuer = 'x', link_subject = 'x', linked_at = now()`,
		"neither":                     `UPDATE users SET owner = false, password_hash = NULL`,
		"half of a link":              `UPDATE users SET owner = false, password_hash = NULL, link_issuer = 'x', linked_at = now()`,
		"somebody else's, by a trick": `INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at, disabled_at) SELECT 'acme', id, id, 'member', 'x', 'x', now(), now() FROM unnest(ARRAY['one', 'two']) id`,
	} {
		if _, err := f.pool.Exec(t.Context(), sql); err == nil {
			t.Errorf("the database takes %s", what)
		}
	}
}

// The password was right when it was checked. By then, somebody has linked the account, and has taken the
// link away again.
func TestIntegrationLinksMeanwhile(t *testing.T) {
	t.Parallel()
	const linking = `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-member') UPDATE users SET password_hash = NULL, link_issuer = 'x', link_subject = 'x', linked_at = now() WHERE user_id = 'acme-member'`
	for what, call := range map[string]func(*browser) error{
		"signing in": func(b *browser) error { _, err := b.signIn("acme-member", password); return err },
		"changing the password": func(b *browser) error {
			_, err := b.session().ChangePassword(t.Context(), connect.NewRequest(&apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: "the thief's password"}))
			return err
		},
	} {
		f := newFixture(t)
		f.organizations()
		b := f.as("acme-member")
		if code := connect.CodeOf(f.meanwhile(linking, nil, func() error { return call(b) })); code != connect.CodeUnauthenticated && code != connect.CodePermissionDenied {
			t.Errorf("%s: %v", what, code)
		}
		var linked bool
		var sessions int
		if err := f.pool.QueryRow(t.Context(), `SELECT link_issuer IS NOT NULL, (SELECT count(*) FROM sessions WHERE user_id = 'acme-member') FROM users WHERE user_id = 'acme-member'`).Scan(&linked, &sessions); err != nil || !linked || sessions != 0 {
			t.Errorf("%s: the link is there: %v, with %d sessions, %v", what, linked, sessions, err)
		}
	}
}
