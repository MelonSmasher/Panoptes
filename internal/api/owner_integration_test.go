//go:build integration

package api

import (
	"bytes"
	"net/http"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func TestIntegrationOwnerPassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	run := func(user, typed string) (string, error) {
		var out bytes.Buffer
		err := f.srv.ownerPassword(t.Context(), user, strings.NewReader(typed), &out)
		if strings.Contains(out.String(), password) || typed != "" && strings.Contains(out.String(), strings.TrimSpace(typed)) {
			t.Errorf("it shows the password:\n%s", out.String())
		}
		return out.String(), err
	}
	fails := func(what, user, typed, says string) {
		t.Helper()
		if _, err := run(user, typed); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want something with %q", what, err, says)
		}
	}
	owners := func() string {
		t.Helper()
		rows, _ := f.pool.Query(t.Context(), `SELECT username FROM users WHERE owner ORDER BY 1`)
		names, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, " ")
	}
	fails("before the set-up", "", password, "set it up")
	b := f.browser()
	call(t, b.session().SetUp, &apiv1.SetUpRequest{Code: f.srv.setupCode, Organization: "Example", Username: "founder", Password: password})
	users := b.users()
	add := func(name string, role apiv1.Role) string {
		return call(t, users.CreateUser, &apiv1.CreateUserRequest{Username: name, Password: password, Role: role}).GetUser().GetUserId()
	}
	add("second", apiv1.Role_ROLE_ADMIN)
	viewer := add("viewer", apiv1.Role_ROLE_VIEWER)

	// The owner has forgotten the password.
	fails("a short one", "", "short\n", "at least 12")
	fails("nothing", "", "", "at least 12")
	fails("nobody", "nobody", "the third password\n", "no user")
	if b.who() != "founder" {
		t.Error("what didn't work has signed the owner out")
	}
	out, err := run("", "the second password\nand more")
	if err != nil || !strings.Contains(out, "founder owns Example") || owners() != "founder" {
		t.Fatalf("%v:\n%s", err, out)
	}
	if b.who() != "" {
		t.Error("whoever was signed in as the owner still is")
	}
	if _, err := b.signIn("founder", password); err == nil {
		t.Error("the old password still works")
	}
	if _, err := b.signIn("founder", "the second password"); err != nil {
		t.Errorf("the new one doesn't: %v", err)
	}

	// All of this is in the log, by whoever sits at the server.
	hosts := func() (rows []string) {
		var id string
		if err := f.pool.QueryRow(t.Context(), `SELECT org_id FROM organizations`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		for _, l := range f.logOf(id) {
			if strings.HasPrefix(l, "host ") {
				rows = append(rows, anID.ReplaceAllString(l, "*"))
			}
		}
		return rows
	}
	if got := hosts(); !slices.Equal(got, []string{"host user.password_reset * founder"}) {
		t.Errorf("the log has %q", got)
	}

	// Somebody else becomes the owner. Both have to sign in again.
	second := f.as("second")
	if out, err = run(" SECOND ", "the third password\r\n"); err != nil || !strings.Contains(out, "second will own Example, and founder won't any more") || owners() != "second" {
		t.Fatalf("%v: %s\n%s", err, owners(), out)
	}
	if b.who()+second.who() != "" {
		t.Error("one of them is still signed in")
	}
	if _, err := second.signIn("second", "the third password"); err != nil {
		t.Fatal(err)
	}
	if got := hosts(); len(got) != 2 || got[1] != `host user.made_owner * second {"before": "founder"}` {
		t.Errorf("the log has %q", got)
	}
	refused(t, "shutting the new one out", f.as("viewer").users().DisableUser, &apiv1.DisableUserRequest{UserId: "x"}, connect.CodePermissionDenied, "")

	// Even if nobody is left who could let anyone in.
	f.exec(`UPDATE users SET owner = false`)
	fails("without an owner", "", "the fourth password", "--user")
	f.exec(`UPDATE users SET disabled_at = now()`)
	if out, err = run("viewer", "the fourth password"); err != nil || !strings.Contains(out, "no owner now") || !strings.Contains(out, "disabled") || !strings.Contains(out, "become an administrator") {
		t.Fatalf("%v:\n%s", err, out)
	}
	if got, err := f.browser().signIn("viewer", "the fourth password"); err != nil || got.GetRole() != apiv1.Role_ROLE_ADMIN || !got.GetOwner() {
		t.Errorf("the new owner is %v, %v", got, err)
	}

	// Several can have had the same name.
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, disabled_at) SELECT org_id, id, 'twin', 'member', password_hash, now() FROM users, unnest(ARRAY['t1', 't2']) id WHERE user_id = $1`, viewer)
	fails("two with a name", "twin", "the fifth password", "t1, t2")
	if _, err := run("t2", "the fifth password"); err != nil || owners() != "twin" {
		t.Errorf("by an ID: %v, and the owner is %s", err, owners())
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 't3', 'TWIN', 'member', password_hash FROM users WHERE user_id = 't1' AND NOT EXISTS (SELECT 1 FROM users WHERE lower(username) = 'twin' AND disabled_at IS NULL)`)
	fails("one whose name is taken", "t1", "the sixth password", "disable that user first")
	if owners() != "twin" {
		t.Errorf("after that, the owner is %s", owners())
	}
}

// Whoever runs the command has been told what it does. If that isn't so any more, it does nothing.
func TestIntegrationOwnerChangesMeanwhile(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]string{
		"disabled": `UPDATE users SET disabled_at = now() WHERE user_id = 'acme-admin'`, "another role": `UPDATE users SET role = 'member' WHERE user_id = 'acme-admin'`,
		"another owner": `UPDATE users SET owner = true, role = 'admin' WHERE user_id = 'acme-member'`,
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.organizations()
			err := f.meanwhile(change, nil, func() error {
				return f.srv.ownerPassword(t.Context(), "acme-admin", strings.NewReader("the new password"), &bytes.Buffer{})
			})
			var owned bool
			if scanErr := f.pool.QueryRow(t.Context(), `SELECT owner FROM users WHERE user_id = 'acme-admin'`).Scan(&owned); scanErr != nil {
				t.Fatal(scanErr)
			}
			// If the command had the first look after the change, it knew.
			if err == nil && !owned || err != nil && (owned || !strings.Contains(err.Error(), "run it again")) {
				t.Errorf("%v, and they're the owner: %v", err, owned)
			}
		})
	}
	// And with every other change of the users at the same time, there's never more than one, nor a deadlock.
	f := newFixture(t)
	f.organizations()
	f.exec(`UPDATE users SET role = 'admin' WHERE org_id = 'acme'`)
	done := make(chan error, 40)
	for i := range 40 {
		user := []string{"acme-admin", "acme-member"}[i%2]
		go func() {
			err := f.srv.ownerPassword(t.Context(), user, strings.NewReader("the new password"), &bytes.Buffer{})
			if err != nil && strings.Contains(err.Error(), "run it again") {
				err = nil
			}
			done <- err
		}()
	}
	for range 40 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	var owners int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM users WHERE owner`).Scan(&owners); err != nil || owners != 1 {
		t.Errorf("there are %d owners, %v", owners, err)
	}
}

// ownersOf returns who owns the installation, by ID.
func (f *fixture) ownersOf() string {
	f.t.Helper()
	return f.text(`SELECT coalesce(string_agg(user_id, ' ' ORDER BY user_id), '') FROM users WHERE owner`)
}

// Without an owner, an administrator can become it, and nobody can take that from them again.
func TestIntegrationBecomingTheOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.owned()
	first, second := f.as("acme-admin"), f.as("second")
	become := &apiv1.BecomeOwnerRequest{}
	refused(t, "while there's an owner", second.users().BecomeOwner, become, connect.CodeFailedPrecondition, "an owner already")
	refused(t, "the owner again", first.users().BecomeOwner, become, connect.CodeFailedPrecondition, "an owner already")
	if got := f.ownersOf(); got != "acme-admin" {
		t.Fatalf("after that, the owner is %q", got)
	}

	f.exec(`UPDATE users SET owner = false`)
	refused(t, "an editor", f.as("acme-member").users().BecomeOwner, become, connect.CodePermissionDenied, "")
	refused(t, "with another password", second.users().BecomeOwner, &apiv1.BecomeOwnerRequest{NewPassword: "another password"}, connect.CodeInvalidArgument, "have a password already")
	_, key := f.scriptKey("acme", &apiv1.CreateScriptKeyRequest{})
	if status, code := f.browser().post(apiv1connect.UserServiceBecomeOwnerProcedure, "{}", http.Header{"Authorization": {"Bearer " + key}}); status != http.StatusUnauthorized {
		t.Errorf("an administrator's key for scripts: %d %s", status, code)
	}
	if got := f.ownersOf(); got != "" {
		t.Fatalf("after what was refused, the owner is %q", got)
	}
	if u := call(t, second.users().BecomeOwner, become).GetUser(); !u.GetOwner() || u.GetUserId() != "second" {
		t.Errorf("the answer is %v", u)
	}
	if !call(t, second.session().GetSession, &apiv1.GetSessionRequest{}).GetSession().GetOwner() {
		t.Error("their session doesn't say so")
	}
	refused(t, "the next one", first.users().BecomeOwner, become, connect.CodeFailedPrecondition, "an owner already")
	refused(t, "shutting them out", first.users().DisableUser, &apiv1.DisableUserRequest{UserId: "second"}, connect.CodeFailedPrecondition, "owner")
	if _, err := f.browser().signIn("second", password); err != nil {
		t.Errorf("their password doesn't work any more: %v", err)
	}
	if got := f.text(`SELECT string_agg(concat_ws(' ', actor_kind, actor_id, action, object_id), ', ') FROM audit_log WHERE action LIKE 'user.made%'`); got != "user second user.made_owner second" {
		t.Errorf("the log has %q", got)
	}
}

// An owner has a password, so that they get in without a provider. Whoever has none chooses one.
func TestIntegrationBecomingTheOwnerWithoutAPassword(t *testing.T) {
	t.Parallel()
	const provider, chosen = "https://login.example.com", "the owner's new password"
	setUp := func(t *testing.T) (*fixture, *browser) {
		f := newFixture(t)
		f.organizations()
		f.linked("acme", "sam", "sam", provider, "sub-sam")
		f.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'sam'`)
		return f, f.signedIn("acme", "sam") // which counts as confirming who they are
	}
	t.Run("chooses one", func(t *testing.T) {
		t.Parallel()
		f, b := setUp(t)
		elsewhere := f.signedIn("acme", "sam")
		refused(t, "without one", b.users().BecomeOwner, &apiv1.BecomeOwnerRequest{}, connect.CodeInvalidArgument, "at least 12")
		refused(t, "a short one", b.users().BecomeOwner, &apiv1.BecomeOwnerRequest{NewPassword: "short"}, connect.CodeInvalidArgument, "at least 12")
		if got := f.ownersOf(); got != "" {
			t.Fatalf("after that, the owner is %q", got)
		}
		if u := call(t, b.users().BecomeOwner, &apiv1.BecomeOwnerRequest{NewPassword: chosen}).GetUser(); !u.GetOwner() || u.GetLink() != nil {
			t.Errorf("the answer is %v", u)
		}
		if b.who() != "sam" || elsewhere.who() != "" {
			t.Errorf("here it's %q now, and elsewhere %q", b.who(), elsewhere.who())
		}
		if got, err := f.browser().signIn("sam", chosen); err != nil || !got.GetOwner() {
			t.Errorf("signing in with the new password: %v, %v", got, err)
		}
	})
	t.Run("not without the log", func(t *testing.T) {
		t.Parallel()
		s := newStage(t)
		s.linked("acme", "sam", "sam", provider, "sub-sam")
		s.exec(`UPDATE users SET owner = false`)
		s.exec(`UPDATE users SET role = 'admin' WHERE user_id = 'sam'`)
		b := s.signedIn("acme", "sam")
		s.withoutLog(func() {
			refused(t, "without the log", b.users().BecomeOwner, &apiv1.BecomeOwnerRequest{NewPassword: chosen}, connect.CodeFailedPrecondition, "written into the log of changes")
		})
		if got := s.text(`SELECT concat_ws(' ', owner, link_issuer, password_hash IS NULL) FROM users WHERE user_id = 'sam'`); got != "f "+provider+" t" {
			t.Errorf("after that, they're %q", got)
		}
	})
	t.Run("not with a role by group", func(t *testing.T) {
		t.Parallel()
		f, b := setUp(t)
		f.exec(`UPDATE users SET role_by = 'group', role_group = 'IT' WHERE user_id = 'sam'`)
		refused(t, "by group", b.users().BecomeOwner, &apiv1.BecomeOwnerRequest{NewPassword: chosen}, connect.CodeFailedPrecondition, "your groups decide")
		if got := f.text(`SELECT concat_ws(' ', owner, role_by, link_issuer, password_hash IS NULL) FROM users WHERE user_id = 'sam'`); got != "f group "+provider+" t" {
			t.Errorf("after that, they're %q", got)
		}
	})
}

// However many press at once, also beside the command on the server, there's one owner.
func TestIntegrationManyBecomeTheOwner(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.owned()
	f.exec(`UPDATE users SET owner = false`)
	browsers := []*browser{f.as("acme-admin"), f.as("second")}
	done := make(chan error, 21)
	for i := range 20 {
		go func() {
			_, err := browsers[i%2].users().BecomeOwner(t.Context(), connect.NewRequest(&apiv1.BecomeOwnerRequest{}))
			done <- err
		}()
	}
	go func() {
		done <- f.srv.ownerPassword(t.Context(), "second", strings.NewReader("the new password"), &bytes.Buffer{})
	}()
	worked := 0
	for range 21 {
		switch err := <-done; {
		case err == nil:
			worked++
		case !strings.Contains(err.Error(), "an owner already") && !strings.Contains(err.Error(), "run it again") && connect.CodeOf(err) != connect.CodeUnauthenticated:
			t.Error(err)
		}
	}
	if got := f.ownersOf(); worked == 0 || worked > 2 || got != "acme-admin" && got != "second" {
		t.Errorf("%d worked, and the owner is %q", worked, got)
	}
}
