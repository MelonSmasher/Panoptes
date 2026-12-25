//go:build integration

package api

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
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
