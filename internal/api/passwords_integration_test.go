//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// meanwhile makes a call while somebody else is changing the users. The call reads what was there before,
// and wants to write once the change is in. It returns what the call says.
func (f *fixture) meanwhile(change string, args []any, call func() error) error {
	f.t.Helper()
	ctx := f.t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, change, args...); err != nil {
		f.t.Fatalf("%s: %v", change, err)
	}
	var me int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&me); err != nil {
		f.t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- call() }()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var waiting bool
		if err := f.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY (pg_blocking_pids(pid)))`, me).Scan(&waiting); err != nil {
			f.t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Since(start) > 20*time.Second {
			f.t.Fatal("the call doesn't wait for the change")
		}
	}
	if err := tx.Commit(ctx); err != nil {
		f.t.Fatal(err)
	}
	return <-done
}

func (f *fixture) hash(password string, params argonParams) string {
	f.t.Helper()
	hash, err := newPasswords(params).hash(f.t.Context(), password)
	if err != nil {
		f.t.Fatal(err)
	}
	return hash
}

// A password that's reset, or a user who's disabled, while the old password is being checked: it's no
// good any more, and it doesn't come back.
func TestIntegrationPasswordChangesMeanwhile(t *testing.T) {
	t.Parallel()
	const fresh = "a brand new password"
	older := cheap
	older.passes++ // so the hash is made again when somebody signs in
	reset := func(f *fixture) (string, []any) {
		return `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-member') UPDATE users SET password_hash = $1 WHERE user_id = 'acme-member'`, []any{f.hash(fresh, cheap)}
	}
	disable := func(*fixture) (string, []any) {
		return `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-member') UPDATE users SET disabled_at = $1 WHERE user_id = 'acme-member'`, []any{noon}
	}
	signIn := func(b *browser) error { _, err := b.signIn("acme-member", password); return err }
	change := func(b *browser) error {
		_, err := b.session().ChangePassword(t.Context(), connect.NewRequest(&apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: "the thief's password"}))
		return err
	}
	for _, tt := range []struct {
		what   string
		change func(*fixture) (string, []any)
		call   func(*browser) error
		params argonParams
		code   connect.Code
	}{
		{"signing in during a reset", reset, signIn, cheap, connect.CodeUnauthenticated},
		{"signing in during a reset, with an outdated hash", reset, signIn, older, connect.CodeUnauthenticated},
		{"signing in while being disabled", disable, signIn, cheap, connect.CodeUnauthenticated},
		{"changing the password during a reset", reset, change, cheap, connect.CodePermissionDenied},
		{"changing the password while being disabled", disable, change, cheap, connect.CodePermissionDenied},
	} {
		t.Run(tt.what, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.organizations()
			b := f.as("acme-member")
			f.exec(`UPDATE users SET password_hash = $1 WHERE user_id = 'acme-member'`, f.hash(password, tt.params))
			sql, args := tt.change(f)
			wantCode(t, f.meanwhile(sql, args, func() error { return tt.call(b) }), tt.code, tt.what)
			var sessions int
			var stored string
			var disabled bool
			if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM sessions WHERE user_id = 'acme-member'), password_hash, disabled_at IS NOT NULL FROM users WHERE user_id = 'acme-member'`).Scan(&sessions, &stored, &disabled); err != nil {
				t.Fatal(err)
			}
			if sessions != 0 || b.who() != "" {
				t.Errorf("%d sessions are left, and %q is signed in", sessions, b.who())
			}
			want := fresh
			if disabled {
				want = password
			}
			if ok, _, err := newPasswords(cheap).verify(t.Context(), want, stored); !ok || err != nil {
				t.Errorf("the password isn't what it was set to: %v", err)
			}
		})
	}

	// Nothing has changed for those who change something else about the user.
	f := newFixture(t)
	f.organizations()
	if err := f.meanwhile(`UPDATE users SET role = 'admin' WHERE user_id = 'acme-member'`, nil, func() error { return signIn(f.browser()) }); err != nil {
		t.Errorf("signing in while the role changes: %v", err)
	}
}

// An administrator who's disabled, or loses their password, while a call of theirs is on its way can't
// change any users with it.
func TestIntegrationAdministratorLeavesMeanwhile(t *testing.T) {
	t.Parallel()
	for what, call := range map[string]func(*browser) error{
		"adding somebody": func(b *browser) error {
			_, err := b.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: "accomplice", Password: password, Role: apiv1.Role_ROLE_ADMIN}))
			return err
		},
		"resetting a password": func(b *browser) error {
			_, err := b.users().ResetPassword(t.Context(), connect.NewRequest(&apiv1.ResetPasswordRequest{UserId: "acme-member", NewPassword: "the thief's password"}))
			return err
		},
		"disabling somebody": func(b *browser) error {
			_, err := b.users().DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: "acme-member"}))
			return err
		},
		"enabling somebody": func(b *browser) error {
			_, err := b.users().EnableUser(t.Context(), connect.NewRequest(&apiv1.EnableUserRequest{UserId: "gone"}))
			return err
		},
	} {
		for how, change := range map[string]string{
			"disabled": `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-admin') UPDATE users SET disabled_at = now() WHERE user_id = 'acme-admin'`,
			"reset":    `WITH s AS (DELETE FROM sessions WHERE user_id = 'acme-admin') UPDATE users SET password_hash = password_hash || 'A' WHERE user_id = 'acme-admin'`,
			"demoted":  `UPDATE users SET role = 'member' WHERE user_id = 'acme-admin'`,
		} {
			t.Run(what+", "+how, func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				f.organizations()
				f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, disabled_at) SELECT org_id, 'gone', 'gone', 'member', password_hash, now() FROM users WHERE user_id = 'acme-member'`)
				f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'second', 'second', 'admin', password_hash FROM users WHERE user_id = 'acme-admin'`)
				b := f.as("acme-admin")
				users := func() (list []string) {
					rows, _ := f.pool.Query(t.Context(), `SELECT user_id || ' ' || (disabled_at IS NULL) || ' ' || password_hash FROM users WHERE user_id <> 'acme-admin' ORDER BY 1`)
					list, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil {
						t.Fatal(err)
					}
					return list
				}
				before := users()
				want := connect.CodeUnauthenticated
				if how == "demoted" {
					want = connect.CodePermissionDenied
				}
				wantCode(t, f.meanwhile(change, nil, func() error { return call(b) }), want, what)
				sameLines(t, before, users())
			})
		}
	}
}

func sameLines(t *testing.T, want, got []string) {
	t.Helper()
	if len(want) != len(got) {
		t.Fatalf("there are %d users, want %d", len(got), len(want))
	}
	for i := range want {
		if want[i] != got[i] {
			t.Errorf("a user is %s, want %s", got[i], want[i])
		}
	}
}
