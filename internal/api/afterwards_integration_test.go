//go:build integration

package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

// Somebody has stolen a session, and tries passwords in it until there are too many. Its owner still gets to
// confirm who they are, and to throw them out.
func TestIntegrationAThiefWhoGuesses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.owned()
	thief, owner, colleague := f.as("second"), f.as("second"), f.as("acme-member")
	var last error
	for range 20 {
		_, last = thief.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: "a guess"}))
	}
	if connect.CodeOf(last) != connect.CodeResourceExhausted {
		t.Errorf("after twenty tries: %v", last)
	}
	call(t, owner.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})

	// This is for whoever has a copy of the owner's own cookie too.
	copied := owner.copied()
	out, err := owner.session().SignOutEverywhere(t.Context(), connect.NewRequest(&apiv1.SignOutEverywhereRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if clears := out.Header().Get("Clear-Site-Data"); clears != `"cache"` {
		t.Errorf("it clears %q", clears)
	}
	for who, b := range map[string]*browser{"the thief": thief, "the owner": owner, "whoever has a copy": copied} {
		if b.who() != "" {
			t.Errorf("%s is still signed in", who)
		}
	}
	if u, _ := url.Parse(f.web.URL); len(owner.Jar.Cookies(u)) != 0 {
		t.Errorf("the owner's browser still has %v", owner.Jar.Cookies(u))
	}
	if colleague.who() != "acme-member" {
		t.Error("somebody else is signed out too")
	}
	if rows := f.logOf("acme"); rows[len(rows)-1] != "user second 127.0.0.1 user.signed_out_everywhere second second" {
		t.Errorf("the log has %q", rows[len(rows)-1])
	}
	refused(t, "nobody", f.browser().session().SignOutEverywhere, &apiv1.SignOutEverywhereRequest{}, connect.CodeUnauthenticated, "")
}

// Strangers use up what one address can do with the provider. Whoever is on their way back gets in, and whoever is
// signed in gets there.
func TestIntegrationStrangersAtTheProvider(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-sam")
	b, member := f.signedIn("acme", "sam"), f.as("acme-member")
	coming := f.browser()
	q := l.visit(coming.start("/"), "sub-sam", "sam")
	// One doesn't bother, and another one makes up a state that fits its cookie.
	stranger := f.browser()
	u, _ := url.Parse(f.web.URL)
	for n := range 100 {
		state := strings.Repeat("A", 43)
		if n%2 == 1 {
			stranger.Jar.SetCookies(u, []*http.Cookie{{Name: tripCookie, Value: state, Path: "/", Secure: true}})
		}
		if end := stranger.back(url.Values{"state": {state}, "code": {"x"}}); end != "/sign-in?result=expired" {
			t.Fatalf("stranger %d ends at %s", n, end)
		}
	}
	if end := coming.back(q); end != "/" || coming.who() != "Sam" {
		t.Errorf("whoever is on their way ends at %s", end)
	}
	var last error
	for range 30 {
		_, last = stranger.session().StartSignIn(t.Context(), connect.NewRequest(&apiv1.StartSignInRequest{}))
	}
	if connect.CodeOf(last) != connect.CodeResourceExhausted {
		t.Errorf("after thirty trips: %v", last)
	}
	call(t, b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/"})
	call(t, member.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password})
	for range 30 {
		_, last = b.session().StartConfirm(t.Context(), connect.NewRequest(&apiv1.StartConfirmRequest{ReturnTo: "/"}))
	}
	if connect.CodeOf(last) != connect.CodeResourceExhausted {
		t.Errorf("after thirty trips of one session: %v", last)
	}
	// If that was a thief, the owner still gets there from a session of their own. And only the newest trip of
	// each session takes up room.
	call(t, f.signedIn("acme", "sam").session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/"})
	var trips, sessions int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*), count(DISTINCT session_id) FROM sign_on_trips WHERE session_id IS NOT NULL`).Scan(&trips, &sessions); err != nil || trips != 3 || sessions != 3 {
		t.Errorf("%d trips of %d sessions are under way, %v", trips, sessions, err)
	}
}

// A thief has a session, and does as much with it as they can: changes, and calls at the same time. Its owner can
// still throw them out, and take another password.
func TestIntegrationAThiefWhoKeepsBusy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.srv.changed = newLimiter(1, time.Hour, f.clock.now)
	f.srv.ownCalls = newShares(callsEach, 0)
	for what, wayOut := range map[string]func(*browser) error{
		"signing out everywhere": func(b *browser) error {
			_, err := b.session().SignOutEverywhere(t.Context(), connect.NewRequest(&apiv1.SignOutEverywhereRequest{}))
			return err
		},
		"a new password": func(b *browser) error {
			_, err := b.session().ChangePassword(t.Context(), connect.NewRequest(&apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: password}))
			return err
		},
	} {
		thief, owner := f.as("acme-admin"), f.as("acme-admin")
		rename := func() error {
			_, err := thief.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Name: &what}))
			return err
		}
		f.clock.advance(time.Hour)
		if err := rename(); err != nil {
			t.Fatal(err)
		}
		if err := rename(); connect.CodeOf(err) != connect.CodeResourceExhausted && err != nil {
			t.Fatal(err)
		}
		var free []func()
		for range callsEach {
			done, err := f.srv.ownCalls.take(t.Context(), user{orgID: "acme", id: "acme-admin"})
			if err != nil {
				t.Fatal(err)
			}
			free = append(free, done)
		}
		if err := wayOut(owner); err != nil {
			t.Errorf("%s: %v", what, err)
		}
		for _, done := range free {
			done()
		}
		if thief.who() != "" {
			t.Errorf("%s: the thief is still signed in", what)
		}
	}
}

// A new password counts on its own, but it does count.
func TestIntegrationTooManyPasswords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.srv.changed = newLimiter(2, time.Hour, f.clock.now)
	b := f.as("acme-admin")
	for range 2 {
		call(t, b.session().ChangePassword, &apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: password})
	}
	refused(t, "one too many", b.session().ChangePassword, &apiv1.ChangePasswordRequest{CurrentPassword: password, NewPassword: password}, connect.CodeResourceExhausted, "too much at once")
}

// Somebody has confirmed who they are, and wants to be linked. The provider is down, so they stay here, and what
// they've confirmed is as good as before.
func TestIntegrationLinkingWhileTheProviderIsDown(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	l.web.Close()
	b := f.as("second")
	refused(t, "linking", b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeUnavailable, "can't be reached")
	if _, err := b.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: "new", Password: password, Role: apiv1.Role_ROLE_VIEWER})); err != nil {
		t.Errorf("they have to confirm it again: %v", err)
	}
	// The right password isn't a wrong try, whatever came of it.
	for range 10 {
		refused(t, "linking again", b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeUnavailable, "can't be reached")
	}
}

// Somebody signs out in one tab while another one is checking their password.
func TestIntegrationSigningOutWhileConfirming(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	for what, confirm := range map[string]func(*browser) error{
		"confirming": func(b *browser) error {
			_, err := b.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: password}))
			return err
		},
		"beginning to link": func(b *browser) error {
			_, err := b.session().StartLink(t.Context(), connect.NewRequest(&apiv1.StartLinkRequest{CurrentPassword: password}))
			return err
		},
	} {
		b := f.as("second")
		if err := f.meanwhile(`DELETE FROM sessions WHERE user_id = 'second'`, nil, func() error { return confirm(b) }); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Errorf("%s: %v, want somebody who's signed out", what, err)
		}
	}
}

// A program with somebody's session changes something again and again.
func TestIntegrationTooManyChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.srv.changed = newLimiter(3, time.Second, f.clock.now)
	f.device("acme", "dev", "active")
	b, other := f.as("acme-admin"), f.as("acme-member")
	rename := func(b *browser, n int) error {
		name := fmt.Sprint("name", n)
		_, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Name: &name}))
		return err
	}
	for n := range 3 {
		if err := rename(b, n); err != nil {
			t.Fatal(err)
		}
	}
	if err := rename(b, 3); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("one too many: %v", err)
	}
	if d, err := b.device("dev"); err != nil || d.GetName() != "name2" {
		t.Errorf("it's called %q, %v", d.GetName(), err)
	}
	if err := rename(other, 4); err != nil {
		t.Errorf("somebody else: %v", err)
	}
	f.clock.advance(time.Second)
	if err := rename(b, 5); err != nil {
		t.Errorf("a second later: %v", err)
	}
}

// Enabling somebody who isn't disabled changes nothing, so the log has nothing about it.
func TestIntegrationEnablingTwice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`UPDATE users SET disabled_at = now() WHERE user_id = 'acme-member'`)
	users := f.as("acme-admin").users()
	for n, rows := range []int{1, 1} {
		if u := call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "acme-member"}).GetUser(); u.GetDisabled() || u.GetUsername() != "acme-member" {
			t.Errorf("time %d: they're %v", n, u)
		}
		var got int
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action = 'user.enabled'`).Scan(&got); err != nil || got != rows {
			t.Errorf("time %d: the log has %d rows, %v", n, got, err)
		}
	}
	refused(t, "nobody", users.EnableUser, &apiv1.EnableUserRequest{UserId: "x"}, connect.CodeNotFound, "")
}

// Between the question whether somebody may, and the change, their session ends.
func TestIntegrationASessionThatEndsMeanwhile(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-admin")
	u, _ := url.Parse(f.web.URL)
	header := http.Header{}
	for _, c := range b.Jar.Cookies(u) {
		header.Add("Cookie", c.Name+"="+c.Value)
	}
	ctx, err := f.srv.admit(t.Context(), apiv1connect.SettingsServiceCreateSiteProcedure, "127.0.0.1:1", header)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	f.clock.advance(sessionLife)
	if err := f.srv.write(ctx, func(pgx.Tx) error { changed = true; return nil }); connect.CodeOf(err) != connect.CodeUnauthenticated || changed {
		t.Errorf("with a session that's over: %v, changed: %t", err, changed)
	}
}

// Somebody is shut out while their export begins. Nothing leaves.
func TestIntegrationShutOutBeforeAnExport(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	x.store(searchable("acme", "dev", 0, nil))
	f := newFixture(t, withIndex(x))
	f.organizations()
	b := f.as("acme-member")
	var body []byte
	if err := f.meanwhile(`UPDATE users SET disabled_at = now() WHERE user_id = 'acme-member'`, nil, func() error {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+"/api/v1/export?format=csv", nil)
		if err != nil {
			return err
		}
		resp, err := b.Do(req)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ = io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusUnauthorized {
			return fmt.Errorf("the answer is %s", resp.Status)
		}
		return nil
	}); err != nil {
		t.Errorf("%v\n%s", err, body)
	}
	var rows int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action = 'export.made'`).Scan(&rows); err != nil || rows != 0 {
		t.Errorf("the log has %d exports, %v", rows, err)
	}
}

// A change that sometimes requires confirmation must make that decision before it commits.
func TestIntegrationMissingConfirmationDecision(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-admin")
	u, _ := url.Parse(f.web.URL)
	header := http.Header{}
	for _, c := range b.Jar.Cookies(u) {
		header.Add("Cookie", c.Name+"="+c.Value)
	}
	ctx, err := f.srv.admit(t.Context(), apiv1connect.UserServiceSetUserRoleProcedure, "127.0.0.1:1", header)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.srv.write(ctx, func(pgx.Tx) error { return nil }); !errors.Is(err, errNotDecided) {
		t.Errorf("without deciding whether to confirm: %v", err)
	}
}
