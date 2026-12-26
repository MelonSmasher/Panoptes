//go:build integration

package api

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/directory"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// staffroom is an installation with an owner, and a directory that's on.
type staffroom struct {
	*fixture
	t    *testing.T
	d    *aDirectory
	base *dbtest.DB
	id   string // the directory's
}

// draftOf enters a directory, and tests it as Sam.
func (o *staffroom) draftOf(d *aDirectory, name string, edit ...func(*apiv1.LdapSettings)) *apiv1.SignInDraft {
	o.t.Helper()
	s := ldapSettings(name, d.server)
	s.GetLdap().Ca = d.ca
	for _, e := range edit {
		e(s.GetLdap())
	}
	admin := o.as("acme-admin").signInSettings()
	draft := call(o.t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
	r := call(o.t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "sam", Password: samsPassword})
	if !r.GetDraft().GetPassed() || !r.GetDraft().GetSignedIn() {
		o.t.Fatalf("the test:\n%s", steps(r))
	}
	return r.GetDraft()
}

func newStaffroom(t *testing.T) *staffroom {
	t.Helper()
	o := &staffroom{t: t, d: newDirectory(t), base: dbtest.New(t)}
	o.fixture = newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
	o.owned()
	draft := o.draftOf(o.d, "Directory")
	o.id = call(t, o.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 1}).GetDirectory().GetDirectoryId()
	return o
}

// comes signs somebody in, and returns their browser, and how that ended.
func (o *staffroom) comes(username, password string) (*browser, string, error) {
	o.t.Helper()
	b := o.browser()
	resp, err := b.session().SignInWithDirectory(o.t.Context(), connect.NewRequest(&apiv1.SignInWithDirectoryRequest{ProviderId: o.id, Username: username, Password: password}))
	if err != nil {
		return b, "", err
	}
	return b, resp.Msg.GetResult(), nil
}

// lets Sam in, with a role.
func (o *staffroom) lets(role apiv1.Role) {
	o.t.Helper()
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != endWaiting {
		o.t.Fatalf("Sam's first time ends at %q, %v\n%s", end, err, o.log)
	}
	users := o.as("acme-admin").users()
	call(o.t, users.LetIn, &apiv1.LetInRequest{WaitingId: call(o.t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()[0].GetWaitingId(), Role: role})
}

// finds is who signs in with a name.
func finds(name string) func(context.Context, *directory.Session) (*directory.Person, error) {
	return func(ctx context.Context, s *directory.Session) (*directory.Person, error) { return s.Find(ctx, name) }
}

// lan is where keys can look.
func (o *staffroom) lan() {
	o.t.Helper()
	o.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
}

// asks has the server ask the directory, a quarter of an hour later.
func (o *staffroom) asks() {
	o.t.Helper()
	o.clock.advance(askEvery)
	if err := o.srv.checkDirectories(o.t.Context()); err != nil {
		o.t.Fatal(err)
	}
}

func (o *staffroom) state() string {
	o.t.Helper()
	return o.text(`SELECT concat_ws(' ', CASE WHEN disabled_at IS NULL THEN 'in' WHEN shut_out_at = disabled_at THEN 'out' ELSE 'disabled' END,
		(SELECT count(*) FROM sessions s WHERE s.user_id = u.user_id) || ' sessions', (SELECT count(*) FROM lookup_keys k WHERE k.created_by = u.user_id AND paused_hash IS NOT NULL) || ' paused')
		FROM users u WHERE link_issuer = 'ldap:' || $1`, rootsID)
}

func (o *staffroom) is(what, want string) {
	o.t.Helper()
	if got := o.state(); got != want {
		o.t.Errorf("%s: Sam is %q, want %q\n%s", what, got, want, o.log)
	}
}

func TestIntegrationSignInWithADirectory(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	list := call(t, o.browser().session().GetSession, &apiv1.GetSessionRequest{})
	if len(list.GetProviders()) != 1 || !list.GetProviders()[0].GetDirectory() || list.GetSingleSignOn() != nil {
		t.Errorf("the buttons are %v", list)
	}
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, end, err := o.comes(" SAM ", samsPassword)
	if err != nil || end != "" || b.who() != "sam" {
		t.Fatalf("Sam ends at %q as %q, %v\n%s", end, b.who(), err, o.log)
	}
	// Whatever is wrong, the answer is the same.
	_, _, nobody := o.comes("nobody", "x")
	proofs := o.d.proved()
	for what, tt := range map[string][2]string{"a wrong password": {"sam", "x"}, "an empty one": {"sam", ""}, "everybody": {"*", samsPassword}, "a trick": {"sam)(uid=*", samsPassword}, "the service account": {"reader", readersPassword}, "the ID": {samsID, samsPassword}} {
		if b, _, err := o.comes(tt[0], tt[1]); connect.CodeOf(err) != connect.CodeUnauthenticated || err.Error() != nobody.Error() || b.who() != "" {
			t.Errorf("%s: %v, and for nobody: %v", what, err, nobody)
		}
	}
	if o.d.proved() != proofs+1 {
		t.Errorf("%d passwords went to the directory, and only one was about somebody", o.d.proved()-proofs)
	}
	// What's typed for one is never tried at another.
	if _, err := o.browser().signIn("sam", samsPassword); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("with the directory's password as one of ours: %v", err)
	}
	if _, _, err := o.comes("acme-admin", password); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("with one of ours at the directory: %v", err)
	}

	// Renamed there, it's still Sam. Whoever gets the name is somebody else.
	o.clock.advance(time.Hour)
	o.d.set(func() {
		o.d.people[samsID].uid = "samuel"
		o.d.people["33333333-3333-3333-3333-333333333333"] = &entry{uid: "sam", password: "the new one's"}
	})
	if b, end, err := o.comes("samuel", samsPassword); err != nil || end != "" || b.who() != "sam" {
		t.Errorf("renamed, Sam ends at %q as %q, %v", end, b.who(), err)
	}
	if b, end, err := o.comes("sam", "the new one's"); err != nil || end != endWaiting || b.who() != "" {
		t.Errorf("somebody else with the name ends at %q as %q, %v", end, b.who(), err)
	}
	// An administrator's word stands.
	users := o.as("acme-admin").users()
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)})
	if b, end, err := o.comes("samuel", samsPassword); err != nil || end != endDisabled || b.who() != "" {
		t.Errorf("disabled here, Sam ends at %q as %q, %v", end, b.who(), err)
	}
	for _, secret := range []string{samsPassword, readersPassword, "what the server says", "sam)("} {
		if strings.Contains(o.log.String(), secret) {
			t.Errorf("the log has %q", secret)
		}
	}
}

// However many people try at once, and from wherever, an account gets three wrong passwords.
func TestIntegrationNobodyLocksSomebodyOut(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	second := newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
	o.lets(apiv1.Role_ROLE_ADMIN)
	in, _, _ := o.comes("sam", samsPassword)
	before := o.d.proved()
	var all sync.WaitGroup
	for i := range 40 {
		srv := []*Server{o.srv, second.srv}[i%2]
		all.Go(func() {
			d, err := srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
			if err != nil {
				t.Error(err)
				return
			}
			// As from 40 addresses: each has a limit of its own.
			if _, err := srv.prove(t.Context(), d, "wrong", finds([]string{"sam", "SAM"}[i/2%2])); err == nil {
				t.Error("a wrong password is right")
			}
		})
	}
	all.Wait()
	if n := o.d.proved() - before; n != mostTries {
		t.Fatalf("the directory got %d wrong passwords", n)
	}
	// Sam can't sign in or confirm now, and stays in.
	if _, _, err := o.comes("sam", samsPassword); connect.CodeOf(err) != connect.CodeUnauthenticated || o.d.proved() != before+mostTries {
		t.Errorf("Sam, with the right one: %v", err)
	}
	if in.who() != "sam" {
		t.Error("Sam is thrown out")
	}
	if _, err := in.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: samsPassword})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("confirming: %v", err)
	}
	if _, err := o.browser().signIn("acme-admin", password); err != nil {
		t.Errorf("the owner: %v", err)
	}
	if _, err := o.base.Owner(t).Exec(t.Context(), `UPDATE sign_on_tries SET tried_at = tried_at - interval '31 minutes'`); err != nil {
		t.Fatal(err)
	}
	o.clock.advance(time.Hour)
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("after 31 minutes: %q, %v", end, err)
	}
}

func TestIntegrationConfirmingInADirectory(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	o.clock.advance(confirmedFor)
	_, err := b.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: "new", Password: password, Role: apiv1.Role_ROLE_VIEWER}))
	if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_DIRECTORY {
		t.Errorf("it asks for %v, %v", with, err)
	}
	refused(t, "a wrong password", b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: "x"}, connect.CodePermissionDenied, "directory")
	refused(t, "at the provider", b.session().StartConfirm, &apiv1.StartConfirmRequest{}, connect.CodeFailedPrecondition, "")
	// It's the linked person who counts, and not whoever has the name now.
	o.d.set(func() {
		o.d.people[samsID].uid = "samuel"
		o.d.people["33333333-3333-3333-3333-333333333333"] = &entry{uid: "sam", password: "the new one's"}
	})
	refused(t, "the password of whoever has the name", b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: "the new one's"}, connect.CodePermissionDenied, "directory")
	call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: samsPassword})
	call(t, b.users().CreateUser, &apiv1.CreateUserRequest{Username: "new", Password: password, Role: apiv1.Role_ROLE_VIEWER})
}

func TestIntegrationLinkingToADirectory(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	link := func(b *browser, current, name, there string) (string, error) {
		r, err := b.session().StartDirectoryLink(t.Context(), connect.NewRequest(&apiv1.StartDirectoryLinkRequest{ProviderId: o.id, CurrentPassword: current, Username: name, Password: there}))
		if err != nil {
			return "", err
		}
		return r.Msg.GetResult(), nil
	}
	if _, err := link(o.as("acme-admin"), password, "sam", samsPassword); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("the owner: %v", err)
	}
	b := o.as("acme-member")
	if _, err := link(b, "x", "sam", samsPassword); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("with a wrong password here: %v", err)
	}
	if _, err := link(b, password, "sam", "x"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("with a wrong password there: %v", err)
	}
	if end, err := link(b, password, "sam", samsPassword); err != nil || end != endLink {
		t.Fatalf("it ends at %q, %v", end, err)
	}
	if s := call(t, b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{}).GetSession(); s.GetLink().GetIssuer() != "ldap:"+rootsID {
		t.Errorf("linked: %v", s)
	}
	if c, end, err := o.comes("sam", samsPassword); err != nil || end != "" || c.who() != "acme-member" {
		t.Errorf("through the directory, it's %q, %q, %v", c.who(), end, err)
	}
	if end, err := link(o.as("second"), password, "sam", samsPassword); err != nil || end != endTaken {
		t.Errorf("somebody else with the same account ends at %q, %v", end, err)
	}
}

// Whoever is shut out there is out here, after two clear answers in a row.
func TestIntegrationWhoIsOutThere(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lan()
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	works := func() bool {
		_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
		return err == nil
	}
	o.asks()
	o.is("while all is well", "in 1 sessions 0 paused")
	o.d.set(func() { o.d.people[samsID].disabled = true })
	o.asks()
	o.is("after one answer", "in 1 sessions 0 paused")
	// Asked again too soon, or twice at once, it's still the same answer.
	for range 2 {
		if err := o.srv.checkDirectories(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	o.is("after the same answer", "in 1 sessions 0 paused")
	o.d.set(func() { o.d.people[samsID].disabled = false })
	o.asks()
	o.d.set(func() { o.d.people[samsID].disabled = true })
	o.asks()
	o.is("after a yes in between", "in 1 sessions 0 paused")
	// The first of two that are far apart isn't the first any more.
	o.d.set(func() { o.d.down = true })
	o.clock.advance(inARow)
	o.d.set(func() { o.d.down = false })
	o.asks()
	o.is("after an answer from long ago", "in 1 sessions 0 paused")
	if !works() {
		t.Error("the key doesn't work any more")
	}
	o.asks()
	o.is("after two in a row", "out 0 sessions 1 paused")
	if works() || b.who() != "" {
		t.Errorf("the key works: %t, and the session is %q", works(), b.who())
	}
	if rows := o.logOf("acme"); !strings.Contains(rows[len(rows)-1], `"why": "disabled"`) || !strings.Contains(rows[len(rows)-1], "user.shut_out") {
		t.Errorf("the log has %s", rows[len(rows)-1])
	}
	// Enabled there, it takes Sam to come back.
	o.d.set(func() { o.d.people[samsID].disabled = false })
	o.asks()
	o.is("enabled there", "out 0 sessions 1 paused")
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" || !works() {
		t.Errorf("Sam ends at %q, %v, and the key works: %t", end, err, works())
	}
	o.is("back", "in 1 sessions 0 paused")

	// Gone altogether, without a session: the key alone is reason enough to ask.
	o.exec(`DELETE FROM sessions WHERE user_id IN (SELECT user_id FROM users WHERE link_subject = $1)`, samsID)
	o.d.set(func() { delete(o.d.people, samsID) })
	o.asks()
	o.asks()
	o.is("gone", "out 0 sessions 1 paused")
	// An administrator who takes it over is who has done it, and the keys go on pausing.
	call(t, o.as("acme-admin").users().DisableUser, &apiv1.DisableUserRequest{UserId: o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)})
	o.d.set(func() { o.d.people[samsID] = &entry{uid: "sam", password: samsPassword} })
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != endDisabled {
		t.Errorf("Sam ends at %q, %v", end, err)
	}
	o.is("disabled by an administrator", "disabled 0 sessions 1 paused")
	// Enabled again, the next clear yes has them go on.
	call(t, o.as("acme-admin").users().EnableUser, &apiv1.EnableUserRequest{UserId: o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)})
	o.is("enabled by an administrator", "in 0 sessions 1 paused")
	o.asks()
	o.is("after the next answer", "in 0 sessions 0 paused")
}

// No answer isn't a no.
func TestIntegrationNoAnswerThrowsNobodyOut(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct{ breaks, mends func(*aDirectory) }{
		"it's down":            {func(d *aDirectory) { d.down = true }, func(d *aDirectory) { d.down = false }},
		"a right that's gone":  {func(d *aDirectory) { d.blind = true }, func(d *aDirectory) { d.blind = false }},
		"nobody else is there": {func(d *aDirectory) { d.people = map[string]*entry{} }, func(d *aDirectory) { d.people[samsID] = &entry{uid: "sam", password: samsPassword} }},
		"another directory":    {func(d *aDirectory) { d.root = robinsID }, func(d *aDirectory) { d.root = rootsID }},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			o.lets(apiv1.Role_ROLE_VIEWER)
			_, _, _ = o.comes("sam", samsPassword)
			since := func() bool {
				return call(t, o.as("acme-admin").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories()[0].GetUnaskedSince() != nil
			}
			o.asks()
			if since() {
				t.Error("it says that nobody could be asked")
			}
			o.d.set(func() { tt.breaks(o.d) })
			for range 4 {
				o.asks()
			}
			o.is(what, "in 1 sessions 0 paused")
			if !since() {
				t.Error("nothing says that nobody could be asked")
			}
			o.d.set(func() { tt.mends(o.d) })
			o.asks()
			if since() {
				t.Error("it still says that nobody can be asked")
			}
		})
	}
}

// What the directory said doesn't count any more if something has happened since it was asked.
func TestIntegrationAnswersThatAreLate(t *testing.T) {
	t.Parallel()
	for what, meanwhile := range map[string]func(*staffroom){
		"Sam signs in": func(o *staffroom) {
			o.d.set(func() { o.d.during, o.d.people[samsID].disabled = nil, false })
			o.clock.advance(time.Second)
			if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
				o.t.Errorf("Sam ends at %q, %v", end, err)
			}
			o.d.set(func() { o.d.people[samsID].disabled = true }) // the answer that's on its way is from before
		},
		"the directory is another by now": func(o *staffroom) { o.exec(`UPDATE sign_on_providers SET revision = revision + 1`) },
		"the link is gone": func(o *staffroom) {
			o.exec(`UPDATE users SET link_subject = $1 WHERE link_subject = $2`, robinsID, samsID)
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			o.lets(apiv1.Role_ROLE_VIEWER)
			_, _, _ = o.comes("sam", samsPassword)
			o.d.set(func() { o.d.people[samsID].disabled = true })
			o.asks()
			var once sync.Once
			var asked atomic.Int32
			o.d.set(func() {
				o.d.during = func() {
					// The first questions are about the directory itself.
					if asked.Add(1) == 3 {
						once.Do(func() { meanwhile(o) })
					}
				}
			})
			o.asks()
			if got := o.state(); !strings.HasPrefix(got, "in ") {
				t.Errorf("Sam is %q\n%s", got, o.log)
			}
			// Signing in has wiped the slate, and the late answer isn't written on the new one.
			if got := o.text(`SELECT count(*)::text FROM sign_on_checks`); what == "Sam signs in" && got != "0" {
				t.Errorf("there are %s answers against somebody who has signed in since", got)
			}
		})
	}
}

// An administrator disables somebody whose keys pause, and enables them again, while a "yes" from before that is on its way.
// It's the next one that counts. A "no" is the same.
func TestIntegrationAnswersFromBeforeADecision(t *testing.T) {
	t.Parallel()
	for what, disabled := range map[string]bool{"yes": false, "no": true} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			o.lan()
			o.lets(apiv1.Role_ROLE_ADMIN)
			b, _, _ := o.comes("sam", samsPassword)
			call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}})
			id := o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)
			if err := pgx.BeginFunc(t.Context(), o.pool, func(tx pgx.Tx) error {
				_, err := pauseKeys(t.Context(), tx, "acme", id)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			var asked atomic.Int32
			o.d.set(func() {
				o.d.people[samsID].disabled = disabled
				o.d.during = func() {
					if asked.Add(1) == 3 { // the first questions are about the directory itself
						users := o.as("acme-admin").users()
						call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: id})
						call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: id})
					}
				}
			})
			o.asks()
			o.is("after the late answer", "in 0 sessions 1 paused")
			if got := o.text(`SELECT count(*)::text FROM sign_on_checks`); asked.Load() < 3 || got != "0" {
				t.Errorf("after %d questions, %s answers are written down", asked.Load(), got)
			}
			o.asks()
			if want := map[bool]string{false: "in 0 sessions 0 paused", true: "in 0 sessions 1 paused"}[disabled]; o.state() != want {
				t.Errorf("after the next answer, Sam is %q, want %q", o.state(), want)
			}
		})
	}
}

// Two of our servers never ask at the same time, or one answer would be two.
func TestIntegrationTwoServersAskOnce(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	second := newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
	o.lets(apiv1.Role_ROLE_VIEWER)
	_, _, _ = o.comes("sam", samsPassword)
	o.d.set(func() { o.d.people[samsID].disabled = true })
	o.clock.advance(askEvery)
	second.clock.advance(askEvery)
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			if err := []*Server{o.srv, second.srv}[i%2].checkDirectories(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	o.is("after one round of two servers", "in 1 sessions 0 paused")
	// Even if both got to ask, because one has lost the lock, it's one answer.
	for _, srv := range []*Server{o.srv, second.srv} {
		d, err := srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
		if err != nil {
			t.Fatal(err)
		}
		o.clock.advance(time.Second)
		second.clock.advance(time.Second)
		if err := srv.checkDirectory(t.Context(), d); err != nil {
			t.Fatal(err)
		}
	}
	o.is("after two servers that both asked", "in 1 sessions 0 paused")
}

func TestIntegrationANewPasswordThere(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_VIEWER)
	b, _, _ := o.comes("sam", samsPassword)
	o.d.set(func() { o.d.people[samsID].changed = o.clock.now().Add(-time.Hour) })
	o.asks()
	if b.who() != "sam" {
		t.Error("a password from before ends the session")
	}
	o.d.set(func() { o.d.people[samsID].changed = o.clock.now() })
	o.asks()
	if b.who() != "" {
		t.Error("the session goes on after a new password")
	}
	o.is("after a new password", "in 0 sessions 0 paused")
}

// The service account's password was changed in the directory. It's sent there once, and then not for a while.
func TestIntegrationTheServiceAccountIsRefused(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	second := newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
	o.d.set(func() { o.d.reader = "a new one" })
	before := o.d.bound()
	var all sync.WaitGroup
	for range 12 {
		all.Go(func() {
			d, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := o.srv.prove(t.Context(), d, samsPassword, finds("sam")); connect.CodeOf(err) != connect.CodeUnavailable {
				t.Errorf("it's %v", err)
			}
		})
	}
	all.Wait()
	d, err := second.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.srv.prove(t.Context(), d, samsPassword, finds("sam")); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("another server: %v", err)
	}
	if n := o.d.bound() - before; n != 1 {
		t.Errorf("the directory got the old password %d times", n)
	}
	if one := call(t, o.as("acme-admin").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories()[0]; one.GetWaitsUntil() == nil {
		t.Errorf("the page doesn't say so: %v", one)
	}
}

func TestIntegrationTurningDirectoriesOnAndOff(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	admin := o.as("acme-admin").signInSettings()
	on := func(d *apiv1.SignInDraft) *apiv1.TurnOnDirectoryRequest {
		return &apiv1.TurnOnDirectoryRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision()}
	}
	refused(t, "the same directory twice", admin.TurnOnDirectory, on(o.draftOf(o.d, "Twice")), connect.CodeAlreadyExists, "already")

	// A change begins with a draft, and people sign in as before meanwhile.
	draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	refused(t, "without a test", admin.TurnOnDirectory, on(draft), connect.CodeFailedPrecondition, "test it first")
	test := func(d *apiv1.SignInDraft, name, password string) *apiv1.SignInDraft {
		t.Helper()
		return call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision(), Username: name, Password: password}).GetDraft()
	}
	if d := test(draft, "", ""); !d.GetPassed() || d.GetSignedIn() {
		t.Errorf("without somebody who signs in, it's %v", d)
	}
	refused(t, "without somebody who signs in", admin.TurnOnDirectory, on(draft), connect.CodeFailedPrecondition, "sign in as somebody")
	if d := test(draft, "sam", "x"); d.GetSignedIn() || d.GetPassed() {
		t.Errorf("with a wrong password, it's %v", d)
	}
	test(draft, "sam", samsPassword)
	o.clock.advance(provedFor)
	call(t, o.as("acme-admin").session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	admin = o.as("acme-admin").signInSettings()
	refused(t, "an hour later", admin.TurnOnDirectory, on(draft), connect.CodeFailedPrecondition, "too long ago")
	// Two at once: the second began from what isn't there any more.
	other := call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Settings: func() *apiv1.SignInDraftSettings {
		s := draft.GetSettings()
		s.Name = "Renamed"
		return s
	}()}).GetDraft()
	late := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	test(other, "sam", samsPassword)
	test(late, "sam", samsPassword)
	if d := call(t, admin.TurnOnDirectory, on(other)).GetDirectory(); d.GetDirectoryId() != o.id || d.GetSettings().GetName() != "Renamed" || d.GetPeople() != 1 {
		t.Errorf("changed, it's %v", d)
	}
	refused(t, "from an old one", admin.TurnOnDirectory, on(late), connect.CodeAborted, "since the draft began")
	if _, end, err := o.comes("sam", samsPassword); err != nil || end != "" {
		t.Errorf("Sam ends at %q, %v", end, err)
	}

	// Other servers with other people can't take its place.
	another := newDirectory(t)
	another.root = robinsID
	moved := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	s, secret := moved.GetSettings(), readersPassword
	s.GetLdap().Servers, s.GetLdap().Ca, s.Name = []string{another.server}, another.ca, "Moved"
	moved = call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: moved.GetDraftId(), Revision: 1, Settings: s, Secret: &secret}).GetDraft()
	o.exec(`DELETE FROM sign_on_tries`)
	test(moved, "sam", samsPassword)
	refused(t, "another directory in its place", admin.TurnOnDirectory, on(moved), connect.CodeFailedPrecondition, "another directory")

	refused(t, "removing it while it's on and Sam is linked", admin.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id}, connect.CodeFailedPrecondition, "still linked")
	call(t, admin.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
	if b.who() != "" {
		t.Error("Sam's session goes on")
	}
	o.is("while it's off", "in 0 sessions 0 paused")
	if _, _, err := o.comes("sam", samsPassword); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("while it's off, Sam gets %v", err)
	}
	if _, err := o.browser().signIn("acme-admin", password); err != nil {
		t.Errorf("the owner: %v", err)
	}
	refused(t, "removing it while Sam is linked", admin.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id}, connect.CodeFailedPrecondition, "still linked")
	call(t, o.as("acme-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID), NewPassword: "another password"})
	call(t, admin.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id})
	if got := o.text(`SELECT concat(count(*), ' ', max(octet_length(secret))) FROM sign_on_providers WHERE provider_id = $1`, o.id); got != "1 0" {
		t.Errorf("what's left of it is %s", got)
	}
}

// After a restore, what a directory's people have made waits until it has been asked about them.
func TestIntegrationKeysAfterARestore(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lan()
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	sams := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	owners := call(t, o.as("acme-admin").keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "The owner's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	works := func(key string) bool {
		_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
		return err == nil
	}
	owner := o.base.Owner(t)
	run := func(sql string) {
		t.Helper()
		if _, err := owner.Exec(context.WithoutCancel(t.Context()), sql); err != nil {
			t.Fatal(err)
		}
	}
	run(afterRestoring(t))
	if works(sams) || !works(owners) {
		t.Errorf("after a restore, Sam's works: %t, and the owner's: %t", works(sams), works(owners))
	}
	before := o.d.bound()
	o.asks()
	if works(sams) || o.d.bound() != before {
		t.Error("the directory is asked too early")
	}
	run(`UPDATE sign_on_tries SET tried_at = tried_at - interval '31 minutes'`)
	o.asks()
	if !works(sams) {
		t.Errorf("once it has been asked, Sam's doesn't work\n%s", o.log)
	}
}

// Nobody asks a directory that's off about its people. Whoever turns it off sees how many keys go on, and can have
// them pause.
func TestIntegrationKeysOfADirectoryThatsOff(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lan()
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	call(t, o.as("acme-admin").keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "The owner's", AddressSpaceIds: []string{"lan"}})
	works := func() bool {
		_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
		return err == nil
	}
	admin := o.as("acme-admin").signInSettings()
	keys := func() uint32 {
		return call(t, admin.GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories()[0].GetKeys()
	}
	o.exec(`INSERT INTO users (org_id, user_id, username, role, link_issuer, link_subject, linked_at, disabled_at) VALUES ('acme', 'gone', 'gone', 'admin', 'ldap:' || $1, 'gone', now(), now())`, rootsID)
	o.exec(`INSERT INTO lookup_keys (org_id, key_id, name, secret_hash, per_minute, created_by) VALUES ('acme', 'theirs', 'Theirs', sha256('theirs'), 1, 'gone')`)
	if n := keys(); n != 1 {
		t.Errorf("its people have made %d keys", n)
	}
	turn := func(pause bool) {
		t.Helper()
		call(t, admin.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id, PauseKeys: pause})
	}
	on := func() {
		t.Helper()
		draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
		call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "robin", Password: "Robin's"})
		call(t, admin.TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 1})
	}
	turn(false)
	if !works() || keys() != 1 {
		t.Error("the key pauses, and nobody has asked for that")
	}
	on()
	turn(true)
	if works() || keys() != 0 {
		t.Error("the key goes on")
	}
	o.is("while it's off", "in 0 sessions 1 paused")
	if got := o.text(`SELECT count(*)::text FROM lookup_keys WHERE created_by = 'gone' AND paused_hash IS NULL`); got != "1" {
		t.Error("the key of somebody whom an administrator had disabled pauses, and nothing would have it go on")
	}
	on()
	if works() {
		t.Error("the key goes on before the directory was asked")
	}
	o.clock.advance(time.Second) // an answer from the very moment of a sign-in doesn't count
	if err := o.srv.checkDirectories(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !works() {
		t.Errorf("the key still pauses\n%s", o.log)
	}
}

// changes has the directory's settings changed, through a draft that Robin tests.
func (o *staffroom) changes(edit func(*apiv1.LdapSettings)) {
	o.t.Helper()
	o.changesTo(readersPassword, edit)
}

func (o *staffroom) changesTo(secret string, edit func(*apiv1.LdapSettings)) {
	o.t.Helper()
	admin := o.as("acme-admin").signInSettings()
	draft := call(o.t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	s := draft.GetSettings()
	edit(s.GetLdap())
	draft = call(o.t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Settings: s, Secret: &secret}).GetDraft()
	r := call(o.t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 2, Username: "robin", Password: "Robin's"})
	if !r.GetDraft().GetSignedIn() {
		o.t.Fatalf("the test:\n%s", steps(r))
	}
	call(o.t, admin.TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: r.GetDraft().GetRevision()})
}

// Behind the second server's name, there's another directory: with the same names, passwords, and even the same IDs. When
// the first one fails, nobody may get in through that.
func TestIntegrationFailingOverToAnotherDirectory(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	other := newDirectory(t)
	other.root = robinsID
	o.changes(func(s *apiv1.LdapSettings) { s.Servers, s.Ca = append(s.Servers, other.server), s.Ca+"\n"+other.ca })
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, end, err := o.comes("sam", samsPassword)
	if err != nil || end != "" {
		t.Fatalf("with the first one, Sam ends at %q, %v", end, err)
	}
	o.d.set(func() { o.d.down = true })
	if b, end, err := o.comes("sam", samsPassword); connect.CodeOf(err) != connect.CodeUnavailable || b.who() != "" {
		t.Errorf("signing in at another directory ends at %q as %q, %v", end, b.who(), err)
	}
	if _, err := b.session().Confirm(t.Context(), connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: samsPassword})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("confirming at another directory: %v", err)
	}
	if _, err := o.as("acme-member").session().StartDirectoryLink(t.Context(), connect.NewRequest(&apiv1.StartDirectoryLinkRequest{ProviderId: o.id, CurrentPassword: password, Username: "robin", Password: "Robin's"})); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Errorf("linking to another directory: %v", err)
	}
	if n := other.proved(); n != 0 {
		t.Errorf("another directory got %d passwords of people", n)
	}
	o.asks()
	o.asks()
	if b.who() != "sam" {
		t.Error("Sam is thrown out")
	}
	// The other one still answers, and isn't asked first from now on.
	o.d.set(func() { o.d.down = false })
	if b, _, err := o.comes("sam", samsPassword); err != nil || b.who() != "sam" {
		t.Errorf("once the first one is back, Sam hears %v\n%s", err, o.log)
	}
}

// What counts is the last test, and not that somebody has signed in at some time.
func TestIntegrationAnOldProof(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	admin := o.as("acme-admin").signInSettings()
	draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	test := func(name, password string) *apiv1.SignInDraft {
		t.Helper()
		return call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: name, Password: password}).GetDraft()
	}
	on := &apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 1}
	if !test("sam", samsPassword).GetSignedIn() {
		t.Fatal("Sam can't sign in")
	}
	if d := test("", ""); !d.GetPassed() || d.GetSignedIn() {
		t.Errorf("after a test of the connection only, it's %v", d)
	}
	refused(t, "after a test of the connection only", admin.TurnOnDirectory, on, connect.CodeFailedPrecondition, "sign in as somebody")
	test("sam", samsPassword)
	if _, err := o.base.Owner(t).Exec(t.Context(), afterRestoring(t)); err != nil {
		t.Fatal(err)
	}
	if got := o.text(`SELECT concat(proved_revision IS NULL, tested_revision IS NULL, passed) FROM sign_on_drafts`); got != "ttf" {
		t.Errorf("after a restore, it's %s", got)
	}
}

// Two servers of ours send the service account's password at the same moment, and neither knows of the other. Both are
// counted. So is one whose answer never came.
func TestIntegrationTheServiceAccountIsCounted(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	second := newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
	both := func() {
		var all sync.WaitGroup
		for _, srv := range []*Server{o.srv, second.srv} {
			all.Go(func() {
				d, err := srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = srv.prove(t.Context(), d, samsPassword, finds("sam"))
			})
		}
		all.Wait()
	}
	counted := func() string {
		return o.text(`SELECT count(*)::text FROM sign_on_tries WHERE account = sha256(convert_to($1, 'UTF8'))`, accountOf("cn=reader,dc=example,dc=com"))
	}
	both()
	if got := counted(); got != "0" {
		t.Fatalf("with the right password, %s are counted", got)
	}
	o.d.set(func() { o.d.reader, o.d.slow = "a new one", 500*time.Millisecond })
	before := o.d.bound()
	both()
	if n := o.d.bound() - before; n != 2 || counted() != "2" {
		t.Fatalf("at the same moment, the directory got %d, and %s are counted", n, counted())
	}
	// The two were on their way at the same moment. A draft with the same account has none left then: the last one is for
	// people.
	draft := func() string {
		t.Helper()
		s := ldapSettings("Draft "+o.d.server, o.d.server)
		s.GetLdap().Ca = o.d.ca
		admin := o.as("acme-admin").signInSettings()
		made := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: "x"}).GetDraft()
		var last string
		for range 3 {
			last = steps(call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: made.GetDraftId(), Revision: 1}))
		}
		return last
	}
	if last := draft(); o.d.bound()-before != mostTries-1 || !strings.Contains(last, "is kept for them") {
		t.Errorf("with a draft, the directory got %d\n%s", o.d.bound()-before, last)
	}
}

// A directory restarts, or somebody ends our server: nobody hears what came of a password. That doesn't say that it's
// wrong, so people get in as soon as there's an answer again.
func TestIntegrationLostAnswers(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_VIEWER)
	d, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	o.d.set(func() { o.d.drops = true })
	before := o.d.bound()
	for range 2 * mostTries {
		if _, err := o.srv.prove(t.Context(), d, samsPassword, finds("sam")); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Errorf("without an answer, it's %v", err)
		}
	}
	// And those of a server that ended.
	o.exec(`INSERT INTO sign_on_tries (org_id, try_id, account, tried_at, settings) SELECT 'acme', 'gone ' || i, sha256(convert_to($1, 'UTF8')), clock_timestamp() - interval '10 seconds', $2 || ' 1' FROM generate_series(1, 5) i`, accountOf("cn=reader,dc=example,dc=com"), o.id)
	if n := o.d.bound() - before; n != 2*mostTries {
		t.Errorf("the service account was sent %d times", n)
	}
	// A draft has none left: these could have been wrong.
	s := ldapSettings("Draft", o.d.server)
	s.GetLdap().Ca = o.d.ca
	admin := o.as("acme-admin").signInSettings()
	draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
	if r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1}); !strings.Contains(steps(r), "is kept for them") {
		t.Errorf("a draft after that:\n%s", steps(r))
	}
	o.d.set(func() { o.d.drops = false })
	if b, _, err := o.comes("sam", samsPassword); err != nil || b.who() != "sam" {
		t.Errorf("once there's an answer again: %v\n%s", err, o.log)
	}
	if got := o.text(`SELECT count(*)::text FROM sign_on_tries WHERE account = sha256(convert_to($1, 'UTF8'))`, accountOf("cn=reader,dc=example,dc=com")); got != "0" {
		t.Errorf("after a success, %s tries still count", got)
	}
}

// One succeeds while another has been refused, and a third still waits. Neither goes away with it.
func TestIntegrationSuccessAndRefusalAtOnce(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	d, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	var sent []func(directory.Why) error
	for range 4 {
		one, err := o.srv.sendLive(t.Context(), d, 9, quietFor)
		if err != nil {
			t.Fatal(err)
		}
		sent = append(sent, one)
	}
	for i, why := range []directory.Why{directory.Refused, directory.Broken, ""} {
		if err := sent[i](why); err != nil {
			t.Fatal(err)
		}
	}
	if got := o.text(`SELECT string_agg(state, ' ' ORDER BY state) FROM sign_on_tries WHERE account = sha256(convert_to($1, 'UTF8'))`, accountOf("cn=reader,dc=example,dc=com")); got != "open refused" {
		t.Errorf("there are still %q", got)
	}
}

// A stranger sends sign-ins, and hangs up at any moment. That mustn't keep anybody else out.
func TestIntegrationWhoeverHangsUp(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_VIEWER)
	d, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	// How long one takes, so that they're cut off all along the way.
	began := time.Now()
	if _, err := o.srv.prove(t.Context(), d, "x", finds("nobody")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatal(err)
	}
	took := time.Since(began)
	for i := range 100 {
		ctx, cancel := context.WithTimeout(t.Context(), took*time.Duration(i)/100)
		_, _ = o.srv.prove(ctx, d, "x", finds("nobody"))
		cancel()
	}
	if b, _, err := o.comes("sam", samsPassword); err != nil || b.who() != "sam" {
		t.Errorf("after 100 who hung up, Sam hears %v\n%s", err, o.log)
	}
	// Nor right when a try is being written down, which nobody hits by chance.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	sent, err := o.srv.sendLive(ctx, d, mostTries, quietFor)
	if err != nil {
		t.Fatalf("somebody who has hung up stops it halfway: %v", err)
	}
	if err := sent(""); err != nil {
		t.Errorf("or keeps it from being taken back: %v", err)
	}
	if got := o.text(`SELECT count(*)::text FROM sign_on_tries WHERE account = sha256(convert_to($1, 'UTF8')) AND state = 'refused'`, accountOf("cn=reader,dc=example,dc=com")); got != "0" {
		t.Errorf("%s of them count as wrong", got)
	}
}

// Tests of a draft count for the same service account as people who sign in. They never take the last try, and together
// it's never more than the limit.
func TestIntegrationDraftsLeaveATry(t *testing.T) {
	t.Parallel()
	for what, right := range map[string]bool{"with a wrong password": false, "with the right one": true} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			o.lets(apiv1.Role_ROLE_VIEWER)
			second := newFixtureOn(t, o.base.App, keepsSecrets(t), reachesItself(t))
			admin := o.as("acme-admin").signInSettings()
			s := ldapSettings("Draft", o.d.server)
			s.GetLdap().Ca = o.d.ca
			draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: "x"}).GetDraft()
			before := o.d.bound()
			for range 4 {
				call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1})
			}
			if n := o.d.bound() - before; n != mostTries-1 {
				t.Fatalf("the tests took %d tries", n)
			}
			o.d.set(func() {
				o.d.slow = 300 * time.Millisecond
				if !right {
					o.d.reader = "a new one"
				}
			})
			errs := make([]error, 6)
			var all sync.WaitGroup
			for i := range errs {
				srv := []*Server{o.srv, second.srv}[i%2]
				all.Go(func() {
					d, err := srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
					if err == nil {
						_, err = srv.prove(t.Context(), d, samsPassword, finds("sam"))
					}
					errs[i] = err
				})
			}
			all.Wait()
			n := o.d.bound() - before
			for _, err := range errs {
				if right && err != nil || !right && connect.CodeOf(err) != connect.CodeUnavailable {
					t.Errorf("somebody hears %v\n%s", err, o.log)
				}
			}
			if !right && n != mostTries {
				t.Errorf("the directory got %d wrong passwords, and %d are allowed", n, mostTries)
			}
			if right && n != mostTries-1+len(errs) {
				t.Errorf("the service account signed in %d times", n-mostTries+1)
			}
		})
	}
	t.Run("if there's only one", func(t *testing.T) {
		t.Parallel()
		o := newStaffroom(t)
		o.changes(func(s *apiv1.LdapSettings) { s.Tries = 1 })
		s := ldapSettings("Draft", o.d.server)
		s.GetLdap().Ca = o.d.ca
		admin := o.as("acme-admin").signInSettings()
		draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
		before := o.d.bound()
		if r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1}); o.d.bound() != before || !strings.Contains(steps(r), "Turn the directory off first.") {
			t.Errorf("the test:\n%s", steps(r))
		}
		// Nor does a draft of the directory itself get round that by allowing more.
		edit := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
		more, secret := edit.GetSettings(), readersPassword
		more.GetLdap().Tries = 3
		edit = call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 1, Settings: more, Secret: &secret}).GetDraft()
		if r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 2}); o.d.bound() != before || !strings.Contains(steps(r), "Turn the directory off first") {
			t.Errorf("the test of a draft that allows more:\n%s", steps(r))
		}
		call(t, admin.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
		if r := call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1}); !r.GetDraft().GetPassed() {
			t.Errorf("with the directory off:\n%s", steps(r))
		}
	})
}

// A new draft with loose limits can't spend more than the directory that's on allows.
func TestIntegrationADraftsLimitsAreTheLiveOnes(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.changes(func(s *apiv1.LdapSettings) { s.Tries = 2 })
	s := ldapSettings("Loose", o.d.server)
	s.GetLdap().Ca = o.d.ca
	admin := o.as("acme-admin").signInSettings()
	draft := call(t, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: s, Secret: readersPassword}).GetDraft()
	before := o.d.proved()
	for range 3 {
		call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "sam", Password: "x"})
	}
	if n := o.d.proved() - before; n != 2 {
		t.Errorf("Sam's account got %d wrong passwords, and two are allowed", n)
	}
}

// Somebody proves who they are, and the directory is gone before they say yes. They keep their password.
func TestIntegrationALinkToADirectoryThatsGone(t *testing.T) {
	t.Parallel()
	for what, meanwhile := range map[string]func(*staffroom, *browser){
		"off": func(o *staffroom, admin *browser) {
			call(o.t, admin.signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
		},
		"removed": func(o *staffroom, admin *browser) {
			call(o.t, admin.signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
			call(o.t, admin.signInSettings().RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id})
		},
		"removed while it's on": func(o *staffroom, admin *browser) {
			call(o.t, admin.signInSettings().RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id})
		},
		"changed": func(o *staffroom, _ *browser) { o.changes(func(s *apiv1.LdapSettings) { s.Tries = 2 }) },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			b := o.as("acme-member")
			if r := call(t, b.session().StartDirectoryLink, &apiv1.StartDirectoryLinkRequest{ProviderId: o.id, CurrentPassword: password, Username: "sam", Password: samsPassword}); r.GetResult() != endLink {
				t.Fatalf("it ends at %v", r)
			}
			meanwhile(o, o.as("acme-admin"))
			refused(t, "linking", b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{}, connect.CodeNotFound, "begin again")
			if _, err := o.browser().signIn("acme-member", password); err != nil {
				t.Errorf("the password is gone: %v", err)
			}
		})
	}
}

// The first of two answers in a row doesn't count any more once somebody has changed what it was about.
func TestIntegrationAnswersFromBeforeAChange(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]func(*staffroom, string){
		"the directory's settings": func(o *staffroom, _ string) { o.changes(func(s *apiv1.LdapSettings) { s.Tries = 2 }) },
		"the link": func(o *staffroom, id string) {
			o.d.set(func() { o.d.people["33333333-3333-3333-3333-333333333333"] = &entry{uid: "other", disabled: true} })
			o.exec(`UPDATE users SET link_subject = '33333333-3333-3333-3333-333333333333' WHERE user_id = $1`, id)
		},
		"an administrator's word": func(o *staffroom, id string) {
			users := o.as("acme-admin").users()
			call(o.t, users.DisableUser, &apiv1.DisableUserRequest{UserId: id})
			call(o.t, users.EnableUser, &apiv1.EnableUserRequest{UserId: id})
			o.exec(`INSERT INTO sessions (org_id, session_id, user_id, token_hash, created_at, last_used_at, expires_at) VALUES ('acme', 'new', $1, sha256('new'), $2, $2, $3)`, id, o.clock.now(), o.clock.now().Add(24*time.Hour))
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newStaffroom(t)
			o.lets(apiv1.Role_ROLE_VIEWER)
			_, _, _ = o.comes("sam", samsPassword)
			o.d.set(func() { o.d.people[samsID].disabled = true })
			o.asks()
			change(o, o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID))
			o.asks()
			if got := o.state(); !strings.HasPrefix(got, "in ") {
				t.Errorf("after a change and one answer, Sam is %q\n%s", got, o.log)
			}
			o.asks()
			if got := o.state(); !strings.HasPrefix(got, "out ") {
				t.Errorf("after two, Sam is %q\n%s", got, o.log)
			}
		})
	}
}

// Everybody locks the directory before any user. Otherwise two of them could wait for each other.
func TestIntegrationTheDirectoryIsLockedFirst(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_ADMIN)
	b, _, _ := o.comes("sam", samsPassword)
	sam := o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)
	member := o.as("acme-member")
	call(t, member.session().StartDirectoryLink, &apiv1.StartDirectoryLinkRequest{ProviderId: o.id, CurrentPassword: password, Username: "robin", Password: "Robin's"})
	admin := o.as("acme-admin").signInSettings()
	draft := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: draft.GetDraftId(), Revision: 1, Username: "sam", Password: samsPassword})
	live, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	owner := o.base.Owner(t)
	for what, do := range map[string]func(context.Context){
		"signing in": func(ctx context.Context) {
			_, _, _ = o.srv.signInAs(ctx, "acme", proof{d: live, person: &directory.Person{ID: samsID}}.identity(o.clock.now()), "x", live.still, groupRole{})
		},
		"confirming": func(ctx context.Context) {
			_, _ = b.session().Confirm(ctx, connect.NewRequest(&apiv1.ConfirmRequest{CurrentPassword: samsPassword}))
		},
		"a yes": func(ctx context.Context) {
			_ = o.srv.isIn(ctx, live, linkedPerson{UserID: sam, Subject: samsID}, o.clock.now().Add(time.Hour), &directory.Person{}, groupRole{})
		},
		"a no": func(ctx context.Context) {
			_ = o.srv.isOut(ctx, live, linkedPerson{UserID: sam, Subject: samsID}, o.clock.now().Add(time.Hour), "gone")
		},
		"linking": func(ctx context.Context) {
			_, _ = member.session().ConfirmLink(ctx, connect.NewRequest(&apiv1.ConfirmLinkRequest{}))
		},
		"turning on": func(ctx context.Context) {
			_, _ = admin.TurnOnDirectory(ctx, connect.NewRequest(&apiv1.TurnOnDirectoryRequest{DraftId: draft.GetDraftId(), Revision: 1}))
		},
		"turning off": func(ctx context.Context) {
			_, _ = admin.TurnOffDirectory(ctx, connect.NewRequest(&apiv1.TurnOffDirectoryRequest{DirectoryId: o.id, PauseKeys: true}))
		},
		"editing": func(ctx context.Context) {
			_, _ = admin.EditDirectory(ctx, connect.NewRequest(&apiv1.EditDirectoryRequest{DirectoryId: o.id}))
		},
		"removing": func(ctx context.Context) {
			_, _ = admin.RemoveDirectory(ctx, connect.NewRequest(&apiv1.RemoveDirectoryRequest{DirectoryId: o.id}))
		},
	} {
		tx, err := owner.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(t.Context(), `SELECT FROM sign_on_providers FOR UPDATE`); err != nil {
			t.Fatal(err)
		}
		var mine string
		if err := tx.QueryRow(t.Context(), `SELECT pg_current_xact_id()::xid::text`).Scan(&mine); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); do(ctx) }()
		// Until it stands before the directory.
		waits := false
		for began := time.Now(); !waits && time.Since(began) < 5*time.Second; time.Sleep(10 * time.Millisecond) {
			if err := owner.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE NOT granted AND transactionid = $1::text::xid)`, mine).Scan(&waits); err != nil {
				t.Fatal(err)
			}
		}
		if !waits {
			t.Errorf("%s: it doesn't lock the directory", what)
		} else if _, err := tx.Exec(t.Context(), `SELECT FROM users FOR UPDATE NOWAIT`); err != nil {
			t.Errorf("%s: it has locked a user before the directory: %v", what, err)
		}
		cancel()
		<-done
		_ = tx.Rollback(context.WithoutCancel(t.Context()))
	}
}

// An administrator enters the service account's new password while somebody signs in with the old settings. The new one
// counts right away, for them as well.
func TestIntegrationANewServicePasswordMeanwhile(t *testing.T) {
	t.Parallel()
	const another = "another password for reading"
	waits := func(o *staffroom) string {
		return o.text(`SELECT (waits_until IS NOT NULL)::text FROM sign_on_providers`)
	}
	t.Run("before the old one goes out", func(t *testing.T) {
		t.Parallel()
		o := newStaffroom(t)
		old, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
		if err != nil {
			t.Fatal(err)
		}
		o.d.set(func() { o.d.reader = another })
		o.changesTo(another, func(*apiv1.LdapSettings) {})
		before := o.d.bound()
		p, err := o.srv.prove(t.Context(), old, samsPassword, finds("sam"))
		if err != nil || p.d.revision != old.revision+1 {
			t.Errorf("it's %v\n%s", err, o.log)
		}
		if n := o.d.bound() - before; n != 1 || waits(o) != "false" {
			t.Errorf("the service account signed in %d times, and it waits: %s", n, waits(o))
		}
	})
	t.Run("while the old one is on its way", func(t *testing.T) {
		t.Parallel()
		o := newStaffroom(t)
		o.lets(apiv1.Role_ROLE_VIEWER)
		o.d.set(func() { o.d.reader, o.d.slow = another, 3*time.Second })
		before := o.d.bound()
		type outcome struct {
			b   *browser
			end string
			err error
		}
		came := make(chan outcome, 1)
		go func() {
			b, end, err := o.comes("sam", samsPassword)
			came <- outcome{b, end, err}
		}()
		for began := time.Now(); o.d.bound() == before && time.Since(began) < 10*time.Second; {
			time.Sleep(5 * time.Millisecond)
		}
		o.d.set(func() { o.d.slow = 0 }) // for those after it
		o.changesTo(another, func(*apiv1.LdapSettings) {})
		if len(came) > 0 {
			t.Fatal("the old password was answered too early for this test")
		}
		if got := <-came; got.err != nil || got.end != "" || got.b.who() != "sam" {
			t.Errorf("Sam ends at %q, %v\n%s", got.end, got.err, o.log)
		}
		if waits(o) != "false" {
			t.Error("the new password has to wait for the old one")
		}
	})
}

// Active Directory says that somebody has to choose another password, and not since when. What began before we saw that
// ends, and what begins afterwards doesn't.
func TestIntegrationAResetThere(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.lets(apiv1.Role_ROLE_VIEWER)
	b, _, _ := o.comes("sam", samsPassword)
	live, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	sam := linkedPerson{UserID: o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID), Subject: samsID}
	says := func(reset bool) {
		t.Helper()
		o.clock.advance(askEvery)
		if err := o.srv.isIn(t.Context(), live, sam, o.clock.now(), &directory.Person{ID: samsID, Reset: reset}, groupRole{}); err != nil {
			t.Fatal(err)
		}
	}
	says(false)
	if b.who() != "sam" {
		t.Fatal("the session ends for no reason")
	}
	says(true)
	if b.who() != "" {
		t.Error("the session goes on after a reset")
	}
	o.clock.advance(time.Minute)
	if b, _, _ = o.comes("sam", samsPassword); b.who() != "sam" {
		t.Fatal("Sam doesn't get in again")
	}
	says(true)
	says(true)
	if b.who() != "sam" {
		t.Error("the same reset ends a session from after it")
	}
	says(false)
	says(true)
	if b.who() != "" {
		t.Error("the session goes on after the next reset")
	}
	o.is("after two resets", "in 0 sessions 0 paused")
}

// A slow directory mustn't tell which names there are, so it always takes full rounds until somebody hears no.
func TestIntegrationHowLongANoTakes(t *testing.T) {
	t.Parallel()
	o := newStaffroom(t)
	o.srv.cfg.wrongAfter = time.Second
	o.d.set(func() { o.d.slow = 1100 * time.Millisecond })
	d, err := o.srv.directoryWhere(t.Context(), "acme", "provider_id", o.id)
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if _, err := o.srv.prove(t.Context(), d, "x", finds("nobody")); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("it's %v", err)
	}
	if took := time.Since(began); took < 2*time.Second {
		t.Errorf("it takes %s", took)
	}
}

// Keys that pause don't get lost: once an administrator has decided about somebody whom no directory answers for, they
// go on. The command for the owner revokes them instead.
func TestIntegrationPausedKeysAreDecidedAbout(t *testing.T) {
	t.Parallel()
	const another = "another password"
	type samsKeys struct {
		*staffroom
		id    string
		works func() bool
		user  func() *apiv1.User
	}
	begin := func(t *testing.T) samsKeys {
		o := newStaffroom(t)
		o.lan()
		o.lets(apiv1.Role_ROLE_ADMIN)
		b, _, _ := o.comes("sam", samsPassword)
		key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
		id := o.text(`SELECT user_id FROM users WHERE link_subject = $1`, samsID)
		if err := pgx.BeginFunc(t.Context(), o.pool, func(tx pgx.Tx) error {
			_, err := pauseKeys(t.Context(), tx, "acme", id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return samsKeys{o, id, func() bool {
			_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
			return err == nil
		}, func() *apiv1.User {
			for _, u := range call(t, o.as("acme-admin").users().ListUsers, &apiv1.ListUsersRequest{}).GetUsers() {
				if u.GetUserId() == id {
					return u
				}
			}
			t.Fatal("Sam is gone")
			return nil
		}}
	}
	resumed := func(o samsKeys) string {
		return o.text(`SELECT count(*)::text FROM audit_log WHERE action = 'user.keys_resumed' AND object_id = $1 AND actor_id = 'acme-admin'`, o.id)
	}
	t.Run("the link is removed", func(t *testing.T) {
		t.Parallel()
		o := begin(t)
		if o.works() || o.user().GetPaused() != 1 {
			t.Fatalf("to begin with, the key works: %t, and it's %v", o.works(), o.user())
		}
		if a := call(t, o.as("acme-admin").users().ListUserAccess, &apiv1.ListUserAccessRequest{UserId: o.id}).GetAccess(); len(a) != 1 || !a[0].GetPaused() {
			t.Errorf("what Sam has made is %v", a)
		}
		call(t, o.as("acme-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: o.id, NewPassword: another})
		if !o.works() || o.user().GetPaused() != 0 || resumed(o) != "1" {
			t.Errorf("the key works: %t, it's %v, and %s rows say so", o.works(), o.user(), resumed(o))
		}
	})
	t.Run("the link of somebody who's disabled is removed, and then they're enabled", func(t *testing.T) {
		t.Parallel()
		o := begin(t)
		users := o.as("acme-admin").users()
		call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: o.id})
		call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: o.id, NewPassword: another})
		if o.works() || o.user().GetPaused() != 1 || resumed(o) != "0" {
			t.Errorf("while Sam is disabled, the key works: %t, it's %v, and %s rows say so", o.works(), o.user(), resumed(o))
		}
		call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: o.id})
		if !o.works() || resumed(o) != "1" {
			t.Errorf("once Sam is enabled, the key works: %t, and %s rows say so", o.works(), resumed(o))
		}
	})
	t.Run("somebody with a directory is enabled", func(t *testing.T) {
		t.Parallel()
		o := begin(t)
		users := o.as("acme-admin").users()
		call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: o.id})
		call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: o.id})
		if o.works() || resumed(o) != "0" {
			t.Error("the key goes on without the directory's word")
		}
		o.asks()
		if !o.works() {
			t.Error("the key pauses after the directory's word")
		}
	})
	t.Run("the owner's command", func(t *testing.T) {
		t.Parallel()
		o := begin(t)
		var out bytes.Buffer
		if err := o.srv.ownerPassword(t.Context(), o.id, strings.NewReader(another), &out); err != nil {
			t.Fatal(err)
		}
		if o.works() || !strings.Contains(out.String(), "so 1 of the keys and tokens that they had made paused. These are revoked now") {
			t.Errorf("the key works: %t, and it says:\n%s", o.works(), &out)
		}
		if got := o.text(`SELECT concat((SELECT count(*) FROM lookup_keys WHERE created_by = $1 AND revoked_at IS NULL), (SELECT count(*) FROM audit_log WHERE action = 'user.made_owner' AND details::text LIKE '%keys_revoked%'))`, o.id); got != "01" {
			t.Errorf("open keys, and rows that say so: %s", got)
		}
	})
}

// Whatever is revoked while it pauses stays so, whichever kind it is. And no version of ours takes one that pauses.
func TestIntegrationRevokedWhilePausing(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App)
	f.networks()
	f.exec(`INSERT INTO workers (org_id, worker_id, name) VALUES ('acme', 'w', 'Worker')`)
	hash := func(what string) []byte { return hashSecret(what) }
	for _, what := range []string{"kept", "revoked"} {
		for _, kind := range []string{"lookup", "script"} {
			f.exec(`INSERT INTO lookup_keys (org_id, key_id, name, secret_hash, per_minute, created_by, kind) VALUES ('acme', $1, $1, $2, 1, 'acme-admin', $3)`, kind+" "+what, hash(kind+" "+what), kind)
		}
		f.exec(`INSERT INTO enrollment_tokens (org_id, token_id, site_id, secret_hash, expires_at, created_by) VALUES ('acme', $1, 'hq', $2, now() + interval '1 day', 'acme-admin')`, "eye "+what, hash("eye "+what))
		f.exec(`INSERT INTO worker_tokens (org_id, token_id, worker_id, secret_hash, expires_at, created_by) VALUES ('acme', $1, 'w', $2, now() + interval '1 day', 'acme-admin')`, "worker "+what, hash("worker "+what))
	}
	// As every version looks them up, and the database's functions for enrolling.
	found := func() string {
		t.Helper()
		var all []string
		for _, kind := range []string{"lookup", "script", "eye", "worker"} {
			for _, what := range []string{"kept", "revoked"} {
				if f.text(`SELECT ((SELECT count(*) FROM lookup_keys WHERE secret_hash = $1 AND revoked_at IS NULL) + (SELECT count(*) FROM enrollment_tokens WHERE secret_hash = $1 AND revoked_at IS NULL)
					+ (SELECT count(*) FROM worker_tokens WHERE secret_hash = $1 AND revoked_at IS NULL))::text`, hash(kind+" "+what)) == "1" {
					all = append(all, kind+" "+what)
				}
			}
		}
		return strings.Join(all, ", ")
	}
	change := func(what func(context.Context, pgx.Tx, string, string) (int, error)) int {
		t.Helper()
		var n int
		if err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) (err error) {
			n, err = what(t.Context(), tx, "acme", "acme-admin")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const everything = "lookup kept, lookup revoked, script kept, script revoked, eye kept, eye revoked, worker kept, worker revoked"
	if got := found(); got != everything {
		t.Fatalf("before, there are %s", got)
	}
	if n := change(pauseKeys); n != 8 || found() != "" {
		t.Errorf("%d pause, and there are still %s", n, found())
	}
	if n := change(pauseKeys); n != 0 {
		t.Errorf("%d pause a second time", n)
	}
	ids := []string{"lookup revoked", "script revoked", "eye revoked", "worker revoked"}
	f.exec(`UPDATE lookup_keys SET revoked_at = now() WHERE key_id = ANY ($1)`, ids)
	f.exec(`UPDATE enrollment_tokens SET revoked_at = now() WHERE token_id = ANY ($1)`, ids)
	f.exec(`UPDATE worker_tokens SET revoked_at = now() WHERE token_id = ANY ($1)`, ids)
	if n := change(resumeKeys); n != 4 || found() != "lookup kept, script kept, eye kept, worker kept" {
		t.Errorf("%d go on, and there are %s", n, found())
	}
	// Not even if somebody took the revocation back in the database.
	if got := f.text(`SELECT count(*)::text FROM lookup_keys WHERE key_id = ANY ($1) AND paused_hash IS NOT NULL`, ids); got != "2" {
		t.Errorf("%s of the revoked keys still have their hash aside", got)
	}

	// Going back in the database itself, which upgrade.sh never does, loses them for good: they don't work by accident.
	change(pauseKeys)
	version := versionOf(t, "api_directories")
	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), version-1); err != nil {
		t.Fatal(err)
	}
	if got := found(); got != "" {
		t.Errorf("after going back, these work: %s", got)
	}
	if _, err := p.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := found(); got != "" {
		t.Errorf("after going forth again, these work: %s", got)
	}
}
