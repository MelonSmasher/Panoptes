//go:build integration

package api

import (
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// tooManyGroups is how Entra ID says that it has left out somebody's groups.
var tooManyGroups = map[string]any{"_claim_names": map[string]any{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.com/groups"}}}

const returnBase = "https://panoptes.example.com/api/v1/sign-on/return"

// desk is an installation whose administrator sets up a provider on the page.
type desk struct {
	*fixture
	base *dbtest.DB
	t    *testing.T
	l    *login
	id   string // the provider's, once it's on
}

func newDesk(t *testing.T, more ...func(*Config)) *desk {
	t.Helper()
	l := newLogin(t)
	o := &desk{t: t, l: l, base: dbtest.New(t)}
	o.fixture = newFixtureOn(t, o.base.App, append([]func(*Config){keepsSecrets(t), reachesLogin(t, l), func(c *Config) { l.now = c.now }}, more...)...)
	o.owned()
	o.freshly()
	return o
}

// reachesLogin lets the server connect to this provider on this very host, through its guard.
func reachesLogin(t *testing.T, l *login) func(*Config) {
	return func(c *Config) {
		c.ReturnURL = returnBase
		one, err := outbound.ParseDestination(l.web.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.web.Certificate().Raw})
		if c.Outbound, err = outbound.New(outbound.Config{Allow: []outbound.Destination{one}, CA: string(ca)}); err != nil {
			t.Fatal(err)
		}
	}
}

// freshly has the provider say that whoever comes has just signed in.
func (o *desk) freshly() {
	o.l.mu.Lock()
	defer o.l.mu.Unlock()
	if o.l.says == nil {
		o.l.says = map[string]any{}
	}
	o.l.says["auth_time"] = o.clock.now().Unix()
}

// says changes what the provider says about whoever comes. Nil takes it out.
func (o *desk) says(name string, value any) {
	o.l.mu.Lock()
	defer o.l.mu.Unlock()
	if o.l.says[name] = value; value == nil {
		delete(o.l.says, name)
	}
}

func (o *desk) settings(edit ...func(*apiv1.OidcSettings)) *apiv1.SignInDraftSettings {
	c := &apiv1.OidcSettings{Preset: apiv1.OidcSettings_PRESET_KEYCLOAK, Issuer: o.l.web.URL, ClientId: "panoptes"}
	for _, e := range edit {
		e(c)
	}
	return &apiv1.SignInDraftSettings{Name: "Company", Kind: &apiv1.SignInDraftSettings_Oidc{Oidc: c}}
}

func (o *desk) draft(edit ...func(*apiv1.OidcSettings)) *apiv1.SignInDraft {
	o.t.Helper()
	return call(o.t, o.as("acme-admin").signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: o.settings(edit...), Secret: "the client's own secret"}).GetDraft()
}

// tested is a draft after both halves of its test, with whoever did it.
func (o *desk) tested(d *apiv1.SignInDraft) (*apiv1.SignInDraft, string) {
	o.t.Helper()
	o.freshly()
	b := o.as("acme-admin")
	if r := call(o.t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision()}); !r.GetDraft().GetPassed() {
		o.t.Fatalf("the first half of the test:\n%s\n%s", steps(r), o.log)
	}
	address := call(o.t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision()}).GetUrl()
	end := b.backAt(o.idIn(d), o.l.visit(address, "sub-admin", "boss"))
	return o.drafts()[0], end
}

func (o *desk) idIn(d *apiv1.SignInDraft) string {
	return strings.TrimPrefix(d.GetReturnAddress(), returnBase+"/")
}

func (o *desk) drafts() []*apiv1.SignInDraft {
	o.t.Helper()
	return call(o.t, o.as("acme-admin").signInSettings().GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts()
}

func lastTest(d *apiv1.SignInDraft) string {
	return steps(&apiv1.TestSignInDraftResponse{Steps: d.GetLastTest()})
}

// turnsOn sets one up, tests it and turns it on.
func (o *desk) turnsOn(edit ...func(*apiv1.OidcSettings)) {
	o.t.Helper()
	d, end := o.tested(o.draft(edit...))
	if !d.GetSignedIn() {
		o.t.Fatalf("the test ends at %s:\n%s\n%s", end, lastTest(d), o.log)
	}
	o.id = call(o.t, o.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision()}).GetDirectory().GetDirectoryId()
}

// comes signs somebody in there, and returns where that ends.
func (o *desk) comes(subject, name string) (*browser, string) {
	o.t.Helper()
	b := o.browser()
	return b, b.backAt(o.id, o.l.visit(b.startAt(o.id, "/x"), subject, name))
}

func (o *desk) role(name string) string {
	o.t.Helper()
	return o.text(`SELECT coalesce((SELECT concat(role, ' ', role_by) FROM users WHERE username = $1), 'nobody')`, name)
}

func TestIntegrationAProviderFromThePage(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	d := o.draft()
	if id := o.idIn(d); id == "" || id == d.GetReturnAddress() || len(o.drafts()) != 1 {
		t.Fatalf("the draft is %v", d)
	}
	admin := o.as("acme-admin").signInSettings()
	begin := &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}
	refused(t, "the second half first", admin.StartSignInTest, begin, connect.CodeFailedPrecondition, "test first whether")
	on := &apiv1.TurnOnDirectoryRequest{DraftId: d.GetDraftId(), Revision: 1}
	refused(t, "turning it on without a test", admin.TurnOnDirectory, on, connect.CodeFailedPrecondition, "test it first")
	call(t, admin.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
	refused(t, "turning it on after half a test", admin.TurnOnDirectory, on, connect.CodeFailedPrecondition, "test it first")

	before := o.text(`SELECT concat((SELECT count(*) FROM users), ' ', (SELECT count(*) FROM sign_on_waiting))`)
	d, end := o.tested(d)
	if end != "/settings/sign-in?result=tested" || !d.GetSignedIn() || !strings.Contains(lastTest(d), "this is Name of boss, boss@example.com. Nobody was signed in") || !strings.Contains(lastTest(d), "It has asked, and says so") {
		t.Errorf("the test ends at %s:\n%s", end, lastTest(d))
	}
	if after := o.text(`SELECT concat((SELECT count(*) FROM users), ' ', (SELECT count(*) FROM sign_on_waiting))`); after != before {
		t.Errorf("before the test, there were %s, and after it %s", before, after)
	}
	// Nobody signs in through a draft.
	if n := len(call(t, o.browser().session().GetSession, &apiv1.GetSessionRequest{}).GetProviders()); n != 0 {
		t.Errorf("there are %d buttons", n)
	}
	one := call(t, o.as("acme-admin").signInSettings().TurnOnDirectory, on).GetDirectory()
	if o.id = one.GetDirectoryId(); o.id != o.idIn(d) || one.GetReturnAddress() != d.GetReturnAddress() || !one.GetOn() || one.GetSettings().GetOidc().GetIssuer() != o.l.web.URL {
		t.Errorf("it's %v", one)
	}
	if all := call(t, o.browser().session().GetSession, &apiv1.GetSessionRequest{}).GetProviders(); len(all) != 1 || all[0].GetName() != "Company" || all[0].GetDirectory() {
		t.Errorf("the buttons are %v", all)
	}
	// Whoever comes waits, and is signed in once somebody has let them in.
	if _, end := o.comes("sub-1", "sam"); !strings.HasSuffix(end, "result=waiting") {
		t.Errorf("somebody new ends at %s\n%s", end, o.log)
	}
	users := o.as("acme-admin").users()
	call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()[0].GetWaitingId(), Role: apiv1.Role_ROLE_ADMIN})
	b, end := o.comes("sub-1", "sam")
	if end != "/x" || b.who() != "sam" {
		t.Errorf("Sam ends at %s as %q\n%s", end, b.who(), o.log)
	}

	// Off, nobody comes in, and whoever came like that is out. Their keys go on, and nothing could have them go on later.
	settings := o.as("acme-admin").signInSettings()
	refused(t, "having the keys pause", settings.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id, PauseKeys: true}, connect.CodeInvalidArgument, "nothing would have these keys go on")
	call(t, settings.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
	if b.who() != "" {
		t.Error("the session goes on")
	}
	refused(t, "once it's off", o.browser().session().StartSignIn, &apiv1.StartSignInRequest{ProviderId: o.id}, connect.CodeFailedPrecondition, "no provider")
	refused(t, "deleting it with somebody linked", settings.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id}, connect.CodeFailedPrecondition, "still linked")

	// A change is a draft of its own, with the same address at the provider.
	edit := call(t, settings.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	secret := "the client's own secret"
	refused(t, "with another issuer", settings.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 1, Secret: &secret, Settings: o.settings(func(c *apiv1.OidcSettings) { c.Issuer += "/other" })}, connect.CodeInvalidArgument, "so its address stays")
	// Another client can call everybody something else. How many people that is comes with the draft.
	if n := o.drafts()[0].GetOtherClient(); n != 0 {
		t.Errorf("with the same client, there are %d people", n)
	}
	edit = call(t, settings.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 1, Secret: &secret, Settings: o.settings(func(c *apiv1.OidcSettings) { c.ClientId = "other" })}).GetDraft()
	if n := o.drafts()[0].GetOtherClient(); n != 1 {
		t.Errorf("with another client, there are %d people", n)
	}
	edit = call(t, settings.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: 2, Secret: &secret, Settings: o.settings()}).GetDraft()
	if edit.GetReturnAddress() != d.GetReturnAddress() || edit.GetDirectoryId() != o.id {
		t.Errorf("the draft of it is %v", edit)
	}
	if edit, _ = o.tested(edit); lastTest(edit) == "" {
		t.Error("nobody sees what the test has shown")
	}
	// What a test has shown is about what was tested.
	changed := o.settings()
	changed.Name = "Company 2"
	if edit = call(t, o.as("acme-admin").signInSettings().UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision(), Settings: changed}).GetDraft(); len(o.drafts()[0].GetLastTest()) != 0 || edit.GetPassed() {
		t.Errorf("after a change, there's still what the test has shown: %v", edit)
	}
	edit, _ = o.tested(edit)
	call(t, o.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision()})
	if b, end := o.comes("sub-1", "sam"); end != "/x" || b.who() != "sam" {
		t.Errorf("on again, Sam ends at %s", end)
	}
	if strings.Contains(o.log.String(), "the client's own secret") || strings.Contains(o.text(`SELECT string_agg(a::text, ' ') FROM audit_log a`), "own secret") {
		t.Error("the client's secret is in a log")
	}
}

// Whoever comes back from a test only counts if nothing has changed since they left. And it's no way in.
func TestIntegrationComingBackFromATest(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		meanwhile func(*desk, *browser, *apiv1.SignInDraft)
		at, want  string
	}{
		"nothing": {func(*desk, *browser, *apiv1.SignInDraft) {}, "", "tested"},
		"the draft was changed": {func(o *desk, _ *browser, d *apiv1.SignInDraft) {
			secret := "another one"
			call(o.t, o.as("acme-admin").signInSettings().UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1, Settings: o.settings(func(c *apiv1.OidcSettings) { c.ClientId = "other" }), Secret: &secret})
		}, "", "expired"},
		"the draft is gone": {func(o *desk, _ *browser, d *apiv1.SignInDraft) {
			call(o.t, o.as("acme-admin").signInSettings().DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
		}, "", "expired"},
		"the session is over": {func(o *desk, _ *browser, _ *apiv1.SignInDraft) { o.exec(`DELETE FROM sessions`) }, "", "signed_out"},
		"they're no administrator any more": {func(o *desk, _ *browser, _ *apiv1.SignInDraft) {
			o.exec(`UPDATE users SET role = 'viewer', owner = false`)
		}, "", "signed_out"},
		"it's another one's address": {func(*desk, *browser, *apiv1.SignInDraft) {}, "another", "expired"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newDesk(t)
			d, b := o.draft(), o.as("acme-admin")
			call(t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
			back := o.l.visit(call(t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}).GetUrl(), "sub-admin", "boss")
			tt.meanwhile(o, b, d)
			at := tt.at
			if at == "" {
				at = o.idIn(d)
			}
			if end := b.backAt(at, back); !strings.HasSuffix(end, "?result="+tt.want) {
				t.Errorf("it ends at %s, want %s\n%s", end, tt.want, o.log)
			}
			if got := o.text(`SELECT count(*)::text FROM sign_on_provider_drafts WHERE proved_revision IS NOT NULL`); (got == "1") != (tt.want == "tested") {
				t.Errorf("%s drafts are proved", got)
			}
			// Once only.
			if end := b.backAt(at, back); strings.HasSuffix(end, "tested") {
				t.Errorf("a second time, it ends at %s", end)
			}
		})
	}
}

// What's wrong is said in our words, and never lets anybody turn it on.
func TestIntegrationWhatATestOfAProviderSays(t *testing.T) {
	t.Parallel()
	groups := func(c *apiv1.OidcSettings) {
		c.GroupsClaim, c.Groups = "groups", []*apiv1.LdapGroup{{Name: "it", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}, {Name: "staff", Role: apiv1.Role_ROLE_VIEWER}}
	}
	for what, tt := range map[string]struct {
		edit   func(*apiv1.OidcSettings)
		says   map[string]any
		answer url.Values
		fine   bool
		want   string
	}{
		"in a group":                {groups, map[string]any{"groups": []string{"it", "x"}}, nil, true, "You'd be an administrator, because of it. The provider names it, x."},
		"in none that gives a role": {groups, map[string]any{"groups": []string{"x"}}, nil, true, "You're in none that gives a role."},
		"no claim":                  {groups, nil, nil, false, "the claim groups isn't there"},
		"too many groups":           {groups, tooManyGroups, nil, false, "use app roles"},
		"no groups asked for":       {func(*apiv1.OidcSettings) {}, map[string]any{"memberOf": []string{"secret-group"}}, nil, true, "has these claims: "},
		"not asked again":           {func(*apiv1.OidcSettings) {}, map[string]any{"auth_time": nil}, nil, true, "It has let you through without asking"},
		"another domain":            {func(c *apiv1.OidcSettings) { c.Domain = "example.com" }, map[string]any{"hd": "example.org"}, nil, false, "isn't in the domain"},
		"refused there":             {func(*apiv1.OidcSettings) {}, nil, url.Values{"error": {"invalid_scope"}, "error_description": {"m4rk3r"}}, false, "The provider refused it."},
		"called off there":          {func(*apiv1.OidcSettings) {}, nil, url.Values{"error": {"access_denied"}}, false, "You didn't finish it"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newDesk(t)
			d, b := o.draft(tt.edit), o.as("acme-admin")
			for name, value := range tt.says {
				o.says(name, value)
			}
			call(t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
			back := o.l.visit(call(t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}).GetUrl(), "sub-admin", "boss")
			if tt.answer != nil {
				tt.answer.Set("state", back.Get("state"))
				back = tt.answer
			}
			b.backAt(o.idIn(d), back)
			d = o.drafts()[0]
			if said := lastTest(d); d.GetSignedIn() != tt.fine || !strings.Contains(said, tt.want) || strings.Contains(said, "m4rk3r") || strings.Contains(said, "secret-group") {
				t.Errorf("signed in: %t\n%s\n%s", d.GetSignedIn(), said, o.log)
			}
		})
	}
	t.Run("on this host", func(t *testing.T) {
		t.Parallel()
		o := newDesk(t, func(c *Config) {
			var err error
			if c.Outbound, err = outbound.New(outbound.Config{}); err != nil {
				t.Fatal(err)
			}
		})
		d := o.draft()
		if r := call(t, o.as("acme-admin").signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1}); r.GetDraft().GetPassed() || !strings.Contains(steps(r), "Panoptes doesn't connect there") {
			t.Errorf("it says:\n%s", steps(r))
		}
	})
	t.Run("nothing answers", func(t *testing.T) {
		t.Parallel()
		o := newDesk(t)
		d := o.draft()
		o.l.mu.Lock()
		o.l.down = true
		o.l.mu.Unlock()
		r := call(t, o.as("acme-admin").signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
		if r.GetDraft().GetPassed() || !strings.Contains(steps(r), "not as a provider that speaks OpenID Connect") {
			t.Errorf("it says:\n%s", steps(r))
		}
		refused(t, "the second half", o.as("acme-admin").signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}, connect.CodeFailedPrecondition, "test first whether")
	})
}

// Whoever is on their way when the provider is turned off, or changed, doesn't get in by what counted before.
func TestIntegrationAProviderThatChangesMeanwhile(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]string{
		"off": `UPDATE sign_on_providers SET off_since = created_at`, "changed": `UPDATE sign_on_providers SET revision = revision + 1`, "off and on again": `UPDATE sign_on_providers SET revision = revision + 2`,
	} {
		for _, before := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, before they're back: %t", what, before), func(t *testing.T) {
				t.Parallel()
				o := newDesk(t)
				o.turnsOn()
				o.linked("acme", "sam", "Sam", o.l.web.URL, "sub-1")
				b := o.browser()
				back := o.l.visit(b.startAt(o.id, "/x"), "sub-1", "sam")
				if before {
					o.exec(change)
				} else {
					o.l.whileItChecks(func() { o.exec(change) })
				}
				if end := b.backAt(o.id, back); end == "/x" || b.who() != "" {
					t.Errorf("it ends at %s, as %q", end, b.who())
				}
			})
		}
	}
}

// Whoever links their account gives up their password. So there has to be something that takes its place.
func TestIntegrationLinkingToAProviderThatGoes(t *testing.T) {
	t.Parallel()
	for what, meanwhile := range map[string]func(*desk){
		"nothing": func(*desk) {},
		"off": func(o *desk) {
			call(o.t, o.as("acme-admin").signInSettings().TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
		},
		"deleted": func(o *desk) {
			settings := o.as("acme-admin").signInSettings()
			call(o.t, settings.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
			call(o.t, settings.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id})
		},
		"changed": func(o *desk) { o.exec(`UPDATE sign_on_providers SET revision = revision + 1`) },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newDesk(t)
			o.turnsOn()
			b := o.as("acme-member")
			address := call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password, ProviderId: o.id}).GetUrl()
			if end := b.backAt(o.id, o.l.visit(address, "sub-m", "m")); !strings.HasSuffix(end, "result=link") {
				t.Fatalf("they come back to %s\n%s", end, o.log)
			}
			meanwhile(o)
			if what == "nothing" {
				call(t, b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{})
				return
			}
			// Whoever turns it off, or changes it on the page, also has the link forgotten, for the version before.
			code, says, left := connect.CodeNotFound, "nothing to confirm any more", "0"
			if what == "changed" {
				code, says, left = connect.CodeFailedPrecondition, "turned off or changed in the meantime", "1"
			}
			if got := o.text(`SELECT count(*)::text FROM sign_on_links`); got != left {
				t.Errorf("%s, there are %s links left", what, got)
			}
			refused(t, what, b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{}, code, says)
			if got := o.text(`SELECT concat(password_hash IS NOT NULL, link_issuer IS NULL) FROM users WHERE user_id = 'acme-member'`); got != "tt" {
				t.Errorf("they still have their password, and no link: %s", got)
			}
		})
	}
	t.Run("other settings", func(t *testing.T) {
		t.Parallel()
		o := newDesk(t)
		o.turnsOn()
		b := o.as("acme-member")
		b.backAt(o.id, o.l.visit(call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password, ProviderId: o.id}).GetUrl(), "sub-m", "m"))
		edit := call(t, o.as("acme-admin").signInSettings().EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
		edit, _ = o.tested(edit)
		call(t, o.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: edit.GetDraftId(), Revision: edit.GetRevision()})
		if got := o.text(`SELECT count(*)::text FROM sign_on_links`); got != "0" {
			t.Errorf("there are %s links left", got)
		}
	})
	// Somebody takes the provider out of the files, and starts the server again.
	for what, in := range map[string]bool{"still in the files": true, "not in the files any more": false} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			l := newLogin(t)
			f := newFixture(t, withLogin(t, l))
			f.owned()
			b := f.as("acme-member")
			if end := b.back(l.visit(call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}).GetUrl(), "sub-m", "m")); !strings.HasSuffix(end, "result=link") {
				t.Fatalf("they come back to %s", end)
			}
			if in {
				call(t, b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{})
				return
			}
			f.srv.cfg.SignOn = nil
			refused(t, what, b.session().ConfirmLink, &apiv1.ConfirmLinkRequest{}, connect.CodeFailedPrecondition, "turned off or changed in the meantime")
		})
	}
	t.Run("off while it checks", func(t *testing.T) {
		t.Parallel()
		o := newDesk(t)
		o.turnsOn()
		b := o.as("acme-member")
		back := o.l.visit(call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password, ProviderId: o.id}).GetUrl(), "sub-m", "m")
		o.l.whileItChecks(func() { o.exec(`UPDATE sign_on_providers SET off_since = created_at`) })
		if end := b.backAt(o.id, back); strings.HasSuffix(end, "result=link") {
			t.Errorf("they come back to %s", end)
		}
	})
}

// What a test shows only counts if whoever began it may still do that once the provider has answered, and only for the first half
// that it belongs to.
func TestIntegrationATestThatIsOvertaken(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		change string
		before bool
		end    string
	}{
		"not an administrator any more": {change: `UPDATE users SET role = 'viewer', owner = false`, end: "signed_out"},
		"disabled":                      {change: `UPDATE users SET disabled_at = now(), owner = false`, end: "signed_out"},
		"signed out":                    {change: `DELETE FROM sessions`, end: "signed_out"},
		"tested again":                  {change: `UPDATE sign_on_provider_drafts SET test_id = 'another'`, end: "expired"},
		"tested again before that":      {change: `UPDATE sign_on_provider_drafts SET test_id = 'another'`, before: true, end: "expired"},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			o := newDesk(t)
			d, b := o.draft(), o.as("acme-admin")
			call(t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
			back := o.l.visit(call(t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}).GetUrl(), "sub-admin", "boss")
			if tt.before {
				o.exec(tt.change)
			} else {
				o.l.whileItChecks(func() { o.exec(tt.change) })
			}
			if end := b.backAt(o.idIn(d), back); !strings.HasSuffix(end, "result="+tt.end) {
				t.Errorf("it ends at %s\n%s", end, o.log)
			}
			if got := o.text(`SELECT concat(proved_revision IS NULL, jsonb_array_length(last_test)) FROM sign_on_provider_drafts`); got != "t1" {
				t.Errorf("of the test, there's %s", got)
			}
		})
	}
	// Whoever makes the client there has just signed in. That isn't being asked again.
	t.Run("signed in before", func(t *testing.T) {
		t.Parallel()
		o := newDesk(t)
		d, b := o.draft(), o.as("acme-admin")
		o.freshly()
		o.clock.advance(3 * time.Minute)
		call(t, b.signInSettings().TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
		b.backAt(o.idIn(d), o.l.visit(call(t, b.signInSettings().StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}).GetUrl(), "sub-admin", "boss"))
		if said := lastTest(o.drafts()[0]); !strings.Contains(said, "It has let you through without asking") {
			t.Errorf("it says\n%s", said)
		}
	})
}

// The version before takes every draft that it sees for a directory. So it sees none of these, and they're here again afterwards.
func TestIntegrationTheVersionBeforeAndProviders(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	d, _ := o.tested(o.draft())
	if !d.GetSignedIn() {
		t.Fatalf("the test says\n%s", lastTest(d))
	}
	if got := o.text(`SELECT count(*)::text FROM sign_on_drafts`); got != "0" {
		t.Errorf("the version before sees %s drafts", got)
	}
	// It adds one of its own, with the same name.
	directory := call(t, o.as("acme-admin").signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: ldapSettings("Company", "ldap.invalid"), Secret: "x"}).GetDraft()
	if n := len(o.drafts()); n != 2 {
		t.Errorf("there are %d drafts", n)
	}
	call(t, o.as("acme-admin").signInSettings().DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: directory.GetDraftId(), Revision: 1})
	call(t, o.as("acme-admin").signInSettings().TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: d.GetDraftId(), Revision: 1})
	if got := o.text(`SELECT concat(count(*) FILTER (WHERE kind = 'ldap'), count(*)) FROM sign_on_providers`); got != "01" {
		t.Errorf("of directories and all, there are %s", got)
	}
}

// Whoever has lost their app role is out, also if they're in more groups than Entra ID names. That's about groups, and not about roles.
func TestIntegrationAnAppRoleThatGoes(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	o.says("roles", []string{"Admin"})
	o.turnsOn(func(c *apiv1.OidcSettings) {
		c.Preset, c.GroupsClaim, c.Groups = apiv1.OidcSettings_PRESET_ENTRA, "roles", []*apiv1.LdapGroup{{Name: "Admin", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}}
	})
	o.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	b, _ := o.comes("sub-1", "sam")
	key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	o.says("roles", nil)
	for name, value := range tooManyGroups {
		o.says(name, value)
	}
	_, end := o.comes("sub-1", "sam")
	if _, err := o.srv.lookupKey(t.Context(), "Bearer "+key); !strings.HasSuffix(end, "no_group") || b.who() != "" || o.role("sam") != "viewer group" || err == nil {
		t.Errorf("without the role, Sam ends at %s, is still signed in as %q, is %s, and the key: %v\n%s", end, b.who(), o.role("sam"), err, o.log)
	}
}

// A backup can be from before somebody lost their group. Nobody can ask a provider about them, so their keys wait for their next
// sign-in, also if an administrator has decided about their role since.
func TestIntegrationProviderKeysAfterARestore(t *testing.T) {
	t.Parallel()
	for _, how := range []string{"by group", "by hand", "in none"} {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			o := newDesk(t)
			o.says("groups", []string{"it"})
			o.turnsOn(func(c *apiv1.OidcSettings) {
				c.GroupsClaim, c.Groups = "groups", []*apiv1.LdapGroup{{Name: "it", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}}
			})
			o.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
			key := func(b *browser) string {
				return call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "A key", AddressSpaceIds: []string{"lan"}}).GetSecret()
			}
			works := func(key string) bool {
				_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
				return err == nil
			}
			b, _ := o.comes("sub-1", "sam")
			sams, owners := key(b), key(o.as("acme-admin"))
			if _, err := o.base.Owner(t).Exec(t.Context(), afterRestoring(t)); err != nil {
				t.Fatal(err)
			}
			if works(sams) || !works(owners) {
				t.Errorf("after a restore, Sam's works: %t, and the owner's: %t", works(sams), works(owners))
			}
			switch how {
			case "by hand":
				call(t, o.as("acme-admin").users().SetUserRole, &apiv1.SetUserRoleRequest{UserId: o.text(`SELECT user_id FROM users WHERE username = 'sam'`), Role: apiv1.Role_ROLE_ADMIN})
			case "in none":
				o.says("groups", []string{"x"})
			}
			if _, _ = o.comes("sub-1", "sam"); works(sams) != (how != "in none") {
				t.Errorf("after a sign-in, Sam's works: %t\n%s", works(sams), o.log)
			}
		})
	}
}

// Entra ID has no claim at all for whoever is in none.
func TestIntegrationEntraID(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	groups := func(c *apiv1.OidcSettings) {
		c.Preset, c.GroupsClaim, c.Groups = apiv1.OidcSettings_PRESET_ENTRA, "groups", []*apiv1.LdapGroup{{Name: "it", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}}
	}
	d, _ := o.tested(o.draft(groups))
	if said := lastTest(d); d.GetSignedIn() || !strings.Contains(said, "Nobody can tell yet whether the claim groups is set up") {
		t.Errorf("before the claim was ever there, the test says\n%s", said)
	}
	call(t, o.as("acme-admin").signInSettings().DeleteSignInDraft, &apiv1.DeleteSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1})
	o.says("groups", []string{"it"})
	o.turnsOn(groups)
	b, end := o.comes("sub-1", "sam")
	if end != "/x" || o.role("sam") != "admin group" {
		t.Fatalf("in the group, Sam ends at %s, and is %s", end, o.role("sam"))
	}
	o.says("groups", nil)
	if _, end := o.comes("sub-1", "sam"); !strings.HasSuffix(end, "no_group") || b.who() != "" {
		t.Errorf("in none, Sam ends at %s, and is still signed in as %q", end, b.who())
	}
}

// The one from the page takes the place of the one from the files. People are the same, and off means off.
func TestIntegrationInThePlaceOfTheFiles(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	o := &desk{t: t, l: l}
	o.fixture = newFixture(t, keepsSecrets(t), withLogin(t, l), reachesLogin(t, l))
	o.owned()
	o.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	b := o.browser()
	if end := b.back(l.visit(b.start("/x"), "sub-1", "x")); end != "/x" || b.who() != "Sam" {
		t.Fatalf("through the files, Sam ends at %s", end)
	}
	buttons := func() string {
		var all []string
		for _, p := range call(t, o.browser().session().GetSession, &apiv1.GetSessionRequest{}).GetProviders() {
			all = append(all, p.GetName())
		}
		return strings.Join(all, ", ")
	}
	o.turnsOn()
	if got := buttons(); got != "Company" {
		t.Errorf("the buttons are %s", got)
	}
	if b, end := o.comes("sub-1", "x"); end != "/x" || b.who() != "Sam" {
		t.Errorf("through the page, Sam ends at %s as %q\n%s", end, b.who(), o.log)
	}
	settings := o.as("acme-admin").signInSettings()
	call(t, settings.TurnOffDirectory, &apiv1.TurnOffDirectoryRequest{DirectoryId: o.id})
	if got := buttons(); got != "" {
		t.Errorf("once it's off, there's %s", got)
	}
	// Only deleting it brings the other one back.
	call(t, o.as("acme-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "another password"})
	call(t, settings.RemoveDirectory, &apiv1.RemoveDirectoryRequest{DirectoryId: o.id})
	if got := buttons(); got != "Example Login" {
		t.Errorf("once it's deleted, there's %s", got)
	}
	// One from files that's replaced while it checks somebody doesn't count any more either.
	o.linked("acme", "lee", "Lee", l.web.URL, "sub-lee")
	late := o.browser()
	back := l.visit(late.start("/x"), "sub-lee", "x")
	l.whileItChecks(func() {
		o.exec(`UPDATE sign_on_providers SET removed_at = created_at WHERE from_files AND removed_at IS NULL`)
	})
	if end := late.back(back); end == "/x" || late.who() != "" {
		t.Errorf("replaced meanwhile, it ends at %s as %q", end, late.who())
	}
	if b := o.browser(); !strings.HasSuffix(b.back(l.visit(b.start("/x"), "sub-3", "new")), "waiting") {
		t.Error("the one from the files doesn't work again")
	}
}

func TestIntegrationProviderGroups(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	o.says("groups", []string{"it"})
	o.turnsOn(func(c *apiv1.OidcSettings) {
		c.GroupsClaim, c.Groups = "groups", []*apiv1.LdapGroup{{Name: "it", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}, {Name: "staff", Role: apiv1.Role_ROLE_MEMBER}, {Name: "bosses", Role: apiv1.Role_ROLE_ADMIN}}
	})
	o.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	b, end := o.comes("sub-1", "sam")
	if end != "/x" || o.role("sam") != "admin group" {
		t.Fatalf("in a group, Sam ends at %s, and is %s\n%s", end, o.role("sam"), o.log)
	}
	key := call(t, b.keys().CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "Sam's", AddressSpaceIds: []string{"lan"}}).GetSecret()
	works := func() bool {
		_, err := o.srv.lookupKey(t.Context(), "Bearer "+key)
		return err == nil
	}
	for i, tt := range []struct {
		groups     any
		extra      map[string]any
		end, role  string
		keyGoingOn bool
	}{
		{[]string{"staff"}, nil, "/x", "member group", false},
		{nil, nil, "unclear_groups", "member group", false}, // they could have left out the scope themselves
		{nil, tooManyGroups, "too_many_groups", "member group", false},
		{[]string{"x"}, nil, "no_group", "member group", false},
		{[]string{"bosses"}, nil, "no_group", "member group", false}, // nobody has allowed that
		{[]string{"it", "staff"}, nil, "/x", "admin group", true},
	} {
		o.clock.advance(time.Second)
		o.says("groups", tt.groups)
		for name, value := range tt.extra {
			o.says(name, value)
		}
		if _, end := o.comes("sub-1", "sam"); !strings.HasSuffix(end, tt.end) || o.role("sam") != tt.role || works() != tt.keyGoingOn {
			t.Errorf("number %d: Sam ends at %s, is %s, and the key works: %t\n%s", i+1, end, o.role("sam"), works(), o.log)
		}
		for name := range tt.extra {
			o.says(name, nil)
		}
	}
	// Somebody new only comes in if the provider says so clearly.
	o.says("groups", nil)
	if _, end := o.comes("sub-2", "kim"); !strings.HasSuffix(end, "waiting") || o.role("kim") != "nobody" {
		t.Errorf("without an answer, Kim ends at %s", end)
	}
	o.says("groups", []string{"staff"})
	if _, end := o.comes("sub-2", "kim"); end != "/x" || o.role("kim") != "member group" {
		t.Errorf("in a group, Kim ends at %s, and is %s", end, o.role("kim"))
	}

	// Confirming goes by what the provider says at that moment.
	o.says("groups", []string{"it"})
	o.freshly()
	b, _ = o.comes("sub-1", "sam")
	o.clock.advance(confirmedFor + time.Minute)
	again := func() string {
		o.freshly()
		address := call(t, b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/y"}).GetUrl()
		return b.backAt(o.id, o.l.visit(address, "sub-1", "sam"))
	}
	if end := again(); !strings.HasSuffix(end, "confirmed") {
		t.Errorf("confirming ends at %s", end)
	}
	o.says("groups", nil)
	if end := again(); !strings.HasSuffix(end, "unclear_groups") || o.role("sam") != "admin group" {
		t.Errorf("confirming without an answer ends at %s, and Sam is %s", end, o.role("sam"))
	}
	// What it says counts for whatever else they have here, too: another browser, and a key.
	o.says("groups", []string{"it"})
	other, _ := o.comes("sub-1", "sam")
	o.says("groups", []string{"staff"})
	if end := again(); !strings.HasSuffix(end, "fewer_rights") || b.who() != "" || other.who() != "" || o.role("sam") != "member group" || works() {
		t.Errorf("confirming with less ends at %s, signed in are %q and %q, Sam is %s, and the key works: %t", end, b.who(), other.who(), o.role("sam"), works())
	}
	for _, how := range []string{"confirming", "signing in"} {
		o.says("groups", []string{"it"})
		o.clock.advance(time.Second)
		b, _ = o.comes("sub-1", "sam")
		if other, _ = o.comes("sub-1", "sam"); !works() || other.who() != "sam" {
			t.Fatalf("back in the group, the key works: %t, and signed in is %q\n%s", works(), other.who(), o.log)
		}
		o.says("groups", []string{"x"})
		end := ""
		if how == "confirming" {
			end = again()
		} else {
			_, end = o.comes("sub-1", "sam")
		}
		if !strings.HasSuffix(end, "no_group") || b.who() != "" || other.who() != "" || o.role("sam") != "viewer group" || works() {
			t.Errorf("%s in none ends at %s, signed in are %q and %q, Sam is %s, and the key works: %t", how, end, b.who(), other.who(), o.role("sam"), works())
		}
		if got := o.text(`SELECT concat(disabled_at IS NOT NULL, shut_out_at IS NOT DISTINCT FROM disabled_at) FROM users WHERE username = 'sam'`); got != "tt" {
			t.Errorf("%s in none, Sam is out: %s", how, got)
		}
	}

	// "By group" under People: nobody can be asked, so it's their next sign-in that says.
	users := o.as("acme-admin").users()
	id := o.text(`SELECT user_id FROM users WHERE username = 'kim'`)
	if u := call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, Role: apiv1.Role_ROLE_VIEWER}).GetUser(); u.GetRoleByGroup() || !u.GetGroupsThere() {
		t.Errorf("Kim is %v", u)
	}
	if r := call(t, users.GetRoleByGroup, &apiv1.GetRoleByGroupRequest{UserId: id}); !r.GetAtSignIn() {
		t.Errorf("their groups are %v", r)
	}
	call(t, users.SetUserRole, &apiv1.SetUserRoleRequest{UserId: id, ByGroup: true})
	o.says("groups", []string{"staff"})
	o.clock.advance(time.Second)
	if _, end := o.comes("sub-2", "kim"); end != "/x" || o.role("kim") != "member group" {
		t.Errorf("by group again, Kim ends at %s, and is %s", end, o.role("kim"))
	}
}

// Anybody can have an account at Google. Only those from the company's domain get as far as the list of who waits.
func TestIntegrationOnlyFromADomain(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	o.says("hd", "example.com")
	o.turnsOn(func(c *apiv1.OidcSettings) { c.Preset, c.Domain = apiv1.OidcSettings_PRESET_GOOGLE, "example.com" })
	if _, end := o.comes("sub-1", "sam"); !strings.HasSuffix(end, "waiting") {
		t.Errorf("from the domain, Sam ends at %s", end)
	}
	o.says("hd", nil)
	if _, end := o.comes("sub-2", "stranger"); !strings.HasSuffix(end, "other_domain") {
		t.Errorf("a stranger ends at %s", end)
	}
	if got := o.text(`SELECT string_agg(username, ' ') FROM sign_on_waiting`); got != "sam" {
		t.Errorf("there wait %s", got)
	}
	// And it can't ask again who somebody is.
	o.says("hd", "example.com")
	users := o.as("acme-admin").users()
	call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()[0].GetWaitingId(), Role: apiv1.Role_ROLE_ADMIN})
	b, _ := o.comes("sub-1", "sam")
	refused(t, "confirming", b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/y"}, connect.CodeFailedPrecondition, "takes a password here")
}

func TestIntegrationProviderSettings(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	admin := o.as("acme-admin").signInSettings()
	viewer := []*apiv1.LdapGroup{{Name: "x", Role: apiv1.Role_ROLE_VIEWER}}
	for says, edit := range map[string]func(*apiv1.OidcSettings){
		"say which provider":           func(c *apiv1.OidcSettings) { c.Preset = 0 },
		"exactly as the provider says": func(c *apiv1.OidcSettings) { c.Issuer = "http://login.example.com" },
		"the client ID":                func(c *apiv1.OidcSettings) { c.ClientId = " " },
		"your own tenant": func(c *apiv1.OidcSettings) {
			c.Preset, c.Issuer = apiv1.OidcSettings_PRESET_ENTRA, "https://login.example.com/common/v2.0"
		},
		"so choose Google":            func(c *apiv1.OidcSettings) { c.Issuer = "https://accounts.google.com" },
		"so choose Entra ID":          func(c *apiv1.OidcSettings) { c.Issuer = "https://login.microsoftonline.com/x/v2.0" },
		"Google takes your company's": func(c *apiv1.OidcSettings) { c.Preset = apiv1.OidcSettings_PRESET_GOOGLE },
		"Google doesn't say which": func(c *apiv1.OidcSettings) {
			c.Preset, c.Domain, c.GroupsClaim = apiv1.OidcSettings_PRESET_GOOGLE, "example.com", "groups"
		},
		"has to be like example.com": func(c *apiv1.OidcSettings) { c.Domain = "https://example.com" },
		"which claim has the groups": func(c *apiv1.OidcSettings) { c.Groups = viewer },
		"can't have spaces":          func(c *apiv1.OidcSettings) { c.GroupsClaim = "a b" },
		"is there twice":             func(c *apiv1.OidcSettings) { c.GroupsClaim, c.Groups = "g", append(viewer, viewer...) },
		"one of the other hosts":     func(c *apiv1.OidcSettings) { c.Hosts = []string{"https://x"} },
		"one of the scopes":          func(c *apiv1.OidcSettings) { c.Scopes = []string{"a b"} },
		"has to be like 2027-12-24":  func(c *apiv1.OidcSettings) { c.SecretEnds = "next year" },
		"up to 5 scopes":             func(c *apiv1.OidcSettings) { c.Scopes = []string{"1", "2", "3", "4", "5", "6"} },
	} {
		refused(t, says, admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: o.settings(edit), Secret: "x"}, connect.CodeInvalidArgument, says)
	}
	d := o.draft()
	for what, edit := range map[string]func(*apiv1.OidcSettings){
		"another address": func(c *apiv1.OidcSettings) { c.Issuer += "/other" },
		"another client":  func(c *apiv1.OidcSettings) { c.ClientId = "other" },
		"another host":    func(c *apiv1.OidcSettings) { c.Hosts = []string{"evil.example.com"} },
	} {
		refused(t, what, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1, Settings: o.settings(edit)}, connect.CodeInvalidArgument, "enter the client's secret again")
	}
	if d := call(t, admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1, Settings: o.settings(func(c *apiv1.OidcSettings) { c.Scopes = []string{"groups"} })}).GetDraft(); d.GetRevision() != 2 || d.GetReturnAddress() == "" {
		t.Errorf("with another scope, it's %v", d)
	}
	refused(t, "as a directory", admin.UpdateSignInDraft, &apiv1.UpdateSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 2, Settings: ldapSettings("x", "localhost")}, connect.CodeInvalidArgument, "another kind")
	without := newDesk(t, func(c *Config) { c.ReturnURL = "" })
	refused(t, "without an address of ours", without.as("acme-admin").signInSettings().CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: without.settings(), Secret: "x"}, connect.CodeFailedPrecondition, "PANOPTES_PUBLIC_URL")
}

// Somebody says when a client secret ends. It goes along with the provider, and is never the day of the secret before.
func TestIntegrationWhenAClientSecretEnds(t *testing.T) {
	t.Parallel()
	o := newDesk(t)
	admin := o.as("acme-admin").signInSettings()
	in := func(days int) string { return o.clock.now().UTC().AddDate(0, 0, days).Format(time.DateOnly) }
	ends := func(day string) func(*apiv1.OidcSettings) {
		return func(c *apiv1.OidcSettings) { c.SecretEnds = day }
	}
	refused(t, "one that's over", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: o.settings(ends(in(-2))), Secret: "x"}, connect.CodeInvalidArgument, "doesn't work any more")

	refused(t, "a year that Postgres doesn't have", admin.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: o.settings(ends("0000-01-01")), Secret: "x"}, connect.CodeInvalidArgument, "has to be like")

	o.turnsOn(ends(in(100)))
	on := call(t, admin.GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDirectories()
	if len(on) != 1 || on[0].GetSettings().GetOidc().GetSecretEnds() != in(100) {
		t.Fatalf("what's on is %v", on)
	}
	d := call(t, admin.EditDirectory, &apiv1.EditDirectoryRequest{DirectoryId: o.id}).GetDraft()
	if got := d.GetSettings().GetOidc().GetSecretEnds(); got != in(100) {
		t.Errorf("changes to it begin with %q", got)
	}
	last := in(100)
	o.clock.advance(102 * 24 * time.Hour)
	admin = o.as("acme-admin").signInSettings()
	change := &apiv1.UpdateSignInDraftRequest{DraftId: d.GetDraftId(), Revision: d.GetRevision(), Settings: o.settings(ends(last))}
	change.Settings.Name = "Another name"
	d = call(t, admin.UpdateSignInDraft, change).GetDraft() // the secret stays, and so does its day
	change.Revision, change.Secret = d.GetRevision(), ptr("the next secret")
	refused(t, "a new secret with the old one's day", admin.UpdateSignInDraft, change, connect.CodeInvalidArgument, "say when the new one ends")
	change.Settings.GetOidc().SecretEnds = ""
	if d = call(t, admin.UpdateSignInDraft, change).GetDraft(); d.GetSettings().GetOidc().GetSecretEnds() != "" {
		t.Errorf("after that, it's %v", d)
	}
}
