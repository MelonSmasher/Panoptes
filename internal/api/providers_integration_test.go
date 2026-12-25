//go:build integration

package api

import (
	"crypto/tls"
	"crypto/x509"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const returnAddress = "https://panoptes.example.com/api/v1/sign-on/return"

var (
	aForm   = regexp.MustCompile(`(?s)<form[^>]*\saction="([^"]*)"`)
	aHidden = regexp.MustCompile(`<input[^>]*type="hidden"[^>]*name="([^"]*)"[^>]*value="([^"]*)"`)
)

// signsInThere is somebody who signs in on a provider's own pages, as somebody with a browser would. It returns what comes back in
// the address.
func signsInThere(t *testing.T, roots *x509.CertPool, address, username, password string) url.Values {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := goesThere(t, roots, jar, address, username, password)
	return back
}

// goesThere is the same for somebody who may have been there before. asked is how many forms they had to fill in.
func goesThere(t *testing.T, roots *x509.CertPool, jar http.CookieJar, address, username, password string) (back url.Values, asked int) {
	t.Helper()
	web := &http.Client{Jar: jar, Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, CheckRedirect: func(r *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(r.URL.String(), returnAddress) {
			back = r.URL.Query()
			return http.ErrUseLastResponse
		}
		return nil
	}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, nil)
	if err != nil {
		t.Fatal(err)
	}
	for ; asked < 3; asked++ {
		resp, err := web.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if back != nil {
			return back, asked
		}
		form := aForm.FindSubmatch(page)
		if form == nil {
			t.Fatalf("%s: %d, and there's no form on the page:\n%.2000s", resp.Request.URL, resp.StatusCode, page)
		}
		to, err := resp.Request.URL.Parse(html.UnescapeString(string(form[1])))
		if err != nil {
			t.Fatal(err)
		}
		// Keycloak and Dex call these differently.
		filled := url.Values{"username": {username}, "login": {username + "@example.com"}, "password": {password}}
		for _, h := range aHidden.FindAllSubmatch(page, -1) {
			filled.Set(string(h[1]), html.UnescapeString(string(h[2])))
		}
		if req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, to.String(), strings.NewReader(filled.Encode())); err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	t.Fatal("it asks again and again")
	return nil, asked
}

// The whole way with real providers. testdata/providers/test.sh starts them and runs this, and `promote` runs that after each train that
// changed something about signing in.
func TestIntegrationRealProviders(t *testing.T) {
	t.Parallel()
	issuers, ca := os.Getenv("PANOPTES_TEST_OIDC"), os.Getenv("PANOPTES_TEST_OIDC_CA")
	if issuers == "" {
		t.Skip("PANOPTES_TEST_OIDC isn't set. testdata/providers/test.sh starts two for this")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(ca)) {
		t.Fatal("there's no certificate in PANOPTES_TEST_OIDC_CA")
	}
	for issuer := range strings.SplitSeq(issuers, ",") {
		t.Run(issuer+", from the page", func(t *testing.T) {
			t.Parallel()
			fromThePage(t, issuer, ca, roots)
		})
		t.Run(issuer, func(t *testing.T) {
			t.Parallel()
			guard, err := outbound.New(outbound.Config{CA: ca})
			if err != nil {
				t.Fatal(err)
			}
			provider := func(secret string) *signon.Provider {
				p, err := signon.New(signon.Config{Issuer: issuer, ClientID: "panoptes", ClientSecret: secret, ReturnURL: returnAddress, Client: guard.Client(signOnTimeout, false)})
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			// The provider goes by the real time, so Panoptes has to as well.
			f := newFixture(t, func(c *Config) { c.SignOn, c.now = provider("only-for-tests"), time.Now })
			f.owned()
			users := f.as("acme-admin").users()

			b := f.browser()
			if end := b.back(signsInThere(t, roots, b.start("/devices"), "sam", "only-for-tests")); end != "/sign-in?result=waiting" {
				t.Fatalf("somebody unknown ends at %s\n%s", end, f.log)
			}
			waiting := call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()
			if len(waiting) != 1 {
				t.Fatalf("there are %v", waiting)
			}
			id := waiting[0].GetIdentity()
			t.Logf("the provider says %v", id)
			if id.GetIssuer() != issuer || id.GetSubject() == "" || id.GetEmail() != "sam@example.com" || !id.GetEmailConfirmed() || !strings.HasPrefix(waiting[0].GetUsername(), "sam") {
				t.Errorf("the provider says %v, and they'd be called %s", id, waiting[0].GetUsername())
			}
			call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: waiting[0].GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER})
			q := signsInThere(t, roots, b.start("/devices"), "sam", "only-for-tests")
			if end := b.back(q); end != "/devices" || !strings.HasPrefix(b.who(), "sam") {
				t.Errorf("once they're let in, they end at %s as %q\n%s", end, b.who(), f.log)
			}
			if end := f.browser().back(q); end != "/sign-in?result=expired" {
				t.Errorf("in another browser, it ends at %s", end)
			}

			// Sam is an administrator now, with a session that's old. Whoever has it goes to the provider with Sam's browser,
			// which is signed in there, and has to know the password again.
			f.exec(`UPDATE users SET role = 'admin' WHERE link_issuer IS NOT NULL`)
			there, err := cookiejar.New(nil)
			if err != nil {
				t.Fatal(err)
			}
			q, _ = goesThere(t, roots, there, b.start("/"), "sam", "only-for-tests")
			if end := b.back(q); end != "/" {
				t.Fatalf("signing in ends at %s\n%s", end, f.log)
			}
			can := func() bool {
				f.exec(`UPDATE users SET role = 'member' WHERE user_id = 'acme-member'`)
				_, err := b.users().SetUserRole(t.Context(), connect.NewRequest(&apiv1.SetUserRoleRequest{UserId: "acme-member", Role: apiv1.Role_ROLE_ADMIN}))
				if with, _ := asked(err); err != nil && with != apiv1.ConfirmationNeeded_WITH_PROVIDER {
					t.Fatal(err)
				}
				return err == nil
			}
			if !can() {
				t.Error("somebody who has just signed in there has to confirm it")
			}
			f.exec(`UPDATE sessions SET confirmed_at = 'epoch'`)
			if can() {
				t.Fatal("an old session is good enough")
			}
			confirm := func() string {
				return call(t, b.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/confirmed"}).GetUrl()
			}
			if end := b.back(signsInThere(t, roots, confirm(), "robin", "only-for-tests")); end != "/confirmed?result=another_person" || can() {
				t.Errorf("as Robin, it ends at %s", end)
			}
			q, forms := goesThere(t, roots, there, confirm(), "sam", "only-for-tests")
			if end := b.back(q); forms == 0 || end != "/confirmed?result=confirmed" || !can() {
				t.Errorf("after %d forms, it ends at %s\n%s", forms, end, f.log)
			}

			// A code that was used already is none, whatever browser has the state.
			other := f.browser()
			mine := signsInThere(t, roots, other.start("/"), "robin", "only-for-tests")
			mine.Set("code", q.Get("code"))
			if end := other.back(mine); end != "/sign-in?result=failed" || other.who() != "" {
				t.Errorf("with a used code, it ends at %s as %q", end, other.who())
			}

			// Somebody who has an account links it.
			member := f.as("acme-member")
			address := call(t, member.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}).GetUrl()
			if end := member.back(signsInThere(t, roots, address, "robin", "only-for-tests")); end != "/settings/account?result=link" {
				t.Fatalf("linking ends at %s\n%s", end, f.log)
			}
			id = call(t, member.session().GetPendingLink, &apiv1.GetPendingLinkRequest{}).GetIdentity()
			t.Logf("the provider says %v", id)
			if strings.Contains(issuer, "keycloak") && id.GetEmailConfirmed() {
				t.Error("Robin's address isn't confirmed, and this says that it is")
			}
			call(t, member.session().ConfirmLink, &apiv1.ConfirmLinkRequest{})
			again := f.browser()
			if end := again.back(signsInThere(t, roots, again.start("/"), "robin", "only-for-tests")); end != "/" || again.who() != "acme-member" {
				t.Errorf("linked, they end at %s as %q\n%s", end, again.who(), f.log)
			}
			if _, err := f.browser().signIn("acme-member", password); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Errorf("the old password: %v", err)
			}

			// Somebody has put the wrong secret into the settings.
			wrong := newFixture(t, func(c *Config) { c.SignOn, c.now = provider("not-the-secret"), time.Now })
			wrong.owned()
			b = wrong.browser()
			if end := b.back(signsInThere(t, roots, b.start("/"), "sam", "only-for-tests")); end != "/sign-in?result=failed" || strings.Contains(wrong.log.String(), "not-the-secret") || !strings.Contains(wrong.log.String(), "exchanging the code") {
				t.Errorf("with a wrong secret, it ends at %s\n%s", end, wrong.log)
			}
		})
	}
}

// fromThePage sets the same provider up on the page, with groups. Keycloak says them, and Dex doesn't for people like these.
func fromThePage(t *testing.T, issuer, ca string, roots *x509.CertPool) {
	guard, err := outbound.New(outbound.Config{CA: ca})
	if err != nil {
		t.Fatal(err)
	}
	const id = "from-the-page"
	f := newFixture(t, keepsSecrets(t), func(c *Config) { c.ReturnURL, c.Outbound, c.now = returnAddress, guard, time.Now })
	f.owned()
	admin := f.as("acme-admin")
	settings := admin.signInSettings()
	says := strings.Contains(issuer, "keycloak")
	c := &apiv1.OidcSettings{Preset: apiv1.OidcSettings_PRESET_OTHER, Issuer: issuer, ClientId: "panoptes"}
	if says {
		c.Preset, c.GroupsClaim, c.Groups = apiv1.OidcSettings_PRESET_KEYCLOAK, "groups", []*apiv1.LdapGroup{{Name: "it-admins", Role: apiv1.Role_ROLE_ADMIN, Administrators: true}}
	}
	draft := func(secret string) *apiv1.SignInDraft {
		d := call(t, settings.CreateSignInDraft, &apiv1.CreateSignInDraftRequest{Settings: &apiv1.SignInDraftSettings{Name: "Company " + secret, Kind: &apiv1.SignInDraftSettings_Oidc{Oidc: c}}, Secret: secret}).GetDraft()
		f.exec(`UPDATE sign_on_provider_drafts SET return_id = draft_id WHERE return_id = $1`, id)
		f.exec(`UPDATE sign_on_provider_drafts SET return_id = $1 WHERE draft_id = $2`, id, d.GetDraftId()) // the provider only knows this address
		return d
	}
	tested := func(d *apiv1.SignInDraft) *apiv1.SignInDraft {
		if r := call(t, settings.TestSignInDraft, &apiv1.TestSignInDraftRequest{DraftId: d.GetDraftId(), Revision: 1}); !r.GetDraft().GetPassed() {
			t.Fatalf("it doesn't answer:\n%s\n%s", steps(r), f.log)
		}
		address := call(t, settings.StartSignInTest, &apiv1.StartSignInTestRequest{DraftId: d.GetDraftId(), Revision: 1}).GetUrl()
		if end := admin.backAt(id, signsInThere(t, roots, address, "sam", "only-for-tests")); end != "/settings/sign-in?result=tested" {
			t.Fatalf("the test ends at %s\n%s", end, f.log)
		}
		for _, now := range call(t, settings.GetSignInSettings, &apiv1.GetSignInSettingsRequest{}).GetDrafts() {
			if now.GetDraftId() == d.GetDraftId() {
				t.Logf("the test says\n%s", lastTest(now))
				return now
			}
		}
		t.Fatal("the draft is gone")
		return nil
	}
	if d := tested(draft("wrong")); d.GetSignedIn() || !strings.Contains(lastTest(d), "or its secret is wrong") {
		t.Errorf("with a wrong secret, it says\n%s", lastTest(d))
	}
	d := tested(draft("only-for-tests"))
	if said := lastTest(d); !d.GetSignedIn() || !strings.Contains(said, "sam@example.com") || !strings.Contains(said, "It has asked, and says so") || says && !strings.Contains(said, "You'd be an administrator, because of it-admins. The provider names it-admins, staff.") {
		t.Errorf("it says\n%s\n%s", said, f.log)
	}
	call(t, settings.TurnOnDirectory, &apiv1.TurnOnDirectoryRequest{DraftId: d.GetDraftId(), Revision: 1})
	comes := func(who string) (*browser, string) {
		b := f.browser()
		return b, b.backAt(id, signsInThere(t, roots, b.startAt(id, "/devices"), who, "only-for-tests"))
	}
	if b, end := comes("sam"); says && (end != "/devices" || b.who() == "" || f.text(`SELECT concat(role, ' ', role_by) FROM users WHERE link_issuer = $1`, issuer) != "admin group") || !says && end != "/sign-in?result=waiting" {
		t.Errorf("Sam ends at %s as %q\n%s", end, b.who(), f.log)
	}
	// Robin is in no group.
	if b, end := comes("robin"); end != "/sign-in?result=waiting" || b.who() != "" {
		t.Errorf("Robin ends at %s\n%s", end, f.log)
	}
}
