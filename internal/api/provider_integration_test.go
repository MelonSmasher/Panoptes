//go:build integration

package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
)

// login is a provider of single sign-on. Whoever comes there is who the test says.
type login struct {
	t   *testing.T
	web *httptest.Server
	key *ecdsa.PrivateKey
	now func() time.Time

	mu     sync.Mutex
	codes  map[string]map[string]any // what a code stands for
	down   bool
	says   map[string]any // more about whoever signs in
	during func()         // runs while it checks a code, once
	short  bool           // its ID tokens end max_age after somebody signed in, as those of Entra ID do
}

func newLogin(t *testing.T) *login {
	t.Helper()
	l := &login{t: t, codes: map[string]map[string]any{}, now: time.Now}
	var err error
	if l.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	l.web = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.down {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		answer := map[string]any{"issuer": l.web.URL, "authorization_endpoint": l.web.URL + "/auth", "token_endpoint": l.web.URL + "/token", "jwks_uri": l.web.URL + "/keys"}
		switch r.URL.Path {
		case "/keys":
			answer = map[string]any{"keys": []any{map[string]any{"kty": "EC", "kid": "k", "alg": "ES256", "use": "sig", "crv": "P-256", "x": b64(l.key.X.FillBytes(make([]byte, 32))), "y": b64(l.key.Y.FillBytes(make([]byte, 32)))}}}
		case "/token":
			_ = r.ParseForm()
			if l.during != nil {
				l.during()
				l.during = nil
			}
			claims := l.codes[r.PostForm.Get("code")]
			delete(l.codes, r.PostForm.Get("code"))
			if sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier"))); claims == nil || claims["challenge"] != b64(sum[:]) {
				w.WriteHeader(http.StatusBadRequest)
				answer = map[string]any{"error": "invalid_grant"}
				break
			}
			head, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k"})
			body, _ := json.Marshal(claims)
			text := b64(head) + "." + b64(body)
			sum := sha256.Sum256([]byte(text))
			x, y, err := ecdsa.Sign(rand.Reader, l.key, sum[:])
			if err != nil {
				l.t.Error(err)
			}
			answer = map[string]any{"access_token": "x", "token_type": "Bearer", "id_token": text + "." + b64(append(x.FillBytes(make([]byte, 32)), y.FillBytes(make([]byte, 32))...))}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(l.web.Close)
	return l
}

// withLogin gives a server this provider.
func withLogin(t *testing.T, l *login) func(*Config) {
	return func(c *Config) {
		l.now = c.now
		p, err := signon.New(signon.Config{Issuer: l.web.URL, ClientID: "panoptes", ClientSecret: "x", ReturnURL: "https://panoptes.example.com/api/v1/sign-on/return", Client: l.web.Client(), Now: c.now})
		if err != nil {
			t.Fatal(err)
		}
		c.SignOn, c.SignOnName = p, "Example Login"
	}
}

// whileItChecks has something happen while the provider checks the next code.
func (l *login) whileItChecks(do func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.during = do
}

// visit is what happens at the provider: somebody signs in there. It returns what comes back in the address.
func (l *login) visit(address, subject, username string) url.Values {
	l.t.Helper()
	u, err := url.Parse(address)
	if err != nil || !strings.HasPrefix(address, l.web.URL+"/auth?") {
		l.t.Fatalf("the browser goes to %s, %v", address, err)
	}
	q := u.Query()
	l.mu.Lock()
	defer l.mu.Unlock()
	code := fmt.Sprint("code-", len(l.codes), subject, l.now().UnixNano())
	l.codes[code] = map[string]any{
		"iss": l.web.URL, "aud": q.Get("client_id"), "sub": subject, "nonce": q.Get("nonce"), "iat": l.now().Unix(), "exp": l.now().Add(time.Minute).Unix(),
		"preferred_username": username, "name": "Name of " + username, "email": username + "@example.com", "email_verified": true, "challenge": q.Get("code_challenge"),
	}
	maps.Copy(l.codes[code], l.says)
	if at, ok := l.says["auth_time"].(int64); ok && l.short && q.Has("max_age") {
		most, err := strconv.ParseInt(q.Get("max_age"), 10, 64)
		if err != nil {
			l.t.Error(err)
		}
		l.codes[code]["exp"] = at + most
	}
	return url.Values{"state": {q.Get("state")}, "code": {code}, "iss": {l.web.URL}}
}

// back is the browser coming back. It returns where that ends.
func (b *browser) back(q url.Values) string {
	b.f.t.Helper()
	once := *b.Client
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(b.f.t.Context(), http.MethodGet, b.f.web.URL+"/api/v1/sign-on/return?"+q.Encode(), nil)
	if err != nil {
		b.f.t.Fatal(err)
	}
	resp, err := once.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Referrer-Policy") != "no-referrer" {
		b.f.t.Errorf("coming back: %d %v", resp.StatusCode, resp.Header)
	}
	return resp.Header.Get("Location")
}

func (b *browser) start(returnTo string) string {
	b.f.t.Helper()
	return call(b.f.t, b.session().StartSignIn, &apiv1.StartSignInRequest{ReturnTo: returnTo}).GetUrl()
}

// owned makes acme-admin the owner. There's only one organization, as in every real installation.
func (f *fixture) owned() {
	f.t.Helper()
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'ACME')`)
	hash, err := newPasswords(cheap).hash(f.t.Context(), password)
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, owner) VALUES ('acme', 'acme-admin', 'acme-admin', 'admin', $1, true), ('acme', 'second', 'second', 'admin', $1, false), ('acme', 'acme-member', 'acme-member', 'member', $1, false)`, hash)
}

func TestIntegrationSignInThroughAProvider(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	admin := f.as("acme-admin")
	users := admin.users()
	b := f.browser()
	if on := call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSingleSignOn(); on.GetName() != "Example Login" {
		t.Errorf("the button says %v", on)
	}

	// Nobody here knows them. They get no session, and no account.
	if end := b.back(l.visit(b.start("/devices"), "sub-1", "second")); end != "/sign-in?result=waiting" || b.who() != "" {
		t.Fatalf("somebody unknown ends at %s as %q", end, b.who())
	}
	f.clock.advance(time.Hour)
	if end := b.back(l.visit(b.start("/devices"), "sub-1", "second")); end != "/sign-in?result=waiting" {
		t.Errorf("the second time, they end at %s", end)
	}
	list := call(t, users.ListUsers, &apiv1.ListUsersRequest{})
	if len(list.GetUsers()) != 3 || len(list.GetWaiting()) != 1 {
		t.Fatalf("there are %v", list)
	}
	p := list.GetWaiting()[0]
	if id := p.GetIdentity(); id.GetIssuer() != l.web.URL || id.GetSubject() != "sub-1" || id.GetUsername() != "second" || id.GetName() != "Name of second" || id.GetEmail() != "second@example.com" || !id.GetEmailConfirmed() ||
		p.GetUsername() != "second-2" || p.GetLastSeenAt().AsTime().Sub(p.GetFirstSeenAt().AsTime()) != time.Hour || p.GetExpiresAt().AsTime().Sub(p.GetLastSeenAt().AsTime()) != peopleWait {
		t.Errorf("who waits is %v", p)
	}
	call(t, admin.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password}) // it's been an hour
	refused(t, "a member", f.as("acme-member").users().LetIn, &apiv1.LetInRequest{WaitingId: p.GetWaitingId(), Role: apiv1.Role_ROLE_ADMIN}, connect.CodePermissionDenied, "")
	refused(t, "without a role", users.LetIn, &apiv1.LetInRequest{WaitingId: p.GetWaitingId()}, connect.CodeInvalidArgument, "")
	u := call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: p.GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}).GetUser()
	if u.GetUsername() != "second-2" || u.GetRole() != apiv1.Role_ROLE_VIEWER || u.GetLink().GetIssuer() != l.web.URL {
		t.Errorf("they're %v", u)
	}
	refused(t, "letting them in twice", users.LetIn, &apiv1.LetInRequest{WaitingId: p.GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}, connect.CodeNotFound, "")

	// Now they get in, to where they wanted to go, whatever they're called by now. It's for 12 hours.
	f.clock.advance(time.Hour)
	q := l.visit(b.start("/devices?q=x"), "sub-1", "somebody else")
	if end := b.back(q); end != "/devices?q=x" || b.who() != "second-2" {
		t.Fatalf("they end at %s as %q", end, b.who())
	}
	if rows := f.logOf("acme"); rows[len(rows)-1] != fmt.Sprintf(`user %s 127.0.0.1 user.signed_in %s second-2 {"provider": %q}`, u.GetUserId(), u.GetUserId(), l.web.URL) {
		t.Errorf("the log has %s", rows[len(rows)-1])
	}
	f.clock.advance(signOnLife - time.Second)
	if b.who() == "" {
		t.Error("the session ends early")
	}
	f.clock.advance(time.Second)
	if b.who() != "" {
		t.Error("the session goes on for more than 12 hours")
	}

	// The way back is good for once, for ten minutes, and in the browser that went.
	if end := b.back(q); end != "/sign-in?result=expired" {
		t.Errorf("coming back twice ends at %s", end)
	}
	q = l.visit(b.start("/"), "sub-1", "x")
	other := f.browser()
	if end := other.back(q); end != "/sign-in?result=expired" || other.who() != "" {
		t.Errorf("in another browser, it ends at %s", end)
	}
	other.start("/") // that one is on a way of its own
	if end := other.back(q); end != "/sign-in?result=expired" || other.who() != "" {
		t.Errorf("in another browser with a cookie, it ends at %s", end)
	}
	if end := b.back(q); end != "/" || b.who() != "second-2" {
		t.Errorf("after that, the right browser ends at %s", end)
	}
	q = l.visit(b.start("/"), "sub-1", "x")
	f.clock.advance(tripLife)
	if end := b.back(q); end != "/sign-in?result=expired" {
		t.Errorf("after ten minutes, it ends at %s", end)
	}

	// Somebody who's shut out here stays out, and doesn't wait either.
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: u.GetUserId()})
	if end := b.back(l.visit(b.start("/"), "sub-1", "x")); end != "/sign-in?result=disabled" || b.who() != "" || len(call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()) != 0 {
		t.Errorf("somebody who's disabled ends at %s", end)
	}
	if rows := f.logOf("acme"); rows[len(rows)-1] != fmt.Sprintf(`nobody 127.0.0.1 user.sign_in_failed %s second-2`, u.GetUserId()) {
		t.Errorf("the log has %s", rows[len(rows)-1])
	}
}

// Whatever else comes back, nobody gets in, and nothing that the provider said is in the address.
func TestIntegrationBadReturns(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	for what, tt := range map[string]struct {
		edit func(url.Values)
		want string
	}{
		"cancelled":        {func(q url.Values) { q.Del("code"); q.Set("error", "access_denied") }, endCancelled},
		"an error":         {func(q url.Values) { q.Set("error", "server_error"); q.Set("error_description", "<script>") }, endFailed},
		"no code":          {func(q url.Values) { q.Del("code") }, endFailed},
		"a long code":      {func(q url.Values) { q.Set("code", strings.Repeat("x", 5000)) }, endFailed},
		"another code":     {func(q url.Values) { q.Set("code", "x") }, endFailed},
		"another provider": {func(q url.Values) { q.Set("iss", "https://evil.example.com") }, endFailed},
		"no state":         {func(q url.Values) { q.Del("state") }, endExpired},
		"another state":    {func(q url.Values) { q.Set("state", strings.Repeat("A", 43)) }, endExpired},
	} {
		b := f.browser()
		q := l.visit(b.start("/"), "sub-1", "x")
		tt.edit(q)
		if end := b.back(q); end != "/sign-in?result="+tt.want || b.who() != "" {
			t.Errorf("%s: it ends at %s as %q", what, end, b.who())
		}
		f.clock.advance(time.Minute)
	}
	// Somebody else's code, for a trip of one's own.
	b, thief := f.browser(), f.browser()
	stolen := l.visit(b.start("/"), "sub-1", "x")
	mine := l.visit(thief.start("/"), "sub-2", "y")
	mine.Set("code", stolen.Get("code"))
	if end := thief.back(mine); end != "/sign-in?result=failed" || thief.who() != "" {
		t.Errorf("with a stolen code, it ends at %s as %q", end, thief.who())
	}
	// The provider is down by the time that somebody comes back, and then for everybody.
	f.clock.advance(time.Hour)
	b = f.browser()
	q := l.visit(b.start("/"), "sub-1", "x")
	l.mu.Lock()
	l.down = true
	l.mu.Unlock()
	if end := b.back(q); end != "/sign-in?result=failed" {
		t.Errorf("without the provider, it ends at %s", end)
	}
	f.clock.advance(48 * time.Hour)
	refused(t, "a provider that's down", b.session().StartSignIn, &apiv1.StartSignInRequest{}, connect.CodeUnavailable, "can't be reached")
	if _, err := f.browser().signIn("acme-admin", password); err != nil {
		t.Errorf("with a password: %v", err)
	}
}

// Without a provider or an owner, there's nothing.
func TestIntegrationWithoutAProvider(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	for what, f := range map[string]*fixture{"no provider": newFixture(t), "no owner": newFixture(t, withLogin(t, l))} {
		f.owned()
		f.exec(`UPDATE users SET owner = false WHERE $1 = 'no owner'`, what)
		b := f.browser()
		if on := call(t, b.session().GetSession, &apiv1.GetSessionRequest{}).GetSingleSignOn(); on != nil {
			t.Errorf("%s: there's a button %v", what, on)
		}
		refused(t, what, b.session().StartSignIn, &apiv1.StartSignInRequest{}, connect.CodeFailedPrecondition, "")
		refused(t, what+", a link", f.as("second").session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeFailedPrecondition, "")
		if end := b.back(url.Values{"state": {strings.Repeat("A", 43)}, "code": {"x"}}); end != "/sign-in?result=expired" {
			t.Errorf("%s: coming back ends at %s", what, end)
		}
	}
}

func TestIntegrationPeopleWait(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	users := f.as("second").users()
	come := func(subject, name string) string {
		f.clock.advance(time.Minute)
		b := f.browser()
		return b.back(l.visit(b.start("/"), subject, name))
	}
	f.exec(`UPDATE users SET disabled_at = now() WHERE user_id = 'acme-member'`)
	for i := range maxPeople {
		if end := come(fmt.Sprint("sub-", i), "acme-member"); end != "/sign-in?result=waiting" {
			t.Fatalf("number %d ends at %s", i, end)
		}
	}
	if end := come("one more", "x"); end != "/sign-in?result=full" {
		t.Errorf("one more ends at %s", end)
	}
	if end := come("sub-3", "x"); end != "/sign-in?result=waiting" {
		t.Errorf("one who's waiting already ends at %s", end)
	}
	users = f.as("second").users() // it has taken an hour
	waiting := call(t, users.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()
	if len(waiting) != maxPeople || waiting[0].GetIdentity().GetSubject() != "sub-3" || waiting[1].GetUsername() != "acme-member-2" {
		t.Fatalf("%d are waiting, the first %v", len(waiting), waiting[0])
	}
	// One is turned away, and there's room. They can come again.
	call(t, users.TurnAway, &apiv1.TurnAwayRequest{WaitingId: waiting[1].GetWaitingId()})
	refused(t, "turning them away twice", users.TurnAway, &apiv1.TurnAwayRequest{WaitingId: waiting[1].GetWaitingId()}, connect.CodeNotFound, "")
	refused(t, "letting them in after that", users.LetIn, &apiv1.LetInRequest{WaitingId: waiting[1].GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}, connect.CodeNotFound, "")
	if end := come(waiting[1].GetIdentity().GetSubject(), "x"); end != "/sign-in?result=waiting" {
		t.Errorf("once there's room, they end at %s", end)
	}
	// Two who are called the same don't get the same name.
	for i, want := range []string{"acme-member-2", "acme-member-3"} {
		if got := call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: waiting[2+i].GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}).GetUser().GetUsername(); got != want {
			t.Errorf("number %d is called %s, want %s", i, got, want)
		}
	}
	// Two weeks after their last try, they're forgotten.
	f.clock.advance(peopleWait)
	if n := len(call(t, f.as("second").users().ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()); n != 0 {
		t.Errorf("after two weeks, %d are waiting", n)
	}
	refused(t, "letting somebody in after two weeks", f.as("second").users().LetIn, &apiv1.LetInRequest{WaitingId: waiting[9].GetWaitingId(), Role: apiv1.Role_ROLE_VIEWER}, connect.CodeNotFound, "")
	if end := come("one more", "x"); end != "/sign-in?result=waiting" {
		t.Errorf("then the next one ends at %s", end)
	}
	if err := f.srv.forgetTrips(t.Context()); err != nil {
		t.Error(err)
	}
}

func TestIntegrationLinking(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-sam")
	b, elsewhere := f.as("acme-member"), f.as("acme-member")
	start := func(b *browser) string {
		t.Helper()
		f.clock.advance(time.Minute)
		return call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}).GetUrl()
	}
	pending := func(b *browser) string {
		t.Helper()
		return call(t, b.session().GetPendingLink, &apiv1.GetPendingLinkRequest{}).GetIdentity().GetSubject()
	}
	confirm := func(b *browser) (*apiv1.Session, error) {
		resp, err := b.session().ConfirmLink(t.Context(), connect.NewRequest(&apiv1.ConfirmLinkRequest{}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetSession(), nil
	}
	refused(t, "a wrong password", b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: "x"}, connect.CodePermissionDenied, "wrong")
	refused(t, "the owner", f.as("acme-admin").session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeFailedPrecondition, "owner")
	refused(t, "somebody who's linked", f.signedIn("acme", "sam").session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeFailedPrecondition, "linked already")
	refused(t, "nobody", f.browser().session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}, connect.CodeUnauthenticated, "")
	if _, err := confirm(b); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("confirming nothing: %v", err)
	}

	// They cancel there, or it's somebody else's already, or they change their mind.
	q := l.visit(start(b), "sub-1", "x")
	q.Set("error", "access_denied")
	if end := b.back(q); end != "/settings/account?result=cancelled" || pending(b) != "" {
		t.Errorf("cancelled there, it ends at %s", end)
	}
	if end := b.back(l.visit(start(b), "sub-sam", "x")); end != "/settings/account?result=taken" || pending(b) != "" {
		t.Errorf("as Sam, it ends at %s", end)
	}
	if end := b.back(l.visit(start(b), "sub-1", "x")); end != "/settings/account?result=link" || pending(b) != "sub-1" || pending(elsewhere) != "" {
		t.Errorf("it ends at %s, with %q", end, pending(b))
	}
	if _, err := confirm(elsewhere); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("confirming it in another session: %v", err)
	}
	call(t, b.session().CancelLink, &apiv1.CancelLinkRequest{})
	if _, err := confirm(b); connect.CodeOf(err) != connect.CodeNotFound || pending(b) != "" {
		t.Errorf("after changing their mind: %v", err)
	}
	// They think about it for too long.
	b.back(l.visit(start(b), "sub-1", "x"))
	f.clock.advance(tripLife)
	call(t, b.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	if _, err := confirm(b); connect.CodeOf(err) != connect.CodeNotFound || pending(b) != "" {
		t.Errorf("after ten minutes: %v", err)
	}
	// Somebody else is linked to it in the meantime.
	b.back(l.visit(start(b), "sub-2", "x"))
	f.linked("acme", "robin", "Robin", l.web.URL, "sub-2")
	if _, err := confirm(b); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("an identity that's taken by now: %v", err)
	}
	// Their session ends while they're there.
	q = l.visit(start(b), "sub-1", "x")
	jar := b.Jar
	f.exec(`DELETE FROM sessions WHERE user_id = 'acme-member'`)
	b = &browser{&http.Client{Transport: b.Transport, Jar: jar}, f}
	if end := b.back(q); end != "/settings/account?result=signed_out" {
		t.Errorf("without a session, it ends at %s", end)
	}

	// Now for good. They had tried to sign in like that before, so somebody waits who doesn't have to any more.
	b, elsewhere = f.as("acme-member"), f.as("acme-member")
	stranger := f.browser()
	stranger.back(l.visit(stranger.start("/"), "sub-1", "x"))
	b.back(l.visit(start(b), "sub-1", "x"))
	s, err := confirm(b)
	if err != nil || s.GetLink().GetIssuer() != l.web.URL || s.GetUsername() != "acme-member" {
		t.Fatalf("confirmed: %v, %v", s, err)
	}
	if b.who() != "acme-member" || elsewhere.who() != "" {
		t.Errorf("this session is %q, and the other one %q", b.who(), elsewhere.who())
	}
	if _, err := f.browser().signIn("acme-member", password); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("the password: %v", err)
	}
	if list := call(t, f.as("acme-admin").users().ListUsers, &apiv1.ListUsersRequest{}).GetWaiting(); len(list) != 0 {
		t.Errorf("there's still somebody waiting: %v", list)
	}
	if end := stranger.back(l.visit(stranger.start("/x"), "sub-1", "x")); end != "/x" || stranger.who() != "acme-member" {
		t.Errorf("through the provider, it ends at %s as %q", end, stranger.who())
	}
	f.clock.advance(signOnLife)
	if b.who() != "" {
		t.Error("the session from before goes on for more than 12 hours")
	}
}

// Between the provider's word and the session, somebody is shut out, or let in.
func TestIntegrationProviderMeanwhile(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	b := f.browser()
	q := l.visit(b.start("/"), "sub-1", "x")
	if err := f.meanwhile(`UPDATE users SET disabled_at = now() WHERE user_id = 'sam'`, nil, func() error {
		if end := b.back(q); end != "/sign-in?result=disabled" {
			t.Errorf("shut out in the meantime, it ends at %s", end)
		}
		return nil
	}); err != nil || b.who() != "" {
		t.Errorf("they're %q, %v", b.who(), err)
	}
	// Somebody comes back again and again while they're let in. There's one account, and they don't wait
	// any more.
	for i := range 20 {
		subject := fmt.Sprint("new-", i)
		f.clock.advance(time.Hour)
		b := f.browser()
		b.back(l.visit(b.start("/"), subject, subject))
		admin := f.as("second").users()
		id := call(t, admin.ListUsers, &apiv1.ListUsersRequest{}).GetWaiting()[0].GetWaitingId()
		q := l.visit(b.start("/"), subject, subject)
		var wg sync.WaitGroup
		wg.Go(func() { call(t, admin.LetIn, &apiv1.LetInRequest{WaitingId: id, Role: apiv1.Role_ROLE_VIEWER}) })
		wg.Go(func() {
			if end := b.back(q); end != "/" && end != "/sign-in?result=waiting" {
				t.Errorf("being let in, it ends at %s", end)
			}
		})
		wg.Wait()
		var accounts, waiting int
		if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM users WHERE link_subject = $1), (SELECT count(*) FROM sign_on_waiting)`, subject).Scan(&accounts, &waiting); err != nil || accounts != 1 || waiting != 0 {
			t.Fatalf("there are %d accounts, and %d are waiting, %v", accounts, waiting, err)
		}
	}
}
