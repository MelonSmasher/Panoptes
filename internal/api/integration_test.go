//go:build integration

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// fixture is an API with a database of its own.
type fixture struct {
	t     *testing.T
	pool  *pgxpool.Pool
	srv   *Server
	web   *httptest.Server
	clock *clock
	log   *syncBuffer
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newFixture(t *testing.T, edit ...func(*Config)) *fixture {
	t.Helper()
	return newFixtureOn(t, dbtest.New(t).App, edit...)
}

// newFixtureOn is for a database that's there already.
func newFixtureOn(t *testing.T, pool *pgxpool.Pool, edit ...func(*Config)) *fixture {
	t.Helper()
	f := &fixture{t: t, pool: pool, clock: newClock(), log: &syncBuffer{}}
	itself := func(_ context.Context, _ db.Querier, now time.Time) (time.Time, error) { return now, nil } // the database knows nothing of this clock
	cfg := Config{trusted: itself, trustedAtFirst: itself, Pool: f.pool, Log: slog.New(slog.NewTextHandler(f.log, nil)), now: f.clock.now, argon2: cheap, VNCPictures: true, CameraPictures: true, wrongAfter: time.Millisecond}
	var err error
	if cfg.Outbound, err = outbound.New(outbound.Config{}); err != nil {
		t.Fatal(err)
	}
	for _, e := range edit {
		e(&cfg)
	}
	if f.srv, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	f.web = httptest.NewTLSServer(f.srv.Handler())
	t.Cleanup(f.web.Close)
	return f
}

func (f *fixture) exec(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.pool.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
}

const password = "a long enough password"

// organizations adds two of them, "acme" and "other". Each has a member and an
// administrator, such as acme-member.
func (f *fixture) organizations() {
	f.t.Helper()
	hash, err := newPasswords(cheap).hash(f.t.Context(), password)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, org := range []string{"acme", "other"} {
		f.exec(`INSERT INTO organizations (org_id, name) VALUES ($1, $2)`, org, strings.ToUpper(org))
		for _, role := range []string{roleMember, roleAdmin} {
			f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ($1, $2, $2, $3, $4)`, org, org+"-"+role, role, hash)
		}
	}
}

// viewer adds acme-viewer.
func (f *fixture) viewer() {
	f.t.Helper()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'acme-viewer', 'acme-viewer', 'viewer', password_hash FROM users WHERE user_id = 'acme-member'`)
}

// browser keeps cookies as a browser does.
type browser struct {
	*http.Client
	f *fixture
}

func (f *fixture) browser() *browser {
	f.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return &browser{&http.Client{Transport: f.web.Client().Transport, Jar: jar}, f}
}

func (b *browser) session() apiv1connect.SessionServiceClient {
	return apiv1connect.NewSessionServiceClient(b, b.f.web.URL)
}

func (b *browser) users() apiv1connect.UserServiceClient {
	return apiv1connect.NewUserServiceClient(b, b.f.web.URL)
}

// as returns the browser of a user who's signed in.
func (f *fixture) as(username string) *browser {
	f.t.Helper()
	b := f.browser()
	if _, err := b.signIn(username, password); err != nil {
		f.t.Fatalf("signing in as %s: %v", username, err)
	}
	return b
}

func (b *browser) signIn(username, password string) (*apiv1.Session, error) {
	resp, err := b.session().SignIn(b.f.t.Context(), connect.NewRequest(&apiv1.SignInRequest{Username: username, Password: password}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSession(), nil
}

// who returns the name of whoever is signed in, or "".
func (b *browser) who() string {
	b.f.t.Helper()
	resp, err := b.session().GetSession(b.f.t.Context(), connect.NewRequest(&apiv1.GetSessionRequest{}))
	if err != nil {
		b.f.t.Fatal(err)
	}
	return resp.Msg.GetSession().GetUsername()
}

func wantCode(t *testing.T, err error, want connect.Code, what string) {
	t.Helper()
	if got := connect.CodeOf(err); err == nil || got != want {
		t.Errorf("%s: %v, want the code %v", what, err, want)
	}
}

func TestIntegrationSignIn(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(cfg *Config) { cfg.Version, cfg.Revision = "v1.4.0", "4f1c2d" })
	f.organizations()
	b := f.browser()
	if name := b.who(); name != "" {
		t.Errorf("%s is signed in from the start", name)
	}
	got, err := b.signIn(" ACME-admin ", password)
	if err != nil {
		t.Fatal(err)
	}
	want := &apiv1.Session{Username: "acme-admin", Role: apiv1.Role_ROLE_ADMIN, Organization: "ACME", SearchOff: true, Release: &apiv1.Release{Version: "v1.4.0", Revision: "4f1c2d", StartedAt: got.GetRelease().GetStartedAt()}}
	if since := got.GetRelease().GetStartedAt().AsTime(); !since.Equal(f.clock.now()) {
		t.Errorf("it runs since %s, want since %s", since, f.clock.now())
	}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("wrong session (-want +got):\n%s", diff)
	}
	if name := b.who(); name != "acme-admin" {
		t.Errorf("then %q is signed in", name)
	}
	if name := f.browser().who(); name != "" {
		t.Errorf("another browser is signed in as %q", name)
	}
	out, err := b.session().SignOut(t.Context(), connect.NewRequest(&apiv1.SignOutRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if clears := out.Header().Get("Clear-Site-Data"); clears != `"cache"` {
		t.Errorf("signing out clears %q", clears)
	}
	if name := b.who(); name != "" {
		t.Errorf("%s is still signed in", name)
	}
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM sessions`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sessions are left after signing out, %v", left, err)
	}
}

func TestIntegrationSessionCookie(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	resp, err := f.browser().session().SignIn(t.Context(), connect.NewRequest(&apiv1.SignInRequest{Username: "acme-member", Password: password}))
	if err != nil {
		t.Fatal(err)
	}
	cookies := resp.Header().Values("Set-Cookie")
	if len(cookies) != 2 {
		t.Fatalf("there are %d cookies", len(cookies))
	}
	for i, life := range []string{"; Max-Age=2592000", "; Max-Age=600"} {
		for _, want := range []string{"__Host-", "; Path=/", "; HttpOnly", "; Secure", "; SameSite=Strict", life} {
			if !strings.Contains(cookies[i], want) {
				t.Errorf("the cookie has no %q: %s", want, cookies[i])
			}
		}
		if strings.Contains(cookies[i], "Domain") {
			t.Errorf("the cookie is for other hosts too: %s", cookies[i])
		}
	}
	header := cookies[0]
	// Whoever reads the database can't use what's there.
	value, _, _ := strings.Cut(strings.TrimPrefix(header, cookieName+"="), ";")
	var stored string
	if err := f.pool.QueryRow(t.Context(), `SELECT encode(token_hash, 'base64') FROM sessions`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stored, value[:20]) || strings.Contains(f.log.String(), value[:20]) {
		t.Error("the token itself is in the database or in the log")
	}
}

func TestIntegrationSessionsEnd(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	idle, busy, disabled := f.as("acme-member"), f.as("acme-member"), f.as("other-member")
	f.exec(`UPDATE users SET disabled_at = now() WHERE username = 'other-member'`)
	if name := disabled.who(); name != "" {
		t.Error("a disabled user is still signed in")
	}
	for day := range 35 {
		if got, want := busy.who() != "", day < 30; got != want {
			t.Errorf("day %d: a session that's used every day works: %v", day, got)
		}
		f.clock.advance(24 * time.Hour)
		if day == 7 && idle.who() != "" {
			t.Error("a session that nobody used for a week still works")
		}
	}
	f.as("acme-member")
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM sessions`).Scan(&left); err != nil || left != 1 {
		t.Errorf("%d sessions are left, want only the new one, %v", left, err)
	}
}

func TestIntegrationWrongPasswords(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.browser()
	_, wrong := b.signIn("acme-member", "not the password")
	_, nobody := b.signIn("nobody", "not the password")
	wantCode(t, wrong, connect.CodeUnauthenticated, "a wrong password")
	if wrong.Error() != nobody.Error() {
		t.Errorf("the errors tell which users exist: %v, %v", wrong, nobody)
	}
	// Signing in works in between, and doesn't use up tries.
	for range 10 {
		if _, err := b.signIn("acme-member", password); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		_, err := b.signIn("acme-member", "not the password")
		wantCode(t, err, connect.CodeUnauthenticated, "a few wrong ones")
	}
	_, err := b.signIn("ACME-member", password)
	wantCode(t, err, connect.CodeResourceExhausted, "the right one after too many wrong ones")
	if _, err := b.signIn("other-member", password); err != nil {
		t.Errorf("somebody else can't sign in either: %v", err)
	}
	f.clock.advance(time.Minute)
	if _, err := b.signIn("acme-member", password); err != nil {
		t.Errorf("after a minute: %v", err)
	}
	if strings.Contains(f.log.String(), "not the password") || strings.Contains(f.log.String(), "nobody") {
		t.Error("the log has what was typed")
	}
}

// Many tries at the same moment count like any others.
func TestIntegrationWrongPasswordsAtOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	var wg sync.WaitGroup
	var mu sync.Mutex
	codes := map[connect.Code]int{}
	for range 40 {
		wg.Go(func() {
			_, err := f.browser().signIn("acme-admin", "not the password")
			mu.Lock()
			defer mu.Unlock()
			codes[connect.CodeOf(err)]++
		})
	}
	wg.Wait()
	if codes[connect.CodeUnauthenticated] != 5 || codes[connect.CodeResourceExhausted] != 35 {
		t.Errorf("the answers are %v, want 5 that looked at the password", codes)
	}
}

func TestIntegrationPasswordHashesAreRenewed(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(cfg *Config) { cfg.argon2.passes++ })
	f.organizations()
	f.as("acme-member")
	f.as("acme-member") // with the new one
	var hash string
	if err := f.pool.QueryRow(t.Context(), `SELECT password_hash FROM users WHERE username = 'acme-member'`).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(hash, ",t=2,") {
		t.Errorf("the hash is still %s", hash)
	}
}

func setUp(b *browser, code, org, name, password string) (*apiv1.Session, error) {
	resp, err := b.session().SetUp(b.f.t.Context(), connect.NewRequest(&apiv1.SetUpRequest{
		Code: code, Organization: org, Username: name, Password: password,
	}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetSession(), nil
}

func TestIntegrationSetUp(t *testing.T) {
	t.Parallel()
	const code = "ABCD-EFGH-JKLM-NPQR"
	f := newFixture(t, func(cfg *Config) { cfg.SetupCode = code })
	if err := f.srv.AnnounceSetup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.log.String(), "setup_code=ABCDEFGHJKLMNPQR") {
		t.Errorf("the log doesn't have the code:\n%s", f.log)
	}
	b := f.browser()
	needed := func() bool {
		t.Helper()
		resp, err := b.session().GetSession(t.Context(), connect.NewRequest(&apiv1.GetSessionRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetSetupNeeded()
	}
	if !needed() {
		t.Error("a new installation doesn't need to be set up")
	}
	_, err := setUp(b, "ABCD-EFGH-JKLM-NPQX", "Acme", "sam", password)
	wantCode(t, err, connect.CodePermissionDenied, "a wrong code")
	_, err = setUp(b, "", "Acme", "sam", password)
	wantCode(t, err, connect.CodePermissionDenied, "no code")
	_, err = setUp(b, code, "", "sam", password)
	wantCode(t, err, connect.CodeInvalidArgument, "no organization")
	_, err = setUp(b, code, "Acme", "s a m", password)
	wantCode(t, err, connect.CodeInvalidArgument, "a bad username")
	_, err = setUp(b, code, "Acme", "sam", "short")
	wantCode(t, err, connect.CodeInvalidArgument, "a short password")
	if !needed() {
		t.Fatal("something was set up anyway")
	}

	f.clock.advance(time.Hour) // so that the wrong codes are forgotten
	// Several people press the button at the same time.
	var wg sync.WaitGroup
	errs := make([]error, 5)
	browsers := make([]*browser, len(errs))
	for i := range errs {
		browsers[i] = f.browser()
		wg.Go(func() { _, errs[i] = setUp(browsers[i], strings.ToLower(code), "Acme", "sam", password) })
	}
	wg.Wait()
	worked := 0
	for i, err := range errs {
		if err == nil {
			worked++
			if name := browsers[i].who(); name != "sam" {
				t.Errorf("whoever set it up is signed in as %q", name)
			}
			continue
		}
		wantCode(t, err, connect.CodeFailedPrecondition, "setting up again")
	}
	if worked != 1 {
		t.Errorf("it was set up %d times: %v", worked, errs)
	}
	var orgs, admins int
	if err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM organizations WHERE name = 'Acme'), (SELECT count(*) FROM users WHERE role = 'admin')`).
		Scan(&orgs, &admins); err != nil || orgs != 1 || admins != 1 {
		t.Errorf("%d organizations, %d administrators, %v", orgs, admins, err)
	}
	if needed() {
		t.Error("it still needs to be set up")
	}
}

// An organization that something else made is taken over, not doubled.
func TestIntegrationSetUpWithAnOrganization(t *testing.T) {
	t.Parallel()
	const code = "ABCDEFGHJKLMNPQR"
	f := newFixture(t, func(cfg *Config) { cfg.SetupCode = code })
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'x')`)
	if _, err := setUp(f.browser(), code, "Acme", "sam", password); err != nil {
		t.Fatal(err)
	}
	var id, name string
	if err := f.pool.QueryRow(t.Context(), `SELECT org_id, name FROM organizations`).Scan(&id, &name); err != nil || id != "acme" || name != "Acme" {
		t.Errorf("the organization is %s, %s, %v", id, name, err)
	}
}

func TestIntegrationChangePassword(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b, elsewhere := f.as("acme-member"), f.as("acme-member")
	change := func(from, to string) error {
		_, err := b.session().ChangePassword(t.Context(), connect.NewRequest(&apiv1.ChangePasswordRequest{CurrentPassword: from, NewPassword: to}))
		return err
	}
	wantCode(t, change("not the password", "another password"), connect.CodePermissionDenied, "a wrong password")
	wantCode(t, change(password, "short"), connect.CodeInvalidArgument, "a short one")
	if err := change(password, "another password"); err != nil {
		t.Fatal(err)
	}
	if b.who() == "" || elsewhere.who() != "" {
		t.Errorf("signed in here: %q, and elsewhere: %q", b.who(), elsewhere.who())
	}
	if _, err := f.browser().signIn("acme-member", "another password"); err != nil {
		t.Errorf("the new password doesn't work: %v", err)
	}
	_, err := f.browser().signIn("acme-member", password)
	wantCode(t, err, connect.CodeUnauthenticated, "the old password")
}

func TestIntegrationUsers(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	admin := f.as("acme-admin")
	list := func() []string {
		t.Helper()
		resp, err := admin.users().ListUsers(t.Context(), connect.NewRequest(&apiv1.ListUsersRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, u := range resp.Msg.GetUsers() {
			line := u.GetUsername() + " " + u.GetRole().String()
			if u.GetDisabled() {
				line += " disabled"
			}
			names = append(names, line)
		}
		return names
	}
	if diff := cmp.Diff([]string{"acme-admin ROLE_ADMIN", "acme-member ROLE_MEMBER"}, list()); diff != "" {
		t.Errorf("the users (-want +got):\n%s", diff)
	}
	create := func(name, password string, role apiv1.Role) (string, error) {
		resp, err := admin.users().CreateUser(t.Context(), connect.NewRequest(&apiv1.CreateUserRequest{Username: name, Password: password, Role: role}))
		if err != nil {
			return "", err
		}
		return resp.Msg.GetUser().GetUserId(), nil
	}
	sam, err := create("sam", password, apiv1.Role_ROLE_MEMBER)
	if err != nil {
		t.Fatal(err)
	}
	_, err = create("SAM", password, apiv1.Role_ROLE_MEMBER)
	wantCode(t, err, connect.CodeAlreadyExists, "the same name")
	_, err = create("other-member", password, apiv1.Role_ROLE_MEMBER)
	wantCode(t, err, connect.CodeAlreadyExists, "a name from another organization")
	_, err = create("kim", password, apiv1.Role_ROLE_UNSPECIFIED)
	wantCode(t, err, connect.CodeInvalidArgument, "no role")
	_, err = create("kim", "short", apiv1.Role_ROLE_MEMBER)
	wantCode(t, err, connect.CodeInvalidArgument, "a short password")

	b := f.as("sam")
	if _, err := admin.users().ResetPassword(t.Context(), connect.NewRequest(&apiv1.ResetPasswordRequest{UserId: sam, NewPassword: "another password"})); err != nil {
		t.Fatal(err)
	}
	if b.who() != "" {
		t.Error("a reset leaves the user signed in")
	}
	if _, err := b.signIn("sam", "another password"); err != nil {
		t.Errorf("the new password doesn't work: %v", err)
	}
	disable := func(id string) error {
		_, err := admin.users().DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: id}))
		return err
	}
	if err := disable(sam); err != nil {
		t.Fatal(err)
	}
	if b.who() != "" {
		t.Error("a disabled user is still signed in")
	}
	_, err = b.signIn("sam", "another password")
	wantCode(t, err, connect.CodeUnauthenticated, "a disabled user")
	wantCode(t, disable(sam), connect.CodeNotFound, "disabling them again")
	wantCode(t, disable("acme-admin"), connect.CodeFailedPrecondition, "disabling the only administrator")
	enable := func(id string) (*apiv1.User, error) {
		resp, err := admin.users().EnableUser(t.Context(), connect.NewRequest(&apiv1.EnableUserRequest{UserId: id}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetUser(), nil
	}
	if u, err := enable(sam); err != nil || u.GetUsername() != "sam" || u.GetRole() != apiv1.Role_ROLE_MEMBER || u.GetDisabled() {
		t.Errorf("enabled again, they're %v, %v", u, err)
	}
	if b.who() != "" {
		t.Error("their old session works again")
	}
	if _, err := b.signIn("sam", "another password"); err != nil {
		t.Errorf("they can't sign in again: %v", err)
	}
	if err := disable(sam); err != nil {
		t.Fatal(err)
	}
	if _, err := create("Sam", password, apiv1.Role_ROLE_ADMIN); err != nil {
		t.Errorf("their name isn't free: %v", err)
	}
	_, err = enable(sam)
	wantCode(t, err, connect.CodeAlreadyExists, "enabling somebody whose name is taken")
	_, err = enable("other-member")
	wantCode(t, err, connect.CodeNotFound, "enabling a user of another organization")
	if err := disable("acme-admin"); err != nil {
		t.Errorf("with another administrator there: %v", err)
	}
}

// Two administrators who disable each other mustn't leave nobody.
func TestIntegrationLastAdministrator(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`UPDATE users SET role = 'admin' WHERE org_id = 'acme'`)
	a, b := f.as("acme-admin"), f.as("acme-member")
	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = a.users().DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: "acme-member"}))
	})
	wg.Go(func() {
		_, _ = b.users().DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: "acme-admin"}))
	})
	wg.Wait()
	var left int
	if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM users WHERE org_id = 'acme' AND disabled_at IS NULL`).Scan(&left); err != nil || left != 1 {
		t.Errorf("%d administrators are left, %v", left, err)
	}
}

func TestIntegrationUsersOfAnotherOrganization(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	admin := f.as("acme-admin").users()
	victim := f.as("other-member")
	_, err := admin.ResetPassword(t.Context(), connect.NewRequest(&apiv1.ResetPasswordRequest{UserId: "other-member", NewPassword: "another password"}))
	wantCode(t, err, connect.CodeNotFound, "resetting a password")
	_, err = admin.DisableUser(t.Context(), connect.NewRequest(&apiv1.DisableUserRequest{UserId: "other-member"}))
	wantCode(t, err, connect.CodeNotFound, "disabling a user")
	if victim.who() != "other-member" {
		t.Error("they were signed out")
	}
}

// post sends JSON the way a browser would, and returns the status and the Connect error.
func (b *browser) post(path, body string, header http.Header) (int, string) {
	b.f.t.Helper()
	req, err := http.NewRequestWithContext(b.f.t.Context(), http.MethodPost, b.f.web.URL+path, strings.NewReader(body))
	if err != nil {
		b.f.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := b.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		b.f.t.Fatal(err)
	}
	var failed struct{ Code string }
	_ = json.Unmarshal(raw, &failed)
	return resp.StatusCode, failed.Code
}

func TestIntegrationEveryCallNeedsItsCaller(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.viewer()
	nobody, member, viewer := f.browser(), f.as("acme-member"), f.as("acme-viewer")
	stale := f.browser()
	u, _ := url.Parse(f.web.URL)
	stale.Jar.SetCookies(u, []*http.Cookie{{Name: cookieName, Value: strings.Repeat("A", 43), Path: "/", Secure: true}})
	// This is what the table says too. It's here so that nobody changes it by accident.
	forAdmins := []string{
		"UserService", "NetworkSignInService", "WhoseService", "LookupKeyService", "ScriptKeyService", "SettingsService", "EyeService", "NotificationService", "SignInSettingsService", "DirectoryComputersService", "AlertRuleService", "InfrastructureService", "WorkerService", "AuditService", "ProgramService",
		"ScanService/ScanNow", "ScanService/ScanAllPorts", "ScanService/AllowAllPorts", "ScanService/CancelScan", "ScanService/UpdateScanSettings", "ScanService/AllowVncPictures", "ScanService/AllowCameraPictures", "ScanService/GetPictureSettings", "ScanService/UpdatePictureSettings",
		"ConnectionService/ListPersonConnections", "DeviceService/PreviewDeletion", "DeviceService/DeleteDevice", "DhcpLeaseService/CreateLeaseServer", "DhcpLeaseService/DeleteLeaseServer",
		"TagRuleService/PreviewTagRule", "TagRuleService/CreateTagRule", "TagRuleService/UpdateTagRule", "TagRuleService/DeleteTagRule",
	}
	forEditors := []string{
		"TagRuleService/SetTagRuleException",
		"DeviceService/UpdateDevice", "ScanService/SetOwnPort", "VulnerabilityService/SuppressVulnerability", "VulnerabilityService/UnsuppressVulnerability", "TrendService/TrackSearch", "TrendService/UntrackSearch",
		"DeviceService/UpdateDevices", "DeviceService/UndoUpdateDevices",
		"AddressService/ReserveAddresses", "AddressService/CancelReservation", "AddressService/SetDhcpPart", "AddressService/LetGoOfAddress", "AddressService/SetAllReachable", "AddressService/LookUpNames",
		"SettingsService/ListDhcpServers", "SettingsService/AllowDhcpServer", "SettingsService/RemoveDhcpServer", "DhcpLeaseService/ListLeaseServers",
		"SameDeviceService/PreviewMerge", "SameDeviceService/MergeDevices", "SameDeviceService/KeepApart", "SameDeviceService/PreviewSplit", "SameDeviceService/SplitDevice", "SameDeviceService/UndoDecision",
	}
	// In a service for administrators, and for everybody all the same.
	forAll := []string{"NotificationService/GetAlertsState"}
	needsAdmin := func(service, name string) bool {
		return !slices.Contains(forAll, name) && !slices.Contains(forEditors, name) && (slices.Contains(forAdmins, service) || slices.Contains(forAdmins, name))
	}
	open := []string{"SessionService/GetSession", "SessionService/SignIn", "SessionService/SignOut", "SessionService/SetUp"}
	all := procedures()
	if len(all) < 90 {
		t.Fatalf("found only %d calls", len(all))
	}
	open = append(open, "SessionService/StartSignIn", "SessionService/SignInWithDirectory")
	for _, path := range all {
		name := strings.TrimPrefix(path, "/panoptes.api.v1.")
		service, _, _ := strings.Cut(name, "/")
		if slices.Contains(open, name) {
			continue
		}
		for who, b := range map[string]*browser{"nobody": nobody, "a made-up session": stale} {
			if status, code := b.post(path, "{}", nil); status != http.StatusUnauthorized || code != "unauthenticated" {
				t.Errorf("%s calls %s: %d %s", who, name, status, code)
			}
		}
		status, code := member.post(path, "{}", nil)
		if (code == "permission_denied" && status == http.StatusForbidden) != needsAdmin(service, name) {
			t.Errorf("a member calls %s: %d %s", name, status, code)
		}
		status, code = viewer.post(path, "{}", nil)
		if want := needsAdmin(service, name) || slices.Contains(forEditors, name); (code == "permission_denied" && status == http.StatusForbidden) != want {
			t.Errorf("a viewer calls %s: %d %s", name, status, code)
		}
		if name == "SessionService/SignOutEverywhere" { // it worked
			member, viewer = f.as("acme-member"), f.as("acme-viewer")
		}
	}
	for path, want := range map[string]int{
		"/api/v1/export?q=port:22": http.StatusUnauthorized, "/api/v1/screenshots/x": http.StatusUnauthorized, "/api/v1/lookup/192.0.2.1": http.StatusUnauthorized,
		"/api/v1/nothing": http.StatusNotFound, "/api/v1/lookup": http.StatusNotFound, "/api/": http.StatusNotFound,
	} {
		for who, b := range map[string]*browser{"nobody": nobody, "a made-up session": stale} {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.web.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := b.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != want {
				t.Errorf("%s asks for %s: %d, want %d", who, path, resp.StatusCode, want)
			}
		}
	}
}

func TestIntegrationForgedRequests(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-admin")
	const users = "/panoptes.api.v1.UserService/ListUsers"
	if status, _ := b.post(users, "{}", nil); status != http.StatusOK {
		t.Fatalf("an honest request gets %d", status)
	}
	if status, _ := b.post(users, "{}", http.Header{"Sec-Fetch-Site": {"same-origin"}, "Origin": {f.web.URL}}); status != http.StatusOK {
		t.Errorf("one from the UI's own page gets %d", status)
	}
	for name, header := range map[string]http.Header{
		"another site":        {"Sec-Fetch-Site": {"cross-site"}, "Origin": {"https://evil.example"}},
		"another subdomain":   {"Sec-Fetch-Site": {"same-site"}},
		"an old browser":      {"Origin": {"https://evil.example"}},
		"a form":              {"Content-Type": {"text/plain"}},
		"no protocol version": {"Connect-Protocol-Version": nil},
	} {
		if status, _ := b.post(users, "{}", header); status < 400 || status > 499 {
			t.Errorf("a request from %s gets %d", name, status)
		}
	}
	if status, _ := b.post(users, `{"x":"`+strings.Repeat("x", maxRequest)+`"}`, nil); status < 400 || status > 499 {
		t.Errorf("an oversized request gets %d", status)
	}
}

func TestIntegrationHeaders(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-admin")
	resp, err := b.users().ListUsers(t.Context(), connect.NewRequest(&apiv1.ListUsersRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "frame-ancestors 'none'",
		"Cross-Origin-Opener-Policy": "same-origin", "Cache-Control": "no-store",
	} {
		if got := resp.Header().Get(name); got != want {
			t.Errorf("%s is %q, want %q", name, got, want)
		}
	}
}

// What goes wrong inside is for the log, not for the user.
func TestIntegrationInternalErrors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-admin")
	f.exec(`UPDATE users SET password_hash = '$argon2id$broken' WHERE username = 'acme-member'`)
	_, err := b.signIn("acme-member", password)
	wantCode(t, err, connect.CodeInternal, "a damaged hash")
	if strings.Contains(err.Error(), "hash") || !strings.Contains(f.log.String(), errBadHash.Error()) {
		t.Errorf("the user sees %v, and the log says:\n%s", err, f.log)
	}
}

func TestIntegrationUserTables(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	for what, sql := range map[string]string{
		"deleting a user":                       `DELETE FROM users`,
		"moving a user to another organization": `UPDATE users SET org_id = 'other' WHERE org_id = 'acme'`,
		"a session for another organization's user": `INSERT INTO sessions (org_id, session_id, user_id, token_hash, expires_at)
			VALUES ('acme', 's', 'other-member', sha256('x'), now() + interval '1 day')`,
		"a password that isn't hashed": `UPDATE users SET password_hash = 'hunter2'`,
	} {
		err := pgx.BeginFunc(t.Context(), f.pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(t.Context(), sql)
			return err
		})
		if err == nil {
			t.Errorf("%s works", what)
		}
	}
}
