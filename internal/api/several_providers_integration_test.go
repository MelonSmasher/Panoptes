//go:build integration

package api

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/api/signon"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// withMore gives a server another provider, as one that an administrator has set up.
func withMore(t *testing.T, id string, l *login) func(*Config) {
	return func(c *Config) {
		l.now = c.now
		p, err := signon.New(signon.Config{Issuer: l.web.URL, ClientID: "panoptes", ClientSecret: "x", ReturnURL: "https://panoptes.example.com/api/v1/sign-on/return/" + id, Client: l.web.Client(), Now: c.now})
		if err != nil {
			t.Fatal(err)
		}
		c.signOns = append(c.signOns, signOn{id: id, name: "Login " + id, Provider: p})
	}
}

// setUp is the row of such a provider.
func (f *fixture) setUp(id string, l *login) {
	f.t.Helper()
	f.exec(`INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files) VALUES ('acme', $1, $2, false)`, id, l.web.URL)
}

func (b *browser) startAt(provider, returnTo string) string {
	b.f.t.Helper()
	return call(b.f.t, b.session().StartSignIn, &apiv1.StartSignInRequest{ReturnTo: returnTo, ProviderId: provider}).GetUrl()
}

// backAt is back for a provider with a return address of its own.
func (b *browser) backAt(provider string, q url.Values) string {
	b.f.t.Helper()
	once := *b.Client
	once.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(b.f.t.Context(), http.MethodGet, b.f.web.URL+"/api/v1/sign-on/return/"+provider+"?"+q.Encode(), nil)
	if err != nil {
		b.f.t.Fatal(err)
	}
	resp, err := once.Do(req)
	if err != nil {
		b.f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.Header.Get("Location")
}

func (f *fixture) text(sql string, args ...any) string {
	f.t.Helper()
	var s string
	if err := f.pool.QueryRow(f.t.Context(), sql, args...).Scan(&s); err != nil {
		f.t.Fatalf("%s: %v", sql, err)
	}
	return s
}

func TestIntegrationSeveralProviders(t *testing.T) {
	t.Parallel()
	files, one, two := newLogin(t), newLogin(t), newLogin(t)
	f := newFixture(t, withLogin(t, files), withMore(t, "one", one), withMore(t, "two", two))
	f.owned()
	f.setUp("one", one)
	f.setUp("two", two)
	// The same subject at three providers is three people.
	f.linked("acme", "a", "Anna", files.web.URL, "sub-1")
	f.linked("acme", "b", "Ben", one.web.URL, "sub-1")
	f.linked("acme", "c", "Cleo", two.web.URL, "sub-1")

	got := call(t, f.browser().session().GetSession, &apiv1.GetSessionRequest{})
	var list []string
	for _, p := range got.GetProviders() {
		list = append(list, p.GetProviderId()+"="+p.GetName())
	}
	if want := "=Example Login, one=Login one, two=Login two"; strings.Join(list, ", ") != want || got.GetSingleSignOn().GetName() != "Example Login" {
		t.Errorf("the buttons are %q, and the first %v, want %s", list, got.GetSingleSignOn(), want)
	}
	refused(t, "a provider that there isn't", f.browser().session().StartSignIn, &apiv1.StartSignInRequest{ProviderId: "three"}, connect.CodeFailedPrecondition, "no provider")

	b := f.browser()
	if end := b.back(files.visit(b.start("/x"), "sub-1", "x")); end != "/x" || b.who() != "Anna" {
		t.Errorf("without saying which, they end at %s as %q\n%s", end, b.who(), f.log)
	}
	for id, tt := range map[string]struct {
		l    *login
		want string
	}{"one": {one, "Ben"}, "two": {two, "Cleo"}} {
		b := f.browser()
		address := b.startAt(id, "/x")
		if u, err := url.Parse(address); err != nil || !strings.HasSuffix(u.Query().Get("redirect_uri"), "/sign-on/return/"+id) {
			t.Errorf("%s: the way back is in %s", id, address)
		}
		if end := b.backAt(id, tt.l.visit(address, "sub-1", "x")); end != "/x" || b.who() != tt.want {
			t.Errorf("%s: they end at %s as %q\n%s", id, end, b.who(), f.log)
		}
	}

	// Whoever is linked confirms at their own provider, whichever is the first.
	ben := f.signedIn("acme", "b")
	if address := call(t, ben.session().StartConfirm, &apiv1.StartConfirmRequest{ReturnTo: "/y"}).GetUrl(); !strings.HasPrefix(address, one.web.URL+"/") {
		t.Errorf("Ben confirms at %s", address)
	}
	// Somebody with a password links to the one that they choose.
	member := f.as("acme-member")
	address := call(t, member.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password, ProviderId: "two"}).GetUrl()
	if end := member.backAt("two", two.visit(address, "sub-9", "x")); end != "/settings/account?result=link" {
		t.Errorf("linking ends at %s", end)
	}
	call(t, member.session().ConfirmLink, &apiv1.ConfirmLinkRequest{})
	if got := f.text(`SELECT link_issuer FROM users WHERE user_id = 'acme-member'`); got != two.web.URL {
		t.Errorf("they're linked to %s", got)
	}
	// Somebody unknown waits, with the issuer that they came from.
	b = f.browser()
	if end := b.backAt("one", one.visit(b.startAt("one", "/"), "sub-7", "x")); end != "/sign-in?result=waiting" || f.text(`SELECT issuer FROM sign_on_waiting WHERE subject = 'sub-7'`) != one.web.URL {
		t.Errorf("somebody unknown ends at %s", end)
	}
}

// One provider's answer never counts as another one's, whichever way it comes.
func TestIntegrationProvidersMixedUp(t *testing.T) {
	t.Parallel()
	files, one, two := newLogin(t), newLogin(t), newLogin(t)
	f := newFixture(t, withLogin(t, files), withMore(t, "one", one), withMore(t, "two", two))
	f.owned()
	f.setUp("one", one)
	f.setUp("two", two)
	for i, l := range []*login{files, one, two} {
		f.linked("acme", fmt.Sprint("u", i), fmt.Sprint("User", i), l.web.URL, "sub-1")
	}
	logins := map[string]*login{"": files, "one": one, "two": two}
	for from, l := range logins {
		for to := range logins {
			f.clock.advance(time.Minute)
			b := f.browser()
			q := l.visit(b.startAt(from, "/x"), "sub-1", "x")
			q.Del("iss") // not every provider says it
			back := func() string {
				if to == "" {
					return b.back(q)
				}
				return b.backAt(to, q)
			}
			end := back()
			if from == to {
				if end != "/x" || b.who() == "" {
					t.Errorf("%q: it ends at %s", from, end)
				}
				continue
			}
			if end != "/sign-in?result=expired" || b.who() != "" {
				t.Errorf("from %q to %q, it ends at %s as %q", from, to, end, b.who())
			}
			l.mu.Lock()
			if _, there := l.codes[q.Get("code")]; !there {
				t.Errorf("from %q to %q, the code was shown to somebody", from, to)
			}
			l.mu.Unlock()
		}
	}
	// A code of one provider, on a trip to another.
	b := f.browser()
	theirs, mine := one.visit(f.browser().startAt("one", "/"), "sub-1", "x"), two.visit(b.startAt("two", "/"), "sub-2", "x")
	mine.Set("code", theirs.Get("code"))
	mine.Del("iss")
	if end := b.backAt("two", mine); end != "/sign-in?result=failed" || b.who() != "" {
		t.Errorf("another provider's code ends at %s", end)
	}
	if end := b.backAt("three", two.visit(b.startAt("two", "/"), "sub-1", "x")); end != "/sign-in?result=failed" || b.who() != "" {
		t.Errorf("at an address of nobody, it ends at %s", end)
	}
}

// The provider from files has an ID of its own for each issuer, which stays.
func TestIntegrationTheProviderFromFiles(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	l, another := newLogin(t), newLogin(t)
	f := newFixtureOn(t, d.App, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	in := func(f *fixture, l *login) string {
		t.Helper()
		b := f.browser()
		b.back(l.visit(b.start("/"), "sub-1", "x"))
		return b.who()
	}
	const ids = `SELECT coalesce(string_agg(provider_id, ',' ORDER BY created_at, provider_id), '') FROM sign_on_providers WHERE issuer = $1`
	for range 2 {
		if who := in(f, l); who != "Sam" {
			t.Fatalf("Sam gets in as %q\n%s", who, f.log)
		}
	}
	first := f.text(ids, l.web.URL)
	if first == "" || strings.Contains(first, ",") {
		t.Fatalf("the provider has the IDs %q", first)
	}
	// Somebody writes another issuer into the files while somebody's on their way.
	b := f.browser()
	q := l.visit(b.start("/"), "sub-1", "x")
	g := newFixtureOn(t, d.App, withLogin(t, another))
	moved := &browser{&http.Client{Transport: g.web.Client().Transport, Jar: b.Jar}, g}
	q.Del("iss")
	u, _ := url.Parse(f.web.URL)
	v, _ := url.Parse(g.web.URL)
	b.Jar.SetCookies(v, b.Jar.Cookies(u))
	if end := moved.back(q); end != "/sign-in?result=expired" {
		t.Errorf("on the way while the issuer changes, it ends at %s", end)
	}
	if who := in(g, another); who != "" {
		t.Errorf("at another issuer, sub-1 is %q", who)
	}
	if id := g.text(ids, another.web.URL); id == "" || id == first {
		t.Errorf("the other issuer has the ID %q", id)
	}
	// Nobody loses anything, and with the old files, all is as before.
	if in(f, l) != "Sam" || f.text(ids, l.web.URL) != first {
		t.Error("with the old issuer, it isn't as before")
	}

	// One from the page takes over the issuer: the same people, and no second button.
	owner := d.Owner(t)
	if _, err := owner.Exec(t.Context(), `UPDATE sign_on_providers SET removed_at = now() WHERE provider_id = $1`, first); err != nil {
		t.Fatal(err)
	}
	h := newFixtureOn(t, d.App, withLogin(t, l), withMore(t, "page", l))
	h.setUp("page", l)
	if list := call(t, h.browser().session().GetSession, &apiv1.GetSessionRequest{}).GetProviders(); len(list) != 1 || list[0].GetProviderId() != "page" {
		t.Errorf("the buttons are %v", list)
	}
	c := h.browser()
	if end := c.backAt("page", l.visit(c.startAt("", "/x"), "sub-1", "x")); end != "/x" || c.who() != "Sam" {
		t.Errorf("through the page's provider, it ends at %s as %q\n%s", end, c.who(), h.log)
	}
}

// Whom only the provider has shut out comes back through it. Whatever an administrator decides stays.
func TestIntegrationShutOutByTheProvider(t *testing.T) {
	t.Parallel()
	l := newLogin(t)
	f := newFixture(t, withLogin(t, l))
	f.owned()
	f.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	users := f.as("acme-admin").users()
	come := func() (end, who string) {
		t.Helper()
		f.clock.advance(time.Minute)
		b := f.browser()
		end = b.back(l.visit(b.start("/x"), "sub-1", "x"))
		return end, b.who()
	}
	shut := func() {
		f.exec(`UPDATE users SET disabled_at = $1, shut_out_at = $1 WHERE user_id = 'sam'`, f.clock.now())
	}
	stays := func(what string) {
		t.Helper()
		if end, who := come(); end != "/sign-in?result=disabled" || who != "" {
			t.Errorf("%s: Sam ends at %s as %q", what, end, who)
		}
	}
	shut()
	if end, who := come(); end != "/x" || who != "Sam" {
		t.Fatalf("Sam ends at %s as %q\n%s", end, who, f.log)
	}
	if rows := f.logOf("acme"); len(rows) < 2 || !strings.Contains(rows[len(rows)-2], "user.enabled sam Sam") {
		t.Errorf("the log has %q", rows)
	}
	// Somebody else is called Sam by now.
	shut()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'sam2', 'sam', 'viewer', password_hash FROM users WHERE user_id = 'second'`)
	if end, who := come(); end != "/x" || who != "Sam-2" {
		t.Errorf("with the name taken, Sam ends at %s as %q", end, who)
	}

	// An administrator takes it over.
	shut()
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"})
	stays("an administrator has shut them out as well")
	refused(t, "a second time", users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"}, connect.CodeNotFound, "")
	call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"})
	if _, who := come(); who != "Sam-2" {
		t.Errorf("enabled again, Sam is %q", who)
	}
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "sam"})
	stays("an administrator has shut them out")
	call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"})

	// The version before doesn't know the mark. It enables them, and shuts them out again later.
	shut()
	f.exec(`UPDATE users SET disabled_at = NULL WHERE user_id = 'sam'`)
	f.clock.advance(time.Minute)
	f.exec(`UPDATE users SET disabled_at = $1 WHERE user_id = 'sam'`, f.clock.now())
	stays("the version before has shut them out")

	// Without the link, no provider can let them in, and it takes an administrator.
	call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"})
	shut()
	call(t, f.as("acme-admin").users().RemoveLink, &apiv1.RemoveLinkRequest{UserId: "sam", NewPassword: "another password"})
	if got := f.text(`SELECT concat(disabled_at IS NOT NULL, shut_out_at IS NULL, link_issuer IS NULL) FROM users WHERE user_id = 'sam'`); got != "ttt" {
		t.Errorf("without the link, Sam is %s", got)
	}
	if _, err := f.browser().signIn("Sam-2", "another password"); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Errorf("with the password: %v", err)
	}
	if end, _ := come(); end != "/sign-in?result=waiting" {
		t.Errorf("without the link, they end at %s", end)
	}
	call(t, users.EnableUser, &apiv1.EnableUserRequest{UserId: "sam"})
	if _, err := f.browser().signIn("Sam-2", "another password"); err != nil {
		t.Errorf("enabled, with the password: %v", err)
	}

	// The same for whom an administrator has disabled. Their provider may be gone for good.
	f.linked("acme", "kim", "Kim", l.web.URL, "sub-3")
	users = f.as("acme-admin").users()
	call(t, users.DisableUser, &apiv1.DisableUserRequest{UserId: "kim"})
	if u := call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "kim", NewPassword: "another password"}).GetUser(); u.GetLink() != nil || !u.GetDisabled() {
		t.Errorf("without the link, Kim is %v", u)
	}
	// The command on the host lets in whomever it makes the owner, and the mark goes.
	f.linked("acme", "lee", "Lee", l.web.URL, "sub-4")
	f.exec(`UPDATE users SET disabled_at = $1, shut_out_at = $1 WHERE user_id = 'lee'`, f.clock.now())
	if err := f.srv.ownerPassword(t.Context(), "Lee", strings.NewReader("another password\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := f.text(`SELECT concat(owner, disabled_at IS NULL, shut_out_at IS NULL) FROM users WHERE user_id = 'lee'`); got != "ttt" {
		t.Errorf("the new owner is %s", got)
	}
}

// versionOf returns the number of a migration. Trains give them other ones.
func versionOf(t *testing.T, slug string) int64 {
	t.Helper()
	names, err := fs.Glob(db.Migrations(), "*_"+slug+".sql")
	if err != nil || len(names) != 1 {
		t.Fatalf("%s is %q, %v", slug, names, err)
	}
	stamp, _, _ := strings.Cut(names[0], "_")
	version, err := strconv.ParseInt(stamp, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return version
}

// before returns a database as it was before the migration with this name.
func before(t *testing.T, slug string) *dbtest.DB {
	t.Helper()
	d := dbtest.Empty(t)
	version := versionOf(t, slug)
	sqlDB := stdlib.OpenDBFromPool(d.Owner(t))
	defer func() { _ = sqlDB.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(t.Context(), version-1); err != nil {
		t.Fatal(err)
	}
	return d
}

// An installation from before, and a backup of one, which is migrated just the same: whoever was linked or
// waiting still is, without anything being copied. The version before goes on next to it.
func TestIntegrationUpgradeToSeveralProviders(t *testing.T) {
	t.Parallel()
	d := before(t, "api_several_providers")
	l := newLogin(t)
	old := &fixture{t: t, pool: d.Owner(t), clock: newClock()}
	old.owned()
	old.linked("acme", "sam", "Sam", l.web.URL, "sub-1")
	old.linked("acme", "gone", "Gone", "https://old.example.com", "sub-1") // whose provider isn't in the settings any more
	old.exec(`INSERT INTO sign_on_waiting (org_id, waiting_id, issuer, subject, username, name, email, email_confirmed, first_seen, last_seen) VALUES ('acme', 'w', $1, 'sub-2', 'robin', '', '', false, $2, $2)`, l.web.URL, noon)
	const people = `SELECT (SELECT string_agg(concat_ws('|', user_id, username, role, link_issuer, link_subject, linked_at, disabled_at), ';' ORDER BY user_id) FROM users) || (SELECT string_agg(w::text, ';') FROM sign_on_waiting w)`
	was := old.text(people)
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if is := old.text(people); is != was {
		t.Errorf("the people are\n%s\nand were\n%s", is, was)
	}

	app, err := pgxpool.New(t.Context(), d.AppURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)
	f := newFixtureOn(t, app, withLogin(t, l))
	b := f.browser()
	if end := b.back(l.visit(b.start("/x"), "sub-1", "x")); end != "/x" || b.who() != "Sam" {
		t.Errorf("Sam ends at %s as %q\n%s", end, b.who(), f.log)
	}
	users := f.as("acme-admin").users()
	call(t, users.LetIn, &apiv1.LetInRequest{WaitingId: "w", Role: apiv1.Role_ROLE_VIEWER})
	if end := b.back(l.visit(b.start("/x"), "sub-2", "x")); end != "/x" || b.who() != "robin" {
		t.Errorf("Robin ends at %s as %q", end, b.who())
	}
	// An administrator can still help whoever has lost their provider.
	call(t, users.RemoveLink, &apiv1.RemoveLinkRequest{UserId: "gone", NewPassword: "another password"})
	if _, err := f.browser().signIn("Gone", "another password"); err != nil {
		t.Errorf("with a password: %v", err)
	}

	// The version before begins a trip as it always has, and somebody comes back to this one.
	b = f.browser()
	address := b.start("/x")
	f.exec(`WITH t AS (DELETE FROM sign_on_trips RETURNING *)
		INSERT INTO sign_on_trips (state_hash, nonce_hash, verifier, return_to, org_id, session_id, expires_at, confirms) SELECT state_hash, nonce_hash, verifier, return_to, org_id, session_id, expires_at, confirms FROM t`)
	if end := b.back(l.visit(address, "sub-1", "x")); end != "/sign-in?result=expired" || b.who() != "" {
		t.Errorf("a trip without a provider ends at %s as %q", end, b.who())
	}
}

// afterRestoring is what restore.sh does to the database, before anything of ours starts.
func afterRestoring(t *testing.T) string {
	t.Helper()
	script, err := os.ReadFile("../../deploy/compose/restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?s)DO \\\$do\\\$.*?END \\\$do\\\$`).FindString(string(script))
	if found == "" {
		t.Fatal("restore.sh doesn't end sessions")
	}
	return strings.ReplaceAll(found, `\$`, `$`)
}

// restore.sh ends whatever was going on when the backup was made. It has to work with the tables of any version.
func TestIntegrationARestoreEndsSessions(t *testing.T) {
	t.Parallel()
	sql := afterRestoring(t)

	l := newLogin(t)
	d := dbtest.New(t)
	f := newFixtureOn(t, d.App, withLogin(t, l))
	f.owned()
	b := f.as("acme-member")
	b.back(l.visit(call(t, b.session().StartLink, &apiv1.StartLinkRequest{CurrentPassword: password}).GetUrl(), "sub-1", "x"))
	f.browser().start("/")
	f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`)
	f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'core', 'Core', '192.0.2.1', 'hq', 'lan'), ('acme', 'old', 'Old', '192.0.2.2', 'hq', 'lan')`)
	f.exec(`INSERT INTO infrastructure_snmp (org_id, infrastructure_device_id, credentials, version, port_health) VALUES ('acme', 'core', 'x', 'v2c', true), ('acme', 'old', 'x', 'v2c', false)`)
	const all = `SELECT concat_ws(' ', (SELECT count(*) > 0 FROM sessions), (SELECT count(*) > 0 FROM sign_on_links), (SELECT count(*) > 0 FROM sign_on_trips))`
	if got := f.text(all); got != "t t t" {
		t.Fatalf("before, there are %s", got)
	}
	if _, err := d.Owner(t).Exec(t.Context(), sql); err != nil {
		t.Fatal(err)
	}
	if got := f.text(all); got != "f f f" || b.who() != "" {
		t.Errorf("after it, there are %s, and somebody is %q", got, b.who())
	}
	if got := f.text(`SELECT string_agg(infrastructure_device_id, ' ') FROM infrastructure_snmp WHERE port_health`); got != "core" {
		t.Errorf("%q is asked how its ports are doing, want the one that was in the backup", got)
	}
	// A backup from before there was any of this.
	if _, err := dbtest.Empty(t).Owner(t).Exec(context.WithoutCancel(t.Context()), sql); err != nil {
		t.Errorf("without the tables: %v", err)
	}
}
