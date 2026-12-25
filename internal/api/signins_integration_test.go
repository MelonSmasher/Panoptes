//go:build integration

package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

// logOf is what's in the log of an organization, the oldest first. Whatever goes on in the background is
// waited for.
func (f *fixture) logOf(org string) []string {
	f.t.Helper()
	f.srv.unfinished.Wait()
	rows, _ := f.pool.Query(f.t.Context(), `SELECT concat_ws(' ', actor_kind, nullif(actor_id, ''), nullif(client, ''), action, nullif(object_id, ''), nullif(object_name, ''), nullif(details::text, '{}'))
		FROM audit_log WHERE org_id = $1 ORDER BY at, entry_id`, org)
	all, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		f.t.Fatal(err)
	}
	return all
}

func TestIntegrationSignInsAreLogged(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('acme', 'ACME')`)
	hash, err := newPasswords(cheap).hash(t.Context(), password)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash, disabled_at) VALUES ('acme', 'u1', 'Kim', 'member', $1, NULL), ('acme', 'u2', 'former', 'member', $1, now()), ('acme', 'u3', 'alma', 'member', $1, NULL)`, hash)
	b := f.browser()
	try := func(name, with string, code connect.Code) {
		t.Helper()
		if _, err := b.signIn(name, with); connect.CodeOf(err) != code && (code != 0 || err != nil) {
			t.Fatalf("signing in as %q: %v, want %v", name, err, code)
		}
	}
	try("KIM", password, 0)
	try("kim", "not the password", connect.CodeUnauthenticated)
	try("my secret password", "", connect.CodeUnauthenticated) // in the wrong field
	try("former", password, connect.CodeUnauthenticated)
	const signedIn, wrong, stranger = "user u1 127.0.0.1 user.signed_in u1 Kim", "nobody 127.0.0.1 user.sign_in_failed u1 Kim", "nobody 127.0.0.1 user.sign_in_failed"
	want := []string{signedIn, wrong, stranger, stranger}
	if got := f.logOf("acme"); !slices.Equal(got, want) {
		t.Fatalf("the log has\n%s", strings.Join(got, "\n"))
	}

	// Somebody keeps on trying. Ten an hour from an address are in the log. The rest is counted.
	kim, unknown := 0, 0
	for range 20 {
		f.clock.advance(time.Minute)
		try("kim", "x", connect.CodeUnauthenticated)
		try("nobody", "x", connect.CodeUnauthenticated)
	}
	refusedTries := 0
	for range 40 {
		if _, err := b.signIn("alma", "x"); connect.CodeOf(err) == connect.CodeResourceExhausted {
			refusedTries++
		}
	}
	for _, l := range f.logOf("acme")[4:] {
		switch l {
		case wrong:
			kim++
		case stranger:
			unknown++
		default:
			t.Errorf("there's %s", l)
		}
	}
	if n := kim + unknown; n < 10-3 || n > 10-3+3 { // three were there before, and three came back in 20 minutes
		t.Errorf("%d of the tries are in the log", n)
	}
	before := len(f.logOf("acme"))
	if err := f.srv.tellOfFailed(t.Context()); err != nil {
		t.Fatal(err)
	}
	want = []string{
		fmt.Sprintf(`nobody user.sign_in_failed {"more": "%d", "not_checked": "%d"}`, 20-unknown, refusedTries),
		fmt.Sprintf(`nobody user.sign_in_failed u1 Kim {"more": "%d"}`, 20-kim),
		fmt.Sprintf(`nobody user.sign_in_failed u3 alma {"more": "%d"}`, 40-refusedTries),
	}
	if got := f.logOf("acme")[before:]; !slices.Equal(got, want) {
		t.Errorf("the hour's rows are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	before = len(f.logOf("acme"))
	if err := f.srv.tellOfFailed(t.Context()); err != nil || len(f.logOf("acme")) != before {
		t.Errorf("without any more, there's another row, or %v", err)
	}
	for _, l := range f.logOf("acme") {
		if strings.Contains(l, "secret") || strings.Contains(l, "former") {
			t.Errorf("the log says what somebody typed: %s", l)
		}
	}

	// With several organizations, nobody knows whose they are. Those of a user are the user's.
	f.exec(`INSERT INTO organizations (org_id, name) VALUES ('other', 'Other')`)
	f.clock.advance(2 * time.Hour)
	try("nobody", "x", connect.CodeUnauthenticated)
	try("kim", "x", connect.CodeUnauthenticated)
	if got := f.logOf("acme")[before:]; !slices.Equal(got, []string{wrong}) || len(f.logOf("other")) != 0 {
		t.Errorf("with two organizations, there's %q", got)
	}
}

// Signing in is fine once a minute, but not more often than that for hours.
func TestIntegrationSigningInTooOften(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.browser()
	for i := range 60 {
		if _, err := b.signIn("acme-member", password); err != nil {
			t.Fatalf("the time number %d: %v", i+1, err)
		}
	}
	if _, err := b.signIn("acme-member", password); connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Errorf("the 61st time: %v", err)
	}
	f.as("acme-admin") // somebody else can
	f.clock.advance(time.Minute)
	if _, err := b.signIn("acme-member", password); err != nil {
		t.Errorf("a minute later: %v", err)
	}
	if n := len(f.logOf("acme")); n != 62 {
		t.Errorf("the log has %d rows", n)
	}
}

func TestIntegrationExportsAreLogged(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	s := newStage(t, withIndex(x))
	x.store(
		indexer.Device{Key: indexer.Key{OrgID: "acme", DeviceID: "one"}, Version: 1, FirstSeen: noon, LastSeen: noon},
		indexer.Device{Key: indexer.Key{OrgID: "acme", DeviceID: "two"}, Version: 1, FirstSeen: noon, LastSeen: noon},
	)
	s.entries()
	b := s.admin
	b.file("-status:stale", "csv", "device")
	b.file("", "json", "service")
	want := []string{`export.made export  "" {"per": "device", "format": "csv", "devices": "2"}`, `export.made export  "" {"per": "service", "format": "json", "devices": "2"}`}
	if got := s.entries(); !slices.Equal(got, want) {
		t.Errorf("the log has\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if got, err := b.download("port:", "csv", "device"); err != nil || got.status != http.StatusBadRequest || len(s.entries()) != 0 {
		t.Errorf("a broken query: %+v, %v", got, err)
	}
	// Without a row, nothing leaves.
	s.withoutLog(func() {
		got, err := b.download("", "csv", "device")
		if err != nil || got.status != http.StatusServiceUnavailable || strings.Contains(got.body, "device_id") || !strings.Contains(got.body, "log of changes") {
			t.Errorf("without a log, an export has %d and %q, %v", got.status, got.body, err)
		}
	})
	for range 27 { // the broken query was none
		b.file("", "csv", "device")
	}
	if got, err := b.download("", "csv", "device"); err != nil || got.status != http.StatusTooManyRequests {
		t.Errorf("the 31st in an hour: %+v, %v", got, err)
	}
	s.as("acme-member").file("", "csv", "device") // somebody else can
}
