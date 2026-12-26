//go:build integration

package api

import (
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) saved() apiv1connect.SavedSearchServiceClient {
	return apiv1connect.NewSavedSearchServiceClient(b, b.f.web.URL)
}

// savedNames lists what somebody sees, with a star at what they can change.
func (b *browser) savedNames() string {
	b.f.t.Helper()
	var names []string
	for _, s := range call(b.f.t, b.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches() {
		name := s.GetSettings().GetName()
		if s.GetEditable() {
			name += "*"
		}
		names = append(names, name)
	}
	return strings.Join(names, ", ")
}

func TestIntegrationSavedSearches(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	f.exec(`INSERT INTO users (org_id, user_id, username, role, password_hash) SELECT org_id, 'kim', 'kim', role, password_hash FROM users WHERE user_id = 'acme-member'`)
	sam, kim, admin, other := f.as("acme-member"), f.as("kim"), f.as("acme-admin"), f.as("other-admin")
	save := func(b *browser, name, query string, shared bool) *apiv1.SavedSearch {
		t.Helper()
		return call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: name, Query: query, Shared: shared}}).GetSearch()
	}
	own := save(sam, " Mine ", " port:22 ", false)
	if own.GetSettings().GetName() != "Mine" || own.GetSettings().GetQuery() != "port:22" || own.GetNormalized() != "port:22 last_seen:<30d" ||
		own.GetOwner().GetName() != "acme-member" || !own.GetEditable() || own.GetProblem() != "" {
		t.Errorf("the search is %v", own)
	}
	shared := save(sam, "Everyone's", "port:80", true)
	save(kim, "mine", "port:23", false) // nobody else's private names are in the way
	for b, want := range map[*browser]string{sam: "Everyone's*, Mine*", kim: "Everyone's, mine*", admin: "Everyone's*", other: ""} {
		if got := b.savedNames(); got != want {
			t.Errorf("somebody sees %q, want %q", got, want)
		}
	}

	create, update, remove := sam.saved().CreateSavedSearch, kim.saved().UpdateSavedSearch, kim.saved().DeleteSavedSearch
	set := func(change func(*apiv1.SavedSearchSettings)) *apiv1.SavedSearchSettings {
		s := &apiv1.SavedSearchSettings{Name: "x", Query: "port:1"}
		change(s)
		return s
	}
	for what, tt := range map[string]struct {
		settings *apiv1.SavedSearchSettings
		code     connect.Code
		says     string
	}{
		"no name":                    {set(func(s *apiv1.SavedSearchSettings) { s.Name = "" }), connect.CodeInvalidArgument, "a name"},
		"a mistake in the query":     {set(func(s *apiv1.SavedSearchSettings) { s.Query = "port:x" }), connect.CodeInvalidArgument, "port"},
		"a description of two lines": {set(func(s *apiv1.SavedSearchSettings) { s.Description = "a\nb" }), connect.CodeInvalidArgument, "one line"},
		"one's own name again":       {set(func(s *apiv1.SavedSearchSettings) { s.Name = "MINE" }), connect.CodeAlreadyExists, "MINE"},
		"a shared name again":        {set(func(s *apiv1.SavedSearchSettings) { s.Name, s.Shared = "everyone's", true }), connect.CodeAlreadyExists, "everyone's"},
	} {
		refused(t, what, create, &apiv1.CreateSavedSearchRequest{Settings: tt.settings}, tt.code, tt.says)
	}
	good := set(func(*apiv1.SavedSearchSettings) {})
	refused(t, "changing somebody's shared one", update, &apiv1.UpdateSavedSearchRequest{SavedSearchId: shared.GetSavedSearchId(), Settings: good}, connect.CodePermissionDenied, "save a copy")
	refused(t, "deleting somebody's shared one", remove, &apiv1.DeleteSavedSearchRequest{SavedSearchId: shared.GetSavedSearchId()}, connect.CodePermissionDenied, "")
	refused(t, "changing somebody's private one", update, &apiv1.UpdateSavedSearchRequest{SavedSearchId: own.GetSavedSearchId(), Settings: good}, connect.CodeNotFound, "")
	refused(t, "an administrator, too", admin.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: own.GetSavedSearchId()}, connect.CodeNotFound, "")
	refused(t, "another organization's", other.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: shared.GetSavedSearchId()}, connect.CodeNotFound, "")
	refused(t, "nothing in particular", remove, &apiv1.DeleteSavedSearchRequest{}, connect.CodeNotFound, "")

	// An administrator can change what's shared, but not take it for themselves.
	change := func(b *browser, s *apiv1.SavedSearchSettings) (*apiv1.SavedSearch, error) {
		resp, err := b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{SavedSearchId: shared.GetSavedSearchId(), Settings: s}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetSearch(), nil
	}
	_, err := change(admin, set(func(s *apiv1.SavedSearchSettings) { s.Name = "Web" }))
	wantCode(t, err, connect.CodePermissionDenied, "an administrator who stops sharing it")
	got, err := change(admin, set(func(s *apiv1.SavedSearchSettings) {
		s.Name, s.Query, s.Shared, s.Tile = "Web", "port:80,443", true, true
	}))
	if err != nil || got.GetOwner().GetName() != "acme-member" || !got.GetSettings().GetTile() || got.GetNormalized() != "port:80,443 last_seen:<30d" {
		t.Errorf("then it's %v, %v", got, err)
	}
	if _, err = change(sam, set(func(s *apiv1.SavedSearchSettings) { s.Name = "Web" })); err != nil || kim.savedNames() != "mine*" {
		t.Errorf("after it isn't shared any more, others see %q, %v", kim.savedNames(), err)
	}
	call(t, sam.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: shared.GetSavedSearchId()})
	if got := sam.savedNames(); got != "Mine*" {
		t.Errorf("after deleting it, there's %q", got)
	}
}

// An alert rule is an administrator's. Whoever owns the search that it uses can't silence it.
func TestIntegrationSavedSearchOfAnAlertRule(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	sam, admin := f.as("acme-member"), f.as("acme-admin")
	s := call(t, sam.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: "Telnet", Query: "port:23", Shared: true}}).GetSearch()
	change := func(b *browser, name, query string) (*apiv1.SavedSearch, error) {
		resp, err := b.saved().UpdateSavedSearch(t.Context(), connect.NewRequest(&apiv1.UpdateSavedSearchRequest{
			SavedSearchId: s.GetSavedSearchId(), Settings: &apiv1.SavedSearchSettings{Name: name, Description: "about " + name, Query: query, Shared: true},
		}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetSearch(), nil
	}
	is := func(when, name, normalized string) {
		t.Helper()
		got := call(t, sam.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches()
		if len(got) != 1 || got[0].GetSettings().GetName() != name || got[0].GetNormalized() != normalized+" last_seen:<30d" {
			t.Errorf("%s, it's %v", when, got)
		}
	}
	if _, err := change(sam, "Telnet", "port:23,2323"); err != nil {
		t.Errorf("before there's a rule: %v", err)
	}
	f.exec(`INSERT INTO alert_rules (org_id, rule_id, name, search_id, mode, enabled, created_at, updated_at) VALUES ('acme', 'r1', 'Telnet', $1, 'new', false, $2, $2)`, s.GetSavedSearchId(), noon)

	_, err := change(sam, "Telnet", "port:9")
	wantCode(t, err, connect.CodePermissionDenied, "the owner who changes what the rule finds")
	if err == nil || !strings.Contains(err.Error(), "alert rule") || !strings.Contains(err.Error(), "save a copy") {
		t.Errorf("the error is %v", err)
	}
	is("after that", "Telnet", "port:23,2323")
	if _, err := change(sam, "Old logins", "port:23,2323"); err != nil {
		t.Errorf("the owner can't change the name: %v", err)
	}
	trouble := func(when, want string) {
		t.Helper()
		var got string
		if err := f.pool.QueryRow(t.Context(), `SELECT problem || CASE WHEN tried_at IS NULL THEN ', to be tried' ELSE '' END FROM alert_rules`).Scan(&got); err != nil || got != want {
			t.Errorf("%s, the rule says %q, %v, want %q", when, got, err, want)
		}
	}
	f.exec(`UPDATE alert_rules SET problem = 'too late', tried_at = $1`, noon)
	if _, err := change(sam, "Old logins", " port:23,2323  "); err != nil {
		t.Errorf("a space more makes a difference: %v", err)
	}
	// It says the same, but what's written in it is only right for the settings of that time.
	f.srv.cfg.WindowDays = 7
	if _, err := change(sam, "Old logins", "port:23,2323"); err != nil {
		t.Errorf("after a change of the settings, the owner can't save it: %v", err)
	}
	is("after another name", "Old logins", "port:23,2323")
	trouble("after another name", "too late")
	f.srv.cfg.WindowDays = 30
	if _, err := change(admin, "Old logins", "port:23"); err != nil {
		t.Errorf("an administrator can't change the query: %v", err)
	}
	is("after an administrator changed it", "Old logins", "port:23")
	trouble("after another query", ", to be tried")
	f.exec(`DELETE FROM alert_rules`)
	if _, err := change(sam, "Old logins", "port:9"); err != nil {
		t.Errorf("after the rule is gone: %v", err)
	}
}

// Renaming a search doesn't change what it finds, whatever has become of the settings.
func TestIntegrationSavedSearchesSurviveSettings(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	b := f.as("acme-member")
	s := call(t, b.saved().CreateSavedSearch, &apiv1.CreateSavedSearchRequest{Settings: &apiv1.SavedSearchSettings{Name: "a", Query: "port:22"}}).GetSearch()
	f.srv.cfg.WindowDays = 7
	s.Settings.Name = "b"
	got := call(t, b.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: s.GetSavedSearchId(), Settings: s.GetSettings()}).GetSearch()
	if got.GetNormalized() != "port:22 last_seen:<30d" || got.GetSettings().GetName() != "b" {
		t.Errorf("it's %v now", got)
	}
	s.Settings.Query = "port:23"
	got = call(t, b.saved().UpdateSavedSearch, &apiv1.UpdateSavedSearchRequest{SavedSearchId: s.GetSavedSearchId(), Settings: s.GetSettings()}).GetSearch()
	if got.GetNormalized() != "port:23 last_seen:<7d" {
		t.Errorf("with another query, it's %v", got)
	}
	// A filter that's gone since.
	f.exec(`UPDATE saved_searches SET normalized = 'gopher:yes'`)
	if got := call(t, b.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches(); len(got) != 1 || !strings.Contains(got[0].GetProblem(), "gopher") {
		t.Errorf("the searches are %v, want one with a problem", got)
	}
}

func TestIntegrationFirstSearchesAreAddedOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.organizations()
	count := func() (n int) {
		t.Helper()
		if err := f.pool.QueryRow(t.Context(), `SELECT count(*) FROM saved_searches WHERE org_id = 'acme' AND shared AND owner_id IS NULL`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := f.srv.addSearches(t.Context()); err != nil {
		t.Fatal(err)
	}
	n := count()
	if n == 0 {
		t.Fatal("no searches were added")
	}
	admin := f.as("acme-admin")
	list := call(t, admin.saved().ListSavedSearches, &apiv1.ListSavedSearchesRequest{}).GetSearches()
	gone := slices.IndexFunc(list, func(s *apiv1.SavedSearch) bool { return s.GetSettings().GetName() == "Gone" })
	if gone < 0 || !list[gone].GetSettings().GetTile() || list[gone].GetNormalized() != "status:stale" || list[gone].GetOwner() != nil {
		t.Fatalf("the searches are %v", list)
	}
	call(t, admin.saved().DeleteSavedSearch, &apiv1.DeleteSavedSearchRequest{SavedSearchId: list[gone].GetSavedSearchId()})
	if err := f.srv.addSearches(t.Context()); err != nil {
		t.Fatal(err)
	}
	if left := count(); left != n-1 {
		t.Errorf("%d searches are there, want %d: a deleted one came back", left, n-1)
	}
	if list[0].GetEditable() && f.as("acme-member").savedNames() == "" {
		t.Error("a member doesn't see them")
	}
}
