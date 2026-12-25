//go:build integration

package api

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) audit() apiv1connect.AuditServiceClient {
	return apiv1connect.NewAuditServiceClient(b, b.f.web.URL)
}

func TestIntegrationReadingTheLog(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "part", "dev")
	base := noon.Add(-time.Hour)
	row := func(org, id string, minute int, kind, actor, client, action, object, name, details string) {
		f.exec(`INSERT INTO audit_log (org_id, entry_id, at, actor_kind, actor_id, client, action, object_kind, object_id, object_name, details) VALUES ($1, $2, $3, $4, $5, $6, $7, split_part($7, '.', 1), $8, $9, $10)`,
			org, id, base.Add(time.Duration(minute)*time.Minute), kind, actor, client, action, object, name, details)
	}
	row("acme", "e1", 0, "user", "acme-admin", "192.0.2.1", "user.role_changed", "acme-member", "acme-member", `{"role": ["viewer", "member"]}`)
	row("acme", "e2", 1, "host", "", "", "user.made_owner", "acme-admin", "acme-admin", `{"before": "somebody"}`)
	row("acme", "e3", 2, "nobody", "", "2001:db8::/64", "user.sign_in_failed", "", "", `{}`)
	row("acme", "e4", 3, "user", "acme-member", "192.0.2.2", "device.changed", "part", "Till", `{"tags": {"added": 2, "removed": 1}, "notes": true}`)
	// Two at the same moment, and somebody who isn't there any more.
	row("acme", "e6", 3, "user", "long-gone", "192.0.2.3", "device.changed", "dev", "", `{"name": ["", "Till"]}`)
	row("acme", "e5", 3, "user", "acme-member", "192.0.2.2", "site.created", "s", "Annex", `{"name": "Annex"}`)
	row("other", "x1", 3, "user", "other-admin", "192.0.2.2", "site.created", "s", "Secret", `{"name": "Secret"}`)

	admin := f.as("acme-admin").audit()
	list := func(r *apiv1.ListAuditEntriesRequest) *apiv1.ListAuditEntriesResponse {
		t.Helper()
		if r.GetUntil() == nil {
			r.Until = timestamppb.New(noon) // signing in is in there too
		}
		return call(t, admin.ListAuditEntries, r)
	}
	ids := func(r *apiv1.ListAuditEntriesResponse) string {
		var out []string
		for _, e := range r.GetEntries() {
			out = append(out, e.GetEntryId())
		}
		return strings.Join(out, " ")
	}
	at := func(minute int) *timestamppb.Timestamp {
		return timestamppb.New(base.Add(time.Duration(minute) * time.Minute))
	}
	change := func(name, before, after string) *apiv1.AuditEntry_Detail {
		return &apiv1.AuditEntry_Detail{Name: name, What: &apiv1.AuditEntry_Detail_Change{Change: &apiv1.AuditEntry_Change{Before: before, After: after}}}
	}
	value := func(name, is string) *apiv1.AuditEntry_Detail {
		return &apiv1.AuditEntry_Detail{Name: name, What: &apiv1.AuditEntry_Detail_Value{Value: is}}
	}
	got := list(&apiv1.ListAuditEntriesRequest{})
	want := []*apiv1.AuditEntry{
		{EntryId: "e6", At: at(3), By: apiv1.AuditEntry_BY_USER, User: &apiv1.Named{Id: "long-gone"}, From: "192.0.2.3", Action: "device.changed", ObjectId: "dev", Details: []*apiv1.AuditEntry_Detail{change("name", "", "Till")}},
		{EntryId: "e5", At: at(3), By: apiv1.AuditEntry_BY_USER, User: &apiv1.Named{Id: "acme-member", Name: "acme-member"}, From: "192.0.2.2", Action: "site.created", ObjectId: "s", ObjectName: "Annex", Details: []*apiv1.AuditEntry_Detail{value("name", "Annex")}},
		{EntryId: "e4", At: at(3), By: apiv1.AuditEntry_BY_USER, User: &apiv1.Named{Id: "acme-member", Name: "acme-member"}, From: "192.0.2.2", Action: "device.changed", ObjectId: "part", ObjectName: "Till", Details: []*apiv1.AuditEntry_Detail{
			{Name: "notes", What: &apiv1.AuditEntry_Detail_Changed{Changed: true}}, {Name: "tags", What: &apiv1.AuditEntry_Detail_Count{Count: &apiv1.AuditEntry_Count{Added: 2, Removed: 1}}},
		}},
		{EntryId: "e3", At: at(2), By: apiv1.AuditEntry_BY_NOBODY, From: "2001:db8::/64", Action: "user.sign_in_failed"},
		{EntryId: "e2", At: at(1), By: apiv1.AuditEntry_BY_HOST, Action: "user.made_owner", ObjectId: "acme-admin", ObjectName: "acme-admin", Details: []*apiv1.AuditEntry_Detail{value("before", "somebody")}},
		{EntryId: "e1", At: at(0), By: apiv1.AuditEntry_BY_USER, User: &apiv1.Named{Id: "acme-admin", Name: "acme-admin"}, From: "192.0.2.1", Action: "user.role_changed", ObjectId: "acme-member", ObjectName: "acme-member", Details: []*apiv1.AuditEntry_Detail{change("role", "viewer", "member")}},
	}
	if diff := cmp.Diff(want, got.GetEntries(), protocmp.Transform()); diff != "" || got.GetNextCursor() != "" || !slices.Equal(got.GetActions(), auditActions) {
		t.Errorf("the log (-want +got):\n%s\n%v", diff, got.GetActions())
	}

	for want, r := range map[string]*apiv1.ListAuditEntriesRequest{
		"e5 e4": {UserId: "acme-member"}, "e6 e4": {Kind: "device", ObjectId: "dev"}, "e4": {Kind: "device", ObjectId: "part"}, "e3 e2 e1": {Kind: "user"}, "e1": {Kind: "user", ObjectId: "acme-member"},
		"e5 e1": {Actions: []string{"site.created", "user.role_changed"}}, "e3 e2": {From: at(1), Until: at(3)}, "": {UserId: "other-admin"},
	} {
		if got := ids(list(r)); got != want {
			t.Errorf("%v finds %q, want %q", r, got, want)
		}
	}
	// Page by page, each is there once.
	for size := uint32(1); size <= 6; size++ {
		var pages []string
		cursor := ""
		for {
			p := list(&apiv1.ListAuditEntriesRequest{PageSize: size, Cursor: cursor})
			pages = append(pages, ids(p))
			if cursor = p.GetNextCursor(); cursor == "" {
				break
			}
		}
		if got := strings.Join(pages, " "); got != "e6 e5 e4 e3 e2 e1" {
			t.Errorf("%d at a time: %q", size, pages)
		}
	}
	refused(t, "a member", f.as("acme-member").audit().ListAuditEntries, &apiv1.ListAuditEntriesRequest{}, connect.CodePermissionDenied, "")
	refused(t, "an ID of nothing", admin.ListAuditEntries, &apiv1.ListAuditEntriesRequest{ObjectId: "dev"}, connect.CodeInvalidArgument, "kind")
	refused(t, "a cursor", admin.ListAuditEntries, &apiv1.ListAuditEntriesRequest{Cursor: "x"}, connect.CodeInvalidArgument, "cursor")
	refused(t, "too much", admin.ListAuditEntries, &apiv1.ListAuditEntriesRequest{Actions: make([]string, 101)}, connect.CodeInvalidArgument, "100")
}

// Whatever the changes write, the page can show: every detail is of one of the kinds that there are.
func TestIntegrationTheLogCanBeRead(t *testing.T) {
	t.Parallel()
	s := newStage(t)
	s.delivers()
	for _, name := range inOrder() {
		s.try(s.admin, name)
	}
	b := s.as("second").audit()
	n := 0
	for cursor := ""; ; {
		p := call(t, b.ListAuditEntries, &apiv1.ListAuditEntriesRequest{PageSize: 7, Cursor: cursor})
		for _, e := range p.GetEntries() {
			n++
			if !slices.Contains(p.GetActions(), e.GetAction()) || e.GetBy() != apiv1.AuditEntry_BY_USER || e.GetUser().GetName() == "" || e.GetFrom() != "127.0.0.1" {
				t.Errorf("there's %v", e)
			}
			for _, d := range e.GetDetails() {
				if fmt.Sprint(d.GetWhat()) == "" || d.GetWhat() == nil || d.GetName() == "" {
					t.Errorf("%s has the detail %v", e.GetAction(), d)
				}
			}
		}
		if cursor = p.GetNextCursor(); cursor == "" {
			break
		}
	}
	var all int
	if err := s.pool.QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE org_id = 'acme'`).Scan(&all); err != nil || n != all || n < len(changesToTry) {
		t.Errorf("%d entries on the pages, and %d in the table, %v", n, all, err)
	}
}
