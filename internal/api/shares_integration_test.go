//go:build integration

package api

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// However much somebody does at the same time, everybody else can go on.
func TestIntegrationOneUserLeavesRoomForOthers(t *testing.T) {
	t.Parallel()
	f := newFixture(t, withIndex(newIndex(t)))
	f.organizations()
	var member user
	if err := f.pool.QueryRow(t.Context(), `SELECT org_id, user_id FROM users WHERE username = 'acme-member'`).Scan(&member.orgID, &member.id); err != nil {
		t.Fatal(err)
	}
	busy := func(s *shares, n int) {
		t.Helper()
		for range n {
			done, err := s.take(t.Context(), member)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(done)
		}
	}

	f.srv.exportWait = 50 * time.Millisecond
	busy(f.srv.ownExports, exportsEach)
	if got, _ := f.as("acme-member").download("", "csv", ""); got.status != http.StatusTooManyRequests || !strings.Contains(got.body, "your other exports") {
		t.Errorf("one export more than a user can have: %+v", got)
	}
	f.as("acme-admin").file("", "csv", "")

	f.srv.ownCalls = newShares(callsEach, 0)
	busy(f.srv.ownCalls, callsEach)
	_, err := f.as("acme-member").search().ListFilters(t.Context(), connect.NewRequest(&apiv1.ListFiltersRequest{}))
	wantCode(t, err, connect.CodeResourceExhausted, "one call more than a user can have")
	call(t, f.as("acme-admin").search().ListFilters, &apiv1.ListFiltersRequest{})
}
