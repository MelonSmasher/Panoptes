//go:build integration

package api

import (
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Only the owner has devices deleted for good, once they've confirmed who they are. Any administrator stops it at once.
func TestIntegrationWhoHasDevicesDeleted(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.owned()
	owner, second := f.as("acme-admin"), f.as("second")
	set := func(age, hand *bool) *apiv1.SetDeletionRequest {
		return &apiv1.SetDeletionRequest{ByAge: age, ByHand: hand}
	}
	on, off := ptr(true), ptr(false)
	want := func(what string, age, hand bool) {
		t.Helper()
		got := call(t, second.settings().ForecastDeletion, &apiv1.ForecastDeletionRequest{})
		if got.GetByAge() != age || got.GetByHand() != hand {
			t.Errorf("%s: by age %v, by hand %v", what, got.GetByAge(), got.GetByHand())
		}
	}
	for what, r := range map[string]*apiv1.SetDeletionRequest{"by age": set(on, nil), "by hand": set(nil, on), "one on, and one off": set(on, off)} {
		refused(t, what+", by another administrator", second.settings().SetDeletion, r, connect.CodePermissionDenied, "only the owner")
	}
	refused(t, "by an editor", f.as("acme-member").settings().SetDeletion, set(off, off), connect.CodePermissionDenied, "")
	want("before anybody has turned it on", false, false)

	f.clock.advance(confirmedFor)
	_, err := owner.settings().SetDeletion(t.Context(), connect.NewRequest(set(on, nil)))
	if with, _ := asked(err); with != apiv1.ConfirmationNeeded_WITH_PASSWORD {
		t.Errorf("ten minutes after signing in: %v", err)
	}
	want("before they've confirmed it", false, false)
	call(t, owner.session().Confirm, &apiv1.ConfirmRequest{CurrentPassword: password})
	call(t, owner.settings().SetDeletion, set(nil, on))
	want("by hand", false, true)
	f.exec(`UPDATE deletion_settings SET kept_days = 900, randomized_days = 300`)
	call(t, owner.settings().SetDeletion, set(on, nil))
	want("both", true, true)

	f.clock.advance(time.Hour)
	call(t, second.settings().SetDeletion, set(off, nil))
	want("after another administrator has stopped it", false, true)
	call(t, second.settings().SetDeletion, set(off, nil)) // nothing changes
	if got := f.text(`SELECT kept_days || ' ' || randomized_days FROM deletion_settings`); got != "900 300" {
		t.Errorf("devices stay for %s days", got)
	}
	if got := f.text(`SELECT string_agg(actor_id || ' ' || action, ', ' ORDER BY at, action) FROM audit_log WHERE action LIKE '%devic%.o%'`); got != "acme-admin device_deletion.on, acme-admin old_devices.on, second old_devices.off" {
		t.Errorf("the log has %s", got)
	}
}

// Turning it on again has people told again before anything goes.
func TestIntegrationTurningDeletionOnStartsTheNotice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.owned()
	owner := f.as("acme-admin")
	announced := func() string {
		return f.text(`SELECT coalesce((SELECT (announced_at IS NOT NULL)::text FROM deletion_state WHERE org_id = 'acme'), 'never')`)
	}
	call(t, owner.settings().SetDeletion, &apiv1.SetDeletionRequest{ByAge: ptr(true)})
	f.exec(`INSERT INTO deletion_state (org_id, announced_at) VALUES ('acme', $1) ON CONFLICT (org_id) DO UPDATE SET announced_at = EXCLUDED.announced_at`, noon)
	call(t, owner.settings().SetDeletion, &apiv1.SetDeletionRequest{ByHand: ptr(true)})
	if got := announced(); got != "true" {
		t.Errorf("after the other switch, people were told: %s", got)
	}
	call(t, owner.settings().SetDeletion, &apiv1.SetDeletionRequest{ByAge: ptr(false)})
	call(t, owner.settings().SetDeletion, &apiv1.SetDeletionRequest{ByAge: ptr(true)})
	if got := announced(); got != "false" {
		t.Errorf("after turning it off and on, people were told: %s", got)
	}
}
