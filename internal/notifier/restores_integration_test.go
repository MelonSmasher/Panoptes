//go:build integration

package notifier

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

// After a restore, every channel sends something, whatever it's subscribed to, and once.
func TestIntegrationAfterARestore(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	one, two, off := w.hook(t, "one"), w.hook(t, "two"), w.hook(t, "off")
	w.exec(t, `UPDATE notification_channels SET enabled = false WHERE channel_id = $1`, off.ID)
	w.exec(t, `INSERT INTO organizations (org_id, name) VALUES ('empty', 'Nobody')`)
	if err := n.tellOfRestores(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "without a restore", `SELECT alert_id FROM alerts`)

	// As restore.sh does it, and twice in a row before the notifier runs.
	owner, err := pgx.Connect(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()
	for i, made := range []string{"20260131T023000Z", "20270114T023000Z"} {
		if _, err := owner.Exec(t.Context(), `INSERT INTO restores (org_id, restored_at, backup_from) SELECT org_id, $1, $2::text::timestamptz FROM organizations`,
			w.clock().Add(time.Duration(i)*time.Minute), made); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := n.tellOfRestores(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	w.want(t, "who gets it", `SELECT channel_id || ' ' || type FROM alert_deliveries JOIN alerts USING (org_id, alert_id) ORDER BY 1`, slices.Sorted(slices.Values([]string{one.ID + " alert", two.ID + " alert"}))...)
	w.want(t, "what it says", `SELECT DISTINCT content -> 'title' -> 0 ->> 'text' FROM alerts`, "Restored from a backup of 2027-01-14 02:30 UTC. This channel works.")
	w.want(t, "that revoked keys work again", `SELECT count(*) > 0 FROM alerts WHERE content::text LIKE '%people, channels and keys are back%'`, "true")
	w.want(t, "what's left", `SELECT org_id FROM restores WHERE told_at IS NULL`)

	// It isn't given up at the first try, unlike a test message: right after a start, not everything is
	// there yet. And what's wrong with a channel shows there.
	o.answer = func(context.Context, *channel.Channel, string, *alert.Alert) (int, error) {
		return 0, &outbound.Failure{Reason: "the connection isn't up yet", Down: true}
	}
	w.step(t, n)
	w.want(t, "after a failure", `SELECT DISTINCT state FROM alert_deliveries`, "waiting")
	w.want(t, "the channels", `SELECT DISTINCT failing_since IS NOT NULL FROM notification_channel_health`, "true")
	o.answer = nil
	w.pass(time.Hour)
	w.step(t, n)
	w.want(t, "later", `SELECT DISTINCT state FROM alert_deliveries`, "delivered")
	if text := n.aboutRestore(restored{}).Plain(0); !strings.Contains(text, "/monitor/channels") {
		t.Errorf("it doesn't lead anywhere:\n%s", text)
	}
}
