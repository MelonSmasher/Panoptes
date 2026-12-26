//go:build integration

package notifier

import (
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Every channel hears a month and a week before a client secret ends, once each, and again for the next secret.
func TestIntegrationAClientSecretEnds(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t)) // it looks at the providers of all organizations
	n := w.notifier(t, &outside{})
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)
	n.cfg.Now = func() time.Time { return now }
	w.hook(t, "one")
	w.hook(t, "two")
	off := w.hook(t, "off")
	w.exec(t, `UPDATE notification_channels SET enabled = false WHERE channel_id = $1`, off.ID)
	add := func(id, ends, more string) {
		t.Helper()
		w.exec(t, `INSERT INTO sign_on_providers (org_id, provider_id, issuer, from_files, kind, name, config, secret) VALUES ('acme', $1, 'https://' || $1 || '.example.com', false, 'oidc', $1, jsonb_strip_nulls(jsonb_build_object('client_id', 'x', 'secret_ends', nullif($2, ''))), 'x')`, id, ends)
		if more != "" {
			w.exec(t, `UPDATE sign_on_providers SET `+more+` WHERE provider_id = $1`, id)
		}
	}
	add("Company", "2027-04-10", "")
	add("Endless", "", "")
	add("Turned-off", "2027-03-02", "off_since = now()")
	add("Deleted", "2027-03-02", "off_since = now(), removed_at = now(), secret = ''")
	step := func(what, day string, alerts string, change string) {
		t.Helper()
		var err error
		if now, err = time.Parse(time.DateOnly, day); err != nil {
			t.Fatal(err)
		}
		if change != "" {
			w.exec(t, change)
		}
		for range 2 {
			if err := n.tellOfSecrets(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		w.want(t, what, `SELECT count(*)::text FROM alerts`, alerts)
	}
	step("forty days before", "2027-03-01", "0", "")
	step("a month before", "2027-03-11", "2", "")
	step("two weeks before", "2027-03-27", "2", "")
	step("a week before", "2027-04-03", "4", "")
	step("the day after", "2027-04-11", "4", "")
	step("with a new secret", "2027-04-11", "4", `UPDATE sign_on_providers SET config = config || '{"secret_ends": "2027-10-01"}' WHERE provider_id = 'Company'`)
	step("a month before that one ends", "2027-09-02", "6", "")
	w.want(t, "who gets it", `SELECT count(DISTINCT channel_id)::text FROM alert_deliveries`, "2")
	w.want(t, "what they say", `SELECT DISTINCT (SELECT string_agg(p ->> 'text', '') FROM json_array_elements(content -> 'event' -> 'title') p) FROM alerts ORDER BY 1`,
		"The client secret of Company ends on 2027-04-10", "The client secret of Company ends on 2027-10-01")
	// Whoever has no channel hears of it as soon as there's one, also if it's over by then.
	w.exec(t, `UPDATE notification_channels SET enabled = false`)
	step("without a channel", "2027-09-25", "6", "")
	step("with one again", "2027-10-02", "7", `UPDATE notification_channels SET enabled = true WHERE name = 'one'`)
	w.want(t, "what it says", `SELECT string_agg(p ->> 'text', '') FROM json_array_elements((SELECT content -> 'event' -> 'title' FROM alerts ORDER BY created_at DESC LIMIT 1)) p`, "The client secret of Company ended on 2027-10-01")
}
