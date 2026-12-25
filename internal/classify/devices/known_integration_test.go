//go:build integration

package devices

import (
	"cmp"
	"fmt"
	"testing"

	"github.com/melonsmasher/panoptes/internal/classify"
)

func TestIntegrationKnownToBe(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	for i, d := range []struct {
		id, typ    string
		confidence float64
		chosen     string
		want       bool
		reasons    string // or one that's strong by itself
	}{
		{"server", classify.General, 0.95, "", true, ""},
		{"just", classify.General, 0.9, "", true, ""},
		{"guess", classify.General, 0.85, "", false, ""},
		{"camera", "webcam", 0.95, "", false, ""},
		{"nas", "storage-misc", 0.95, "", true, ""},
		{"said", "webcam", 0.95, "storage-misc", true, ""},
		{"said-otherwise", classify.General, 0.95, "printer", false, ""},
		{"unknown", "", 0, "", false, ""},
		{"two-guesses", classify.General, 0.91, "", false, `[{"rule": "a", "type": "general purpose", "strength": 0.7}, {"rule": "b", "type": "general purpose", "strength": 0.7}]`},
		{"overruled", classify.General, 0.91, "", false, `[{"rule": "a", "type": "general purpose", "strength": 0.95, "overruled": true}, {"rule": "b", "type": "general purpose", "strength": 0.7}]`},
		{"for-another", classify.General, 0.91, "", false, `[{"rule": "a", "type": "webcam", "strength": 0.95}]`},
	} {
		w.device(d.id, i+1, "Example")
		w.exec(`DELETE FROM device_types WHERE device_id = $1`, d.id)
		if d.typ != "" {
			w.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', $1, $2, $3, 'r', $4::text::jsonb, 1, now())`, d.id, d.typ, d.confidence,
				cmp.Or(d.reasons, fmt.Sprintf(`[{"rule": "r", "type": %q, "strength": 0.85}]`, d.typ)))
		}
		if d.chosen != "" {
			w.exec(`INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ('acme', $1, $2, 'u1', now())`, d.id, d.chosen)
		}
		got, err := KnownToBe(t.Context(), w.pool, "acme", d.id, classify.General, "storage-misc")
		if err != nil || got != d.want {
			t.Errorf("%s is known to be a computer or a NAS: %t, %v", d.id, got, err)
		}
	}
	if got, err := KnownToBe(t.Context(), w.pool, "acme", "nobody", classify.General); err != nil || got {
		t.Errorf("a device that isn't there: %t, %v", got, err)
	}
}
