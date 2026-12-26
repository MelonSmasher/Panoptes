package devices

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// clue says where a piece of evidence is stored, so that whoever shows a fact can say how old that is by now. It isn't
// stored with the fact, because nobody looks at the device again if it only says the same once more.
type clue struct {
	Space string `json:"space,omitempty"`

	// A port that a worker found open.
	IP        string `json:"ip,omitempty"`
	Transport string `json:"transport,omitempty"`
	Port      int    `json:"port,omitempty"`

	// Something that it announced: the key of device_announcements.
	MAC  string `json:"mac,omitempty"`
	Kind string `json:"kind,omitempty"`
	Name string `json:"name,omitempty"`
}

func (c clue) String() string {
	b, _ := json.Marshal(c) // it's only text and a number
	return string(b)
}

// placeOf splits a fact's clue into what sort it is and where it is.
func placeOf(from string) (sort, place string) {
	var c clue
	switch {
	case !strings.HasPrefix(from, "{") || json.Unmarshal([]byte(from), &c) != nil:
		return from, "{}"
	case c.IP != "":
		return "port", from
	}
	return "announcement", from
}

// writeFacts stores what's known about a device besides its type, and forgets what isn't any more.
func writeFacts(ctx context.Context, tx *inventory.Tx, j job, facts []classify.Fact) error {
	kept := make([]string, 0, len(facts))
	changed := false
	for _, f := range facts {
		kept = append(kept, f.Fact)
		reasons, err := json.Marshal(printableReasons(f.Reasons))
		if err != nil {
			return err
		}
		several := f.Several
		if several == nil {
			several = []string{}
		}
		for i := range several {
			several[i] = printable(several[i])
		}
		sort, place := placeOf(f.Clue)
		// The search index only has what's shown of it.
		var shown bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_facts WHERE org_id = $1 AND device_id = $2 AND fact = $3 AND (value, several, probably, version) = ($4, $5, $6, $7)
 AND (fact NOT IN ('os','firmware') OR rule=$8))`,
			j.org, j.id, f.Fact, printable(f.Value), several, f.Probably, printable(f.Version), f.Rule).Scan(&shown); err != nil {
			return err
		}
		changed = changed || !shown
		if _, err := tx.Exec(ctx, `
			INSERT INTO device_facts AS o (org_id, device_id, fact, value, several, confidence, probably, version, built_on, built_on_version, clue, place, rule, reasons)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
			ON CONFLICT (org_id, device_id, fact) DO UPDATE SET value = EXCLUDED.value, several = EXCLUDED.several, confidence = EXCLUDED.confidence, probably = EXCLUDED.probably,
				version = EXCLUDED.version, built_on = EXCLUDED.built_on, built_on_version = EXCLUDED.built_on_version, clue = EXCLUDED.clue, place = EXCLUDED.place, rule = EXCLUDED.rule, reasons = EXCLUDED.reasons
			WHERE (o.value, o.several, o.confidence, o.probably, o.version, o.built_on, o.built_on_version, o.clue, o.place, o.rule, o.reasons) IS DISTINCT FROM
				(EXCLUDED.value, EXCLUDED.several, EXCLUDED.confidence, EXCLUDED.probably, EXCLUDED.version, EXCLUDED.built_on, EXCLUDED.built_on_version, EXCLUDED.clue, EXCLUDED.place, EXCLUDED.rule, EXCLUDED.reasons)`,
			j.org, j.id, f.Fact, printable(f.Value), several, float32(f.Confidence), f.Probably, printable(f.Version), f.On, printable(f.OnVersion), sort, place, f.Rule, reasons); err != nil {
			return err
		}
	}
	gone, err := tx.Exec(ctx, `DELETE FROM device_facts WHERE org_id = $1 AND device_id = $2 AND fact <> ALL ($3)`, j.org, j.id, kept)
	if err != nil {
		return err
	}
	if changed || gone.RowsAffected() > 0 {
		tx.Touch(j.id)
	}
	return nil
}

func printableReasons(all []classify.FactReason) []classify.FactReason {
	all = slices.Clone(all[:min(len(all), maxReasons)])
	for i := range all {
		all[i].Says = printable(all[i].Says)
	}
	return all
}

// units reads what a polled device is made of: every whole one of a stack, or the only one.
func units(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID) ([]classify.Unit, error) {
	rows, _ := tx.Query(ctx, `
		SELECT u.model, u.software_version, u.description, coalesce(s.object_id, '') FROM infrastructure_units u JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
		LEFT JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
		WHERE i.org_id = $1 AND i.device_id = $2 AND u.class = 'chassis' ORDER BY i.infrastructure_device_id, u.unit LIMIT 200`, org, id)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (u classify.Unit, err error) {
		var model, description, objectID string
		err = row.Scan(&model, &u.Software, &description, &objectID)
		u.Model, u.Part = classify.UnitModel(objectID, model, description)
		return u, err
	})
	if err != nil {
		return nil, err
	}
	// A storage box that's read by itself has no units, but it can have said what it is at a place of its maker's own.
	rows, _ = tx.Query(ctx, `SELECT said_model, said_version FROM single_approvals WHERE org_id = $1 AND device_id = $2 AND said_version <> ''`, org, id)
	boxes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (u classify.Unit, err error) { return u, row.Scan(&u.Model, &u.Software) })
	return append(all, boxes...), err
}
