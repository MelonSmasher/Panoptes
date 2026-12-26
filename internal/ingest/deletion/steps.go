package deletion

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// The application can't take anything out of the history by itself. The function delete_device can, for one device, and it
// goes by the table device_stores, which only migrations write. So what Stores says goes into that table with a migration,
// and Delete refuses to work if the two aren't the same.

// step is a row of device_stores.
type step struct {
	Table string
	Fate  Fate
	// Place is the order: the higher ones are later.
	Place int
	// Condition is the store's Of, and Changes its Set. If that's empty, the rows go.
	Condition, Changes string
}

// late are the tables that others are found by, that triggers write to when something else goes, or raw readings
// that a batch deletion clears once at the end for all deleted devices together. The higher ones are last.
var late = map[string]int{
	"enrichment_jobs": 1, "active_services": 1, "alerts": 1,
	"classify_queue": 2, "vuln_queue": 2, "vuln_news": 2, "vuln_spent": 2,
	"devices":                  3,
	"infrastructure_snapshots": 4, "snapshot_chunks": 4, "bus_set_aside": 4,
}

// steps are the stores in which something happens. $1 is the organization there, as in the count.
func steps() []step {
	var out []step
	for _, s := range Stores {
		if s.Of != "" {
			out = append(out, step{s.Table, s.Fate, late[s.Table], s.Of, s.Set})
		}
	}
	slices.SortFunc(out, func(a, b step) int { return strings.Compare(a.Table+string(a.Fate), b.Table+string(b.Fate)) })
	return out
}

// ErrLists means that a migration is missing, or that this program is older than the database.
var ErrLists = errors.New("deletion: the database doesn't have the same list of tables, so nothing is deleted")

// differences returns the SQL that a migration needs to give the database this program's list. It's empty if they're the same.
func differences(ctx context.Context, q db.Querier) (string, error) {
	rows, err := q.Query(ctx, `SELECT table_name, fate, place, condition, changes FROM device_stores`)
	if err != nil {
		return "", fmt.Errorf("deletion: %w", err)
	}
	there, err := pgx.CollectRows(rows, pgx.RowToStructByPos[step])
	if err != nil {
		return "", fmt.Errorf("deletion: reading the list of tables: %w", err)
	}
	var b strings.Builder
	want := steps()
	for _, s := range want {
		if !slices.Contains(there, s) {
			fmt.Fprintf(&b, "INSERT INTO device_stores (table_name, fate, place, condition, changes) VALUES ('%s', '%s', %d, $q$%s$q$, $q$%s$q$)\n    ON CONFLICT (table_name, fate) DO UPDATE SET place = EXCLUDED.place, condition = EXCLUDED.condition, changes = EXCLUDED.changes;\n",
				s.Table, s.Fate, s.Place, s.Condition, s.Changes)
		}
	}
	for _, s := range there {
		if !slices.ContainsFunc(want, func(w step) bool { return w.Table == s.Table && w.Fate == s.Fate }) {
			fmt.Fprintf(&b, "DELETE FROM device_stores WHERE table_name = '%s' AND fate = '%s';\n", s.Table, s.Fate)
		}
	}
	return b.String(), nil
}
