//go:build integration

package deletion

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// telling is the SQL condition for a column that can hold a device or an address: by its type, or by what it's called.
// In bytes, JSON and lists, nobody sees that from the outside, so somebody has to have looked.
const telling = `(c.udt_name IN ('macaddr', '_macaddr', 'macaddr8', 'inet', '_inet', 'json', 'jsonb', 'bytea') OR c.column_name ~ '(^|_)(device|devices|mac|macs)(_|$)')`

// Whoever adds a table says here what becomes of it when a device is deleted. Otherwise, somebody's phone would stay in it
// for good, or a leftover would stop ingest for everybody who gets its address.
//
// It fails where the table is made: `ws ready` runs it when an entry has a migration. In a train, entries come together whose
// authors didn't know of each other's tables, and none of them could do anything about it there. So it only says it in the log.
func TestIntegrationEveryTableIsAssigned(t *testing.T) {
	t.Parallel()
	// The application doesn't see tables that it has no rights to.
	rows, _ := dbtest.New(t).Owner(t).Query(t.Context(), `
		SELECT k.relname, coalesce(array_agg(c.column_name::text ORDER BY c.ordinal_position) FILTER (WHERE `+telling+`), '{}')
		FROM pg_class k JOIN information_schema.columns c ON c.table_schema = 'public' AND c.table_name = k.relname
		WHERE k.relnamespace = 'public'::regnamespace AND k.relkind IN ('r', 'p') AND NOT k.relispartition GROUP BY 1`)
	tables := map[string][]string{}
	var name string
	var columns []string
	if _, err := pgx.ForEachRow(rows, []any{&name, &columns}, func() error {
		tables[name] = slices.Clone(columns)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	say := t.Error
	if !inAWorkstream(t) {
		say = t.Log
	}
	for _, problem := range unassigned(tables, Stores) {
		say(problem)
	}

}

// What Stores says has to be in the database too, or nothing can be deleted. As above, it only fails where that's made.
func TestIntegrationTheDatabaseHasTheSameList(t *testing.T) {
	t.Parallel()
	sql, err := differences(t.Context(), dbtest.New(t).App)
	if err != nil {
		t.Fatal(err)
	}
	if sql == "" {
		return
	}
	say := t.Errorf
	if !inAWorkstream(t) {
		say = t.Logf
	}
	say("the list of tables in the database isn't the one in internal/ingest/deletion/stores.go. Put this into your migration:\n%s", sql)
}

// guarded are the columns that have a device's ID without a row of theirs going or changing with it, and why that's all right.
var guarded = map[string]string{
	"infrastructure_devices.device_id":          "delete_device refuses those that are in the settings",
	"locations.switch_device_id":                "delete_device refuses while anybody counts as plugged in there",
	"deleted_devices.device_id":                 "it says that it was deleted",
	"infrastructure_neighbors.remote_device_id": "one in the settings, by its ID there",
	"matrix_crypto.device_id":                   "Matrix's own",
	"matrix_devices.device_id":                  "Matrix's own",
}

// Each column that points to a device is in the conditions, and not only its table: one that has another device in a second
// column would keep that one's ID, or keep it from being deleted at all.
func TestIntegrationEveryPointerToADeviceIsCovered(t *testing.T) {
	t.Parallel()
	rows, _ := dbtest.New(t).Owner(t).Query(t.Context(), `
		SELECT DISTINCT k.relname::text, a.attname::text FROM pg_class k JOIN pg_attribute a ON a.attrelid = k.oid AND a.attnum > 0 AND NOT a.attisdropped
		WHERE k.relnamespace = 'public'::regnamespace AND k.relkind IN ('r', 'p') AND NOT k.relispartition AND a.attname <> 'org_id'
			AND (a.attname ~ '(^|_)device_ids?$' AND a.attname !~ 'infrastructure_device_id$'
				OR EXISTS (SELECT 1 FROM pg_constraint c WHERE c.contype = 'f' AND c.conrelid = k.oid AND c.confrelid = 'devices'::regclass AND a.attnum = ANY (c.conkey)))
		ORDER BY 1, 2`)
	say := t.Errorf
	if !inAWorkstream(t) {
		say = t.Logf
	}
	n := 0
	var table, column string
	if _, err := pgx.ForEachRow(rows, []any{&table, &column}, func() error {
		n++
		covered := slices.ContainsFunc(Stores, func(s Store) bool {
			return s.Table == table && regexp.MustCompile(`\bt\.`+column+`\b`).MatchString(s.Of+" "+s.Set)
		})
		if table == "devices" && column == "merged_into" { // the relation parts goes by it
			covered = true
		}
		if covered == (guarded[table+"."+column] != "") {
			say("%s.%s has a device's ID. Either the condition of %s in stores.go has to look at it, or guarded has to say why it needn't", table, column, table)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n < 40 {
		t.Errorf("only %d columns were found", n)
	}
}

func TestUnassignedTablesAreNoticed(t *testing.T) {
	t.Parallel()
	tables := map[string][]string{"known": {"device_id", "last_mac"}, "new_table": nil, "right": {"mac"}, "twice": nil}
	stores := []Store{{Table: "known", Columns: []string{"device_id"}}, {Table: "right", Fate: Goes, Of: "x", Columns: []string{"mac"}}, {Table: "right", Fate: Changes, Of: "y"}, {Table: "twice"}, {Table: "twice"}, {Table: "dropped"}, {Table: "coming", Coming: true}}
	got := unassigned(tables, stores)
	want := []string{"dropped isn't a table", "known.last_mac can hold", "new_table is a new table", "twice is there twice"}
	if len(got) != len(want) {
		t.Fatalf("it says %q", got)
	}
	for i := range want {
		if !strings.HasPrefix(got[i], want[i]) {
			t.Errorf("it says %q, want %q", got[i], want[i])
		}
	}
}

// inAWorkstream reports whether this is somebody's worktree, made with `ws new`, and not a train's.
func inAWorkstream(t *testing.T) bool {
	_, err := os.Stat("../../../.ws/brief.md")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// unassigned says what's wrong with the list of stores, for the tables and their telling columns.
func unassigned(tables map[string][]string, stores []Store) (problems []string) {
	const where = "internal/ingest/deletion/stores.go"
	assigned := map[string]Store{}
	kinds := map[string]bool{}
	for _, s := range stores {
		// A table can have rows that go, and others that change.
		if kinds[s.Table+string(s.Fate)] || assigned[s.Table].Table != "" && (s.Of == "" || assigned[s.Table].Of == "") {
			problems = append(problems, s.Table+" is there twice in "+where)
		}
		kinds[s.Table+string(s.Fate)] = true
		both := s
		both.Columns = append(slices.Clone(s.Columns), assigned[s.Table].Columns...)
		assigned[s.Table] = both
		if _, ok := tables[s.Table]; !ok && !s.Coming {
			problems = append(problems, s.Table+" isn't a table any more. Take it out of "+where)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(tables)) {
		s, ok := assigned[name]
		if !ok {
			problems = append(problems, fmt.Sprintf(`%[1]s is a new table. What becomes of its rows when a device is deleted? Add one line to Stores in %[2]s:
	goes("%[1]s", "what it says about the device", device("device_id"), "device_id"),   if it has the device's ID; mac("mac") or macThere("mac") for a MAC address
	stays("%[1]s", "why, and for how long", "its columns with an address"),             if it names devices or addresses, and that's all right
	{Table: "%[1]s", Fate: Apart, What: "what it is"},                                   if there's nothing about any device in it, not even within a text or JSON
If it changes and doesn't go, see changes(). If the table isn't yours, it came to main unnoticed: please add it all the same.`, name, where))
			continue
		}
		for _, c := range tables[name] {
			if !slices.Contains(s.Columns, c) {
				problems = append(problems, fmt.Sprintf("%s.%s can hold a device or an address. Look whether the entry of %s in %s is still right with it, and add %q to its columns", name, c, name, where, c))
			}
		}
	}
	slices.Sort(problems)
	return problems
}

func TestStoresSayWhy(t *testing.T) {
	t.Parallel()
	for _, s := range Stores {
		if s.What == "" {
			t.Errorf("%s doesn't say what it is, or why it stays", s.Table)
		}
		if about := s.Fate == Goes || s.Fate == Changes; about != (s.Of != "") || (s.Fate == Changes) != (s.Set != "") {
			t.Errorf("%s %s, with the condition %q and the change %q", s.Table, s.Fate, s.Of, s.Set)
		}
		if s.Coming && s.Of != "" {
			t.Errorf("%s isn't there yet, and is counted: that fails. Add it with its migration", s.Table)
		}
	}
}
