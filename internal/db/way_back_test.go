package db_test

import (
	"io/fs"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
)

// takesAway finds what a version from before a migration can't live with.
var takesAway = regexp.MustCompile(`(?i)\b(DROP\s+(COLUMN|TABLE|VIEW|FUNCTION|TYPE)|RENAME\s+(COLUMN|TO)|ALTER\s+COLUMN\s+\S+\s+(SET\s+DATA\s+)?TYPE|SET\s+NOT\s+NULL)\b`)

var (
	// raises is how a migration says which number of deploy/compose/data-format is about it, and livesOn how
	// it says why none has to be.
	raises  = regexp.MustCompile(`(?m)^-- data-format: ([0-9]+)$`)
	livesOn = regexp.MustCompile(`(?m)^-- The version before \S+ \S+`)
)

// noWayBack says what's wrong with a migration that takes something away. format is the number of the data
// format now.
func noWayBack(sql string, format int) string {
	up, _, _ := strings.Cut(sql, "-- +goose Down")
	what := takesAway.FindString(up)
	n := raises.FindStringSubmatch(up)
	// What a program does with a new column can be too much for the version before as well.
	if n == nil && (what == "" || livesOn.MatchString(up)) {
		return ""
	}
	if n == nil {
		return what + " takes something away that the version before may need, and nothing says what comes of that. See README.md there"
	}
	if number, err := strconv.Atoi(n[1]); err != nil || number < 6 || number > format {
		return "there's no number " + n[1] + " of its own in deploy/compose/data-format"
	}
	return ""
}

// upgrade.sh --back returns to the version before, and leaves the database as it is. Migrations took
// columns away from it three times without a word. After that, it could take in nothing from eyes, or
// nothing from workers.
func TestTheVersionBeforeCanUseTheDatabase(t *testing.T) {
	t.Parallel()
	text, err := os.ReadFile("../../deploy/compose/data-format")
	if err != nil {
		t.Fatal(err)
	}
	format, err := strconv.Atoi(regexp.MustCompile(`(?m)^[0-9]+$`).FindString(string(text)))
	if err != nil {
		t.Fatal(err)
	}
	names, err := fs.Glob(db.Migrations(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		// Number 5 is about everything up to here.
		if name <= "20261230000005" || strings.HasPrefix(name, "20261230000005_") {
			continue
		}
		sql, err := fs.ReadFile(db.Migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		if problem := noWayBack(string(sql), format); problem != "" {
			t.Errorf("%s: %s", name, problem)
		}
	}

	for sql, fine := range map[string]bool{
		"ALTER TABLE a ADD COLUMN b text;":                                              true,
		"ALTER TABLE a DROP COLUMN b;":                                                  false,
		"ALTER TABLE a ALTER COLUMN b TYPE integer USING b::integer;":                   false,
		"ALTER TABLE a RENAME COLUMN b TO c;":                                           false,
		"ALTER TABLE a\n    ADD COLUMN c text, ALTER COLUMN b SET NOT NULL;":            false,
		"-- data-format: 6\nALTER TABLE a DROP COLUMN b;":                               true,
		"-- data-format: 6\nALTER TABLE a ADD COLUMN b text;":                           true,
		"-- data-format: 7\nALTER TABLE a ADD COLUMN b text;":                           false,
		"-- data-format: 7\nALTER TABLE a DROP COLUMN b;":                               false,
		"-- data-format: 5\nALTER TABLE a DROP COLUMN b;":                               false,
		"-- The version before hasn't used it either.\nDROP TABLE a;":                   true,
		"CREATE TABLE a (b text NOT NULL);\n-- +goose Down\nDROP TABLE a;":              true,
		"ALTER TABLE a DROP CONSTRAINT c, ADD CONSTRAINT c CHECK (b IN ('x', 'y'));":    true,
		"CREATE OR REPLACE FUNCTION f() RETURNS text LANGUAGE sql AS $$ SELECT 'x' $$;": true, // nobody can tell
	} {
		if problem := noWayBack("-- +goose Up\n"+sql, 6); (problem == "") != fine {
			t.Errorf("%s: %q", sql, problem)
		}
	}
}
