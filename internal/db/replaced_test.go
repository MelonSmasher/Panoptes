package db_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
)

// mayReplace is the newest migration from before this rule. They were all looked through on 2026-12-24.
const mayReplace = "20280321000000_enrollment_whole_blocks.sql"

// onTheirWay are those that were submitted before the rule, by the end of their names, with what they'd have to say. A train
// gives them their numbers.
var onTheirWay = map[string]string{
	"_ingest_single_devices.sql": "-- Starts from: function:is_kept 32cb86e23ec6",
}

var (
	dollar = regexp.MustCompile(`^\$[A-Za-z_]*\$`)
	spaces = regexp.MustCompile(`\s+`)
	orElse = regexp.MustCompile(`(?i)^CREATE OR REPLACE `)
	// startsFrom is how a migration says which version of something it began with.
	startsFrom = regexp.MustCompile(`(?m)^-- Starts from: (\S+) ([0-9a-f]{12})$`)

	made = []struct {
		kind string
		is   *regexp.Regexp
	}{
		{"function", regexp.MustCompile(`(?i)^CREATE (?:OR REPLACE )?(?:FUNCTION|PROCEDURE) (?:public\.)?"?(\w+)`)},
		{"view", regexp.MustCompile(`(?i)^CREATE (?:OR REPLACE )?(?:MATERIALIZED )?VIEW (?:IF NOT EXISTS )?(?:public\.)?"?(\w+)`)},
		{"trigger", regexp.MustCompile(`(?i)^CREATE (?:OR REPLACE )?(?:CONSTRAINT )?TRIGGER "?(\w+)"? .*? ON (?:public\.)?"?(\w+)`)},
		{"policy", regexp.MustCompile(`(?i)^CREATE POLICY "?(\w+)"? ON (?:public\.)?"?(\w+)`)},
	}
	altered = regexp.MustCompile(`(?i)^ALTER TABLE (?:IF EXISTS )?(?:ONLY )?(?:public\.)?"?(\w+)`)
	// A constraint mostly begins inside of its table and has no statement of its own. So whoever drops it counts too, and
	// what's added without a name in the same statement.
	bound = regexp.MustCompile(`(?i)(?:DROP CONSTRAINT (?:IF EXISTS )?|ADD CONSTRAINT )"?(\w+)`)
)

// statements cuts SQL at its semicolons, without comments, and with single spaces. What's quoted stays whole.
func statements(sql string) (out []string) {
	var one strings.Builder
	end := func() {
		if s := strings.TrimSpace(spaces.ReplaceAllString(one.String(), " ")); s != "" {
			out = append(out, s)
		}
		one.Reset()
	}
	for sql != "" {
		n := 1
		switch {
		case strings.HasPrefix(sql, "--"):
			if n = strings.IndexByte(sql, '\n'); n < 0 {
				n = len(sql)
			}
			sql = sql[n:]
			continue
		case sql[0] == ';':
			end()
			sql = sql[1:]
			continue
		case sql[0] == '\'':
			if i := strings.IndexByte(sql[1:], '\''); i >= 0 {
				n = i + 2 // a doubled one begins the next string right away
			}
		case sql[0] == '$':
			if tag := dollar.FindString(sql); tag != "" {
				if i := strings.Index(sql[len(tag):], tag); i >= 0 {
					n = i + 2*len(tag)
				}
			}
		}
		one.WriteString(sql[:n])
		sql = sql[n:]
	}
	end()
	return out
}

// makes returns the versions of functions, views, triggers, policies and constraints that SQL makes, by their names.
func makes(sql string) map[string]string {
	texts := map[string]string{}
	for _, s := range statements(sql) {
		for _, m := range made {
			if name := m.is.FindStringSubmatch(s); name != nil {
				slices.Reverse(name[1:]) // the table first
				// One can have several versions with other arguments, so all of them count.
				texts[m.kind+":"+strings.ToLower(strings.Join(name[1:], "."))] += orElse.ReplaceAllString(s, "CREATE ") + ";"
			}
		}
		if table := altered.FindStringSubmatch(s); table != nil {
			names := map[string]bool{}
			for _, c := range bound.FindAllStringSubmatch(s, -1) {
				names[c[1]] = true
			}
			for name := range names {
				texts["constraint:"+strings.ToLower(table[1]+"."+name)] += s + ";"
			}
		}
	}
	for name, text := range texts {
		sum := sha256.Sum256([]byte(text))
		texts[name] = hex.EncodeToString(sum[:])[:12]
	}
	return texts
}

type migration struct{ name, sql string }

// lostVersions says which migrations after the one called since replace something without having started from its newest
// version. They have to be in the order in which they run.
func lostVersions(all []migration, since string) (problems []string) {
	type version struct{ in, hash string }
	newest := map[string]version{}
	for _, m := range all {
		up, down, _ := strings.Cut(m.sql, "-- +goose Down")
		said := map[string]string{}
		for _, s := range startsFrom.FindAllStringSubmatch(up, -1) {
			said[s[1]] = s[2]
		}
		now, back := makes(up), makes(down)
		for _, name := range slices.Sorted(maps.Keys(now)) {
			before, replaced := newest[name]
			newest[name] = version{m.name, now[name]}
			if !replaced || m.name <= since {
				continue
			}
			if said[name] != before.hash {
				problems = append(problems, fmt.Sprintf("%s replaces %s. Its newest version is in %s: take over all of that one, also in the way down, and then say so with this line:\n-- Starts from: %s %s", m.name, name, before.in, name, before.hash))
				continue
			}
			// A constraint's way back has other statements than the way there.
			if hash, ok := back[name]; ok && !strings.HasPrefix(name, "constraint:") && hash != before.hash {
				problems = append(problems, fmt.Sprintf("the way down of %s puts back another %s than the one in %s", m.name, name, before.in))
			}
		}
	}
	return problems
}

// Two features that were built side by side each replaced the function is_kept, from the same version. The trains give new
// migrations their numbers one after the other, so nothing conflicted, and the second one would have undone the first
// without a word.
func TestAReplacementStartsFromTheNewest(t *testing.T) {
	t.Parallel()
	names, err := fs.Glob(db.Migrations(), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	var all []migration
	for _, name := range names {
		sql, err := fs.ReadFile(db.Migrations(), name)
		if err != nil {
			t.Fatal(err)
		}
		text := string(sql)
		for end, line := range onTheirWay {
			if strings.HasSuffix(name, end) {
				text = line + "\n" + text
			}
		}
		all = append(all, migration{name, text})
	}
	for _, problem := range lostVersions(all, mayReplace) {
		t.Error(problem)
	}
}

func TestLostVersionsAreNoticed(t *testing.T) {
	t.Parallel()
	function := func(body string) string {
		return "CREATE OR REPLACE FUNCTION kept(p text) RETURNS boolean\nLANGUAGE sql AS $$\n    SELECT " + body + "; -- why\n$$;\n"
	}
	hash := func(kind, sql string) string { return makes(sql)[kind] }
	line := func(name, sql string) string { return "-- Starts from: " + name + " " + hash(name, sql) + "\n" }
	const fn, check = "function:kept", "constraint:jobs.jobs_state_check"
	one, two, three := function("a"), function("a OR b"), function("a OR b OR c")
	list := func(words string) string {
		return "ALTER TABLE jobs DROP CONSTRAINT jobs_state_check;\nALTER TABLE jobs ADD CONSTRAINT jobs_state_check CHECK (state IN (" + words + "));\n"
	}
	for name, tt := range map[string]struct {
		all  []string
		want int
	}{
		"one after the other":             {[]string{one, line(fn, one) + two, line(fn, two) + three}, 0},
		"it doesn't say so":               {[]string{one, two}, 1},
		"both from the same one":          {[]string{one, line(fn, one) + two, line(fn, one) + function("a OR c")}, 1},
		"the way down is the one before":  {[]string{one, line(fn, one) + two + "-- +goose Down\n" + one}, 0},
		"the way down is an older one":    {[]string{one, line(fn, one) + two, line(fn, two) + three + "-- +goose Down\n" + one}, 1},
		"its way down doesn't count":      {[]string{one + "-- +goose Down\nDROP FUNCTION kept;", line(fn, one) + two}, 0},
		"a list, both the first to do it": {[]string{list("'a', 'b'"), list("'a', 'c'")}, 1},
		"a list, one after the other":     {[]string{list("'a', 'b'"), line(check, list("'a', 'b'")) + list("'a', 'b', 'c'")}, 0},
		"another table's":                 {[]string{list("'a'"), strings.ReplaceAll(list("'a'"), "jobs", "runs")}, 0},
		"a view":                          {[]string{"CREATE VIEW v AS SELECT 1;", "CREATE OR REPLACE VIEW v WITH (security_invoker = true) AS SELECT 2;"}, 1},
		"a trigger, and one of another table": {[]string{
			"CREATE TRIGGER t AFTER INSERT ON a FOR EACH ROW EXECUTE FUNCTION f();",
			"CREATE TRIGGER t AFTER INSERT ON b FOR EACH ROW EXECUTE FUNCTION f();",
			"DROP TRIGGER t ON a; CREATE TRIGGER t AFTER INSERT OR DELETE ON a FOR EACH ROW EXECUTE FUNCTION f();",
		}, 1},
		"only a comment, and text": {[]string{one, "-- CREATE FUNCTION kept(p text);\nINSERT INTO notes VALUES ('; CREATE FUNCTION kept() it''s');"}, 0},
	} {
		var all []migration
		for i, sql := range tt.all {
			all = append(all, migration{fmt.Sprintf("%d.sql", i+1), "-- +goose Up\n" + sql})
		}
		if got := lostVersions(all, ""); len(got) != tt.want {
			t.Errorf("%s: %d problems, want %d: %q", name, len(got), tt.want, got)
		}
		if got := lostVersions(all, "9.sql"); len(got) > 0 {
			t.Errorf("%s: from before the rule: %q", name, got)
		}
	}
}
