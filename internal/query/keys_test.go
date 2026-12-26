package query

import (
	"slices"
	"strings"
	"testing"
)

// What a key for scripts may not use has to be looked at by somebody. This list is what was decided, so a new filter
// that nobody has thought about turns up here.
func TestWhatKeysMayUse(t *testing.T) {
	t.Parallel()
	got := map[KeyUse][]string{}
	for _, f := range Default().Fields(7) {
		if f.Keys != AnyKey {
			got[f.Keys] = append(got[f.Keys], f.Name)
		}
	}
	for use, want := range map[KeyUse]string{
		NoKey:         "all has_screenshot ink ownership person person.id power runtime screenshot.hash screenshot.label screenshot.ocr_text snmp toner use volume",
		KeysWithVulns: "has_vuln vuln vuln.confidence vuln.cvss vuln.epss vuln.kev vuln.severity vuln.suppressed vuln.unchecked",
		KeysWithNotes: "note",
	} {
		slices.Sort(got[use])
		if g := strings.Join(got[use], " "); g != want {
			t.Errorf("filters of the kind %d: %s, want %s", use, g, want)
		}
	}
}

// A key's own registry has nothing else in it, also for bare words and for what's added to a query.
func TestRegistryOfAKey(t *testing.T) {
	t.Parallel()
	for _, vulns := range []bool{false, true} {
		for _, notes := range []bool{false, true} {
			reg := ForKey(vulns, notes)
			for _, f := range Default().Fields(7) {
				want := f.Keys == AnyKey || f.Keys == KeysWithVulns && vulns || f.Keys == KeysWithNotes && notes
				for _, n := range append([]string{f.Name}, f.Aliases...) {
					if (reg.Lookup(n) != nil) != want {
						t.Errorf("a key (vulnerabilities %v, notes %v) and %s: %v, want %v", vulns, notes, n, !want, want)
					}
				}
				q := Parse(f.With(f.Example), Options{Registry: reg, Phase: 7})
				if !want && q.Err() == nil {
					t.Errorf("a key (vulnerabilities %v, notes %v) can ask for %s", vulns, notes, q.Text)
				}
			}
			for _, f := range reg.FreeTextFields(7) {
				if f.Name != "data" {
					t.Errorf("a bare word of a key looks at %s", f.Name)
				}
			}
			if got := slices.ContainsFunc(reg.CalledFields(7), func(f *Field) bool { return f.Name == "note" }); got != notes {
				t.Errorf("a bare word of a key (notes %v) looks at notes: %v", notes, got)
			}
			if q := Parse("ssh", Options{Registry: reg, Phase: 7, WindowDays: 30}); q.Normalized != "ssh last_seen:<30d" {
				t.Errorf("a bare word of a key comes to %q: %v", q.Normalized, q.Err())
			}
		}
	}
}

// Who signs in to the network is only for administrators. For anybody else, these aren't filters at all.
func TestRegistryOfAUser(t *testing.T) {
	t.Parallel()
	var only []string
	for _, f := range Default().Fields(7) {
		if ForUser(true).Lookup(f.Name) != f {
			t.Errorf("an administrator can't use %s", f.Name)
		}
		if ForUser(false).Lookup(f.Name) == nil {
			only = append(only, f.Name)
		}
	}
	if got := strings.Join(only, " "); got != "person person.id ownership use" {
		t.Errorf("only administrators can use %s", got)
	}
}
