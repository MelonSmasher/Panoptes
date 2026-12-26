package mayuse

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Every constant of type Reason is among Reasons. The tests go over that list, so one that's missing there could be without words.
func TestReasonsAreAll(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "mayuse.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, d := range file.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, s := range g.Specs {
			v := s.(*ast.ValueSpec)
			if typ, ok := v.Type.(*ast.Ident); !ok || typ.Name != "Reason" {
				continue
			}
			for i, name := range v.Names {
				value, err := strconv.Unquote(v.Values[i].(*ast.BasicLit).Value)
				if err != nil {
					t.Fatal(err)
				}
				if r := Reason(value); r != Yes {
					if found++; !slices.Contains(Reasons, r) {
						t.Errorf("%s isn't in Reasons", name.Name)
					}
				}
			}
		}
	}
	if found == 0 || found != len(Reasons) {
		t.Errorf("there are %d reasons in mayuse.go, and %d in Reasons", found, len(Reasons))
	}
}

// variants are the reasons with everything that their words can depend on.
func variants() map[string]About {
	const right, other = "00:00:5e:00:53:01", "00:00:5e:00:53:02"
	all := map[string]About{}
	for _, record := range []bool{false, true} {
		for _, single := range []bool{false, true} {
			for _, v2c := range []bool{false, true} {
				for _, approved := range [][]string{nil, {right}, {right, "00:00:5e:00:53:03"}} {
					for _, current := range []string{"", other} {
						for _, at := range []netip.Addr{{}, netip.MustParseAddr("192.0.2.7")} {
							a := About{Record: record, Single: single, V2C: v2c, Approved: approved, Current: current, Excluded: at, At: at}
							all[fmt.Sprintf("%+v", a)] = a
						}
					}
				}
			}
		}
	}
	return all
}

// Every reason has words that fit into the sentences of the pages and of the alerts, whatever is known about the device. A new
// reason without any fails here.
func TestWords(t *testing.T) {
	// How it works inside, words that aren't used for this any more, and places that are only right on one page.
	never := regexp.MustCompile(`(?i)[()—–]| - |keeps? |kept|credential|management network|by hand|left alone|its page|this page|\bbelow\b|sweeps\b|revoke|What helps`)
	for _, r := range Reasons {
		for what, a := range variants() {
			because, help := r.Because(a), r.Help(a)
			for _, s := range []string{because, help} {
				switch {
				case s == "":
					t.Fatalf("nobody can say %q in words: %q, %q", r, because, help)
				case strings.HasSuffix(s, ".") || strings.Contains(s, "  ") || strings.Contains(s, ".."):
					t.Errorf("%q isn't a sentence without its period: %q", r, s)
				case s[:1] != strings.ToLower(s[:1]) && !strings.HasPrefix(s, "SNMPv"):
					t.Fatalf("%q begins like a sentence: %q", r, s)
				case never.MatchString(s):
					t.Fatalf("%q says %q: %q", r, never.FindString(s), s)
				}
			}
			if strings.Contains(because, ". ") {
				t.Errorf("%q doesn't fit behind a because: %q", r, because)
			}
			promise := strings.Contains(help, "by itself")
			if promise != (a.Record && r.ByItself(a)) {
				t.Errorf("%q, %s: it promises that it goes on by itself: %v, in %q", r, what, promise, help)
			}
			if n := strings.Count(help, ". "); n > 1 && !promise || n > 2 {
				t.Errorf("%q has too much to say: %q", r, help)
			}
			if !a.V2C && r == Contested && strings.Contains(help, "MAC address") {
				t.Errorf("approving a MAC address doesn't help with SNMPv3: %q", help)
			}
			if !a.Record && strings.Contains(help, "at this device") {
				t.Errorf("%q names settings that aren't there: %q", r, help)
			}
		}
	}
	if Yes.Because(About{}) != "" || Yes.Help(About{Record: true}) != "" {
		t.Error("there's something to say about a login that's sent")
	}
}

// Two devices have the address, and the community string waits for more than that if nobody has approved a MAC address.
func TestWordsForTwoAtOnce(t *testing.T) {
	for what, c := range map[string]struct {
		about About
		want  string
	}{
		"SNMPv3": {About{Record: true}, "find out which two have the address, and give one of them another. It's read again by itself once that's settled"},
		"nobody has approved one": {About{Record: true, V2C: true},
			"find out which two have the address, and give one of them another. Then approve the MAC address of the right one, or both if they're a pair that shares it on purpose, under Settings, Network gear, at this device"},
		"somebody has": {About{Record: true, V2C: true, Approved: []string{"00:00:5e:00:53:01"}},
			"find out which two have the address, and give one of them another. If they're a pair that shares it on purpose, approve both MAC addresses under Settings, Network gear, at this device, and have an eye read it that's in the same network. It's read again by itself once that's settled"},
		"it's only found": {About{}, "find out which two have the address, and give one of them another"},
	} {
		if got := Contested.Help(c.about); got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}
