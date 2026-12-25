package roles

import (
	"slices"
	"strings"
	"testing"
)

func named(name string, optIn bool) Role {
	return Role{Name: name, OptIn: optIn, Setup: func(*Env) (RunFunc, error) { return nil, nil }}
}

func TestSelect(t *testing.T) {
	t.Parallel()
	var r Registry
	for _, role := range []Role{named("relay", false), named("api", false), named("vulndata", true)} {
		r.Register(role)
	}
	for _, tt := range []struct {
		names []string
		want  string // "" for an error
	}{
		{nil, "api relay"},
		{[]string{"relay"}, "relay"},
		{[]string{"relay", "api", "relay"}, "api relay"},
		{[]string{"vulndata"}, "vulndata"},
		{[]string{"relay", "nope"}, ""},
	} {
		got, err := r.Select(tt.names)
		if (err != nil) != (tt.want == "") {
			t.Errorf("Select(%v): %v", tt.names, err)
			continue
		}
		var names []string
		for _, role := range got {
			names = append(names, role.Name)
		}
		if s := strings.Join(names, " "); s != tt.want {
			t.Errorf("Select(%v) = %q, want %q", tt.names, s, tt.want)
		}
	}
	_, err := r.Select([]string{"nope"})
	if err == nil || !strings.Contains(err.Error(), "nope") || !strings.Contains(err.Error(), "api, relay, vulndata") {
		t.Errorf("the error should name the unknown role and the known ones: %v", err)
	}
	if _, err := new(Registry).Select(nil); err == nil {
		t.Error("Select found something to run in an empty registry")
	}
}

func TestAllIsSorted(t *testing.T) {
	t.Parallel()
	var r Registry
	for _, name := range []string{"relay", "api", "ingest"} {
		r.Register(named(name, false))
	}
	if !slices.IsSortedFunc(r.All(), func(a, b Role) int { return strings.Compare(a.Name, b.Name) }) {
		t.Error("All isn't sorted by name")
	}
}

func TestRegisterPanicsOnMistakes(t *testing.T) {
	t.Parallel()
	for what, role := range map[string]Role{
		"a second role of the same name": named("relay", false),
		"no name":                        named("", false),
		"a name with a comma":            named("a,b", false),
		"a name in capitals":             named("API", false),
		"no Setup":                       {Name: "api"},
	} {
		func() {
			var r Registry
			r.Register(named("relay", false))
			defer func() {
				if recover() == nil {
					t.Errorf("%s: Register didn't panic", what)
				}
			}()
			r.Register(role)
		}()
	}
}
