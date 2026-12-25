package signon

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// What isn't in the token isn't known. That's never the same as being in no group.
func TestGroups(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	many := make([]string, maxGroups+1)
	for i := range many {
		many[i] = strings.Repeat("g", i%maxGroup+1)
	}
	entra := map[string]any{"_claim_names": map[string]any{"groups": "src1"}, "_claim_sources": map[string]any{"src1": map[string]any{"endpoint": "https://graph.example.com"}}}
	with := func(more ...map[string]any) map[string]any {
		all := map[string]any{}
		for _, m := range more {
			for name, value := range m {
				all[name] = value
			}
		}
		return all
	}
	for what, tt := range map[string]struct {
		claim  string // groups, unless it's something else
		none   bool
		says   map[string]any
		want   []string
		known  bool
		absent bool
		fails  error
		broken bool
	}{
		"two":                              {says: map[string]any{"groups": []string{"b", "a", "b"}}, want: []string{"a", "b"}, known: true},
		"none":                             {says: map[string]any{"groups": []string{}}, known: true},
		"only one, and not in a list":      {says: map[string]any{"groups": "a"}, want: []string{"a"}, known: true},
		"no claim":                         {absent: true},
		"nothing in it":                    {says: map[string]any{"groups": nil}, absent: true},
		"no claim, which means none":       {claim: "roles", none: true, known: true, absent: true},
		"another claim":                    {claim: "roles", says: map[string]any{"groups": []string{"a"}, "roles": []string{"r"}}, want: []string{"r"}, known: true},
		"nobody asks":                      {claim: "-", says: map[string]any{"groups": []string{"a"}}},
		"too many, and elsewhere":          {says: entra, fails: ErrTooMany},
		"the same, with something there":   {says: with(entra, map[string]any{"groups": "src1"}), fails: ErrTooMany},
		"the same, where missing is none":  {none: true, says: entra, fails: ErrTooMany},
		"too many groups, and no role":     {claim: "roles", none: true, says: with(entra, map[string]any{"hasgroups": true}), known: true, absent: true},
		"too many, in the short form":      {says: map[string]any{"hasgroups": true}, fails: ErrTooMany},
		"the short form as text":           {says: map[string]any{"hasgroups": "true"}, fails: ErrTooMany},
		"too many groups, and roles count": {claim: "roles", says: with(entra, map[string]any{"hasgroups": true, "roles": []string{"r"}}), want: []string{"r"}, known: true},
		"far too many":                     {says: map[string]any{"groups": many}, fails: ErrTooMany},
		"numbers":                          {says: map[string]any{"groups": []int{1}}, broken: true},
		"something else":                   {says: map[string]any{"groups": map[string]any{"a": true}}, broken: true},
		"one without a name":               {says: map[string]any{"groups": []string{"a", ""}}, broken: true},
		"one with a line break":            {says: map[string]any{"groups": []string{"a\nb"}}, broken: true},
	} {
		p := f.provider(func(c *Config) {
			if c.GroupsClaim, c.NoneIfMissing = "groups", tt.none; tt.claim != "" {
				c.GroupsClaim = strings.TrimPrefix(tt.claim, "-")
			}
		})
		id, err := f.trip(p, func(c map[string]any) {
			for name, value := range tt.says {
				c[name] = value
			}
		})
		if tt.fails != nil || tt.broken {
			if err == nil || tt.fails != nil && !errors.Is(err, tt.fails) {
				t.Errorf("%s: %v", what, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if g := id.Groups; !slices.Equal(g.Names, tt.want) || g.Known != tt.known || g.Missing != tt.absent {
			t.Errorf("%s: %+v", what, g)
		}
	}
}

// With a domain in the settings, nobody else from the same provider gets in, whatever the browser was sent with.
func TestDomain(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider(func(c *Config) { c.Domain = "example.com" })
	for domain, fine := range map[string]bool{"example.com": true, "Example.COM": true, "example.org": false, "sub.example.com": false, "": false, "-": false} {
		_, err := f.trip(p, func(c map[string]any) {
			if domain != "-" {
				c["hd"] = domain
			}
		})
		if fine && err != nil || !fine && !errors.Is(err, ErrDomain) {
			t.Errorf("from %q: %v", domain, err)
		}
	}
	// An address in that domain isn't enough. Anybody can have an account with one.
	if _, err := f.trip(p, func(c map[string]any) { c["email"] = "sam@example.com" }); !errors.Is(err, ErrDomain) {
		t.Errorf("with only the address: %v", err)
	}
	address, _, err := p.Start(t.Context(), false)
	if u, problem := url.Parse(address); err != nil || problem != nil || u.Query().Get("hd") != "example.com" {
		t.Errorf("the browser goes to %s, %v", address, err)
	}
}

func TestScopesAndClaims(t *testing.T) {
	t.Parallel()
	f := newFake(t)
	p := f.provider(func(c *Config) { c.Scopes = []string{"groups"} })
	address, _, err := p.Start(t.Context(), false)
	if u, problem := url.Parse(address); err != nil || problem != nil || u.Query().Get("scope") != "openid profile email groups" {
		t.Errorf("the browser goes to %s, %v", address, err)
	}
	id, err := f.trip(p, func(c map[string]any) { c["memberOf"] = []string{"a secret"} })
	if err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(id.Claims, " "); !strings.Contains(all, "memberOf") || !slices.IsSorted(id.Claims) || strings.Contains(all, "secret") {
		t.Errorf("the names of the claims are %s", all)
	}
}
