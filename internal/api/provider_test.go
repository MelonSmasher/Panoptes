package api

import (
	"strings"
	"testing"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Wherever somebody is sent after signing in, it's here.
func TestPathHere(t *testing.T) {
	t.Parallel()
	for path, want := range map[string]string{
		"/": "/", "/devices/x?tab=ports&q=a%20b": "/devices/x?tab=ports&q=a%20b", "/a%2Fb": "/a%2Fb", "/x#y": "/x", "/?q=https://evil.example.com": "/?q=https://evil.example.com",
		"": "/", "devices": "/", "//evil.example.com": "/", "///evil.example.com": "/", `/\evil.example.com`: "/", `\\evil.example.com`: "/", "https://evil.example.com": "/", "javascript:alert(1)": "/",
		"/\t/evil.example.com": "/", "/\n/evil.example.com": "/", " //evil.example.com": "/", "/%0d%0aSet-Cookie:x": "/%0d%0aSet-Cookie:x", "/%zz": "/", "/%2F/evil.example.com": "/", "/" + strings.Repeat("x", 2001): "/",
	} {
		if got := pathHere(path); got != want {
			t.Errorf("%q leads to %q, want %q", path, got, want)
		}
	}
}

func TestNameFor(t *testing.T) {
	t.Parallel()
	for want, id := range map[string]*apiv1.Identity{
		"sam": {Username: "sam", Email: "x@example.com"}, "sam@example.com": {Username: "sam@example.com"}, "ACME-sam": {Username: `ACME\sam`}, "sam.doe": {Email: "sam.doe@example.com", Name: "Sam"},
		"Sam-Doe": {Name: " Sam Doe "}, "user": {Username: "!!!", Email: "@", Name: "🖨"}, "Żółw": {Name: "Żółw"}, strings.Repeat("x", 64): {Username: strings.Repeat("x", 200)}, "a---b": {Username: "a<> b"},
	} {
		if got := nameFor(id); got != want {
			t.Errorf("%v is called %q, want %q", id, got, want)
		}
		if _, err := checkUsername(nameFor(id)); err != nil {
			t.Errorf("nobody can be called %q: %v", nameFor(id), err)
		}
	}
}
