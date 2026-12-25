package api

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

func TestChooseSpaces(t *testing.T) {
	t.Parallel()
	// The second one's name is the first one's ID, which a request could mean either way.
	k := lookupKey{spaces: []indexer.Ref{{ID: "a", Name: "LAN"}, {ID: "b", Name: "a"}, {ID: "c", Name: "Lab"}}}
	for space, want := range map[string]string{"": "a", "all": "a b c", "a": "a", "b": "b", "lab": "c", "LAN": "a", "nope": "", "All": "", "*": ""} {
		got, err := k.choose(space)
		var ids []string
		for _, r := range got {
			ids = append(ids, r.ID)
		}
		if strings.Join(ids, " ") != want || (err == nil) != (want != "") {
			t.Errorf("%q: %v, %v, want %q", space, ids, err, want)
		}
	}
}

func TestMatchesTag(t *testing.T) {
	t.Parallel()
	const tag = `"abc"`
	for header, want := range map[string]bool{
		`"abc"`: true, `W/"abc"`: true, `"x", "abc"`: true, `*`: true, ``: false, `"x"`: false, `abc`: false, `"abcd"`: false,
	} {
		if got := matches([]string{header}, tag); got != want {
			t.Errorf("%s: %v", header, got)
		}
	}
	if matches(nil, tag) {
		t.Error("no header matches")
	}
}

func TestSecrets(t *testing.T) {
	t.Parallel()
	a, b := newSecret(keyPrefix), newSecret(keyPrefix)
	if a == b || !strings.HasPrefix(a, keyPrefix) || len(a) != len(keyPrefix)+43 {
		t.Errorf("made %q and %q", a, b)
	}
	if string(hashSecret(a)) == string(hashSecret(b)) || len(hashSecret(a)) != 32 {
		t.Error("their hashes are the same")
	}
}

func TestListed(t *testing.T) {
	t.Parallel()
	many := strings.Split(strings.Repeat("x", 30), "")
	if diff := cmp.Diff([]string{}, listed(nil)); diff != "" || len(listed(many)) != maxListed || len(listed(many[:3])) != 3 {
		t.Errorf("%v, %d, %d", diff, len(listed(many)), len(listed(many[:3])))
	}
	if s := brief(strings.Repeat("é", 100)); s != strings.Repeat("é", 60)+"…" {
		t.Errorf("%q", s)
	}
	for remote, want := range map[string]string{"192.0.2.1:80": "192.0.2.1", "[::ffff:192.0.2.1]:80": "192.0.2.1", "[2001:db8::1]:80": "2001:db8::1", "x": "x"} {
		if got := clientAddr(remote); got != want {
			t.Errorf("%s: %s", remote, got)
		}
	}
}
