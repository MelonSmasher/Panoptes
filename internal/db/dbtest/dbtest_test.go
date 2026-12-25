package dbtest

import (
	"testing"
	"testing/fstest"
	"time"
)

func TestTemplateHash(t *testing.T) {
	t.Parallel()
	hash := func(files map[string]string) string {
		t.Helper()
		fsys := fstest.MapFS{}
		for name, body := range files {
			fsys[name] = &fstest.MapFile{Data: []byte(body)}
		}
		h, err := templateHash(fsys)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	base := hash(map[string]string{"1_a.sql": "x", "2_b.sql": "y"})
	if again := hash(map[string]string{"2_b.sql": "y", "1_a.sql": "x", "README.md": "z"}); again != base {
		t.Errorf("the hash changed with the same migrations: %s, then %s", base, again)
	}
	for what, files := range map[string]map[string]string{
		"changed":               {"1_a.sql": "x", "2_b.sql": "z"},
		"renamed":               {"1_a.sql": "x", "3_b.sql": "y"},
		"added":                 {"1_a.sql": "x", "2_b.sql": "y", "3_c.sql": ""},
		"moved between the two": {"1_a.sql": "x2_b.sql", "2_b.sql": ""},
	} {
		if hash(files) == base {
			t.Errorf("the hash didn't change when a migration was %s", what)
		}
	}
}

func TestStale(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	for _, tt := range []struct {
		name, comment string
		want          bool
	}{
		{"pt_1799999990_abcdef", "", false},
		{"pt_1799990000_abcdef", "", true},
		{"pt_garbage", "", true},
		{"tmpl_0123", "1799999990", false},
		{"tmpl_0123", "1799990000", false},
		{"tmpl_0123", "1799900000", true},
		{"tmpl_0123_building", "", true},
		{"postgres", "", false},
		{"panoptes", "1", false},
	} {
		if got := stale(tt.name, tt.comment, now); got != tt.want {
			t.Errorf("stale(%q, %q) = %v, want %v", tt.name, tt.comment, got, tt.want)
		}
	}
}
