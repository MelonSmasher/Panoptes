package dbtest

import (
	"context"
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

func TestTemplatesChangeAtUTCMidnight(t *testing.T) {
	t.Parallel()
	var cache templates
	base := &server{template: "tmpl_0123"}
	var prepared int
	get := func(at time.Time) *server {
		t.Helper()
		s, err := cache.forDay(base, func() time.Time { return at }, func(*server, context.Context) error {
			prepared++
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	midnight := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	west := time.FixedZone("west", -5*60*60)
	before := get(midnight.Add(-time.Second).In(west))
	plain, beside := before.template, before.withNeighbor()
	after := get(midnight.In(west))
	if after.template == plain || after.withNeighbor() == beside {
		t.Fatal("yesterday's template was reused after UTC midnight")
	}
	if before.template != plain || before.withNeighbor() != beside {
		t.Fatal("the template changed for a test already running")
	}
	if get(midnight.Add(23*time.Hour)) != after || prepared != 2 {
		t.Fatalf("expected one setup per UTC day, got %d", prepared)
	}
}

func TestTemplateSetupCrossesMidnight(t *testing.T) {
	t.Parallel()
	var cache templates
	at := time.Date(2030, 1, 1, 23, 59, 59, 0, time.UTC)
	s, err := cache.forDay(&server{template: "tmpl_0123"}, func() time.Time { return at }, func(*server, context.Context) error {
		at = at.Add(time.Second)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.template != "tmpl_0123_20300102" {
		t.Errorf("after setup the template was %s", s.template)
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
