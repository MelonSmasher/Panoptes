package api

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/query"
)

// To try other seeds, or more of them:
//
//	PANOPTES_SEED_OFFSET=1000 PANOPTES_SEED_ROUNDS=100000 go test -run TestProperty ./internal/api
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

// property runs a test with many seeds, and says which one failed.
func property(t *testing.T, rounds int, test func(*testing.T, *rand.Rand)) {
	t.Helper()
	env := func(name string, def int) int {
		if s := os.Getenv(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			return n
		}
		return def
	}
	offset := env(seedOffset, 0)
	for i := range env(seedRounds, rounds) {
		seed := offset + i
		test(t, rand.New(rand.NewPCG(uint64(seed), 0))) //nolint:gosec // a test has to be repeatable
		if t.Failed() {
			t.Fatalf("to see this again: %s=%d %s=1", seedOffset, seed, seedRounds)
		}
	}
}

func pick[T any](r *rand.Rand, from []T) T { return from[r.IntN(len(from))] }

// randomQuery is a query that may well have mistakes in it.
func randomQuery(r *rand.Rand) string {
	words := []string{
		"port:22", "port:443", "port:80,8080", "port:>1024", "port:<100", "protocol:ssh", "vendor:acme", `vendor:"a \"b\" c"`, "status:stale", "status:active,stale",
		"last_seen:<7d", "last_seen:>90d", "first_seen:<24h", "first_seen:2026-12-01", "ip:192.0.2.1", "net:192.0.2.0/24", "192.0.2.1", "00:00:5e:00:53:01",
		"tag:iot", "hostname:nas", "site:Office", "ssh", "openssh 9.6", `"=cmd"`, "all:x", "randomized:true", "aspace:lan", "has_ipv6:false", "data:x", "nope:1", "é🦀",
	}
	var text func(depth int) string
	text = func(depth int) string {
		var b strings.Builder
		for i := range 1 + r.IntN(4) {
			if i > 0 {
				b.WriteString(pick(r, []string{" ", " ", " OR ", " AND "}))
			}
			if depth > 0 && r.IntN(4) == 0 {
				b.WriteString("(" + text(depth-1) + ")")
				continue
			}
			if r.IntN(4) == 0 {
				b.WriteString("-")
			}
			b.WriteString(pick(r, words))
		}
		return b.String()
	}
	return text(2)
}

// meaning writes down what a query came to, without how it was written.
func meaning(q *query.Query) string {
	var b strings.Builder
	var write func(what string, objects []*query.Object)
	terms := func(list []query.Term) {
		for _, t := range list {
			b.WriteString(" " + t.String())
		}
	}
	write = func(what string, objects []*query.Object) {
		for _, o := range objects {
			fmt.Fprintf(&b, " %s %s[", what, o.Group.Name)
			terms(o.Terms)
			write("with", o.Present)
			write("without", o.Absent)
			b.WriteString("]")
		}
	}
	for _, a := range q.Alternatives {
		b.WriteString("|")
		terms(a.Device)
		write("with", a.Present)
		write("without", a.Absent)
	}
	return b.String()
}

// A search that was saved under one setting for the window means the same whatever the setting is
// later, and however often it's saved again.
func TestPropertySavedSearchesKeepTheirMeaning(t *testing.T) {
	t.Parallel()
	good := 0
	property(t, 3000, func(t *testing.T, r *rand.Rand) {
		text := randomQuery(r)
		typed := (&Server{cfg: Config{WindowDays: 1 + r.IntN(400)}}).parse(text)
		if typed.Err() != nil {
			return
		}
		good++
		saved := parseSaved(typed.Normalized)
		if saved.Err() != nil {
			t.Errorf("%q was saved as %q, which has mistakes: %v", text, typed.Normalized, saved.Err())
			return
		}
		if a, b := meaning(typed), meaning(saved); a != b {
			t.Errorf("%q meant %s, and once saved, %s", text, a, b)
		}
		// This is how it's run by whoever opens it.
		opened := (&Server{cfg: Config{WindowDays: 1 + r.IntN(400)}}).parse(typed.Normalized)
		if a, b := meaning(typed), meaning(opened); a != b || opened.Normalized != typed.Normalized {
			t.Errorf("%q meant %s, and with another window, %s", text, a, b)
		}
	})
	if good == 0 {
		t.Error("none of the queries were any good")
	}
}

// Every search that an installation starts out with has to work, and those on the home page come first.
func TestFirstSearches(t *testing.T) {
	t.Parallel()
	var names []string
	for _, f := range firstSearches {
		if err := query.Parse(f.GetQuery(), query.Options{Phase: 5}).Err(); err != nil {
			t.Errorf("%s: %v", f.GetName(), err)
		}
		if strings.Contains(f.GetQuery(), "first_seen:") {
			t.Errorf("%s goes by first_seen:, which finds everything on the first day; new: doesn't", f.GetName())
		}
		if f.GetDescription() == "" || slices.Contains(names, f.GetName()) {
			t.Errorf("%s has no description, or is there twice", f.GetName())
		}
		names = append(names, f.GetName())
	}
}
