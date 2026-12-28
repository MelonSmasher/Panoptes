package gearworld

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRepliesAcrossExclusion(t *testing.T) {
	t.Parallel()
	s := newScene(t, NewReference(ByDesign, NoMistake))
	here := at(home, "192.0.2.20")
	regular := Task{Gear: "ap", At: here, Tied: true}
	once := Task{At: here, Once: true}
	s.replied[regular.Gear] = here
	s.replied["outside"] = at(home, "192.0.2.90")
	s.replied["elsewhere"] = at("other", "192.0.2.20")
	closed := Exclude{home, prefix("192.0.2.16/28")}
	if !s.do(closed, true) || !s.do(Include{closed.Space, closed.CIDR, true}, true) {
		t.Fatal(s.Broken)
	}
	if len(s.replied) != 2 || !s.looksBeside("eye-1", regular, once) {
		t.Fatalf("only the excluded address should need another look: %v", s.replied)
	}
	if s.looksBeside("eye-1", regular, regular) {
		t.Fatal("a second recurring task is still a duplicate")
	}
	s.replied[regular.Gear] = here
	if s.looksBeside("eye-1", regular, once) {
		t.Fatal("a fresh reply should end the extra check")
	}
}

func TestOnlyGearAtHomeIsExpectedInTheList(t *testing.T) {
	t.Parallel()
	s := newScene(t, NewReference(ByDesign, NoMistake))
	s.gear("ours", "192.0.2.77")
	s.stranger("theirs", "192.0.2.77")
	for range 52 {
		s.Now = s.Now.Add(time.Hour)
		s.checkFound(nil, nil)
	}
	if len(s.Broken) == 0 || slices.ContainsFunc(s.Broken, func(b Breach) bool { return b.Rule != RuleWhy || !strings.HasPrefix(b.What, "ours at ") }) {
		t.Fatalf("only the missing home device should be reported: %v", s.Broken)
	}
}

func number(t *testing.T, name string, otherwise uint64) uint64 {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return otherwise
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// Whatever happens in 60 days, the rules hold. PANOPTES_SEED_OFFSET and PANOPTES_SEED_ROUNDS try other networks, and more of them.
func TestSixtyDays(t *testing.T) {
	t.Parallel()
	first := number(t, "PANOPTES_SEED_OFFSET", 1)
	for seed := first; seed < first+number(t, "PANOPTES_SEED_ROUNDS", 2); seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			sys := NewReference(ByDesign, NoMistake)
			w := SixtyDays(sys, seed)
			for _, b := range w.Broken {
				t.Errorf("network %d: %s: %s", seed, b.Rule, b.What)
			}
			if t.Failed() {
				t.Logf("this is what happened:\n%s\nand this is what the reference thinks:\n%v", w.story(60), sys)
			}
			t.Logf("%d logins sent, %d readings, %v", len(w.log), len(w.answers), w.Counts)
		})
	}
}

// The same with a campus.
func TestCampus(t *testing.T) {
	t.Parallel()
	lines := 60
	if os.Getenv("PANOPTES_WHOLE_STORY") != "" {
		lines = 10000
	}
	first := number(t, "PANOPTES_SEED_OFFSET", 1)
	for seed := first; seed < first+number(t, "PANOPTES_SEED_ROUNDS", 1); seed++ {
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			t.Parallel()
			w := Campus(NewReference(ByDesign, NoMistake), seed, 60, 12)
			for _, b := range w.Broken {
				t.Errorf("campus %d: %s: %s", seed, b.Rule, b.What)
			}
			if t.Failed() {
				t.Logf("this is what happened:\n%s\nand this is what the reference thinks:\n%v", w.story(lines), w.sys)
			}
			t.Logf("%d logins sent, %d readings, %v", len(w.log), len(w.answers), w.Counts)
		})
	}
}

func TestStories(t *testing.T) {
	t.Parallel()
	for _, story := range slices.Concat(Stories, ByHand, More) {
		t.Run(story.Name, func(t *testing.T) {
			t.Parallel()
			story.Play(t, NewReference(ByDesign, NoMistake))
		})
	}
}
