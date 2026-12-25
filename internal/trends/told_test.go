package trends

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// history is a made-up installation, to see whether told.look can be wrong. It knows more than look gets to
// see: who is who, and what's in a document. So it doesn't need the same rules to say what's right.
type history struct {
	r       *rand.Rand
	devices map[string]*being
	// index has the documents. deleted are those that it removed, with the version of that.
	index   map[string]document
	deleted map[string]int64
	// late are the changes that the index hasn't heard of yet, in no order.
	late []change
	// gaps are the last documents that the index refused.
	gaps  map[string]document
	facts int
	// calm means that nothing happens any more.
	calm bool
	// backwards means that Postgres is asked before the index.
	backwards bool
	log       []string
}

type being struct {
	version int64
	gone    bool
	into    string
	facts   map[int]bool // everything that was ever noticed about it
}

type document struct {
	version int64
	facts   map[int]bool
}

type change struct {
	id string
	document
	gone, refused bool
}

func newHistory(r *rand.Rand) *history {
	return &history{r: r, devices: map[string]*being{}, index: map[string]document{}, deleted: map[string]int64{}, gaps: map[string]document{}}
}

func (h *history) say(format string, args ...any) {
	h.log = append(h.log, fmt.Sprintf(format, args...))
}

// one returns one of the devices that are like that, or "".
func (h *history) one(like func(*being) bool) string {
	var ids []string
	for _, id := range slices.Sorted(maps.Keys(h.devices)) {
		if like(h.devices[id]) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	return ids[h.r.IntN(len(ids))]
}

func there(b *being) bool { return !b.gone }

// changed gives a device a new version, and tells the index.
func (h *history) changed(id string) {
	b := h.devices[id]
	b.version++
	h.late = append(h.late, change{id: id, document: document{b.version, maps.Clone(b.facts)}, gone: b.gone, refused: !b.gone && h.r.IntN(12) == 0})
}

func (h *history) notice(id string) {
	h.facts++
	h.devices[id].facts[h.facts] = true
}

// happens has one thing happen.
func (h *history) happens() {
	switch h.r.IntN(10) {
	case 0, 1:
		id := fmt.Sprintf("d%02d", len(h.devices))
		h.devices[id] = &being{facts: map[int]bool{}}
		h.notice(id)
		h.changed(id)
		h.say("%s is new", id)
	case 2, 3, 4:
		if id := h.one(there); id != "" {
			h.notice(id)
			h.changed(id)
			h.say("%s is seen, version %d", id, h.devices[id].version)
		}
	case 5, 6:
		old, into := h.one(there), h.one(there)
		if old == "" || old == into {
			return
		}
		b := h.devices[old]
		b.gone, b.into = true, into
		maps.Copy(h.devices[into].facts, b.facts)
		for _, other := range h.devices { // the alias of each leads to the last one
			if other.into == old {
				other.into = into
			}
		}
		h.changed(old)
		h.changed(into)
		h.say("%s is part of %s now, version %d", old, into, h.devices[into].version)
	case 7:
		if id := h.one(there); id != "" {
			h.devices[id].gone = true
			h.changed(id)
			h.say("%s is retired, version %d", id, h.devices[id].version)
		}
	case 8:
		if id := h.one(func(b *being) bool { return b.gone && b.into == "" }); id != "" {
			h.devices[id].gone = false
			h.notice(id)
			h.changed(id)
			h.say("%s is back, version %d", id, h.devices[id].version)
		}
	case 9:
		h.hears()
	}
}

// hears has the index get to one of the changes.
func (h *history) hears() {
	if len(h.late) == 0 {
		return
	}
	i := h.r.IntN(len(h.late))
	c := h.late[i]
	h.late = slices.Delete(h.late, i, i+1)
	if c.version <= max(h.index[c.id].version, h.deleted[c.id]) {
		return // it has a newer one
	}
	switch {
	case c.refused:
		if c.version > h.gaps[c.id].version {
			h.gaps[c.id] = c.document
		}
		h.say("the index refuses %s, version %d", c.id, c.version)
	case c.gone:
		delete(h.index, c.id)
		h.deleted[c.id] = c.version
		h.say("the index removes %s, version %d", c.id, c.version)
	default:
		h.index[c.id] = c.document
		if h.gaps[c.id].version <= c.version {
			delete(h.gaps, c.id)
		}
		h.say("the index has %s, version %d", c.id, c.version)
	}
}

// looker is told, or something that does the same worse.
type looker func(found map[string]int64, devices map[string]standing) (behind []string)

// look has somebody look at the index, and then at Postgres, with things happening in between. If they're
// content, it returns what's wrong with that, or "".
func (h *history) look(first *map[string]map[int]bool, with looker) (content bool, wrong string) {
	docs, found, devices := map[string]document{}, map[string]int64{}, map[string]standing{}
	index := func() {
		docs = maps.Clone(h.index)
		for id, d := range docs {
			found[id] = d.version
		}
	}
	postgres := func() {
		for id, b := range h.devices {
			devices[id] = standing{version: b.version, gone: b.gone, into: b.into, refused: h.gaps[id].version}
		}
	}
	halves := []func(){index, postgres}
	if h.backwards {
		halves = []func(){postgres, index}
	}
	halves[0]()
	for range h.r.IntN(3) {
		if !h.calm {
			h.happens()
		}
	}
	halves[1]()
	if *first == nil {
		*first = map[string]map[int]bool{}
		for id, b := range h.devices {
			if !b.gone {
				(*first)[id] = maps.Clone(b.facts)
			}
		}
	}
	behind := with(found, devices)
	h.say("a look: %v are behind", slices.Sorted(slices.Values(behind)))
	if len(behind) > 0 {
		return false, ""
	}
	for id := range docs {
		if h.devices[id].gone {
			return true, id + " is gone, and it's found"
		}
	}
	for id, facts := range *first {
		who := id
		if into := h.devices[id].into; into != "" {
			who = into
		}
		if h.devices[who].gone {
			continue
		}
		// What was refused isn't found, and people see that. But it's only about what was in that document.
		lacks := func(d document) bool {
			for f := range facts {
				if !d.facts[f] {
					return true
				}
			}
			return false
		}
		if d, ok := docs[who]; lacks(h.gaps[who]) && lacks(d) {
			if !ok {
				return true, fmt.Sprintf("%s was there at the first look, and %s isn't found", id, who)
			}
			return true, fmt.Sprintf("%s is found without something that was known of %s at the first look", who, id)
		}
	}
	return true, ""
}

// play makes the history up, and returns what went wrong in it, or "".
func play(r *rand.Rand, with looker) (string, []string) { return newHistory(r).play(with) }

func (h *history) play(with looker) (string, []string) {
	for range h.r.IntN(12) {
		h.happens()
	}
	for range h.r.IntN(12) {
		h.hears()
	}
	var first map[string]map[int]bool
	for range 1 + h.r.IntN(8) {
		if _, wrong := h.look(&first, with); wrong != "" {
			return wrong, h.log
		}
		for range h.r.IntN(5) {
			h.happens()
		}
		for range h.r.IntN(8) {
			h.hears()
		}
	}
	// Nothing happens any more, and the index gets to everything.
	h.say("it all calms down")
	h.calm = true
	for len(h.late) > 0 {
		h.hears()
	}
	for range 4 {
		if content, wrong := h.look(&first, with); wrong != "" || content {
			return wrong, h.log
		}
	}
	return "the index has caught up, and the day doesn't end", h.log
}

// Whatever happens in whatever order: if the counter is content with the index, searches find whom they
// should. And if the index catches up, the counter is content.
func TestPropertyNoGaps(t *testing.T) {
	t.Parallel()
	property(t, 20000, func(t *testing.T, r *rand.Rand) {
		if wrong, log := play(r, (&told{}).look); wrong != "" {
			t.Errorf("%s\n%s", wrong, strings.Join(log, "\n"))
		}
	})
}

// The gaps that people found in this, one after the other. The search above would have found each.
func TestTheSearchFindsGaps(t *testing.T) {
	t.Parallel()
	without := func(found map[string]int64, drop func(id string) bool) map[string]int64 {
		found = maps.Clone(found)
		maps.DeleteFunc(found, func(id string, _ int64) bool { return drop(id) })
		return found
	}
	for what, make := range map[string]func() looker{
		"it only counts": func() looker {
			return func(found map[string]int64, devices map[string]standing) (behind []string) {
				n := 0
				for _, d := range devices {
					if !d.gone {
						n++
					}
				}
				if len(found) < n {
					behind = []string{"somebody"}
				}
				return behind
			}
		},
		"whoever has been gone for long isn't looked for": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				return t.look(without(found, func(id string) bool { _, ok := t.first[id]; return devices[id].gone && !ok }), devices)
			}
		},
		"nobody looks at whom somebody was merged into": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				devices = maps.Clone(devices)
				for id, d := range devices {
					d.into = ""
					devices[id] = d
				}
				return t.look(found, devices)
			}
		},
		"whoever was merged since can still be there": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				return t.look(without(found, func(id string) bool { _, ok := t.first[id]; return devices[id].into != "" && ok }), devices)
			}
		},
		"whoever was right once is right for ever": func() looker {
			t, right := &told{}, map[string]bool{}
			return func(found map[string]int64, devices map[string]standing) (behind []string) {
				wrong := t.look(found, devices)
				for id := range t.first {
					right[id] = right[id] || !slices.Contains(wrong, id)
				}
				return slices.DeleteFunc(wrong, func(id string) bool { return right[id] && !devices[id].gone })
			}
		},
		"an old version is enough": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				found = maps.Clone(found)
				for id := range found {
					found[id] = 1 << 40
				}
				return t.look(found, devices)
			}
		},
		"any refusal counts": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				devices = maps.Clone(devices)
				for id, d := range devices {
					if d.refused > 0 {
						d.refused = 1 << 40
					}
					devices[id] = d
				}
				return t.look(found, devices)
			}
		},
		"it waits for what's refused": func() looker {
			t := &told{}
			return func(found map[string]int64, devices map[string]standing) []string {
				devices = maps.Clone(devices)
				for id, d := range devices {
					d.refused = 0
					devices[id] = d
				}
				return t.look(found, devices)
			}
		},
	} {
		seed, wrong := uint64(0), ""
		for ; seed < 20000 && wrong == ""; seed++ {
			wrong, _ = play(rand.New(rand.NewPCG(seed, 0)), make()) //nolint:gosec // a test has to be repeatable
		}
		if wrong == "" {
			t.Errorf("%s, and nobody notices", what)
		}
		t.Logf("%s: seed %d, %s", what, seed-1, wrong)
	}
	// If somebody asked Postgres first, the index could have heard of things that Postgres hadn't said.
	seed, wrong := uint64(0), ""
	for ; seed < 20000 && wrong == ""; seed++ {
		h := newHistory(rand.New(rand.NewPCG(seed, 0))) //nolint:gosec // a test has to be repeatable
		h.backwards = true
		wrong, _ = h.play((&told{}).look)
	}
	if wrong == "" {
		t.Error("somebody asks Postgres first, and nobody notices")
	}
	t.Logf("Postgres is asked first: seed %d, %s", seed-1, wrong)
}
