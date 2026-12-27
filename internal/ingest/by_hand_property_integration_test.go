//go:build integration

package ingest

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Property: whatever happens at the address of a switch that somebody has set by hand,
//
//  1. nothing of other hardware gets into its history, but for what's known to (see beyond),
//  2. it's never taken for replaced while it's the one that answers, and
//  3. every wait ends when the table at stillSet says so: not later, and not before.
//
// Two or three switches take turns at one address. Each can start again, be away for hours, or say only a part of what it's made of, and any of its readings can
// arrive late. The test knows who it was, and the program only what they say. Now and then, a person says that it was replaced.
//
// A sequence that fails is said in the notation of TestIntegrationOtherHardwareSetByHand. PANOPTES_SEED_OFFSET and PANOPTES_SEED_ROUNDS try others, and more of them.
func TestIntegrationPropertyOtherHardwareSetByHand(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 60); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			x := newTurns(t, s)
			for x.play() {
			}
			if t.Failed() {
				t.Logf("seed %d, SNMPv2c %t: %s", s, x.v2c, strings.Join(x.did, ", "))
			}
		})
	}
}

// turner is one of the switches that take turns: its units, what it says of its MAC addresses (see p and m in the notation), and how often it has started.
type turner struct {
	units, serials, kind string
	run                  int
	old                  bool // it's the one that was set by hand
}

// turnRead is one of its readings. what is a letter of the notation, and of are the units or serial numbers that it names.
type turnRead struct {
	at       int
	what, of string
	by       turner
	after    int // how many others arrive before it
}

func (h turnRead) String() string {
	run := ""
	if h.by.run > 0 {
		run = fmt.Sprintf("+%d", h.by.run)
	}
	return fmt.Sprintf("%d %s%s%s", h.at, h.what, h.of, run)
}

func (h turnRead) interfaces() bool { return h.what == "p" || h.what == "m" }
func (h turnRead) says() bool       { return h.what != "a" }

func (h turnRead) facts() (f hardware.Facts) {
	for _, u := range h.of {
		switch h.what {
		case "s":
			f.Serials = append(f.Serials, "SN"+string(u))
		case "m":
			f.Ports = append(f.Ports, identity.MAC{0, 0, 0x5e, 0, byte(u - '0'), 1}) //nolint:gosec // it's a digit
		case "p":
			for port := byte(1); port <= 3; port++ {
				f.Ports = append(f.Ports, identity.MAC{0, 0, 0x5e, 0, byte(u - '0'), port}) //nolint:gosec // it's a digit
			}
		}
	}
	return f
}

// setNow is what the database says of the one that was set by hand.
type setNow struct {
	marked, waits, unclear bool
	since, last            int // in minutes
	was, said              hardware.Facts
	ran                    bool           // it's known since when its engine runs
	at                     map[string]int // when each table was last taken into its history
}

type turns struct {
	*testing.T
	c   *clocked
	r   *rand.Rand
	v2c bool
	all []*turner
	now int
	// here is who's at the address, or nil.
	here *turner
	runs int
	late []turnRead
	did  []string
	left int
	is   setNow
	// evidence is when whoever answers has last said something of its hardware, in the wait that's open.
	evidence int
	// its are all MAC addresses and serial numbers that the old one ever had.
	its map[string]bool
	// numbers counts how often serial numbers of others were followed by its own ports.
	numbers map[string]int
}

func newTurns(t *testing.T, seed uint64) *turns {
	r := rand.New(rand.NewPCG(seed, 0x62796861))
	x := &turns{T: t, c: newClocked(t), r: r, v2c: r.IntN(3) == 0, left: 12 + r.IntN(24), its: map[string]bool{}, numbers: map[string]int{}}
	x.c.reads(t, x.v2c)
	for n, u := range []struct{ units, serials string }{{"12", "AB"}, {"3", "C"}, {"45", "DE"}} {
		o := &turner{units: u.units, serials: u.serials, kind: []string{"p", "p", "m"}[r.IntN(3)], old: n == 0, run: n}
		if n == 0 && r.IntN(2) == 0 {
			o.units, o.serials = "1", "A"
		}
		if r.IntN(5) == 0 {
			o.serials = ""
		}
		if n > 0 && o.serials != "" && r.IntN(12) == 0 {
			o.kind, o.serials = "p", "A" // some makers give all of a model the same one
		}
		x.all = append(x.all, o)
	}
	x.runs, x.here = len(x.all), x.all[0]
	x.owns(x.here)
	for _, h := range []turnRead{{at: 0, what: x.here.kind, of: x.here.units}, {at: 5, what: "s", of: x.here.serials}, {at: 10, what: x.here.kind, of: x.here.units}, {at: 12, what: "a"}} {
		if h.by = *x.here; h.what != "s" || h.of != "" {
			x.did = append(x.did, h.String())
			x.c.says(t, x.v2c, h.String())
		}
	}
	x.now, x.is = 12, x.look()
	return x
}

func (x *turns) owns(o *turner) {
	for _, h := range []turnRead{{what: o.kind, of: o.units}, {what: "s", of: o.serials}} {
		for _, f := range allNames(h.facts()) {
			x.its[f] = true
		}
	}
}

func allNames(f hardware.Facts) (all []string) {
	for _, m := range f.Ports {
		all = append(all, m.String())
	}
	return append(all, f.Serials...)
}

// play goes on to the next thing that happens, and checks what has come of it. It returns false once that's all.
func (x *turns) play() bool {
	pick := []int{1, 2, 3, 5, 5, 5, 10, 10, 15, 20, 30, 45}
	x.left--
	if x.now += pick[x.r.IntN(len(pick))]; x.r.IntN(25) == 0 {
		x.now += 60 + x.r.IntN(90)
	}
	if x.left <= 0 || x.now > 700 || x.Failed() {
		return false
	}
	switch n := x.r.IntN(100); {
	case n < 18: // somebody else is there, or the same one has started again, or nobody is
		was := x.here
		if x.here = x.all[x.r.IntN(len(x.all))]; x.r.IntN(8) == 0 {
			x.here = nil
			return true
		}
		if x.here == was || x.r.IntN(2) == 0 {
			x.runs++
			x.here.run = x.runs
			if x.here.old && len(x.here.units) == 2 && x.r.IntN(5) == 0 && !strings.Contains(x.here.units, "6") {
				x.here.units = x.here.units[:1] + "6" // one of its units is new
				if x.here.serials != "" {
					x.here.serials = x.here.serials[:1] + "F"
				}
				x.owns(x.here)
			}
		}
		return true
	case n < 22 && x.here != nil && !x.here.old:
		return x.replaced()
	case x.here == nil:
		return true
	}
	h := turnRead{at: x.now, what: "a", by: *x.here}
	switch n := x.r.IntN(10); {
	case n < 4:
		h.what, h.of = x.here.kind, x.here.units
	case n < 7 && x.here.serials != "":
		h.what, h.of = "s", x.here.serials
	}
	if len(h.of) == 2 && x.r.IntN(8) == 0 {
		h.of = h.of[:1] // the other unit is still starting
	}
	if x.r.IntN(6) == 0 {
		h.after = 1 + x.r.IntN(5)
		x.late = append(x.late, h)
		return true
	}
	if !x.arrives(h) {
		return false
	}
	for i := 0; i < len(x.late); i++ {
		if x.late[i].after--; x.late[i].after <= 0 {
			h := x.late[i]
			x.late = slices.Delete(x.late, i, i+1)
			if !x.arrives(h) {
				return false
			}
			i--
		}
	}
	return true
}

// ticks has the api look whether a wait is over because nobody says anything.
func (x *turns) ticks() {
	was := x.is
	if err := inventory.EndWaits(x.Context(), x.c.w.seen, x.c.w.at(float64(x.now))); err != nil {
		x.Fatal(err)
	}
	if !was.waits {
		return
	}
	silent := x.now - x.evidence
	if x.is = x.look(); x.is.waits == (silent > 60) {
		x.Errorf("at %d, nobody has said anything of the hardware for %d minutes, and it's waited for: %t", x.now, silent, x.is.waits)
	}
	if !x.is.waits {
		x.did = append(x.did, fmt.Sprintf("%d -", x.now))
	}
}

// replaced has a person say that it was replaced. The clocks of the eye and of the api aren't the same.
func (x *turns) replaced() bool {
	x.ticks()
	at := x.now - x.r.IntN(2)*2
	if at <= x.is.last {
		return true
	}
	x.did = append(x.did, fmt.Sprintf("%d !", at))
	if _, err := inventory.ItWasReplaced(x.Context(), x.c.w.seen, "acme", "access-1", x.c.w.at(float64(at))); err != nil {
		x.Fatal(err)
	}
	if x.is = x.look(); !x.is.waits || x.is.since != at-60 {
		x.Errorf("a person has said that it was replaced, and it isn't waited for: %+v", x.is)
	}
	x.evidence = at
	return true
}

// arrives delivers a reading, and checks what has come of it. It returns false if there's nothing to go on with: other hardware is marked, or it's taken for the
// device from now on, as it should be.
func (x *turns) arrives(h turnRead) bool {
	x.ticks()
	was := x.is
	x.did = append(x.did, h.String())
	x.c.says(x.T, x.v2c, h.String())
	x.is = x.look()
	if x.Failed() {
		return false
	}
	is, f, late := x.is, h.facts(), was.waits && h.at < x.evidence
	wrong := func(format string, args ...any) bool {
		x.Errorf("%s: %s\nbefore %+v\nafter  %+v", h, fmt.Sprintf(format, args...), was, is)
		return false
	}
	said := was.said
	if len(f.Serials) > 0 {
		said.Serials = f.Serials
	}
	if len(f.Ports) > 0 {
		said.Ports = f.Ports
	}
	over := was.waits && h.at-was.since >= 60
	// After the hour, whoever isn't surely another one is the device from now on, if it has said everything.
	takesOver := (over || was.unclear) && h.interfaces() && !late && hardware.CompareHere(was.was, said) != hardware.Another
	settled := !is.marked && !is.waits && !is.unclear

	if is.marked {
		switch {
		case h.by.old:
			return wrong("it's taken for replaced, and is the one that answers")
		case late:
			return wrong("it's taken for replaced by a late reading")
		case !over && !was.unclear:
			return wrong("it's taken for replaced before the hour is over")
		}
		return false
	}
	table := map[string]string{"s": "system", "a": "addresses"}[h.what]
	if table == "" {
		table = "interfaces"
	}
	if in := is.at[table] == h.at && was.at[table] != h.at; in && !h.by.old && !x.beyond(h, was, is, said, over, late) {
		if !takesOver || !settled {
			return wrong("other hardware gets into its history")
		}
		return false
	}
	for _, name := range allNames(is.was) {
		if x.its[name] {
			continue
		}
		if takesOver && settled || x.v2c && x.numbers[name] >= 2 {
			return false
		}
		return wrong("%s of other hardware is taken for its own", name)
	}

	fits := hardware.CompareHere(was.was, f) == hardware.Same
	switch {
	case was.waits && is.waits:
		switch {
		case was.since != is.since:
			return wrong("the beginning of the wait has moved")
		case over && h.says() && !late:
			return wrong("it's still waited for after an hour")
		case h.by.old && h.interfaces() && fits && !late:
			return wrong("the old one answers, and it's still waited for")
		}
	case was.waits && settled:
		if late || !h.by.old && !takesOver {
			return wrong("the wait is over, and shouldn't be")
		}
	case was.waits && is.unclear:
		if late || !over || !h.says() {
			return wrong("it's unclear too early")
		}
	case !was.waits && is.waits:
		if was.unclear || is.since != h.at {
			return wrong("a wait begins, and shouldn't")
		}
		x.evidence = h.at
	}
	if was.waits && settled && h.interfaces() {
		for _, name := range was.said.Serials {
			if !x.its[name] {
				x.numbers[name]++
			}
		}
	}
	if is.waits && h.says() {
		x.evidence = max(x.evidence, h.at)
	}
	return true
}

// beyond says that what other hardware has said may be in the history all the same, because nobody could know better:
//
//   - It's unclear who's there, after an hour, and what was said doesn't say so either.
//   - Nothing was in doubt, and it's a table that says nothing about the hardware. Over SNMPv2c, only the interfaces say that something has started. After an outage
//     that ended a wait, nobody knows since when the device has been running. And a late one is of a time when nobody was in doubt.
//   - Over SNMPv2c, the same goes for one from before the wait, and for serial numbers if the device has never said any.
func (x *turns) beyond(h turnRead, was, is setNow, said hardware.Facts, over, late bool) bool {
	if is.unclear && (was.unclear || over && h.says() && !late) {
		return hardware.CompareHere(was.was, said) != hardware.Another
	}
	if h.says() && (h.interfaces() || !x.v2c || hardware.Comparable(was.was, h.facts())) {
		return false
	}
	if was.waits {
		return x.v2c && !h.says() && h.at < was.since
	}
	return x.v2c || !was.ran || h.at <= was.last
}

// look reads what's known of the device now, and of it alone: what other hardware is made of has a row of its own.
func (x *turns) look() setNow {
	x.Helper()
	k := setNow{at: map[string]int{}}
	minute := func(column string) string {
		return `coalesce(round(extract(epoch FROM ` + column + ` - $1::timestamptz) / 60)::int, -9999)`
	}
	var ports, more []string
	var at [3]int
	if err := x.c.w.seen.QueryRow(x.Context(), `SELECT d.displaced_at IS NOT NULL, `+inventory.WaitsForHardware("h")+`, h.part_since IS NOT NULL, `+minute("h.part_since")+`, `+minute("h.last_at")+`,
			h.serial_numbers, h.port_macs::text[], h.part_serials, h.part_ports::text[], h.engine_started_at IS NOT NULL, `+minute("s.system_at")+`, `+minute("s.interfaces_at")+`, `+minute("s.addresses_at")+`
		FROM infrastructure_devices d JOIN infrastructure_hardware h USING (org_id, infrastructure_device_id) JOIN infrastructure_state s USING (org_id, infrastructure_device_id)
		WHERE d.infrastructure_device_id = 'access-1' ORDER BY h.first_at IS NOT DISTINCT FROM d.displaced_at, h.first_at DESC LIMIT 1`, x.c.w.at(0)).
		Scan(&k.marked, &k.waits, &k.unclear, &k.since, &k.last, &k.was.Serials, &ports, &k.said.Serials, &more, &k.ran, &at[0], &at[1], &at[2]); err != nil {
		x.Fatal(err)
	}
	k.unclear = k.unclear && !k.waits
	for i, table := range []string{"system", "interfaces", "addresses"} {
		k.at[table] = at[i]
	}
	for _, m := range ports {
		k.was.Ports = append(k.was.Ports, identity.MustParseMAC(m))
	}
	for _, m := range more {
		k.said.Ports = append(k.said.Ports, identity.MustParseMAC(m))
	}
	return k
}
