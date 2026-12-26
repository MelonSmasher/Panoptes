// Package reference has the rules of whose a device is and who mainly uses it, written down as plainly as possible from the design.
// Only tests use it. It has all the sign-ins that there have ever been, and doesn't care how long that takes. Package whose has to
// come to the same answers with what's still stored.
//
// It shares nothing with that package on purpose, not even its types: a mistake in one mustn't be in the other, too.
package reference

import (
	"slices"
	"time"
)

// SignIn is one time that somebody or something signed in on the device.
type SignIn struct {
	At      time.Time
	Address string // the device's, on which it was
	Server  string
	Policy  string
	Who     string
	// Computer says that it was a computer's own account, and not a person's.
	Computer bool
}

// World is everything else that the answer depends on.
type World struct {
	Now time.Time
	// OnlyCompanyComputers is what an administrator has said of the domain: nil until somebody has been asked.
	OnlyCompanyComputers *bool
	// Personal are the policies that are for personal devices, by server.
	Personal map[[2]string]bool
	// LeftOut are accounts that count nowhere.
	LeftOut map[string]bool
	// Said is what somebody has said by hand: company, personal, or nothing.
	Said string
	// TakenAway is when something was last taken away from one of the device's addresses.
	TakenAway time.Time
	// Missing says that another device has one of the addresses as well, so that nobody knows whose the sign-ins on it are. They aren't
	// among those of this one.
	Missing bool
	// Skipped is when somebody last signed in on it, and nobody wrote down who and how.
	Skipped time.Time
	// Gap is when a server's log last had a gap, up to its end. Somebody may have signed in on the device then.
	Gap time.Time
}

// Answer is what's known of a device.
type Answer struct {
	Whose    string // company, personal or unknown
	Computer string // the last computer that has signed in with its own account
	Adapter  bool
	Anew     bool   // it may also be one computer that was set up again
	Use      string // main, shared, early, or nothing
	Named    string // the owner of a personal device, and the main user of any other
	// Points are the days on which that person signed in, out of Days.
	Points, Days int
}

func dayOf(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// Of works out the answer.
func Of(all []SignIn, w World) (a Answer) {
	a.Whose = "unknown"
	all = slices.Clone(all)
	slices.SortStableFunc(all, func(a, b SignIn) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		if a.Who < b.Who {
			return -1
		}
		if a.Who > b.Who {
			return 1
		}
		return 0
	})
	var people, computers []SignIn
	leftOut := false
	for _, s := range all {
		switch {
		case s.Computer:
			computers = append(computers, s)
		case w.LeftOut[s.Who]:
			leftOut = true
		default:
			people = append(people, s)
		}
	}
	if len(computers) > 0 {
		a.Computer = computers[len(computers)-1].Who
	}
	a.Adapter, a.Anew = isAdapter(slices.DeleteFunc(slices.Clone(all), func(s SignIn) bool { return !s.Computer && w.LeftOut[s.Who] }), w.Now)

	first := ""
	if len(people) > 0 {
		first = people[0].Who
	}
	if begins := lastHandedOn(computers); !begins.IsZero() {
		people = slices.DeleteFunc(people, func(s SignIn) bool { return s.At.Before(begins) })
		first = ""
	}
	if w.Missing || !w.Skipped.IsZero() {
		first = ""
	}
	// Another sign-in that wasn't through a personal policy speaks against personal as long as it's among the last 20 days, within 75, also if
	// something was taken away since.
	against := false
	recent := map[time.Time]bool{}
	for _, s := range slices.Backward(people) {
		d := dayOf(s.At)
		if !recent[d] && (len(recent) == 20 || d.Before(dayOf(people[len(people)-1].At).AddDate(0, 0, -75))) {
			break
		}
		recent[d] = true
		against = against || !w.Personal[[2]string{s.Server, s.Policy}]
	}
	if len(people) > 0 && !w.Skipped.IsZero() { // it may have been through another policy
		later := map[time.Time]bool{}
		for _, s := range people {
			if d := dayOf(s.At); d.After(dayOf(w.Skipped)) {
				later[d] = true
			}
		}
		against = against || len(later) < 20 && !dayOf(w.Skipped).Before(dayOf(people[len(people)-1].At).AddDate(0, 0, -75))
	}
	gap := false
	if len(people) > 0 && !w.Gap.IsZero() {
		later := map[time.Time]bool{}
		for _, s := range people {
			if d := dayOf(s.At); d.After(dayOf(w.Gap)) {
				later[d] = true
			}
		}
		gap = len(later) < 20 && !dayOf(w.Gap).Before(dayOf(people[len(people)-1].At).AddDate(0, 0, -75))
	}
	if !w.TakenAway.IsZero() { // nobody knows who was there before that
		people = slices.DeleteFunc(people, func(s SignIn) bool { return !s.At.After(w.TakenAway) })
		first = ""
	}
	var days []time.Time // on which somebody was there who counts
	there := map[time.Time]map[string]bool{}
	for _, s := range people {
		d := dayOf(s.At)
		if there[d] == nil {
			there[d] = map[string]bool{}
			days = append(days, d)
		}
		there[d][s.Who] = true
	}
	if len(days) > 150 {
		days, first = days[len(days)-150:], ""
	}

	// Whoever was the first on a personal device has it from the start, and nobody has any other.
	main, owner := "", first
	held := false // the owner over at least 5 days, once
	var window []time.Time
	points := map[string]int{}
	for i, today := range days {
		window = nil
		for _, d := range days[:i+1] {
			if i-slices.Index(days, d) < 20 && !d.Before(today.AddDate(0, 0, -75)) {
				window = append(window, d)
			}
		}
		points = map[string]int{}
		sum := 0
		for _, d := range window {
			for who := range there[d] {
				points[who]++
				sum++
			}
		}
		if len(window) < 5 {
			continue
		}
		has := func(who string, percent int) bool { return who != "" && points[who]*100 >= sum*percent }
		winner := ""
		for who := range points {
			if has(who, 80) {
				winner = who
			}
		}
		if !has(main, 60) {
			main = winner
		}
		if !has(owner, 60) {
			owner = winner
		}
		held = owner != ""
	}
	a.Days = len(window)

	switch {
	case len(computers) > 0:
		if w.OnlyCompanyComputers != nil && *w.OnlyCompanyComputers {
			a.Whose = "company"
		}
	case len(people) > 0 && !leftOut && !w.Missing:
		if !against && (!gap || len(window) >= 5) {
			a.Whose = "personal"
		}
	}

	if a.Adapter {
		a.Days = 0
		return a
	}
	a.Named = main
	settled := main != ""
	if w.Said == "personal" || w.Said == "" && a.Whose == "personal" {
		a.Named, settled = owner, held
	}
	switch {
	case a.Days == 0:
	case settled:
		a.Use = "main"
	case a.Days >= 5:
		a.Use = "shared"
	default:
		a.Use = "early"
	}
	for other, n := range points {
		if a.Days < 5 && other != a.Named && n >= 2 && n > points[a.Named] {
			a.Named, a.Use = "", "early"
			break
		}
	}
	// The one who's named was there once, and since then somebody else on two days or more, however long ago.
	if a.Named != "" && a.Days < 5 {
		others := 0
		for _, d := range days {
			if there[d][a.Named] {
				others = 0
			} else {
				others++
			}
		}
		if others >= 2 {
			a.Named, a.Use = "", "early"
		}
	}
	a.Points = points[a.Named]
	return a
}

// lastHandedOn returns since when it's been the same computer: from its first sign-in on, or from the last one of any other that was
// on the same address, if that came later. Zero if there has only been one.
func lastHandedOn(computers []SignIn) (begins time.Time) {
	now := map[string]string{} // which computer it is, by address
	for _, s := range computers {
		now[s.Address] = s.Who
	}
	for address, one := range now {
		var first, other time.Time
		for _, s := range slices.Backward(computers) {
			switch {
			case s.Address != address:
			case s.Who == one:
				first = s.At
			case other.IsZero():
				other = s.At
			}
		}
		if other.IsZero() {
			continue
		}
		if first.After(other) {
			other = first
		}
		if other.After(begins) {
			begins = other
		}
	}
	return begins
}

// isAdapter reports whether several computers share one of the addresses. It goes through what happened there, one sign-in after the
// other, as somebody would who writes it down:
//
//   - A computer that was there before another one came, and signs in again after that, takes turns with it. From then on, they do.
//   - A computer that hasn't signed in for 90 days has left, and that shows when anybody or anything else signs in there. While nobody
//     does, nothing is different: an adapter in a drawer is still one.
//   - A newcomer may be the same computer, set up anew. For its first 14 days nobody can tell, so it's taken for a second one.
func isAdapter(everybody []SignIn, now time.Time) (adapter, anew bool) {
	type page struct {
		order []string // which computers came, in that order
		seen  map[string]time.Time
		came  map[string]time.Time
		turns map[[2]string]bool
	}
	notes := map[string]*page{}
	for _, s := range everybody { // in order
		p := notes[s.Address]
		if p == nil {
			p = &page{seen: map[string]time.Time{}, came: map[string]time.Time{}, turns: map[[2]string]bool{}}
			notes[s.Address] = p
		}
		if s.Computer {
			if _, known := p.came[s.Who]; !known {
				for _, one := range p.order {
					if p.came[one].Equal(s.At) { // both were there at one moment
						p.turns[[2]string{one, s.Who}] = true
					}
				}
				p.came[s.Who] = s.At
				p.order = append(p.order, s.Who)
			}
			for _, later := range p.order[slices.Index(p.order, s.Who)+1:] {
				p.turns[[2]string{s.Who, later}] = true
			}
			p.seen[s.Who] = s.At
		}
		for who, at := range p.seen {
			if at.AddDate(0, 0, 90).Before(s.At) {
				delete(p.seen, who)
			}
		}
	}
	for _, p := range notes {
		for i, one := range p.order {
			for _, later := range p.order[i+1:] {
				_, stays := p.seen[one]
				_, too := p.seen[later]
				switch {
				case !stays || !too:
				case p.turns[[2]string{one, later}]:
					return true, false
				case now.Before(p.came[later].AddDate(0, 0, 14)):
					adapter, anew = true, true
				}
			}
		}
	}
	return adapter, anew
}
