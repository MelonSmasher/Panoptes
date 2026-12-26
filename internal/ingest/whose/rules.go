// Package whose works out whose a device is, and who mainly uses it, from the sign-ins to the network that package nps stores. The
// rules are in rules.go and use no database. Package reference has them a second time, for the tests.
//
// Nothing is remembered from one time to the next: the answer is a function of what's stored, of the settings, and of what people
// have said. So it's the same in whatever order sign-ins arrive. If devices are merged or taken apart, if a sign-in server is
// deleted or an account is left out, it's as if it had always been like that.
//
// It only says "company" or "personal" if something says so. What's missing proves nothing, and most of all it never makes a
// device personal. Only a new sign-in can, or an administrator.
package whose

import (
	"cmp"
	"maps"
	"slices"
	"time"
)

const (
	// Kept is how many days with a sign-in are stored of each account, on each MAC address and through each server. So the last ones
	// of a device are complete, whichever of its accounts, addresses and servers count.
	Kept = 150
	// Behind is how far behind the last person on a MAC address an account can be before its days go after all.
	Behind = 400 * 24 * time.Hour

	// windowDays is how many days with a sign-in say who has a device, reach how many days ago the first of them can be, and
	// enoughDays how many it takes to say anything.
	windowDays, reach, enoughDays = 20, 75, 5
	// becomes is the share that makes somebody the main user or the owner, and stays the one that they keep it with.
	becomes, stays = 80, 60
	// others is on how many days somebody else has to have been there, among fewer than enoughDays, for nobody to be named.
	others = 2
	// comeBack is how long the first computer on an address has to come back once there's a second one, and together how long both
	// have to have been there for the address to be one that they share.
	comeBack, together = 14 * 24 * time.Hour, 90 * 24 * time.Hour
	// ahead is how much later than it got here a sign-in can say that it was. Package nps takes those of 10 minutes ahead, and the
	// database's clock, which notes when something was taken away, can be another one.
	ahead = 15 * time.Minute
)

// Day is a day in UTC, as sign-ins are stored.
type Day int

// DayOf returns the day that a time is in.
func DayOf(t time.Time) Day {
	n := t.Unix()
	if n < 0 {
		n -= 24*60*60 - 1
	}
	return Day(n / (24 * 60 * 60))
}

// Time is when a day begins.
func (d Day) Time() time.Time { return time.Unix(int64(d)*24*60*60, 0).UTC() }

// Policy is a network policy of one sign-in server. Another one can use the same name for something else.
type Policy struct {
	Server string `json:"server"`
	Name   string `json:"name"`
}

// SignIns are those of one person on one MAC address, through one policy, on one day.
type SignIns struct {
	Policy
	MAC, Person string
	Day         Day
	First, Last time.Time
}

// Account is a person or a computer on one MAC address, as one server knows it, since its very first sign-in there.
type Account struct {
	Server, MAC, Key, Name string
	Computer               bool
	First, Last            time.Time
	// Whole says that all of a person's days are still stored.
	Whole bool
}

// Settings are what administrators have said for all devices.
type Settings struct {
	// OnlyCompanyComputers says whether all computers of the domain are the company's. nil: nobody has answered yet.
	OnlyCompanyComputers *bool
	Personal             map[Policy]bool
	// LeftOut are accounts that count nowhere, such as a room's or the help desk's.
	LeftOut map[string]bool
}

// Facts are what's stored about one device.
type Facts struct {
	Days     []SignIns
	Accounts []Account
	// Taken is when something was last taken away from one of its MAC addresses, such as with a server that was deleted.
	Taken time.Time
	// Skipped is when somebody last signed in on it without that being stored.
	Skipped time.Time
	// Gap is when the last gap in any sign-in server's log ended, or zero. It's the same for all devices: nobody knows which servers a
	// device could have signed in through.
	Gap time.Time
	// Split says that another device has one of its MAC addresses as well, in another address space. Nobody can tell whose the
	// sign-ins on it are, so they aren't in here, and something may be missing.
	Split bool
	// Said is whose somebody has said that it is, by hand, or empty.
	Said Ownership
}

// Ownership is whose a device is.
type Ownership string

const (
	Unknown  Ownership = "unknown"
	Company  Ownership = "company"
	Personal Ownership = "personal"
)

// Use is how many people use a device.
type Use string

const (
	Nobody Use = "" // has signed in who counts
	Main   Use = "main"
	Shared Use = "shared"
	Early  Use = "early" // to say
	// Adapter is for one that several computers have in turn. So nobody knows who had it when.
	Adapter Use = "adapter"
)

// Answer is what the sign-ins say about a device. What a person has said comes before that, and isn't in here.
type Answer struct {
	Ownership Ownership
	Use       Use
	// Person is the owner of a personal device, and the main user of any other. Empty: nobody is. Whether it's personal goes by what
	// somebody has said by hand, if anybody has. Since is the first day of that. AtLeast says that it may have
	// been so for longer, since the days before that are gone.
	Person  string
	Since   Day
	AtLeast bool
	// PersonDays are the days in the window on which that person signed in, and Days all of them.
	PersonDays, Days int
	LastAt           time.Time
	// Policies are those of the window. If they're all for personal devices, it's personal, unless something else is in the way:
	// then Barred is set.
	Policies []Policy
	Barred   bool
	// Unsure says that it would be personal, but for a sign-in that wasn't stored, or for a gap in a server's log.
	Unsure bool
	// Computer is the last computer that signed in with its own account, or nil, and Computers how many share the device.
	Computer  *Account
	Computers int
	// Anew says that it may be no adapter, but one computer that was set up again.
	Anew bool
}

// GapCanMatter reports whether there are still too few sign-in days to disregard a gap in a server's log.
func GapCanMatter(days int) bool { return days < enoughDays }

// Work returns the answer for a device as of now.
func Work(f Facts, set Settings, now time.Time) Answer {
	a := Answer{Ownership: Unknown}
	computers := oneEach(f.Accounts)
	var turns bool
	a.Computers, turns = sharing(computers, f.Accounts, set, now)
	for i, c := range computers {
		if a.Computer == nil || c.Last.After(a.Computer.Last) || c.Last.Equal(a.Computer.Last) && c.Key > a.Computer.Key {
			a.Computer = &computers[i]
		}
	}
	handed := handedOn(computers)
	since := handed
	// Where something was taken away, what's left says neither whose it is nor who has it: whoever isn't in there any more may have had
	// it all the time. So only what came later counts.
	if t := f.Taken.Add(ahead + time.Microsecond); !f.Taken.IsZero() && t.After(since) {
		since = t
	}
	first, whole := firstOne(f, set)
	// Whether the days begin with the very first one, on what's the same device since then, and none is missing.
	whole = whole && since.IsZero() && !f.Split && f.Skipped.IsZero()
	if !whole {
		first = ""
	}
	r := replay(f.Days, set, since, "", whole, now, Kept)
	a.LastAt, a.Policies, a.Days = r.last, r.policies, r.days
	if !f.Taken.IsZero() {
		// But what speaks against personal outlives that: the policies of the days that would be in the window otherwise. Those since are
		// among them. Or a company's tablet would be personal with its next sign-in, because a server is deleted that saw it once.
		wide := replay(f.Days, set, handed, "", false, now, Kept)
		a.Policies, r.begins = wide.policies, wide.begins
	}

	left := slices.ContainsFunc(f.Accounts, func(c Account) bool { return !c.Computer && set.LeftOut[c.Key] })
	a.Barred = a.Computer != nil || f.Split || left || !f.Taken.IsZero() && r.last.IsZero()
	switch {
	case a.Computer != nil && set.OnlyCompanyComputers != nil && *set.OnlyCompanyComputers:
		a.Ownership = Company
	case !a.Barred && !r.last.IsZero() && !slices.ContainsFunc(a.Policies, func(p Policy) bool { return !set.Personal[p] }):
		// A skipped sign-in was on this device. A gap might have had nothing to do with it, so five days of sign-ins suffice.
		missing := f.Skipped
		if GapCanMatter(r.days) && f.Gap.After(missing) {
			missing = f.Gap
		}
		if a.Unsure = !missing.IsZero() && DayOf(missing) >= r.begins; a.Unsure {
			a.Barred = true
			break
		}
		a.Ownership = Personal
	}
	if a.Computers > 1 {
		a.Use, a.Days, a.Anew = Adapter, 0, !turns
		return a
	}
	// Whoever signed in first on a personal device has it from the start.
	if first != "" && cmp.Or(f.Said, a.Ownership) == Personal {
		r = replay(f.Days, set, since, first, whole, now, Kept)
	}
	a.name(r)
	return a
}

// name fills in who has the device and how many use it, both from the one person that the replay came to. So nobody can be named on one
// that's shared.
func (a *Answer) name(r replayed) {
	is := r.is
	// With a few days only, somebody else can have it by now. Then nobody is named until there are enough. Others' days count since the last
	// one of whoever is named, also those from before a long break: or the old name would come back with somebody else's first sign-in.
	if r.days < enoughDays {
		if r.after >= others {
			is = named{}
		}
		for who, n := range r.points {
			if who != is.who && n >= others && n > r.points[is.who] {
				is = named{}
				break
			}
		}
	}
	switch {
	case r.days == 0:
		return
	case is.sure:
		a.Use = Main
	case r.days < enoughDays:
		a.Use = Early
	default:
		a.Use = Shared
		return
	}
	if a.Person, a.PersonDays = is.who, r.points[is.who]; a.Person != "" {
		a.Since, a.AtLeast = is.since, !is.known
	}
}

// named is who has a device. known says that since is when that began, and not only as far back as it goes here. sure says that
// it held over enough days once: whoever is only the first so far isn't.
type named struct {
	who         string
	since       Day
	known, sure bool
}

type replayed struct {
	is named
	// after is on how many days there were only others since is was last there.
	after int
	// These are of the last window.
	points   map[string]int
	policies []Policy
	days     int
	last     time.Time
	// begins is the first day that's in it, or would be if anybody had signed in then.
	begins Day
}

// replay goes through the last days on which somebody signed in who counts, from the oldest on, as if it had been there each time.
// first is who had it at the beginning, if that's known. whole says that there are no earlier days, and kept is how many days count: Kept, but for the tests.
func replay(all []SignIns, set Settings, since time.Time, first string, whole bool, now time.Time, kept int) (r replayed) {
	people := map[Day][]SignIns{}
	for _, s := range all {
		if !set.LeftOut[s.Person] && !s.Last.Before(since) && !s.First.After(now.Add(ahead)) {
			people[s.Day] = append(people[s.Day], s)
		}
	}
	days := slices.Sorted(maps.Keys(people))
	cut := len(days) > kept
	if cut {
		days = days[len(days)-kept:]
	}
	if len(days) == 0 {
		return r
	}
	if first != "" && !cut {
		r.is = named{who: first, since: days[0], known: true}
	}
	from := 0 // where the window begins
	r.points = map[string]int{}
	add := func(day Day, n int) {
		there := map[string]bool{}
		for _, s := range people[day] {
			if !there[s.Person] {
				there[s.Person] = true
				if r.points[s.Person] += n; r.points[s.Person] == 0 {
					delete(r.points, s.Person)
				}
			}
		}
	}
	for i, day := range days {
		add(day, 1)
		for i-from >= windowDays || days[from] < day-reach {
			add(days[from], -1)
			from++
		}
		if r.days = i - from + 1; r.days < enoughDays {
			continue // a few days say nothing, and take nothing from anybody
		}
		sum := 0
		for _, n := range r.points {
			sum += n
		}
		most := ""
		for who, n := range r.points {
			if n*100 >= sum*becomes {
				most = who // there can only be one
			}
		}
		// Whoever has it from the first days on that are looked at here may have had it for longer.
		if r.is.who == "" || r.points[r.is.who]*100 < sum*stays {
			r.is = named{who: most, since: day, known: i >= enoughDays || !cut && whole}
		}
		r.is.sure = r.is.who != ""
	}
	for _, day := range slices.Backward(days) {
		if slices.ContainsFunc(people[day], func(s SignIns) bool { return s.Person == r.is.who }) {
			break
		}
		r.after++
	}
	r.begins = days[len(days)-1] - reach
	if len(days)-from == windowDays {
		r.begins = days[from]
	}
	seen := map[Policy]bool{}
	for _, day := range days[from:] {
		for _, s := range people[day] {
			seen[s.Policy] = true
			if s.Last.After(r.last) {
				r.last = s.Last
			}
		}
	}
	r.policies = slices.SortedFunc(maps.Keys(seen), func(a, b Policy) int { return cmp.Or(cmp.Compare(a.Server, b.Server), cmp.Compare(a.Name, b.Name)) })
	return r
}

// firstOne returns who was the very first to sign in, of those who count, and whether all days since then are still stored.
func firstOne(f Facts, set Settings) (who string, whole bool) {
	var at time.Time
	whole = true
	type place struct{ server, mac, key string }
	oldest := map[place]Day{}
	for _, s := range f.Days {
		if d, ok := oldest[place{s.Server, s.MAC, s.Person}]; !ok || s.Day < d {
			oldest[place{s.Server, s.MAC, s.Person}] = s.Day
		}
	}
	for _, a := range f.Accounts {
		if a.Computer || set.LeftOut[a.Key] {
			continue
		}
		// An older version, which somebody has gone back to, throws days away and doesn't say so.
		d, ok := oldest[place{a.Server, a.MAC, a.Key}]
		whole = whole && a.Whole && ok && d <= DayOf(a.First)
		if who == "" || a.First.Before(at) || a.First.Equal(at) && a.Key < who {
			who, at = a.Key, a.First
		}
	}
	return who, whole
}

// oneEach returns the computers, each once for a MAC address: several servers can know of it. Otherwise, one that signs in through two
// of them in turn would look like two that share an adapter.
func oneEach(accounts []Account) []Account {
	type key struct{ mac, key string }
	all := map[key]Account{}
	for _, c := range accounts {
		if !c.Computer {
			continue
		}
		one, ok := all[key{c.MAC, c.Key}]
		if !ok {
			all[key{c.MAC, c.Key}] = c
			continue
		}
		if c.First.Before(one.First) {
			one.First = c.First
		}
		if c.Last.After(one.Last) {
			one.Last, one.Name = c.Last, c.Name
		}
		all[key{c.MAC, c.Key}] = one
	}
	return slices.SortedFunc(maps.Values(all), func(a, b Account) int { return cmp.Or(cmp.Compare(a.MAC, b.MAC), cmp.Compare(a.Key, b.Key)) })
}

// handedOn returns when a device was last handed on, going by its computers: whoever signed in before that did so on another one, or on
// one that was set up again since. On each MAC address, that's when the present computer first signed in, or when another one did
// last, whichever is later. Zero: never.
func handedOn(computers []Account) (at time.Time) {
	now := map[string]Account{}
	for _, c := range computers {
		if l, ok := now[c.MAC]; !ok || c.Last.After(l.Last) || c.Last.Equal(l.Last) && c.Key > l.Key {
			now[c.MAC] = c
		}
	}
	for _, c := range computers {
		if l := now[c.MAC]; c.Key != l.Key {
			for _, t := range []time.Time{c.Last, l.First} {
				if t.After(at) {
					at = t
				}
			}
		}
	}
	return at
}

// sharing returns how many computers have one of the MAC addresses in turn, as an adapter or a dock does. If none is, it's 0. turns
// says that one has come back after another was there, so it isn't just one that was set up again.
//
// From the second computer on, it's taken for one. If the first doesn't come back, it was only set up anew. Whether one has left is
// measured by the last sign-in on that address of anything that counts. So while nobody signs in, the answer stays.
func sharing(computers, all []Account, set Settings, now time.Time) (most int, turns bool) {
	newest := map[string]time.Time{}
	for _, a := range all {
		if (a.Computer || !set.LeftOut[a.Key]) && a.Last.After(newest[a.MAC]) {
			newest[a.MAC] = a.Last
		}
	}
	for mac, at := range newest {
		there := slices.DeleteFunc(slices.Clone(computers), func(c Account) bool { return c.MAC != mac || at.Sub(c.Last) > together })
		slices.SortFunc(there, func(a, b Account) int { return a.First.Compare(b.First) })
		for i, first := range there {
			for _, second := range there[i+1:] {
				// Two that came at the same moment were both there then.
				if again := first.Last.After(second.First) || first.First.Equal(second.First); again || now.Sub(second.First) < comeBack {
					most, turns = max(most, len(there)), turns || again
				}
			}
		}
	}
	return most, turns
}
