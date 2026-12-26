package whose

import (
	"slices"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/whose/reference"
)

// life is one device with one MAC address, and all that comes in about it.
type life struct {
	coming []arrival
	set    Settings
	said   Ownership

	st   *store
	ever []reference.SignIn
}

// run takes in what has got here by now, throws away what's too much, and works the device out.
func (l *life) run(now time.Time) Answer {
	if l.st == nil {
		l.st = newStore()
	}
	l.coming = slices.DeleteFunc(l.coming, func(s arrival) bool {
		if s.here.After(now) {
			return false
		}
		l.st.add(s.SignIn)
		l.ever = append(l.ever, s.SignIn)
		return true
	})
	l.st.prune(l.set)
	f := l.st.facts("a")
	f.Said = l.said
	return Work(f, l.set, now)
}

// reference is the answer of somebody who still has all the sign-ins.
func (l *life) reference(now time.Time) reference.Answer {
	w := reference.World{Now: now, OnlyCompanyComputers: l.set.OnlyCompanyComputers, Personal: map[[2]string]bool{}, LeftOut: l.set.LeftOut, Said: string(l.said), TakenAway: l.st.taken["a"], Skipped: l.st.skipped["a"], Gap: l.st.gap}
	for p, yes := range l.set.Personal {
		w.Personal[[2]string{p.Server, p.Name}] = yes
	}
	return reference.Of(l.ever, w)
}

// comes adds an account's sign-ins through one server at an hour of some days. A computer's account ends with a dollar sign.
func (l *life) comes(who, server, policy string, hour int, days ...int) {
	for _, d := range days {
		at := begins.AddDate(0, 0, d).Add(time.Duration(hour) * time.Hour)
		l.coming = append(l.coming, arrival{reference.SignIn{At: at, Address: "a", Server: server, Policy: policy, Who: who, Computer: who[len(who)-1] == '$'}, at})
	}
}

func daysOf(from, to int) (list []int) {
	for d := from; d <= to; d++ {
		list = append(list, d)
	}
	return list
}

// until goes through the evenings up to a day, and compares the last answer with the reference's.
func (l *life) until(t *testing.T, day int) (a Answer) {
	t.Helper()
	now := begins
	for d := range day + 1 {
		now = begins.AddDate(0, 0, d).Add(22 * time.Hour)
		a = l.run(now)
	}
	if got, want := told(a), l.reference(now); got != want {
		t.Errorf("on day %d:\n got %+v\nwant %+v", day, got, want)
	}
	return a
}

func example() *life {
	yes := true
	return &life{set: Settings{OnlyCompanyComputers: &yes, Personal: map[Policy]bool{{"east", "Own"}: true, {"west", "Own"}: true}, LeftOut: map[string]bool{}}}
}

// One computer that signs in through several servers in turn is still one, and one person is one person.
func TestSeveralServersKnowOneComputer(t *testing.T) {
	t.Parallel()
	for _, servers := range [][]string{{"east", "west"}, {"east", "west", "north", "south"}} {
		l := example()
		for i := range 40 {
			server := servers[i%len(servers)]
			l.comes("PC-042$", server, "", 6+i%10, i/4)
			l.comes("sam", server, "Staff", 7+i%10, i/4)
		}
		a := l.until(t, 11)
		if n := len(l.st.accounts); n != 2*len(servers) {
			t.Fatalf("this is about %d records of one computer and one person each, not %d altogether", len(servers), n)
		}
		if a.Use != Main || a.Person != "sam" || a.Computers != 0 || a.Days != 10 || a.PersonDays != 10 || a.Ownership != Company {
			t.Errorf("with %d servers: %+v", len(servers), a)
		}
	}
}

func TestWhoIsLeftOut(t *testing.T) {
	t.Parallel()
	// A room's tablet. Leaving its account out mustn't make it Sam's, not even much later.
	l := example()
	l.comes("room12", "east", "Staff", 8, daysOf(1, 9)...)
	l.comes("sam", "east", "Own", 9, 5)
	l.until(t, 9)
	l.set.LeftOut = map[string]bool{"room12": true}
	if a := l.until(t, 10); a.Ownership != Unknown || a.Person != "" {
		t.Errorf("a room's tablet: %+v", a)
	}
	l.comes("sam", "east", "Own", 9, 700) // the room's days have gone by then, but not that it was there
	if a := l.until(t, 700); a.Ownership != Unknown {
		t.Errorf("the same much later: %+v", a)
	}
	// A laptop that the help desk has set up is Sam's, and leaving them out says so at once.
	l = example()
	l.comes("help", "east", "Staff", 8, 1, 2, 3)
	l.comes("sam", "east", "Staff", 9, daysOf(2, 9)...)
	if a := l.until(t, 9); a.Person != "" {
		t.Errorf("before: %+v", a)
	}
	l.set.LeftOut = map[string]bool{"help": true}
	if a := l.until(t, 12); a.Person != "sam" || a.Days != 8 {
		t.Errorf("one that they have set up: %+v", a)
	}
	// And taking that back is as if it had never been said.
	l.set.LeftOut = nil
	if a := l.until(t, 12); a.Person != "" || a.Days != 9 {
		t.Errorf("taken back: %+v", a)
	}
}

// One sign-in after half a year doesn't take a device from whoever has it.
func TestAfterALongBreak(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("sam", "east", "Own", 8, daysOf(1, 20)...)
	l.comes("help", "east", "Own", 8, 200)
	if a := l.until(t, 200); a.Person != "sam" || a.Use != Main || a.Ownership != Personal {
		t.Errorf("one sign-in of somebody else: %+v", a)
	}
	l.comes("jo", "east", "Own", 8, daysOf(201, 220)...)
	if a := l.until(t, 220); a.Person != "jo" || a.AtLeast || a.Since != DayOf(begins.AddDate(0, 0, 204)) {
		t.Errorf("somebody else has it now: %+v", a)
	}
}

// Sam has left, and Jo has been there on a few days since. A summer later, Jo's next sign-in doesn't bring back Sam's name.
func TestTheOldNameDoesNotComeBack(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{"Staff", "Own"} {
		l := example()
		l.comes("sam", "east", policy, 8, daysOf(1, 20)...)
		l.comes("it", "east", policy, 9, 30)
		if a := l.until(t, 40); a.Person != "sam" {
			t.Errorf("%s, once somebody from IT was there: %+v", policy, a)
		}
		l.comes("jo", "east", policy, 8, 41, 42)
		l.until(t, 42)
		l.comes("jo", "east", policy, 8, 130)
		if a := l.until(t, 130); a.Person != "" || a.Use != Early || a.Days != 1 {
			t.Errorf("%s, after the summer: %+v", policy, a)
		}
		l.comes("jo", "east", policy, 8, daysOf(131, 134)...)
		if a := l.until(t, 134); a.Person != "jo" || a.Use != Main {
			t.Errorf("%s, a week later: %+v", policy, a)
		}
	}
}

// Whoever has gone back to an older version for a while has lost days that nothing says anything about. So nobody knows who was the first.
func TestDaysThatAreGoneWithoutAWord(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("jo", "east", "Own", 8, 1, 2)
	l.comes("sam", "east", "Own", 9, 2)
	if a := l.until(t, 2); a.Person != "jo" {
		t.Errorf("before: %+v", a)
	}
	for at, days := range l.st.days {
		if at.who == "jo" {
			delete(days, DayOf(begins.AddDate(0, 0, 1)))
		}
	}
	f := l.st.facts("a")
	if a := Work(f, l.set, begins.AddDate(0, 0, 3)); a.Person != "" {
		t.Errorf("after: %+v", a)
	}
}

// Whoever was the first on a personal device has it as long as it's 60 %, also without ever having had 80. It isn't shared then.
func TestTheFirstOneNeverHad80Percent(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("lee", "east", "Own", 8, daysOf(0, 4)...)
	l.comes("sam", "east", "Own", 10, 2, 4)
	if a := l.until(t, 5); a.Ownership != Personal || a.Use != Main || a.Person != "lee" || a.PersonDays != 5 || a.Days != 5 {
		t.Errorf("%+v", a)
	}
	// It's still Lee's after a long break, as it would be a main user's.
	l.comes("sam", "east", "Own", 10, 100)
	if a := l.until(t, 100); a.Use != Main || a.Person != "lee" || a.PersonDays != 0 {
		t.Errorf("after a break: %+v", a)
	}
	l = example()
	l.comes("lee", "east", "Own", 8, daysOf(0, 4)...)
	l.comes("sam", "east", "Own", 10, 2, 4)
	l.said = Company // then it takes 80 %
	if a := l.until(t, 5); a.Use != Shared || a.Person != "" {
		t.Errorf("the company's: %+v", a)
	}
}

// Whose it is by hand decides whether the person is an owner or a main user.
func TestSaidByHandDecidesWhoIsNamed(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("it", "east", "Own", 8, 1)
	if a := l.until(t, 1); a.Person != "it" {
		t.Errorf("before: %+v", a)
	}
	l.said = Company
	if a := l.until(t, 1); a.Person != "" || a.Use != Early {
		t.Errorf("the company's, with one sign-in: %+v", a)
	}
	l = example()
	l.comes("sam", "east", "Staff", 8, 1)
	l.said = Personal
	if a := l.until(t, 1); a.Person != "sam" {
		t.Errorf("personal, with one sign-in: %+v", a)
	}
}

// What came before a server was deleted makes nothing personal, even if its clock was ahead.
func TestAClockThatIsAhead(t *testing.T) {
	t.Parallel()
	st, set := newStore(), example().set
	at := begins.AddDate(0, 0, 1).Add(12 * time.Hour)
	st.add(reference.SignIn{At: at, Address: "a", Server: "east", Policy: "Own", Who: "sam"})
	st.taken["a"] = at.Add(-8 * time.Minute)
	if a := Work(st.facts("a"), set, at.Add(time.Hour)); a.Ownership != Unknown {
		t.Errorf("it got here before: %+v", a)
	}
	st.add(reference.SignIn{At: at.Add(time.Hour), Address: "a", Server: "east", Policy: "Own", Who: "sam"})
	if a := Work(st.facts("a"), set, at.Add(3*time.Hour)); a.Ownership != Personal {
		t.Errorf("and this one after: %+v", a)
	}
	// One that says it's from next year counts nowhere.
	st.add(reference.SignIn{At: at.AddDate(1, 0, 0), Address: "a", Server: "east", Policy: "Staff", Who: "jo"})
	if a := Work(st.facts("a"), set, at.Add(3*time.Hour)); a.Ownership != Personal || a.Days != 1 {
		t.Errorf("with one from next year: %+v", a)
	}
}

// An account that's left out counts nowhere: neither does it make a computer leave a dock, nor anybody's days too old.
func TestALeftOutAccountMovesNothing(t *testing.T) {
	t.Parallel()
	l := example()
	l.set.LeftOut["help"] = true
	l.comes("PC-1$", "east", "", 8, daysOf(0, 59)...)
	l.comes("PC-2$", "east", "", 9, daysOf(0, 68)...)
	l.comes("alice", "east", "Staff", 8, daysOf(0, 59)...)
	l.comes("bob", "east", "Staff", 9, daysOf(0, 68)...)
	if a := l.until(t, 68); a.Use != Adapter {
		t.Fatalf("a dock: %+v", a)
	}
	l.comes("help", "east", "Staff", 8, 155) // more than 90 days after the first computer, and not after the second one
	if a := l.until(t, 155); a.Use != Adapter || a.Person != "" {
		t.Errorf("after the help desk was there: %+v", a)
	}

	l = example()
	l.set.LeftOut["help"] = true
	l.comes("alice", "east", "Staff", 8, daysOf(1, 100)...)
	l.comes("bob", "east", "Staff", 9, daysOf(1, 115)...)
	l.comes("alice", "west", "Staff", 8, daysOf(101, 110)...)
	if a := l.until(t, 115); a.Person != "" {
		t.Fatalf("shared: %+v", a)
	}
	n := len(l.st.facts("a").Days)
	l.comes("help", "east", "Staff", 8, 512) // more than 400 days after Alice, and not after Bob
	l.until(t, 512)
	if left := len(l.st.facts("a").Days); left != n+1 {
		t.Errorf("%d of %d days are left after the help desk was there once", left-1, n)
	}
}

// Two computers that were seen at the same moment for the first time share the address, whichever comes first in a list.
func TestTwoComputersAtOnce(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("PC-1$", "east", "", 8, daysOf(1, 30)...)
	l.comes("PC-2$", "east", "", 8, daysOf(1, 30)...)
	l.comes("sam", "east", "Staff", 9, daysOf(1, 30)...)
	if a := l.until(t, 30); a.Use != Adapter || a.Person != "" || a.Anew {
		t.Errorf("%+v", a)
	}
}

// A company's tablet goes through the ordinary policy, and a server is deleted that saw it once. Its next sign-in through a policy for
// personal devices doesn't make it personal. It would take 20 of them, or a long break.
func TestWhatSpeaksAgainstPersonalStays(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("sam", "west", "Staff", 8, daysOf(1, 19)...)
	l.comes("sam", "east", "Own", 9, 5)
	l.until(t, 19)
	l.st.deleteServer("east", begins.AddDate(0, 0, 20))
	l.ever = slices.DeleteFunc(l.ever, func(s reference.SignIn) bool { return s.Server == "east" })
	l.comes("sam", "west", "Own", 8, 21)
	if a := l.until(t, 21); a.Ownership != Unknown || a.Days != 1 || a.Person != "" || !slices.Contains(a.Policies, Policy{"west", "Staff"}) {
		t.Errorf("the next sign-in: %+v", a)
	}
	l.comes("sam", "west", "Own", 8, daysOf(22, 40)...)
	if a := l.until(t, 39); a.Ownership != Unknown || a.Person != "sam" {
		t.Errorf("after 19 days: %+v", a)
	}
	if a := l.until(t, 40); a.Ownership != Personal || a.Person != "sam" {
		t.Errorf("after 20 days: %+v", a)
	}
}

// One sign-in wasn't stored, as a visitor's. It could have been through any policy, and by anybody.
func TestOneThatWasNotStored(t *testing.T) {
	t.Parallel()
	// It speaks against personal as long as it would be among the last 20 days. Who has the device goes on being known.
	l := example()
	l.comes("sam", "east", "Own", 8, daysOf(1, 25)...)
	if a := l.until(t, 4); a.Ownership != Personal || a.Unsure {
		t.Errorf("before: %+v", a)
	}
	l.st.skipped["a"] = begins.AddDate(0, 0, 5).Add(12 * time.Hour)
	for _, day := range []int{9, 24} {
		if a := l.until(t, day); a.Ownership != Unknown || !a.Unsure || !a.Barred || a.Person != "sam" || a.Use != Main {
			t.Errorf("on day %d: %+v", day, a)
		}
	}
	if a := l.until(t, 25); a.Ownership != Personal || a.Unsure || a.Person != "sam" {
		t.Errorf("20 days later: %+v", a)
	}
	// With fewer days than that, it's 75 days.
	l = example()
	l.comes("sam", "east", "Own", 8, 12, 13, 80, 86)
	l.until(t, 0)
	l.st.skipped["a"] = begins.AddDate(0, 0, 10)
	if a := l.until(t, 80); a.Ownership != Unknown || !a.Unsure {
		t.Errorf("70 days later: %+v", a)
	}
	if a := l.until(t, 86); a.Ownership != Personal {
		t.Errorf("76 days later: %+v", a)
	}
	// And whoever is the first that's known may not have been the first, also if somebody says that it's personal.
	l = example()
	l.said = Personal
	l.comes("sam", "east", "Own", 8, 1)
	if a := l.until(t, 1); a.Person != "sam" {
		t.Errorf("the first: %+v", a)
	}
	l.st.skipped["a"] = begins.AddDate(0, 0, 1)
	if a := l.until(t, 1); a.Person != "" || a.Use != Early {
		t.Errorf("maybe not the first: %+v", a)
	}
}

// A gap matters while there are too few days to name a main user. A skipped sign-in on this device still counts after that.
func TestAGapInAServersLog(t *testing.T) {
	t.Parallel()
	gap := func(day int) time.Time { return begins.AddDate(0, 0, day).Add(12 * time.Hour) }
	for name, tc := range map[string]struct {
		days []int
		gap  int
		want Ownership
	}{
		"four days":                        {daysOf(1, 4), 2, Unknown},
		"five days":                        {daysOf(1, 5), 2, Personal},
		"none":                             {daysOf(1, 4), 0, Personal},
		"on the first day that counts":     {[]int{80, 85}, 10, Unknown},
		"before the days that count":       {[]int{80, 85}, 9, Personal},
		"days before a break do not count": {[]int{1, 2, 3, 4, 5, 100}, 99, Unknown},
		"after the last day":               {daysOf(1, 4), 5, Unknown},
		"after five days":                  {daysOf(1, 5), 6, Personal},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := example()
			l.comes("sam", "east", "Own", 8, tc.days...)
			l.until(t, 0)
			if tc.gap > 0 {
				l.st.gap = gap(tc.gap)
			}
			a := l.until(t, max(tc.gap, tc.days[len(tc.days)-1]))
			if a.Ownership != tc.want || a.Unsure != (tc.want == Unknown) || a.Barred != a.Unsure || a.Days >= enoughDays && a.Person != "sam" {
				t.Errorf("%+v, want %s", a, tc.want)
			}
		})
	}
	// It never makes anything the company's or personal, and doesn't take that away from a company's computer.
	l := example()
	l.comes("sam", "east", "Staff", 8, daysOf(1, 5)...)
	l.until(t, 0)
	l.st.gap = gap(3)
	if a := l.until(t, 5); a.Ownership != Unknown || a.Unsure {
		t.Errorf("through another policy: %+v", a)
	}
	l.comes("PC-042$", "east", "", 7, 6)
	if a := l.until(t, 6); a.Ownership != Company {
		t.Errorf("a company's computer: %+v", a)
	}
	// Whoever was first on it still is, and so has it from the start.
	l = example()
	l.said = Personal
	l.comes("sam", "east", "Own", 8, 1)
	l.until(t, 0)
	l.st.gap = gap(1)
	if a := l.until(t, 1); a.Ownership != Unknown || a.Person != "sam" {
		t.Errorf("by hand personal: %+v", a)
	}
}

func TestAGapEveryMonth(t *testing.T) {
	t.Parallel()
	l := example()
	l.until(t, 0)
	for month := range 6 {
		end := (month + 1) * 30
		l.comes("sam", "east", "Own", 8, daysOf(end-19, end)...)
		l.st.gap = begins.AddDate(0, 0, end-2)
		if a := l.run(begins.AddDate(0, 0, end).Add(22 * time.Hour)); a.Ownership != Personal || a.Unsure || a.Days != 20 {
			t.Errorf("month %d: %+v", month+1, a)
		}
	}
	l.st.skipped["a"] = begins.AddDate(0, 0, 175)
	if a := l.run(begins.AddDate(0, 0, 180).Add(22 * time.Hour)); a.Ownership != Unknown || !a.Unsure {
		t.Errorf("a skipped sign-in before the latest gap: %+v", a)
	}
}

// Something may be missing where another device has one of its MAC addresses, too.
func TestAMACOfTwo(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("sam", "east", "Own", 8, daysOf(1, 6)...)
	l.until(t, 6)
	f := l.st.facts("a")
	f.Split = true
	if a := Work(f, l.set, begins.AddDate(0, 0, 7)); a.Ownership != Unknown || a.Person != "sam" || !a.Barred {
		t.Errorf("%+v", a)
	}
	// So nobody knows who was the first either, also if somebody has said that it's personal.
	l = example()
	l.comes("sam", "east", "Own", 8, 1)
	l.until(t, 1)
	f = l.st.facts("a")
	f.Split, f.Said = true, Personal
	if a := Work(f, l.set, begins.AddDate(0, 0, 2)); a.Person != "" {
		t.Errorf("the first one that's known: %+v", a)
	}
}

// Both computers have left a dock, which shows when a person signs in on it much later.
func TestADockThatComputersHaveLeft(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("PC-1$", "east", "", 8, 1, 10)
	l.comes("PC-2$", "west", "", 8, 9, 12)
	if a := l.until(t, 40); a.Use != Adapter || a.Anew {
		t.Errorf("a dock: %+v", a)
	}
	l.comes("sam", "east", "Staff", 8, 120)
	for _, day := range []int{120, 230} {
		if a := l.until(t, day); a.Use != Early || a.Ownership != Company {
			t.Errorf("on day %d: %+v", day, a)
		}
	}
}

// A device that somebody has every day for two years only keeps the last days of it. Who had it before is no more in the answer,
// and since when isn't said any more than it's known.
func TestTwoYears(t *testing.T) {
	t.Parallel()
	l := example()
	l.comes("jo", "east", "Own", 8, daysOf(1, 30)...)
	l.comes("sam", "east", "Own", 9, daysOf(31, 700)...)
	if a := l.until(t, 100); a.Person != "sam" || a.AtLeast || a.Since != DayOf(begins.AddDate(0, 0, 46)) {
		t.Errorf("after 100 days: %+v", a)
	}
	a := l.until(t, 700)
	if a.Person != "sam" || !a.AtLeast || a.Since < DayOf(begins.AddDate(0, 0, 551)) || a.Ownership != Personal {
		t.Errorf("after two years: %+v", a)
	}
	n := 0
	for at, days := range l.st.days {
		if n += len(days); len(days) > 150 {
			t.Errorf("%d days of %s are stored", len(days), at.who)
		}
	}
	if n != 150 { // Jo's went once they were 400 days behind
		t.Errorf("%d days are stored altogether", n)
	}
}
