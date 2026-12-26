package nps

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/refusals"
)

func TestReasons(t *testing.T) {
	t.Parallel()
	seen := map[int]refusals.Reason{}
	for reason, codes := range reasons {
		if !slices.Contains(refusals.Reasons(), reason) || reason == refusals.Other {
			t.Errorf("%q has codes", reason)
		}
		for _, code := range codes {
			if seen[code] != "" {
				t.Errorf("%d is %q and %q", code, seen[code], reason)
			}
			seen[code] = reason
		}
	}
	for _, reason := range refusals.Reasons() {
		if len(reasons[reason]) == 0 && reason != refusals.Other {
			t.Errorf("NPS never says %q", reason)
		}
	}
	for _, c := range []struct {
		code int
		want refusals.Reason
		kept int
	}{
		{16, refusals.WrongPassword, 0}, {33, refusals.PasswordExpired, 0}, {36, refusals.AccountLocked, 0}, {34, refusals.AccountDisabled, 0}, {8, refusals.NoAccount, 0},
		{48, refusals.NoPolicy, 0}, {49, refusals.NoPolicy, 0}, {65, refusals.NotPermitted, 0}, {37, refusals.NotPermitted, 0}, {70, refusals.NotAllowed, 0}, {268, refusals.Certificate, 0}, {66, refusals.Method, 0}, {5, refusals.CouldNotCheck, 0},
		{0, refusals.Other, 0}, {23, refusals.Other, 23}, {9999, refusals.Other, 9999}, {-4, refusals.Other, 0},
	} {
		if got, kept := why(c.code); got != c.want || kept != c.kept {
			t.Errorf("%d is %q %d, want %q %d", c.code, got, kept, c.want, c.kept)
		}
	}
}

// Whose name it is decides whether it's kept, so each form that there is has to come to the right one.
func TestWhoWasRefused(t *testing.T) {
	t.Parallel()
	const sam, lee = "S-1-5-21-1-2-3-4", "S-1-5-21-1-2-3-5"
	known := &accounts{}
	known.add(`example\sam`, account{key: sam, name: `EXAMPLE\sam`, signed: true})
	known.add("robin example", account{key: lee, name: "Robin Example", signed: true})
	im := NewImporter(nil)
	for _, c := range []struct {
		what                 string
		typed, account, sid  string
		host, provider       string
		reason               int
		kind                 refusals.Kind
		wantKey, wantAccount string
		tried                bool
	}{
		{"with an account that Windows found", "sam", `EXAMPLE\sam`, sam, "", "Windows", 16, refusals.Person, sam, `EXAMPLE\sam`, true},
		{"somebody new, by a path", "kim", "example.net/People/Kim Example", "S-1-5-21-1-2-3-9", "", "Windows", 33, refusals.Person, "S-1-5-21-1-2-3-9", "Kim Example", false},
		{"somebody known, by a path", "sam", "example.net/People/Sam Example", sam, "", "Windows", 65, refusals.Person, sam, `EXAMPLE\sam`, false},
		{"without an ID, but known", "Sam", `EXAMPLE\Sam`, "S-1-0-0", "", "Windows", 16, refusals.Person, sam, `EXAMPLE\sam`, true},
		{"known, with a domain", "sam@example.net", `EXAMPLE\sam@example.net`, "", "", "Windows", 16, refusals.Person, sam, `EXAMPLE\sam`, true},
		{"known by a name without a domain", "robin example", `EXAMPLE\robin example`, "", "", "Windows", 16, refusals.Person, lee, "Robin Example", true},
		{"an address elsewhere that begins like one here", "sam@mail.example", `EXAMPLE\sam`, "S-1-0-0", "", "Windows", 7, refusals.Unknown, "", "", true},
		{"an address elsewhere, and nobody here has it", "sam@mail.example", `EXAMPLE\sam@mail.example`, "S-1-0-0", "", "Windows", 8, refusals.Unknown, "", "", true},
		{"an address elsewhere, and another server decided", "sam@mail.example", `EXAMPLE\sam`, "", "", "RADIUS Proxy", 16, refusals.Unknown, "", "", true},
		{"a password that begins like a name", "Sam@2026!", `EXAMPLE\Sam@2026!`, "S-1-0-0", "", "Windows", 16, refusals.Unknown, "", "", true},
		{"the same, and nobody here has it", "Sam@2026!", `EXAMPLE\Sam@2026!`, "S-1-0-0", "", "Windows", 8, refusals.Unknown, "", "", true},
		{"somebody whose account was deleted", "sam", `EXAMPLE\sam`, "S-1-0-0", "", "Windows", 8, refusals.Person, sam, `EXAMPLE\sam`, true},
		{"a password", "Correct-Horse-7", `EXAMPLE\Correct-Horse-7`, "S-1-0-0", "", "Windows", 16, refusals.Unknown, "", "", true},
		{"a password with a dollar", "Correct$", `EXAMPLE\Correct$`, "S-1-0-0", "", "Windows", 8, refusals.Unknown, "", "", true},
		{"an ID that says nothing", "Correct-Horse-7", `EXAMPLE\Correct-Horse-7`, "S-1-5-7", "", "Windows", 16, refusals.Unknown, "", "", true},
		{"another server's word", "Correct-Horse-7", `EXAMPLE\Correct-Horse-7`, sam, "", "RADIUS Proxy", 112, refusals.Unknown, "", "", false},
		{"no policy fits", "Correct-Horse-7", `EXAMPLE\Correct-Horse-7`, "", "", "", 48, refusals.Unknown, "", "", false},
		{"no name", "", "", "", "", "", 16, refusals.Unknown, "", "", false},
		{"control characters", "a\x07b", "EXAMPLE\\a\x07b", sam, "", "", 16, refusals.Unknown, "", "", true},
		{"a laptop at its login screen", "", "", "", "host/PC-042.example.net", "Windows", 48, refusals.Computer, "", "PC-042", false},
		{"a computer that Windows found", "PC-042$", `EXAMPLE\PC-042$`, "S-1-5-21-1-2-3-77", "", "Windows", 16, refusals.Computer, "", "PC-042", false},
		{"a computer by a path", "PC-042$", "example.net/Computers/PC-042", "S-1-5-21-1-2-3-77", "", "Windows", 65, refusals.Computer, "", "PC-042", false},
		{"a printer that a switch asks for", "02005e005301", `EXAMPLE\02005e005301`, "S-1-0-0", "", "Windows", 8, refusals.Computer, "", "", false},
	} {
		r := Record{Event: 6273, Number: 1, At: time.Now(), MAC: "02-00-5E-00-53-01", Port: "Wi-Fi", Account: c.account, SID: c.sid, Host: c.host, Provider: c.provider, Reason: c.reason}
		f, ok := im.refused("acme", c.typed, r, known)
		if !ok {
			t.Errorf("%s says nothing", c.what)
			continue
		}
		if f.kind != c.kind || f.key != c.wantKey || f.account != c.wantAccount || (f.tried != 0) != c.tried {
			t.Errorf("%s: %s %q %q, a guess: %v", c.what, f.kind, f.key, f.account, f.tried != 0)
		}
	}
	for what, r := range map[string]Record{
		"a tunnel":             {Event: 6273, MAC: "02:00:5e:00:53:01", Port: "Virtual"},
		"a group's address":    {Event: 6273, MAC: "01:00:5e:00:53:01", Port: "Wi-Fi"},
		"a host's odd name":    {Event: 6273, MAC: "02:00:5e:00:53:01", Port: "Wi-Fi", Host: "host/not a name"},
		"a NAS of 600 letters": {Event: 6273, MAC: "02:00:5e:00:53:01", Port: "Wi-Fi", NAS: strings.Repeat("a", 600)},
	} {
		if _, ok := im.refused("acme", "sam", r, known); ok {
			t.Errorf("took %s", what)
		}
	}
}

func TestWhatSomebodyIsCalled(t *testing.T) {
	t.Parallel()
	at := time.Now()
	path, domain := account{key: "S-1", name: "Sam Example", last: at}, account{key: "S-1", name: `EXAMPLE\sam`, last: at.Add(-time.Hour)}
	in := path
	in.signed = true
	renamed := account{key: "S-1", name: `EXAMPLE\sam.lee`, last: at}
	for what, c := range map[string]struct {
		all  []account
		want string
	}{
		"only refused, in both forms": {[]account{path, domain}, domain.name}, "the other way round": {[]account{domain, path}, domain.name},
		"let in by a path": {[]account{domain, in}, in.name}, "with a new name": {[]account{domain, renamed}, renamed.name},
	} {
		known := &accounts{}
		for _, a := range c.all {
			known.add(strings.ToLower(a.name), a)
		}
		if got := known.byKey["S-1"].name; got != c.want {
			t.Errorf("%s: %q, want %q", what, got, c.want)
		}
	}
}

func TestNamesThatAreOne(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"sam", " Sam ", `EXAMPLE\sam`, "SAM@example.net", "example.net/People/sam"} {
		if bare(name) != "sam" {
			t.Errorf("%q is %q", name, bare(name))
		}
	}
	// Each program has a secret of its own, and each device other numbers, or two rows could be compared.
	one, other := NewImporter(nil), NewImporter(nil)
	const phone, laptop = "02:00:5e:00:53:01", "02:00:5e:00:53:02"
	same, elsewhere, later := 0, 0, 0
	for i := range 200 {
		name := fmt.Sprintf("name%d", i)
		first, again := one.number("acme", phone, name), one.number("acme", phone, name)
		if first == again {
			same++
		}
		if one.number("acme", phone, name) == one.number("acme", laptop, name) {
			elsewhere++
		}
		if one.number("acme", phone, name) == other.number("acme", phone, name) {
			later++
		}
	}
	if same != 200 || elsewhere > 2 || later > 2 {
		t.Errorf("of 200 names, %d have the same number again, %d on another device, and %d in another program", same, elsewhere, later)
	}
}

// An hour is an hour, whenever it began and in whatever order it came.
func TestMostWithinAnHour(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	for what, c := range map[string]struct {
		minutes []int
		want    int
	}{
		"at once": {[]int{0, 0, 0}, 3}, "within an hour": {[]int{0, 25, 59}, 3}, "slowly": {[]int{0, 60, 120, 180}, 1}, "the later ones first": {[]int{50, 40, 30, 5}, 4}, "two hours": {[]int{0, 10, 70, 80, 90}, 3},
	} {
		all := tried{}
		for i, m := range c.minutes {
			all.add(at.Add(time.Duration(m)*time.Minute), int32(i)) //nolint:gosec // it's small
		}
		if got := all.most(); got != c.want {
			t.Errorf("%s: %d, want %d", what, got, c.want)
		}
	}
}
