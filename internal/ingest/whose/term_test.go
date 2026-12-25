package whose

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/ingest/whose/reference"
)

// plan is a device in the made-up term, and what everybody there knows about it.
type plan struct {
	life
	kind string
	// ownership, use and person are what the answer has to be at the end of the term. "?" is for where chance decides.
	ownership, use, person string
}

// policyOwn is for personal devices, and policyStaff for everybody.
const policyOwn, policyStaff = "Own", "Staff"

// term makes up a term of 15 weeks at a school with n devices and 3 people for 5 of them. In its middle, there's a break of
// six weeks. The second server is silent for three days in the third week and then sends everything, and one day of the
// first is lost for good, because somebody cleared its log.
func term(r *rand.Rand, n int) []*plan {
	const breakFrom, breakTo, length = 50, 92, 147
	yes := true
	set := Settings{OnlyCompanyComputers: &yes, Personal: map[Policy]bool{{"east", policyOwn}: true, {"west", policyOwn}: true}, LeftOut: map[string]bool{"scanner": true}}
	person := func(i int) string { return fmt.Sprintf("person-%04d", i%(max(1, n*3/5))) }
	var out []*plan
	for i := range n {
		p := &plan{life: life{set: set}}
		me, other, pc := person(i), person(i+n/3+1), fmt.Sprintf("PC-%04d$", i)
		on := func(day int, who, policy string, computer bool) {
			if day >= breakFrom && day < breakTo {
				return
			}
			s := reference.SignIn{At: begins.AddDate(0, 0, day).Add(8*time.Hour + time.Duration(r.IntN(8*3600))*time.Second), Address: "a", Server: []string{"east", "west"}[r.IntN(2)], Policy: policy, Who: who, Computer: computer}
			here := s.At.Add(time.Minute)
			switch {
			case s.Server == "east" && day == 30:
				return
			case s.Server == "west" && day >= 14 && day < 17:
				here = begins.AddDate(0, 0, 17)
			}
			p.coming = append(p.coming, arrival{s, here})
		}
		weekday := func(day int) bool { return day%7 < 5 }
		switch i % 10 {
		case 0, 1, 2, 3: // a phone of somebody's own, here on some days
			p.kind, p.ownership, p.use, p.person = "phone", "personal", "main", me
			for d := range length {
				if weekday(d) && r.IntN(10) < 6 {
					on(d, me, policyOwn, false)
				}
			}
		case 4: // a tablet of the company's, for which there's no policy of its own
			p.kind, p.ownership, p.use, p.person = "tablet", "unknown", "main", me
			for d := range length {
				if weekday(d) {
					on(d, me, policyStaff, false)
				}
			}
		case 5: // a laptop, and somebody from IT now and then
			p.kind, p.ownership, p.use, p.person = "laptop", "company", "main", me
			for d := range length {
				if weekday(d) {
					on(d, pc, "", true)
					on(d, me, policyStaff, false)
				}
				if d%35 == 3 {
					on(d, "it-support", policyStaff, false)
				}
			}
		case 6: // a laptop on loan: it has gone to somebody else for the last six weeks
			p.kind, p.ownership, p.use, p.person = "loan", "company", "main", other
			for d := range length {
				if weekday(d) {
					on(d, pc, "", true)
					if d < length-42 {
						on(d, me, policyStaff, false)
					} else {
						on(d, other, policyStaff, false)
					}
				}
			}
		case 7: // a computer in a room, where somebody else sits each time
			p.kind, p.ownership, p.use = "room", "company", "shared"
			for d := range length {
				if weekday(d) {
					on(d, pc, "", true)
					for range 1 + r.IntN(5) {
						on(d, person(r.IntN(n)), policyStaff, false)
					}
				}
			}
		case 8: // a dock at a desk that two laptops share
			p.kind, p.ownership, p.use = "dock", "company", "adapter"
			for d := range length {
				if weekday(d) {
					on(d, []string{"PC-A$", "PC-B$"}[d%2], "", true)
					on(d, []string{me, other}[d%2], policyStaff, false)
				}
			}
		case 9: // a computer that got another name in the term, and an account on it that isn't a person's
			p.kind, p.ownership, p.use, p.person = "renamed", "company", "main", me
			for d := range length {
				if weekday(d) {
					on(d, pc[:7]+map[bool]string{true: "-OLD$", false: "$"}[d < 40], "", true)
					on(d, me, policyStaff, false)
					on(d, "scanner", policyStaff, false)
				}
			}
		}
		out = append(out, p)
	}
	return out
}

// At the end of a term, the answers are what everybody there would say. They have been worked out each day meanwhile, and the
// reference says the same of each device.
func TestATerm(t *testing.T) {
	t.Parallel()
	n := 100
	if given, err := strconv.Atoi(os.Getenv("PANOPTES_WHOSE_DEVICES")); err == nil {
		n = given
	}
	devices := term(rand.New(rand.NewPCG(1, 2)), n) //nolint:gosec // it has to be the same each time
	changes := 0
	for _, p := range devices {
		var a Answer
		person, turned := "", 0
		for day := range 147 {
			now := begins.AddDate(0, 0, day).Add(22 * time.Hour)
			a = p.run(now)
			if a.Person != person {
				person, turned = a.Person, turned+1
			}
			if day%49 == 40 || day == 146 {
				if got, want := told(a), p.reference(now); got != want {
					t.Fatalf("a %s on day %d:\n got %+v\nwant %+v", p.kind, day, got, want)
				}
			}
		}
		changes += turned
		if string(a.Ownership) != p.ownership || string(a.Use) != p.use || a.Person != p.person {
			t.Errorf("a %s is %s, %s, %q in the end, want %s, %s, %q", p.kind, a.Ownership, a.Use, a.Person, p.ownership, p.use, p.person)
		}
		// Nobody wants to read of a new main user every few days. One that was set up anew has none for two weeks.
		if most := map[string]int{"loan": 3, "dock": 2, "room": 6, "renamed": 3}[p.kind]; turned > max(most, 1) {
			t.Errorf("a %s had another person %d times", p.kind, turned)
		}
	}
	t.Logf("%d devices, and %d times somebody else had one", n, changes)
}
