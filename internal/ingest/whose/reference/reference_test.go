package reference

import (
	"testing"
	"time"
)

var start = time.Date(2026, 9, 7, 9, 0, 0, 0, time.UTC)

// on makes sign-ins of one account at nine on some days.
func on(who, policy string, days ...int) (list []SignIn) {
	for _, d := range days {
		list = append(list, SignIn{At: start.AddDate(0, 0, d), Address: "a", Server: "east", Policy: policy, Who: who})
	}
	return list
}

func computer(who string, days ...int) []SignIn {
	list := on(who, "", days...)
	for i := range list {
		list[i].Computer = true
	}
	return list
}

func days(from, to int) (list []int) {
	for d := from; d <= to; d++ {
		list = append(list, d)
	}
	return list
}

func join(lists ...[]SignIn) (all []SignIn) {
	for _, l := range lists {
		all = append(all, l...)
	}
	return all
}

// These are the examples of the design and its reviews, as people would tell them.
func TestTheRulesAsPeopleTellThem(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	personal := map[[2]string]bool{{"east", "Own"}: true}
	for name, c := range map[string]struct {
		all  []SignIn
		w    World
		day  int // on which somebody looks
		want Answer
	}{
		"nobody has ever signed in": {nil, World{}, 0, Answer{Whose: "unknown"}},
		"one policy for everything": {on("sam", "Staff", days(1, 6)...), World{Personal: personal}, 6, Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 6, Days: 6}},
		"a phone, on its first day": {on("sam", "Own", 1), World{Personal: personal}, 1, Answer{Whose: "personal", Use: "early", Named: "sam", Points: 1, Days: 1}},
		"a company's tablet that was in the personal network once": {join(on("sam", "Staff", days(1, 4)...), on("sam", "Own", 5)), World{Personal: personal}, 5,
			Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 5, Days: 5}},
		"the same, once that's more than 20 days of sign-ins ago": {join(on("sam", "Staff", 1), on("sam", "Own", days(2, 21)...)), World{Personal: personal}, 21,
			Answer{Whose: "personal", Use: "main", Named: "sam", Points: 20, Days: 20}},
		"a company's computer":                 {computer("PC-042$", 1), World{OnlyCompanyComputers: &yes}, 1, Answer{Whose: "company", Computer: "PC-042$"}},
		"nobody has said whose computers are":  {computer("PC-042$", 1), World{}, 1, Answer{Whose: "unknown", Computer: "PC-042$"}},
		"anybody may join a computer":          {join(computer("PC-042$", 1), on("sam", "Own", 2)), World{OnlyCompanyComputers: &no, Personal: personal}, 2, Answer{Whose: "unknown", Computer: "PC-042$", Use: "early", Days: 1}},
		"years later it's still the company's": {computer("PC-042$", 1), World{OnlyCompanyComputers: &yes}, 900, Answer{Whose: "company", Computer: "PC-042$"}},
		"two shifts at one computer": {join(computer("PC-042$", 1), on("sam", "Staff", days(1, 20)...), on("alma", "Staff", days(1, 20)...)), World{OnlyCompanyComputers: &yes}, 20,
			Answer{Whose: "company", Computer: "PC-042$", Use: "shared", Days: 20}},
		"somebody from IT was there twice": {join(computer("PC-042$", 1), on("sam", "Staff", days(1, 18)...), on("it", "Staff", 5, 9)), World{OnlyCompanyComputers: &yes}, 18,
			Answer{Whose: "company", Computer: "PC-042$", Use: "main", Named: "sam", Points: 18, Days: 18}},
		"six weeks of break change nothing": {join(computer("PC-042$", 1), on("sam", "Staff", days(1, 20)...)), World{OnlyCompanyComputers: &yes}, 62,
			Answer{Whose: "company", Computer: "PC-042$", Use: "main", Named: "sam", Points: 20, Days: 20}},
		"the first one has 5 of 7, and never had 80 %": {join(on("lee", "Own", days(1, 5)...), on("sam", "Own", 3, 5)), World{Personal: personal}, 5,
			Answer{Whose: "personal", Use: "main", Named: "lee", Points: 5, Days: 5}},
		"a visitor on a phone's second day":                   {join(on("sam", "Own", 1), on("anna", "Own", 2)), World{Personal: personal}, 2, Answer{Whose: "personal", Use: "early", Named: "sam", Points: 1, Days: 2}},
		"two people take turns on a phone, after enough days": {join(on("sam", "Own", 1, 3, 5), on("anna", "Own", 2, 4, 6)), World{Personal: personal}, 6, Answer{Whose: "personal", Use: "shared", Days: 6}},
		"a phone that was passed on": {join(on("sam", "Own", days(1, 5)...), on("jo", "Own", days(6, 25)...)), World{Personal: personal}, 25,
			Answer{Whose: "personal", Use: "main", Named: "jo", Points: 20, Days: 20}},
		"between 60 and 80 % the main user stays": {join(on("sam", "Staff", days(1, 14)...), on("jo", "Staff", days(15, 20)...)), World{}, 20,
			Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 14, Days: 20}},
		"nobody gets there with as much": {join(on("sam", "Staff", 1, 3, 4, 6, 7, 9, 10), on("jo", "Staff", 2, 5, 8)), World{}, 10,
			Answer{Whose: "unknown", Use: "shared", Days: 10}},
		"an account that isn't a person's": {join(on("kiosk", "Staff", days(1, 9)...), on("sam", "Staff", days(1, 5)...)), World{LeftOut: map[string]bool{"kiosk": true}}, 9,
			Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 5, Days: 5}},
		"a second computer on one address": {join(computer("PC-1$", 1), computer("PC-2$", 9), on("sam", "Staff", days(1, 9)...)), World{OnlyCompanyComputers: &yes}, 20,
			Answer{Whose: "company", Computer: "PC-2$", Adapter: true, Anew: true}},
		"it was only set up anew, and Sam still has it": {join(computer("PC-1$", 1), computer("PC-2$", 9), on("sam", "Staff", days(1, 15)...)), World{OnlyCompanyComputers: &yes}, 23,
			Answer{Whose: "company", Computer: "PC-2$", Use: "main", Named: "sam", Points: 7, Days: 7}},
		"set up anew, and in use every day since": {join(computer("PC-1$", days(1, 8)...), computer("PC-2$", days(9, 30)...)), World{OnlyCompanyComputers: &yes}, 30, Answer{Whose: "company", Computer: "PC-2$"}},
		"the first came back, so it's a dock for longer than that": {join(computer("PC-1$", 1, 10), computer("PC-2$", 9, 40), on("sam", "Staff", days(1, 9)...)), World{OnlyCompanyComputers: &yes}, 60,
			Answer{Whose: "company", Computer: "PC-2$", Adapter: true}},
		"the first hasn't been there for 90 days": {join(computer("PC-1$", 1, 10), computer("PC-2$", 9, 120)), World{OnlyCompanyComputers: &yes}, 120, Answer{Whose: "company", Computer: "PC-2$"}},
		"an adapter in a drawer is still one":     {join(computer("PC-1$", 1, 10), computer("PC-2$", 9, 12)), World{OnlyCompanyComputers: &yes}, 800, Answer{Whose: "company", Computer: "PC-2$", Adapter: true}},
		"both computers are gone, and somebody still signs in": {join(computer("PC-1$", 1, 10), computer("PC-2$", 9, 12), on("sam", "Staff", days(120, 125)...)), World{OnlyCompanyComputers: &yes}, 125,
			Answer{Whose: "company", Computer: "PC-2$", Use: "main", Named: "sam", Points: 6, Days: 6}},
		"a room's account is left out, and with it what spoke against personal": {join(on("room12", "Staff", days(1, 9)...), on("sam", "Own", 5)), World{Personal: personal, LeftOut: map[string]bool{"room12": true}}, 9,
			Answer{Whose: "unknown", Use: "early", Days: 1}},
		"a device that only the help desk uses":                      {on("help", "Own", days(1, 9)...), World{Personal: personal, LeftOut: map[string]bool{"help": true}}, 9, Answer{Whose: "unknown"}},
		"the help desk sets up a phone, and Jo has it":               {join(on("help", "Own", 1), on("jo", "Own", 2, 3, 4)), World{Personal: personal}, 4, Answer{Whose: "personal", Use: "early", Days: 4}},
		"one day of somebody else isn't enough for that":             {join(on("sam", "Own", 1), on("jo", "Own", 2)), World{Personal: personal}, 2, Answer{Whose: "personal", Use: "early", Named: "sam", Points: 1, Days: 2}},
		"after a break, somebody else has it on two days":            {join(on("sam", "Staff", days(1, 20)...), on("jo", "Staff", 120, 121)), World{}, 121, Answer{Whose: "unknown", Use: "early", Days: 2}},
		"after a server is deleted, whoever is left isn't the first": {join(on("jo", "Own", 3), on("sam", "Own", 11)), World{Personal: personal, TakenAway: start.AddDate(0, 0, 10)}, 11, Answer{Whose: "personal", Use: "early", Days: 1}},
		"a laptop is set up again and handed on": {join(computer("PC-1$", days(1, 17)...), on("sam", "Staff", days(1, 17)...), computer("PC-2$", 20, 25, 30), on("jo", "Staff", 20, 25, 30)), World{OnlyCompanyComputers: &yes}, 40,
			Answer{Whose: "company", Computer: "PC-2$", Use: "early", Days: 3}},
		"somebody from IT, after a long break": {join(on("sam", "Staff", days(1, 20)...), on("it", "Staff", 120)), World{}, 120,
			Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 0, Days: 1}},
		"somebody else has it after a long break": {join(on("sam", "Staff", days(1, 20)...), on("jo", "Staff", days(120, 124)...)), World{}, 124,
			Answer{Whose: "unknown", Use: "main", Named: "jo", Points: 5, Days: 5}},
		"what was taken back makes nothing personal": {on("sam", "Own", 1, 2), World{Personal: personal, TakenAway: start.AddDate(0, 0, 3)}, 4,
			Answer{Whose: "unknown"}},
		"but the next sign-in does": {on("sam", "Own", 1, 2, 5), World{Personal: personal, TakenAway: start.AddDate(0, 0, 3)}, 5,
			Answer{Whose: "personal", Use: "early", Days: 1}},
		"a company's tablet, once a server is deleted that saw it once": {join(on("sam", "Staff", days(1, 19)...), on("sam", "Own", 21)), World{Personal: personal, TakenAway: start.AddDate(0, 0, 20)}, 21,
			Answer{Whose: "unknown", Use: "early", Days: 1}},
		"and once those days are too long ago": {join(on("sam", "Staff", days(1, 19)...), on("sam", "Own", 100)), World{Personal: personal, TakenAway: start.AddDate(0, 0, 20)}, 100,
			Answer{Whose: "personal", Use: "early", Days: 1}},
		"a visitor's sign-ins weren't stored, and now it belongs here": {on("sam", "Own", 12, 13), World{Personal: personal, Skipped: start.AddDate(0, 0, 10)}, 13, Answer{Whose: "unknown", Use: "early", Days: 2}},
		"one wasn't stored, and nobody loses a name by that":           {on("sam", "Own", days(1, 9)...), World{Personal: personal, Skipped: start.AddDate(0, 0, 5)}, 9, Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 9, Days: 9}},
		"and 20 days later it doesn't matter any more":                 {on("sam", "Own", days(1, 25)...), World{Personal: personal, Skipped: start.AddDate(0, 0, 5)}, 25, Answer{Whose: "personal", Use: "main", Named: "sam", Points: 20, Days: 20}},
		"a room's computer, whose other user only one server knew": {join(computer("PC-042$", 1), on("sam", "Staff", days(1, 12)...)), World{OnlyCompanyComputers: &yes, TakenAway: start.AddDate(0, 0, 13)}, 14,
			Answer{Whose: "company", Computer: "PC-042$"}},
		"Sam left in May, Jo was there in June and is back after the summer": {join(on("sam", "Staff", days(1, 20)...), on("jo", "Staff", 30, 31, 32, 125)), World{}, 125, Answer{Whose: "unknown", Use: "early", Days: 1}},
		"the help desk set up a phone, and Jo is back after the summer":      {join(on("help", "Own", 1), on("jo", "Own", 2, 3, 100)), World{Personal: personal}, 100, Answer{Whose: "personal", Use: "early", Days: 1}},
		"one day of somebody else, and a summer later one of Sam": {join(on("sam", "Staff", days(1, 20)...), on("it", "Staff", 21), on("sam", "Staff", 125)), World{}, 125,
			Answer{Whose: "unknown", Use: "main", Named: "sam", Points: 1, Days: 1}},
		"a visitor on a device's first days, by hand personal":                           {on("sam", "Staff", 1), World{Said: "personal"}, 1, Answer{Whose: "unknown", Use: "early", Named: "sam", Points: 1, Days: 1}},
		"by hand the company's, so nobody is an owner":                                   {on("sam", "Own", 1), World{Said: "company", Personal: personal}, 1, Answer{Whose: "personal", Use: "early", Days: 1}},
		"a dock whose first computer is back after 100 days, long after both were there": {join(computer("PC-1$", 1, 110), computer("PC-2$", 9, 12)), World{OnlyCompanyComputers: &yes}, 110, Answer{Whose: "company", Computer: "PC-1$"}},
	} {
		c.w.Now = start.AddDate(0, 0, c.day).Add(time.Hour)
		if got := Of(c.all, c.w); got != c.want {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, c.want)
		}
	}
}
