package rules

import (
	"slices"
	"testing"
	"time"
)

func TestWhatToDoAboutARule(t *testing.T) {
	t.Parallel()
	const narrow, log = "narrow the search, such as to a site, a network or a kind of device", "ask whoever runs Panoptes to look at the notifier's log"
	for _, tt := range []struct {
		problem string
		several bool
		want    string
	}{
		{ErrTooMany.Error(), true, narrow},
		{errManyMatches.Error(), false, narrow},
		{ErrLate.Error(), false, narrow},
		{ErrLate.Error(), true, "look at the search index first, because several rules have trouble with it: ask whoever runs Panoptes to run the doctor"},
		{somethingWrong, true, log},
		{noAnswer, false, "make the search simpler, or " + log},
		{unreadable + "there's no filter x", false, "open the rule and correct its search"},
	} {
		if got := helpWith(tt.problem, tt.several); got != tt.want {
			t.Errorf("for %q, it says %q, want %q", tt.problem, got, tt.want)
		}
	}
}

func TestWhoIsTold(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) *time.Time { at := now.Add(-d); return &at }
	const patience = 5 * time.Minute
	late := ErrLate.Error()
	for name, tt := range map[string]struct {
		rules            []trouble
		failing, working []string
		since            time.Duration // the first one's afterwards, or -1 if it has none
	}{
		"for an hour":                          {[]trouble{{ID: "a", Problem: late, Since: ago(time.Hour), Seen: ago(time.Minute)}}, []string{"a"}, nil, time.Hour},
		"not yet":                              {[]trouble{{ID: "a", Problem: late, Since: ago(55 * time.Minute), Seen: ago(time.Minute)}}, nil, nil, 55 * time.Minute},
		"a bit later than another":             {[]trouble{{ID: "a", Problem: late, Since: ago(55 * time.Minute), Seen: ago(0)}, {ID: "b", Problem: late, Since: ago(time.Hour), Seen: ago(0)}}, []string{"a", "b"}, nil, 55 * time.Minute},
		"much later than another":              {[]trouble{{ID: "a", Problem: late, Since: ago(30 * time.Minute), Seen: ago(0)}, {ID: "b", Problem: late, Since: ago(time.Hour), Seen: ago(0)}}, []string{"b"}, nil, 30 * time.Minute},
		"nobody tried it for long":             {[]trouble{{ID: "a", Problem: late, Since: ago(2 * time.Hour), Seen: ago(time.Hour)}}, nil, nil, 0},
		"the index was away for a moment":      {[]trouble{{ID: "a", Problem: late, Since: ago(time.Hour), Seen: ago(10 * time.Minute)}}, []string{"a"}, nil, time.Hour},
		"the index is away":                    {[]trouble{{ID: "a", Problem: ErrNoIndex.Error(), Since: ago(time.Hour), Seen: ago(0)}}, nil, nil, time.Hour},
		"told already":                         {[]trouble{{ID: "a", Problem: late, Since: ago(3 * time.Hour), Seen: ago(time.Hour), Told: true}}, nil, nil, 3 * time.Hour},
		"it worked while an older version ran": {[]trouble{{ID: "a", Problem: late, Since: ago(3 * time.Hour), Seen: ago(2 * time.Hour), Checked: ago(2 * time.Hour), Told: true}}, nil, nil, 0},
		"one good look":                        {[]trouble{{ID: "a", Problem: late, Since: ago(3 * time.Hour), Seen: ago(4 * time.Minute), Checked: ago(2 * time.Minute), Told: true}}, nil, nil, 3 * time.Hour},
		"index away after one good look":       {[]trouble{{ID: "a", Problem: ErrNoIndex.Error(), Since: ago(3 * time.Hour), Seen: ago(6 * time.Minute), Checked: ago(4 * time.Minute), Told: true}}, nil, nil, 3 * time.Hour},
		"it works":                             {[]trouble{{ID: "a", Since: ago(3 * time.Hour), Seen: ago(0), Checked: ago(0), Told: true}}, nil, []string{"a"}, 3 * time.Hour},
		"it works, and nobody knew better":     {[]trouble{{ID: "a", Since: ago(time.Minute), Seen: ago(0), Checked: ago(0)}}, nil, nil, -1},
		"it works, and another may soon":       {[]trouble{{ID: "a", Since: ago(3 * time.Hour), Seen: ago(time.Minute), Checked: ago(0), Told: true}, {ID: "b", Problem: late, Since: ago(3 * time.Hour), Seen: ago(0), Told: true}}, nil, nil, 3 * time.Hour},
		"it works, and another still doesn't":  {[]trouble{{ID: "a", Since: ago(3 * time.Hour), Seen: ago(patience), Checked: ago(0), Told: true}, {ID: "b", Problem: late, Since: ago(3 * time.Hour), Seen: ago(0), Told: true}}, nil, []string{"a"}, 3 * time.Hour},
		"the clock was set back":               {[]trouble{{ID: "a", Problem: late, Since: ago(-time.Hour), Seen: ago(-time.Hour)}}, nil, nil, 0},
	} {
		var all []*trouble
		for i := range tt.rules {
			tt.rules[i].Enabled = true
			tt.rules[i].Tried = ago(0)
			all = append(all, &tt.rules[i])
		}
		ids := func(list []*trouble) (ids []string) {
			for _, r := range list {
				ids = append(ids, r.ID)
			}
			return ids
		}
		failing, working := judge(all, now, now, patience)
		if !slices.Equal(ids(failing), tt.failing) || !slices.Equal(ids(working), tt.working) {
			t.Errorf("%s: told that %q fail and %q work, want %q and %q", name, ids(failing), ids(working), tt.failing, tt.working)
		}
		since := time.Duration(-1)
		if all[0].Since != nil {
			since = now.Sub(*all[0].Since)
		}
		if since != tt.since {
			t.Errorf("%s: it has failed for %v, want %v", name, since, tt.since)
		}
	}
	off := trouble{ID: "a", Problem: late, Since: ago(3 * time.Hour), Told: true}
	if failing, working := judge([]*trouble{&off}, now, now, patience); failing != nil || working != nil || off.Since != nil || off.Told {
		t.Errorf("one that's off: %v, %v, %+v", failing, working, off)
	}
}
