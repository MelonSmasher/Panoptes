package keepaway

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWhatIsWrittenDown(t *testing.T) {
	t.Parallel()
	day := func(n int) time.Time { return time.Date(2026, 12, n, 0, 0, 0, 0, time.UTC) }
	is := func(cidr string) json.RawMessage {
		return json.RawMessage(`{"cidr":"` + cidr + `","space":null}`)
	}
	was := &section{
		Is: map[string]entry{
			"same": {At: day(1), Is: is("192.0.2.0/28")}, "wider": {At: day(1), Is: is("192.0.2.16/28")}, "away": {At: day(1), Is: is("192.0.2.32/28")}, "newer": {At: day(7), Is: is("192.0.2.160/28")},
			"part": {At: day(7), Is: is("192.0.2.176/28"), As: is("192.0.2.176/29")}, "itself": {At: day(7), Is: is("192.0.2.208/28"), As: is("192.0.2.208/29")}, "lifted": {At: day(1), Is: is("192.0.2.192/28")},
			"lost": {At: day(1), Is: is("192.0.2.48/28"), Lost: true}, "again": {At: day(1), Is: is("192.0.2.64/28"), Lost: true}, "replaced": {At: day(1), Is: is("192.0.2.80/28"), Lost: true},
		},
		Gone: map[string]time.Time{"before": day(2), "back": day(2)},
	}
	now := map[string]json.RawMessage{
		"same": is("192.0.2.0/28"), "wider": is("192.0.2.16/27"), "new": is("192.0.2.128/28"), "again": is("192.0.2.64/28"), "another": is("192.0.2.80/28"), "back": is("192.0.2.144/28"), "newer": is("192.0.2.160/29"),
		"part": is("192.0.2.176/29"), "itself": is("192.0.2.208/30"),
	}
	taken := map[string]time.Time{"lifted": day(3)}
	for _, tt := range []struct {
		name     string
		takes    []string
		how      how
		is, gone string
	}{
		{"somebody has changed something, and the log of changes says what they've taken away", []string{"exclusion.deleted"}, how{at: day(9), taken: taken},
			// Nobody has lifted the one that's away. So the database is an older one.
			"again 1, another 9, away 1 lost, back 9, itself 7 as, lost 1 lost, new 9, newer 9, part 7 as, same 1, wider 9", "before 2, lifted 9"},
		{"somebody has changed what came back only in part", []string{"exclusion.deleted"}, how{at: day(9), taken: taken, said: map[string]time.Time{"itself": day(8)}},
			"again 1, another 9, away 1 lost, back 9, itself 9, lost 1 lost, new 9, newer 9, part 7 as, same 1, wider 9", "before 2, lifted 9"},
		{"the log doesn't have it", nil, how{at: day(9)},
			"again 1, another 9, back 9, itself 7 as, lost 1 lost, new 9, newer 9, part 7 as, same 1, wider 9", "away 9, before 2, lifted 9"},
		{"the database was restored", []string{"exclusion.deleted"}, how{at: day(9), backup: day(5), taken: taken},
			"again 1, another 5, away 1 lost, back 5, itself 7 as, lost 1 lost, new 5, newer 7 as, part 7 as, same 1, wider 5", "before 2, lifted 3"},
		{"and people have changed something since", []string{"exclusion.deleted"}, how{at: day(9), backup: day(5), taken: taken, said: map[string]time.Time{"newer": day(8), "wider": day(8), "new": day(8)}},
			"again 1, another 5, away 1 lost, back 5, itself 7 as, lost 1 lost, new 9, newer 9, part 7 as, same 1, wider 9", "before 2, lifted 3"},
	} {
		k := kind{name: "exclusions", place: []string{"space", "cidr"}, takes: tt.takes}
		got := k.merge(was, now, tt.how)
		var list, gone []string
		for _, key := range slices.Sorted(maps.Keys(got.Is)) {
			e := got.Is[key]
			text := key + " " + e.At.Format("2")
			if e.Lost {
				text += " lost"
			}
			if e.As != nil {
				text += " as"
			}
			list = append(list, text)
		}
		for _, key := range slices.Sorted(maps.Keys(got.Gone)) {
			gone = append(gone, key+" "+got.Gone[key].Format("2"))
		}
		if a, b := strings.Join(list, ", "), strings.Join(gone, ", "); a != tt.is || b != tt.gone {
			t.Errorf("%s:\nit has  %s\nwant    %s\ngone is %s\nwant    %s", tt.name, a, tt.is, b, tt.gone)
		}
		// What the backup couldn't take is still there for another one.
		if e := got.Is["part"]; string(e.Is) != string(is("192.0.2.176/28")) {
			t.Errorf("%s: of what the backup couldn't take, there's only %s left", tt.name, e.Is)
		}
	}
	if got := (&section{Is: was.Is, Gone: map[string]time.Time{"x": day(8)}}).newest(); !got.Equal(day(8)) {
		t.Errorf("the newest time is %s", got)
	}

	if got := (&section{Clock: day(8), Gone: map[string]time.Time{"x": day(3)}}).newest(); !got.Equal(day(8)) {
		t.Errorf("the clock was at %s before", got)
	}

	// The log of changes can be from before something was there again. Without a restore in between, it can only be the clock.
	list := map[string]entry{"again": {At: day(4)}, "taken": {At: day(2)}}
	log := map[string]time.Time{"again": day(3), "taken": day(3)}
	for name, tt := range map[string]struct {
		backup     time.Time
		lost, gone int
	}{"after a restore": {day(5), 1, 1}, "without one": {time.Time{}, 0, 2}} {
		got := (kind{takes: []string{"owned_network.removed"}}).merge(&section{Is: list}, nil, how{at: day(9), backup: tt.backup, taken: log})
		if len(got.Is) != tt.lost || len(got.Gone) != tt.gone || tt.lost == 1 && !got.Is["again"].Lost {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Nobody lets a key in again.
	if got := (kind{stays: true}).merge(&section{Is: list}, nil, how{at: day(9)}); len(got.Gone) != 0 || !got.Is["again"].Lost {
		t.Errorf("a key that was shut out isn't any more: %+v", got)
	}
}

// The file can be from a version that had fewer columns, or more.
func TestOnlyColumnsThatTheFileHas(t *testing.T) {
	t.Parallel()
	k := kind{name: "ranges", columns: []string{"cidr", "port_scan", "newer"}}
	got, err := k.columnsIn(`UPDATE ranges r SET ({columns}) = ROW({x})`, json.RawMessage(`{"port_scan":false,"cidr":"192.0.2.0/24","unknown":1}`))
	if want := `UPDATE ranges r SET (cidr, port_scan) = ROW(x.cidr, x.port_scan)`; err != nil || got != want {
		t.Errorf("%s (%v), want %s", got, err, want)
	}
	k.where = 1
	if got, err := k.columnsIn(`({how}) = ROW({x how})`, json.RawMessage(`{"port_scan":false,"cidr":"192.0.2.0/24","newer":1}`)); err != nil || got != `(port_scan, newer) = ROW(x.port_scan, x.newer)` {
		t.Errorf("without where it is: %s (%v)", got, err)
	}
	if _, err := k.columnsIn(`{columns}`, json.RawMessage(`{"unknown":1}`)); err == nil {
		t.Error("it has none of them, and nobody hears of that")
	}
}

// If a management network isn't in the backup, it matters whether somebody has had a say there.
func TestWhetherSomebodyHasDecided(t *testing.T) {
	t.Parallel()
	const network = `{"cidr":"192.0.2.0/24","space":"lan","by_itself":true,"alone":null}`
	gear := func(text string) map[string]entry {
		return map[string]entry{"m 192.0.2.9": {Is: json.RawMessage(text)}}
	}
	for name, tt := range map[string]struct {
		network        string
		gear, switches map[string]entry
		want           bool
	}{
		"Panoptes has made it":                      {network, gear(`{"wanted":"read"}`), gear(`{"away":false,"eye":"e","network":true,"space":"lan","ip":"192.0.2.9"}`), false},
		"somebody has added it":                     {`{"cidr":"192.0.2.0/24","space":"lan","by_itself":false}`, nil, nil, true},
		"an older version doesn't say who has":      {`{"cidr":"192.0.2.0/24","space":"lan"}`, nil, nil, true},
		"somebody has left it alone":                {`{"cidr":"192.0.2.0/24","space":"lan","by_itself":true,"alone":"2026-12-26T12:00:00+00:00"}`, nil, nil, true},
		"somebody has left something alone there":   {network, gear(`{"wanted":"leave"}`), nil, true},
		"something is out of service there":         {network, nil, gear(`{"away":true,"space":"lan","ip":"192.0.2.9"}`), true},
		"somebody has taken an eye away there":      {network, nil, gear(`{"away":false,"eye":null,"network":false,"space":"lan","ip":"192.0.2.9"}`), true},
		"something is out of service elsewhere":     {network, nil, gear(`{"away":true,"space":"lan","ip":"198.51.100.9"}`), false},
		"and at that address in another one's part": {network, nil, gear(`{"away":true,"space":"lab","ip":"192.0.2.9"}`), false},
	} {
		was := contents{kinds: map[string]*section{"gear to read or to leave alone": {Is: tt.gear}, "switches": {Is: tt.switches}}}
		if got := decided("m", fields(json.RawMessage(tt.network)), was); got != tt.want {
			t.Errorf("%s: %v, want %v", name, got, tt.want)
		}
	}
}

// Only the login that somebody has entered again is newer. The rest of what people have said stays, however the file is written.
func TestWhichLoginWasEnteredAgain(t *testing.T) {
	t.Parallel()
	const first, second = `"2026-01-01T00:00:00+00:00"`, `"2026-01-02T00:00:00.5+00:00"`
	as := `{"eyes":["old"],"logins":{"b":` + first + `,"aa":` + first + `}}`
	now := `{"eyes":["old"],"logins":{"b":` + second + `,"aa":` + first + `}}`
	for name, tt := range map[string]struct {
		is, now, want string
		again         bool
	}{
		"nobody has":               {`{"eyes":["new"],"logins":{"b":` + first + `}}`, as, `{"eyes":["new"],"logins":{"b":` + first + `}}`, false},
		"one of two":               {`{"eyes":["new"],"logins":{"b":` + first + `,"aa":` + second + `}}`, now, `{"eyes":["new"],"logins":{"b":` + second + `,"aa":` + second + `}}`, true},
		"with spaces":              {`{"eyes": ["new"], "logins": {"b": ` + first + `, "aa": ` + second + `}}`, now, `{"eyes":["new"],"logins":{"b":` + second + `,"aa":` + second + `}}`, true},
		"one that it hasn't got":   {`{"eyes":["new"],"logins":{"aa":` + first + `}}`, now, `{"eyes":["new"],"logins":{"b":` + second + `,"aa":` + first + `}}`, true},
		"it's written another way": {`{"eyes":["new"],"login\u0073":{"b":` + first + `}}`, now, now, true},
	} {
		if got, again := enteredAgain(json.RawMessage(tt.is), json.RawMessage(as), json.RawMessage(tt.now)); string(got) != tt.want || again != tt.again {
			t.Errorf("%s: %s, %v, want %s, %v", name, got, again, tt.want, tt.again)
		}
	}
}

func TestKinds(t *testing.T) {
	t.Parallel()
	names := map[string]bool{}
	for _, k := range kinds {
		if names[k.name] || k.called == nil {
			t.Errorf("%s: there are two of them, or nobody knows what to call one", k.name)
		}
		names[k.name] = true
		for _, action := range slices.Concat(k.says, k.takes) {
			if why, ok := Actions[action]; !ok || why != "" {
				t.Errorf("%s goes by %s, and Actions says that the file doesn't have what that changes", k.name, action)
			}
		}
		if k.name == "ranges" && k.columns[k.where] != "sweep_every" {
			t.Errorf("what says where a range is ends before %s", k.columns[k.where])
		}
	}
}
