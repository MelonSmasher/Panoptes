package keepaway

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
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
		{"somebody has changed what came back only in part", []string{"exclusion.deleted"}, how{at: day(9), taken: taken, words: map[string]int{"itself": 1}},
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

// kindOf returns one by its name.
func kindOf(t *testing.T, name string) kind {
	t.Helper()
	i := slices.IndexFunc(kinds, func(k kind) bool { return k.name == name })
	if i < 0 {
		t.Fatalf("there's no kind %s", name)
	}
	return kinds[i]
}

// A file from a newer backup can be from a copy that somebody has tried something with. Whatever it says, it can only make things stricter. Each value
// is tried in both directions: one of them counts, and the other one doesn't.
func TestOnlyTheStricterValueCounts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ kind, less, more string }{
		{"exclusions", `{"space":"lan","cidr":"192.0.2.0/28","reason":"A"}`, `{"space":"lan","cidr":"192.0.2.0/27","reason":"A"}`},
		{"exclusions", `{"space":"lan","cidr":"192.0.2.0/28","reason":"A"}`, `{"space":null,"cidr":"192.0.2.0/28","reason":"A"}`},
		{"eyes", `{"packets":1000,"name":"E"}`, `{"packets":50,"name":"E"}`},
		{"ranges", `{"port_scan":true}`, `{"port_scan":false}`},
		{"ranges", `{"every_port_off":false}`, `{"every_port_off":true}`},
		// With this, every port is scanned next to a controller or a medical device.
		{"ranges", `{"whole_blocks_override":true}`, `{"whole_blocks_override":false}`},
		{"ranges", `{"sweep_every":"00:30:00"}`, `{"sweep_every":null}`},
		{"ranges", `{"sweep_every":"00:30:00"}`, `{"sweep_every":"1 day"}`},
		{"ranges", `{"arp_refresh_every":"00:05:00"}`, `{"arp_refresh_every":"1 day 01:00:00"}`},
		{"ranges", `{"ipv6_probe_every":"00:30:00"}`, `{"ipv6_probe_every":null}`},
		{"ranges", `{"neighbor_table_every":"00:05:00"}`, `{"neighbor_table_every":null}`},
		{"ranges", `{"ask_every":"00:15:00"}`, `{"ask_every":null}`},
		{"ranges", `{"listen":["arp","mdns"]}`, `{"listen":["arp"]}`},
		{"ranges", `{"listen":["arp"]}`, `{"listen":[]}`},
		{"ranges", `{"tcp_ports":[22,80]}`, `{"tcp_ports":[22]}`},
		{"ranges", `{"reverse_dns":true}`, `{"reverse_dns":false}`},
		{"ranges", `{"packets_per_second":null}`, `{"packets_per_second":5}`},
		{"ranges", `{"packets_per_second":10}`, `{"packets_per_second":5}`},
		{"management networks", `{"alone":null,"asks":true}`, `{"alone":"2026-12-26T12:00:00+00:00","asks":false}`},
		{"management networks", `{"asks":true}`, `{"asks":false}`},
		{"management networks", `{"goes_on":true}`, `{"goes_on":false}`},
		{"management networks", `{"sends_v2c":true}`, `{"sends_v2c":false}`},
		{"management networks", `{"old_logins":{}}`, `{"old_logins":{"l":"2026-01-01T00:00:00+00:00"}}`},
		{"management networks", `{"old_eyes":[]}`, `{"old_eyes":["e"]}`},
		{"gear to read or to leave alone", `{"wanted":"read","as_new":false,"despite":[],"chosen_at":"1","chosen_by":"u"}`, `{"wanted":"leave","as_new":false,"despite":[],"chosen_at":"1","chosen_by":"u"}`},
		{"switches", `{"away":false,"since":null}`, `{"away":true,"since":"2026-12-26T12:00:00+00:00"}`},
		{"switches", `{"away":false,"eye":"e","network":false}`, `{"away":false,"eye":null,"network":false}`},
		{"switches", `{"network":true,"by_hand":true,"withdrawn":false}`, `{"network":false,"by_hand":false,"withdrawn":true}`},
		{"switches", `{"careful_neighbors":"anyway"}`, `{"careful_neighbors":""}`},
		{"switches", `{"careful_neighbors":""}`, `{"careful_neighbors":"never"}`},
		{"switches", `{"port_health":true}`, `{"port_health":false}`},
		{"switches", `{"fdb_every":"00:15:00"}`, `{"fdb_every":"01:00:00"}`},
		{"networks for visitors", `{"scan":true,"names":false}`, `{"scan":false,"names":false}`},
		{"networks for visitors", `{"scan":false,"names":true}`, `{"scan":false,"names":false}`},
		{"networks for visitors", `{"vlans":[50]}`, `{"vlans":[50,51]}`},
		{"every port", `{"on":true}`, `{"on":false}`},
		{"pictures of cameras", `{"allowed":true,"by":"u","at":"1"}`, `{"allowed":false,"by":"u","at":"1"}`},
		{"single devices", `{"off":false,"macs":["m"]}`, `{"off":true,"macs":["m"]}`},
		{"single devices", `{"off":true,"macs":["m"]}`, `{"off":true,"macs":["m","n"]}`},
		{"single devices", `{"off":false,"vnc":{"allowed":true}}`, `{"off":false,"vnc":{"allowed":false}}`},
		{"single devices", `{"off":false,"camera":null}`, `{"off":false,"camera":{"allowed":false}}`},
		{"where workers are for", `{"spaces":["dmz","lan"],"sites":["hq"],"choice":"people"}`, `{"spaces":["lan"],"sites":["hq"],"choice":"people"}`},
		{"where workers are for", `{"spaces":["lan"],"sites":["hq"],"choice":"people"}`, `{"spaces":[],"sites":["hq"],"choice":"people"}`},
		{"where workers are for", `{"spaces":["lan"],"sites":["hq","lab"],"choice":"people"}`, `{"spaces":["lan"],"sites":["lab"],"choice":"people"}`},
		// Without any site, a worker is for everything. And one without a choice goes to others by itself.
		{"where workers are for", `{"spaces":["lan"],"sites":[],"choice":"open"}`, `{"spaces":["lan"],"sites":["lab"],"choice":"people"}`},
		{"where workers are for", `{"spaces":["lan"],"sites":["lab"],"choice":"itself"}`, `{"spaces":["lan"],"sites":["lab"],"choice":"people"}`},
		{"logins", `{"name":"L","entered":"2026-01-01T00:00:00+00:00"}`, `{"name":"L","entered":"2026-02-01T00:00:00+00:00"}`},
	} {
		k := kindOf(t, tt.kind)
		less, more := fields(json.RawMessage(tt.less)), fields(json.RawMessage(tt.more))
		if got := k.stricter(less, more); !reflect.DeepEqual(got, more) {
			t.Errorf("%s: %s counts as %v instead of %s", tt.kind, tt.more, got, tt.less)
		}
		if got := k.stricter(more, less); got != nil {
			t.Errorf("%s: %s, which is less strict, makes %v of %s", tt.kind, tt.less, got, tt.more)
		}
	}
	// Neither of these is stricter, or makes sense.
	for _, tt := range []struct{ kind, has, is string }{
		{"exclusions", `{"space":"lan","cidr":"192.0.2.0/28"}`, `{"space":"lan","cidr":"192.0.2.16/28"}`}, {"exclusions", `{"space":"lan","cidr":"192.0.2.0/28"}`, `{"space":"lab","cidr":"192.0.2.0/24"}`},
		{"exclusions", `{"space":"lan","cidr":"192.0.2.0/28"}`, `{"space":"lan","cidr":"192.0.2.9/24"}`}, {"exclusions", `{"space":"lan","cidr":"192.0.2.0/28"}`, `{"cidr":1}`},
		{"eyes", `{"packets":50}`, `{"packets":0}`}, {"eyes", `{"packets":50}`, `{"packets":"1"}`}, {"eyes", `{"packets":50}`, `{"packets":1.5}`},
		{"ranges", `{"cidr":"192.0.2.0/24","eye_id":"e","resolvers":[]}`, `{"cidr":"198.51.100.0/24","eye_id":"f","resolvers":["192.0.2.53"]}`}, {"ranges", `{"tcp_ports":[22]}`, `{"tcp_ports":[80]}`},
		{"ranges", `{"sweep_every":"00:30:00"}`, `{"sweep_every":"soon"}`}, {"ranges", `{"port_scan":true,"sweep_every":"00:30:00"}`, `{}`},
		{"management networks", `{"eyes":["e"],"logins":["l"]}`, `{"eyes":["f"],"logins":["m"]}`}, {"switches", `{"eye":"e","fdb_every":null}`, `{"eye":"f","fdb_every":"00:01:00"}`},
		{"reading by itself", `{"eyes":["e"],"logins":{},"reads":null}`, `{"reads":"2026-12-26T12:00:00+00:00"}`},
		// Each has found its site by itself.
		{"where workers are for", `{"spaces":["lan"],"sites":["hq"],"choice":"itself"}`, `{"spaces":["lan"],"sites":["lab"],"choice":"itself"}`}, {"where workers are for", `{"spaces":["lan"],"sites":["hq"],"choice":"people"}`, `{"spaces":["dmz","lan"],"sites":[],"choice":"open"}`},
		{"single devices", `{"off":false,"hours":null,"full":false,"macs":["m"]}`, `{"off":false,"hours":1,"full":true,"vnc":{"allowed":true},"macs":["m","n"]}`}, {"single devices", `{"off":true,"hours":24,"macs":["m"]}`, `{"off":"no","hours":12,"macs":[]}`},
		{"networks for visitors", `{"cidr":"192.0.2.0/24","scan":false,"vlans":[50]}`, `{"cidr":"198.51.100.0/24","scan":"no","vlans":"all"}`}, {"every port", `{"on":true}`, `{"on":"no"}`},
	} {
		if got := kindOf(t, tt.kind).stricter(fields(json.RawMessage(tt.has)), fields(json.RawMessage(tt.is))); got != nil {
			t.Errorf("%s: %s makes %v of %s", tt.kind, tt.is, got, tt.has)
		}
	}
	for _, k := range kinds {
		if got := k.stricter(nil, fields(json.RawMessage(`null`))); got != nil {
			t.Errorf("%s: nothing counts as %v", k.name, got)
		}
	}
}

// A range that's only in the newer backup says no, and nothing else. If it doesn't say something, that mustn't be what the database takes by itself.
func TestANewRangeOnlySaysNo(t *testing.T) {
	t.Parallel()
	for _, is := range []string{
		`{"cidr":"192.0.2.0/24","port_scan":false}`,
		`{"cidr":"192.0.2.0/24","port_scan":false,"every_port_off":true,"whole_blocks_override":true,"sweep_every":"00:01:00","listen":["arp"],"reverse_dns":true,"resolvers":["192.0.2.53"],"tcp_ports":[80]}`,
	} {
		got := kindOf(t, "ranges").stricter(nil, fields(json.RawMessage(is)))
		want := map[string]any{"cidr": "192.0.2.0/24", "port_scan": false, "every_port_off": true, "whole_blocks_override": false, "listen": []any{}, "reverse_dns": false, "resolvers": []any{}, "tcp_ports": []any{}}
		for _, every := range []string{"sweep_every", "arp_refresh_every", "ipv6_probe_every", "neighbor_table_every", "ask_every"} {
			want[every] = nil
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", is, diff)
		}
	}
}

// If somebody has moved a worker to a site where it isn't in the older backup, it's for nothing. Who has chosen its sites there stays as it was.
func TestAWorkerThatIsSomewhereElse(t *testing.T) {
	t.Parallel()
	for _, choice := range []string{"people", "itself"} {
		got := kindOf(t, "where workers are for").stricter(fields(json.RawMessage(`{"name":"W","spaces":["lan"],"sites":["hq"],"choice":"`+choice+`"}`)), fields(json.RawMessage(`{"name":"W","spaces":["lan"],"sites":["lab"],"choice":"people"}`)))
		want := map[string]any{"name": "W", "spaces": []any{}, "sites": []any{"hq"}, "choice": choice}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s (-want +got):\n%s", choice, diff)
		}
	}
}

// A network for visitors that's only in the newer backup lies in one that isn't scanned, say. So it's never scanned either, whatever it says. And if
// nobody has said anything about cameras here, a yes from there is none.
func TestWhatIsNewForEverybodyOnlySaysNo(t *testing.T) {
	t.Parallel()
	got := kindOf(t, "networks for visitors").stricter(nil, fields(json.RawMessage(`{"space":"lan","cidr":"192.0.2.0/24","vlans":[50],"scan":true,"names":true,"marked":"2026-12-26T12:00:00+00:00"}`)))
	if want := (map[string]any{"space": "lan", "cidr": "192.0.2.0/24", "vlans": []any{50.0}, "scan": false, "names": false, "marked": "2026-12-26T12:00:00+00:00"}); !reflect.DeepEqual(got, want) {
		t.Errorf("a network for visitors is %v, want %v", got, want)
	}
	for is, want := range map[string]map[string]any{`{"allowed":true,"by":"u","at":"1"}`: nil, `{"allowed":false,"by":"u","at":"1"}`: {"allowed": false, "by": "u", "at": "1"}} {
		if got := kindOf(t, "pictures of cameras").stricter(nil, fields(json.RawMessage(is))); !reflect.DeepEqual(got, want) {
			t.Errorf("%s counts as %v, want %v", is, got, want)
		}
	}
}

// Something that isn't there any more was taken back, unless another device has what belongs to it by now.
func TestADeviceThatIsAnotherOne(t *testing.T) {
	t.Parallel()
	day := func(n int) time.Time { return time.Date(2026, 1, n, 0, 0, 0, 0, time.UTC) }
	k := kindOf(t, "single devices")
	is := func(macs, places string) json.RawMessage {
		return json.RawMessage(`{"off":true,"macs":[` + macs + `],"places":[` + places + `]}`)
	}
	was := &section{Is: map[string]entry{
		"merged": {At: day(1), Is: is(`"a","b"`, ``)}, "turned on": {At: day(1), Is: is(`"c"`, ``)}, "found again": {At: day(1), Is: is(``, `{"space":"lan","ip":"192.0.2.1"}`)}, "not by its address": {At: day(1), Is: is(`"d"`, `{"space":"lan","ip":"192.0.2.1"}`)},
	}}
	now := map[string]json.RawMessage{"other": is(`"b"`, ``), "at the address": is(``, `{"space":"lan","ip":"192.0.2.1"}`)}
	got := k.merge(was, now, how{at: day(9)})
	if left := slices.Sorted(maps.Keys(got.Is)); !slices.Equal(left, []string{"at the address", "other"}) {
		t.Errorf("the file has %q", left)
	}
	if gone := slices.Sorted(maps.Keys(got.Gone)); !slices.Equal(gone, []string{"not by its address", "turned on"}) {
		t.Errorf("taken back are %q", gone)
	}
	// After a restore, that it's missing says nothing.
	got = k.merge(was, nil, how{at: day(9), backup: day(1)})
	if len(got.Gone) != 0 || len(got.Is) != 4 {
		t.Errorf("after a restore, the file has %v, and taken back are %v", got.Is, got.Gone)
	}
}

// A switch can be out of service, and out of its network as well.
func TestASwitchThatIsAwayAndWithdrawn(t *testing.T) {
	t.Parallel()
	got := kindOf(t, "switches").stricter(fields(json.RawMessage(`{"away":false,"since":null,"eye":"e","network":true,"by_hand":true,"withdrawn":false,"login":"l","entered":"2026-01-01T00:00:00+00:00"}`)),
		fields(json.RawMessage(`{"away":true,"since":"2026-12-26T12:00:00+00:00","eye":null,"network":false,"by_hand":false,"withdrawn":true,"login":"l","entered":"2026-02-01T00:00:00+00:00"}`)))
	want := map[string]any{"away": true, "since": "2026-12-26T12:00:00+00:00", "eye": "e", "network": false, "by_hand": false, "withdrawn": true, "login": "l", "entered": "2026-02-01T00:00:00+00:00"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("-want +got:\n%s", diff)
	}
}

// What's left of other organizations goes once a restore is through, and nothing else.
func TestForgetBackups(t *testing.T) {
	t.Parallel()
	f := File{Dir: t.TempDir()}
	for _, name := range []string{"acme", "acme.gear", "acme.limits", "acme.limits.backup", "other.limits.backup", "other.limits.backup-22222222-2222-2222-2222-222222222222", "acme.limits.selected-11111111-1111-1111-1111-111111111111", "other.limits.selected-22222222-2222-2222-2222-222222222222"} {
		if err := os.WriteFile(filepath.Join(f.Dir, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := f.ForgetBackups(); err != nil {
			t.Fatal(err)
		}
	}
	left, err := filepath.Glob(filepath.Join(f.Dir, "*"))
	for i := range left {
		left[i] = filepath.Base(left[i])
	}
	if want := []string{"acme", "acme.gear", "acme.limits"}; err != nil || !slices.Equal(left, want) {
		t.Errorf("left are %q (%v), want %q", left, err, want)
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
