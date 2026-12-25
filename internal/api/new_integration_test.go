//go:build integration

package api

import (
	"encoding/csv"
	"encoding/json"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/internal/trends"
)

// Everything that says whether a device is new says the same: the strips on the home page and the number
// beside them, the filter, the flag on results and in files, the trends, and the events of the last day.
func TestIntegrationNewIsTheSameEverywhere(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.clock.advance(25 * time.Second) // searches reckon from the start of the minute, and so does everything
	f.ranged("acme", "office", "lan", "192.0.2.0/24", "eth0")
	const day = 24 * time.Hour
	arrivals := []struct {
		id   string
		ago  time.Duration
		news bool
		want bool
	}{
		{"visitor", 23 * time.Hour, true, true},
		{"minutes", 5 * time.Minute, true, true},
		{"yesterday", 25 * time.Hour, true, false},
		// On the edge: a day ago to the minute, a second less, and a second more.
		{"edge", day, true, false}, {"inside", day - time.Second, true, true}, {"outside", day + time.Second, true, false},
		{"first-look", time.Hour, false, false},
		{"veteran", 300 * day, true, false},
		// Merged ones: news and old news, and an old device that a newcomer turned out to be.
		{"phone", 3 * time.Hour, false, true}, {"laptop", 90 * day, true, false}, {"quiet", 2 * time.Hour, true, false},
	}
	var ids, want []string
	for i, a := range arrivals {
		f.arrives("acme", a.id, "active", a.ago, a.news)
		f.bind("acme", a.id, "lan", "192.0.2."+string(rune('1'+i%9))+string(rune('0'+i/9)), noon.Add(-time.Minute), "", time.Time{})
		if ids = append(ids, a.id); a.want {
			want = append(want, a.id)
		}
	}
	for _, m := range []struct {
		part, whole string
		ago         time.Duration
		news        bool
	}{{"part1", "phone", time.Hour, true}, {"part2", "laptop", time.Hour, true}, {"part3", "quiet", time.Hour, false}} {
		f.merged("acme", m.part, m.whole)
		f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, baseline, event) VALUES ('acme', $1, $2, 'device.new', $1, $3, '')`, m.part, noon.Add(-m.ago), !m.news)
	}
	slices.Sort(want)
	f.indexed(x, "acme", ids...)
	member := f.as("acme-member")
	same := func(what string, got []string) {
		t.Helper()
		slices.Sort(got)
		if diff := cmp.Diff(want, slices.Compact(got)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}

	r := member.occupancy().GetRanges()[0]
	var marks []string
	for _, m := range r.GetMarks() {
		if m.GetNewToday() {
			marks = append(marks, m.GetDevice().GetId())
		}
	}
	same("the red bars on the strips", marks)
	if r.GetNewToday() != uint32(len(want)) || r.GetInUse() != uint32(len(arrivals)) {
		t.Errorf("beside the strip, it says that %d of %d are new, want %d", r.GetNewToday(), r.GetInUse(), len(want))
	}

	search := func(q string) (found, flagged []string) {
		t.Helper()
		resp := call(t, member.search().Search, &apiv1.SearchRequest{Query: q, PageSize: 100})
		for _, h := range resp.GetHits() {
			if found = append(found, h.GetDeviceId()); h.GetIsNew() {
				flagged = append(flagged, h.GetDeviceId())
			}
		}
		if n := call(t, member.search().Count, &apiv1.CountRequest{Query: q}).GetDevices(); n != uint64(len(found)) {
			t.Errorf("%s finds %d devices and counts %d", q, len(found), n)
		}
		return found, flagged
	}
	found, flagged := search("new:true")
	same("what new:true finds", found)
	same("the flag on what it finds", flagged)
	others, flagged := search("new:false")
	if len(flagged) != 0 || len(others) != len(arrivals)-len(want) {
		t.Errorf("new:false finds %v, and of those %v are flagged", others, flagged)
	}
	all, flagged := search("")
	if len(all) != len(arrivals) {
		t.Errorf("there are %v", all)
	}
	same("the flag on all of them", flagged)

	var pages []string
	for _, id := range ids {
		if d, err := member.device(id); err != nil {
			t.Fatal(err)
		} else if d.GetIsNew() {
			pages = append(pages, id)
		}
	}
	same("what the devices' own pages say", pages)

	rows, err := csv.NewReader(strings.NewReader(member.file("", "csv", "device"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var inCSV, inJSON []string
	for _, row := range rows[1:] {
		if row[slices.Index(rows[0], "new")] == "yes" {
			inCSV = append(inCSV, row[0])
		}
	}
	same("the flag in a CSV file", inCSV)
	var file struct {
		Devices []struct {
			ID  string `json:"device_id"`
			New bool   `json:"new"`
		}
	}
	if err := json.Unmarshal([]byte(member.file("", "json", "device")), &file); err != nil {
		t.Fatal(err)
	}
	for _, d := range file.Devices {
		if d.New {
			inJSON = append(inJSON, d.ID)
		}
	}
	same("the flag in a JSON file", inJSON)

	// The trends go by days: today, and yesterday, as it was counted then.
	f.exec(`INSERT INTO device_days (org_id, day, device_id) SELECT org_id, at::date, device_id FROM devices, unnest(ARRAY[first_seen, last_seen]) at WHERE status <> 'merged' ON CONFLICT DO NOTHING`)
	today := trends.DayOf(noon)
	for day, q := range map[trends.Day]string{today: "new:true first_seen:>=" + today.String(), today - 1: "first_seen:>=" + (today - 1).String() + ",<" + today.String() + " arrived:<300d"} {
		counter := &trends.Counter{Pool: f.pool, Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return (day + 1).Start().Add(-time.Second) }}
		if err := counter.Look(t.Context()); err != nil {
			t.Fatal(err)
		}
		line := call(t, member.trends().GetTrend, &apiv1.GetTrendRequest{TrendId: "changes", Values: []string{"new"}, Period: &apiv1.Period{From: day.String(), Until: day.String()}}).GetPeriod().GetLines()[0]
		linked, _ := search(line.GetQuery())
		found, _ := search(q)
		slices.Sort(linked)
		slices.Sort(found)
		if diff := cmp.Diff(found, linked); diff != "" || len(found) < 2 || int(line.GetDevices()[0]) != len(found) {
			t.Errorf("%s: the trends count %d new devices, their link %s finds %v, and %s finds %v", day, line.GetDevices()[0], line.GetQuery(), linked, q, found)
		}
	}

	// The events are about whoever arrived. An old device that a newcomer turned out to be is there too,
	// because somebody did arrive, as far as anyone knew.
	since := f.srv.minute().Add(-day)
	var told []string
	for _, e := range call(t, member.events().ListEvents, &apiv1.ListEventsRequest{Types: []string{"device.new"}, HideBaseline: true, From: timestamppb.New(since.Add(time.Microsecond))}).GetEvents() {
		told = append(told, e.GetDevice().GetId())
	}
	i := slices.Index(told, "laptop")
	if i < 0 {
		t.Fatalf("the events are about %v", told)
	}
	// This one arrived as news, and a part of it, that came later, wasn't.
	told = slices.DeleteFunc(slices.Delete(told, i, i+1), func(id string) bool { return id == "quiet" })
	same("the events of the last day", told)
}
