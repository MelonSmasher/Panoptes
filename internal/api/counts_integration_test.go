//go:build integration

package api

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
)

// Whatever happened, and whatever somebody asks for: there are as many events in each step as the list
// has with the same filters.
func TestIntegrationPropertyCountedEvents(t *testing.T) {
	t.Parallel()
	property(t, 6, func(t *testing.T, r *rand.Rand) {
		f := newFixture(t)
		f.networks()
		f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'annex', 'Annex', 'lan')`)
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ('acme', 'north', 'annex', 'North', 'lan')`)
		f.device("acme", "a", "active")
		f.device("acme", "b", "active")
		f.exec(`UPDATE devices SET site_id = 'annex' WHERE device_id = 'b' AND org_id = 'acme'`)
		f.merged("acme", "old", "a")
		f.device("other", "a", "active")
		step := pick(r, []time.Duration{time.Minute, 5 * time.Minute, time.Hour, 24 * time.Hour, 61 * time.Second})
		steps := 1 + r.IntN(maxSteps)
		from := noon.Add(-time.Duration(r.IntN(1000)) * time.Minute).Add(time.Duration(r.IntN(1000)) * time.Microsecond)
		for i := range r.IntN(80) {
			ev := &eventsv1.Event{OrgId: pick(r, []string{"acme", "acme", "acme", "other"}), EventId: fmt.Sprint("e", i), Baseline: r.IntN(4) == 0}
			at := from.Add(time.Duration(r.IntN(steps+2)-1) * step)
			switch r.IntN(4) {
			case 0: // right on the edge
			case 1:
				at = at.Add(-time.Microsecond)
			default:
				at = at.Add(time.Duration(r.Int64N(int64(step))).Truncate(time.Microsecond))
			}
			ev.OccurredAt = timestamppb.New(at)
			device := pick(r, []string{"a", "b", "old"})
			switch r.IntN(4) {
			case 0:
				ev.Detail = &eventsv1.Event_EyeOffline{EyeOffline: &eventsv1.EyeOffline{SiteId: "annex", Eyes: []*eventsv1.SilentEye{{EyeId: pick(r, []string{"north", "east"})}}}}
			case 1:
				ev.DeviceId, ev.Detail = &device, &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{}}
			default:
				ev.DeviceId, ev.Detail = &device, &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}
			}
			f.event(ev)
		}
		b := f.as("acme-member").events()
		for range 5 {
			ask := &apiv1.CountEventsRequest{From: timestamppb.New(from), StepSeconds: uint32(step / time.Second), Steps: uint32(steps), HideBaseline: r.IntN(2) == 0} //nolint:gosec // both are small
			if r.IntN(2) == 0 {
				ask.Types = pick(r, [][]string{{"device.new"}, {"device.new", "eye.offline"}, {"x"}})
			}
			if r.IntN(2) == 0 {
				ask.SiteIds = pick(r, [][]string{{"hq"}, {"annex"}, {"hq", "annex"}, {"x"}})
			}
			if r.IntN(3) == 0 {
				ask.DeviceId = pick(r, []string{"a", "b", "old"})
			}
			want := make([]uint32, steps)
			for i := range want {
				list := &apiv1.ListEventsRequest{
					Types: ask.GetTypes(), SiteIds: ask.GetSiteIds(), DeviceId: ask.GetDeviceId(), HideBaseline: ask.GetHideBaseline(), PageSize: maxEvents,
					From: timestamppb.New(from.Add(time.Duration(i) * step)), Until: timestamppb.New(from.Add(time.Duration(i+1) * step)),
				}
				want[i] = uint32(len(call(t, b.ListEvents, list).GetEvents())) //nolint:gosec // it's small
			}
			if got := call(t, b.CountEvents, ask).GetCounts(); !slices.Equal(got, want) {
				t.Errorf("%v:\ngot  %v\nwant %v", ask, got, want)
			}
			// How it goes about it depends on how much there is, and what it finds doesn't.
			until := from.Add(time.Duration(steps) * step)
			w := eventsWanted{orgID: "acme", types: ask.GetTypes(), sites: ask.GetSiteIds(), device: ask.GetDeviceId(), from: &from, until: &until, hideBaseline: ask.GetHideBaseline()}
			if w.device == "old" {
				w.device = "a"
			}
			var found [][]string
			for _, way := range [][2]bool{{false, false}, {true, false}, {true, true}} {
				w.few, w.rare = way[0], way[1]
				sql, args := w.list(maxEvents)
				rows, _ := f.pool.Query(t.Context(), sql, args...)
				ids, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
					values, err := row.Values()
					return fmt.Sprint(values[0], values[2]), err
				})
				if err != nil {
					t.Fatal(err)
				}
				found = append(found, ids)
			}
			if total := totalOf(want); len(found[0]) != total || !slices.Equal(found[0], found[1]) || !slices.Equal(found[0], found[2]) {
				t.Errorf("%v: there are %d, and it finds\n%v\n%v\n%v", ask, total, found[0], found[1], found[2])
			}
		}
	})
}

func totalOf(list []uint32) (n int) {
	for _, v := range list {
		n += int(v)
	}
	return n
}

func TestIntegrationCountEventsRefuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-member").events()
	for what, r := range map[string]*apiv1.CountEventsRequest{
		"no start": {StepSeconds: 60, Steps: 1}, "a time that isn't one": {From: &timestamppb.Timestamp{Nanos: -1}, StepSeconds: 60, Steps: 1},
		"short steps": {From: at(0), StepSeconds: 59, Steps: 1}, "long ones": {From: at(0), StepSeconds: 86401, Steps: 1},
		"none": {From: at(0), StepSeconds: 60}, "too many": {From: at(0), StepSeconds: 60, Steps: 101}, "too many types": {From: at(0), StepSeconds: 60, Steps: 1, Types: make([]string, 101)},
	} {
		refused(t, what, b.CountEvents, r, connect.CodeInvalidArgument, "")
	}
	refused(t, "no such device", b.CountEvents, &apiv1.CountEventsRequest{From: at(0), StepSeconds: 60, Steps: 1, DeviceId: "x"}, connect.CodeNotFound, "no device")
	// The first moments that there are.
	call(t, b.CountEvents, &apiv1.CountEventsRequest{From: &timestamppb.Timestamp{Seconds: -62135596800}, StepSeconds: 86400, Steps: 100})
}

// A device without a name goes by its address, or by what else is known.
func TestIntegrationUnnamedDevices(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	want := map[string]string{}
	add := func(id, name string) {
		f.device("acme", id, "active")
		want[id] = name
	}
	mac := func(id string, macs ...string) {
		for _, m := range macs {
			f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', $1, $2)`, m, id)
		}
	}
	hour := noon.Add(-time.Hour)
	add("named", "till.example.com")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'named', 'dhcp', 'till.example.com', $1, $1)`, noon)
	f.bind("acme", "named", "lan", "192.0.2.1", hour, "", time.Time{})
	add("both", "192.0.2.2")
	mac("both", "00:00:5e:00:53:02")
	f.bind("acme", "both", "lan", "2001:db8::2", hour, "", time.Time{})
	f.bind("acme", "both", "lan", "192.0.2.2", hour, "", time.Time{})
	f.bind("acme", "both", "lan", "192.0.2.3", hour, "absent", noon)
	add("six", "2001:db8::4")
	f.bind("acme", "six", "lan", "fe80::4", hour, "", time.Time{})
	f.bind("acme", "six", "lan", "2001:db8::4", hour, "", time.Time{})
	add("quiet", "00:00:5e:00:53:05")
	mac("quiet", "00:00:5e:00:53:06", "00:00:5e:00:53:05")
	f.bind("acme", "quiet", "lan", "192.0.2.5", hour, "absent", noon)
	add("provisional", "192.0.2.7")
	f.bind("acme", "provisional", "lan", "192.0.2.6", hour.Add(-time.Hour), "absent", hour)
	f.bind("acme", "provisional", "lan", "192.0.2.7", hour, "absent", noon)
	add("nothing", "")
	f.merged("acme", "old", "both")
	want["old"] = "192.0.2.2"

	// One helper for everything that names devices by their IDs, old ones too.
	names := newTimeline()
	for id := range want {
		refTo(names.names, id)
	}
	if err := names.fill(t.Context(), f.pool, "acme"); err != nil {
		t.Fatal(err)
	}
	for id, name := range want {
		if got := names.names[id].GetName(); got != name {
			t.Errorf("%s is called %q, want %q", id, got, name)
		}
	}
	// It's the same for the others, which ask in the middle of a query.
	rows, _ := f.pool.Query(t.Context(), `SELECT device_id, coalesce(`+calledName+`, '') FROM devices d WHERE org_id = 'acme' AND status = 'active'`)
	var id, name string
	if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		if name != want[id] {
			t.Errorf("%s is called %q in a query, want %q", id, name, want[id])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
