//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/indexer"
	"github.com/melonsmasher/panoptes/internal/outbox/wire"
)

func (b *browser) devices() apiv1connect.DeviceServiceClient {
	return apiv1connect.NewDeviceServiceClient(b, b.f.web.URL)
}

// networks gives both organizations the address spaces "lan" and "lab", the site "hq" and the
// eye "east". The IDs are the same, and the names say whose they are.
func (f *fixture) networks() {
	f.t.Helper()
	f.organizations()
	for _, org := range []string{"acme", "other"} {
		f.exec(`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ($1, 'lan', $2), ($1, 'lab', $3)`, org, org+" LAN", org+" Lab")
		f.exec(`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ($1, 'hq', $2, 'lan')`, org, org+" HQ")
		f.exec(`INSERT INTO eyes (org_id, eye_id, site_id, name, routed_address_space_id) VALUES ($1, 'east', 'hq', $2, 'lan')`, org, org+" East")
	}
}

// device adds a device that was first seen at noon yesterday, and last at noon.
func (f *fixture) device(org, id, status string) {
	f.t.Helper()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, indexed_last_seen)
		VALUES ($1, $2, 1, 'mac', $3, $4, false, 'hq', $4, $5, $4, $4)`, org, id, status, noon, noon.Add(-24*time.Hour))
}

// merged adds a device that's part of another now.
func (f *fixture) merged(org, id, into string) {
	f.t.Helper()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, merged_into)
		VALUES ($1, $2, 1, 'provisional', 'merged', $3, false, $3, $3, $3, $4)`, org, id, noon, into)
	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ($1, $2, $3, $4)`, org, id, into, noon)
}

// bind adds an open binding, or a closed one if there's a reason.
func (f *fixture) bind(org, device, space, ip string, from time.Time, closed string, to time.Time) {
	f.t.Helper()
	var reason *string
	var closedAt *time.Time
	last := noon
	if closed != "" {
		reason, closedAt, last = &closed, &to, to
	}
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, closed_at, close_reason,
			last_bound, last_observed, source_interval, sources, relevant_until)
		VALUES ($1, $2, $3, $4, '00:00:5e:00:53:01', $5, 1, $6, $7, $8, $9, $9, '15 minutes',
			jsonb_build_array(jsonb_build_object('method', 'arp_sweep', 'reporter', 'east', 'first', $6::timestamptz, 'last', $9::timestamptz)), $7)`,
		org, strings.Join([]string{device, space, ip, from.Format(time.RFC3339)}, " "), space, ip, device, from, closedAt, reason, last)
}

func (f *fixture) event(ev *eventsv1.Event) {
	f.t.Helper()
	raw, err := proto.Marshal(ev)
	if err != nil {
		f.t.Fatal(err)
	}
	f.exec(`INSERT INTO events (org_id, event_id, occurred_at, type, device_id, event) VALUES ($1, $2, $3, $4, $5, $6)`,
		ev.GetOrgId(), ev.GetEventId(), ev.GetOccurredAt().AsTime(), wire.EventType(ev), ev.GetDeviceId(), raw)
}

func (b *browser) device(id string) (*apiv1.Device, error) {
	resp, err := b.devices().GetDevice(b.f.t.Context(), connect.NewRequest(&apiv1.GetDeviceRequest{DeviceId: id}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetDevice(), nil
}

func at(ago time.Duration) *timestamppb.Timestamp { return timestamppb.New(noon.Add(-ago)) }

func TestIntegrationDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, org := range []string{"other", "acme"} {
		f.device(org, "dev", "active")
		f.merged(org, "ghost", "dev")
		f.exec(`UPDATE devices SET known = true, notes = $1 WHERE org_id = $1 AND device_id = 'dev'`, org)
		f.exec(`INSERT INTO device_macs (org_id, mac, device_id, vendor) VALUES ($1, '00:00:5e:00:53:01', 'dev', $2), ($1, '06:00:5e:00:53:02', 'dev', '')`, org, org+" Inc")
		f.exec(`INSERT INTO probable_makers (org_id, device_id, mac, maker, because) VALUES
			($1, 'dev', '06:00:5e:00:53:02', $2, 'title "say \"hi\""'), ($1, 'dev', '00:00:5e:00:53:01', 'not for one that is certain', 'routes'), ($1, 'dev', '06:00:5e:00:53:99', 'whose it was', 'routes')`, org, org+" Networks")
		f.exec(`INSERT INTO device_names (org_id, device_id, source, name, reporter, first_seen, last_seen) VALUES
			($1, 'dev', 'user', $2, '', $3, $3), ($1, 'dev', 'mdns', 'dev.local', 'east', $3, $4), ($1, 'dev', 'dhcp', 'DEV.local', 'west', $3, $3)`,
			org, org+" name", noon.Add(-time.Hour), noon)
		f.exec(`INSERT INTO device_tags (org_id, device_id, tag) VALUES ($1, 'dev', $1)`, org)
		f.exec(`INSERT INTO dhcp_clients (org_id, mac, address_space_id, vendor_class, vendor_class_at) VALUES ($1, '00:00:5e:00:53:01', 'lan', $1, $2)`, org, noon)
		f.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen)
			VALUES ($1, 'dev', 'mdns', 'tcp', 631, 'a', 'lan', '192.0.2.5', $1, '{"service": "_ipp._tcp"}', 'east', $2, $2)`, org, noon)
		f.bind(org, "dev", "lan", "192.0.2.5", noon.Add(-time.Hour), "", time.Time{})
		f.bind(org, "dev", "lab", "198.51.100.5", noon.Add(-5*time.Hour), "taken", noon.Add(-4*time.Hour))
		f.bind(org, "dev", "lab", "198.51.100.6", noon.Add(-5*time.Hour), "contested", noon.Add(-4*time.Hour)) // never really its own
		f.exec(`INSERT INTO binding_history (org_id, binding_id, address_space_id, ip, earlier_macs, device_id, opened_at, closed_at, close_reason, last_observed, sources, lookups)
			VALUES ($1, 'old', 'lan', '192.0.2.9', '{}', 'ghost', $2, $3, 'absent', $2, '[]', '[]')`, org, noon.Add(-20*time.Hour), noon.Add(-19*time.Hour))
	}
	eye := &apiv1.Named{Id: "east", Name: "acme East"}
	lan, lab := &apiv1.Named{Id: "lan", Name: "acme LAN"}, &apiv1.Named{Id: "lab", Name: "acme Lab"}
	sweep := func(first, last time.Duration) []*apiv1.Report {
		return []*apiv1.Report{{Method: "arp_sweep", Reporter: eye, FirstSeenAt: at(first), LastSeenAt: at(last)}}
	}
	want := &apiv1.Device{
		DeviceId: "dev", Name: "acme name", Status: apiv1.Status_STATUS_ACTIVE, Site: &apiv1.Named{Id: "hq", Name: "acme HQ"},
		FirstSeenAt: at(24 * time.Hour), LastSeenAt: at(0),
		Edits: &apiv1.Edits{Name: "acme name", Tags: []string{"acme"}, Notes: "acme", Known: true},
		Macs: []*apiv1.Device_Mac{
			{Mac: "00:00:5e:00:53:01", Vendor: "acme Inc", Reports: sweep(5*time.Hour, 0)},
			{Mac: "06:00:5e:00:53:02", Randomized: true, ProbableMaker: &apiv1.Device_ProbableMaker{Name: "acme Networks", Sign: "title", Said: `say "hi"`}},
		},
		Bindings: []*apiv1.Device_Binding{
			{Ip: "192.0.2.5", AddressSpace: lan, From: at(time.Hour), Reports: sweep(time.Hour, 0)},
			{Ip: "198.51.100.5", AddressSpace: lab, From: at(5 * time.Hour), To: at(4 * time.Hour), Reports: sweep(5*time.Hour, 4*time.Hour)},
			{Ip: "192.0.2.9", AddressSpace: lan, From: at(20 * time.Hour), To: at(19 * time.Hour)},
		},
		Hostnames: []*apiv1.Device_Hostname{
			{Name: "acme name", Primary: true},
			{Name: "DEV.local", Reports: []*apiv1.Report{
				{Method: "mdns", Reporter: eye, FirstSeenAt: at(time.Hour), LastSeenAt: at(0)},
				{Method: "dhcp", Reporter: &apiv1.Named{Id: "west", Name: "west"}, FirstSeenAt: at(time.Hour), LastSeenAt: at(time.Hour)},
			}},
		},
		Dhcp: []*apiv1.FilterValue{{Filter: "dhcp.hostname", Value: "DEV.local"}, {Filter: "dhcp.vendor_class", Value: "acme"}},
		Services: []*apiv1.Service{{
			Port: 631, Transport: "tcp", Protocol: "mdns", Source: "passive", Data: "acme", FirstSeenAt: at(0), LastSeenAt: at(0),
			Fields: []*apiv1.FilterValue{{Filter: "mdns.service", Value: "_ipp._tcp"}},
		}},
		NotWatched: unwatched(0, watcher("east", "acme East", true)), // it has never been heard from here
	}
	want.Edits.Revision = editsRevision(want.GetEdits())
	b := f.as("acme-member")
	for _, id := range []string{"dev", "ghost"} {
		got, err := b.device(id)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.GetServices()) == 1 && got.GetServices()[0].GetKey() != "" {
			want.Services[0].Key = got.GetServices()[0].GetKey()
		}
		if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", id, diff)
		}
	}
}

// If the search doesn't have everything of a device, its page can say so.
func TestIntegrationWhatTheSearchLacks(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-member")
	gap := func() *apiv1.Device_SearchGap {
		t.Helper()
		return call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"}).GetDevice().GetSearchGap()
	}
	f.device("acme", "dev", "active")
	f.device("other", "dev", "active")
	f.exec(`INSERT INTO search_gaps (org_id, device_id, version, lacks, services, since) VALUES ('other', 'dev', 1, 'all', 3, $1)`, noon)
	if got := gap(); got != nil {
		t.Errorf("it has everything, and says %v", got)
	}
	for lacks, want := range map[string]apiv1.Device_SearchGap_Lacks{
		"some": apiv1.Device_SearchGap_LACKS_SOME, "details": apiv1.Device_SearchGap_LACKS_DETAILS, "all": apiv1.Device_SearchGap_LACKS_ALL,
	} {
		f.exec(`INSERT INTO search_gaps (org_id, device_id, version, lacks, services, since) VALUES ('acme', 'dev', 1, $1, 3, $2)
			ON CONFLICT (org_id, device_id) DO UPDATE SET lacks = EXCLUDED.lacks`, lacks, noon)
		if got := gap(); got.GetLacks() != want || !got.GetSince().AsTime().Equal(noon) {
			t.Errorf("%s: %v", lacks, got)
		}
	}
}

func TestIntegrationDeviceStatuses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	b := f.as("acme-member")
	for status, want := range map[string]apiv1.Status{
		"active": apiv1.Status_STATUS_ACTIVE, "stale": apiv1.Status_STATUS_STALE, "retired": apiv1.Status_STATUS_RETIRED,
	} {
		f.device("acme", status, status)
		if d, err := b.device(status); err != nil || d.GetStatus() != want {
			t.Errorf("%s: %v, %v", status, d.GetStatus(), err)
		}
	}
}

// Nobody gets to see or to change a device of another organization, or to learn that there
// is one.
func TestIntegrationDevicesOfAnotherOrganization(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("other", "theirs", "active")
	f.device("other", "both", "active")
	f.device("acme", "both", "active")
	f.merged("other", "was", "theirs")
	x.store(searchable("other", "theirs", 0, nil), searchable("other", "both", 0, nil))
	f.event(&eventsv1.Event{OrgId: "other", EventId: "e", OccurredAt: at(0), DeviceId: proto.String("both"), Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}})
	b := f.as("acme-admin")
	d, ctx := b.devices(), t.Context()
	for _, id := range []string{"theirs", "was", "nobody", "", "a'b", "../x"} {
		_, err := b.device(id)
		wantCode(t, err, connect.CodeNotFound, "the page of "+id)
		_, err = d.GetDocument(ctx, connect.NewRequest(&apiv1.GetDocumentRequest{DeviceId: id}))
		wantCode(t, err, connect.CodeNotFound, "the document of "+id)
		_, err = d.ListTimeline(ctx, connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: id}))
		wantCode(t, err, connect.CodeNotFound, "the timeline of "+id)
		_, err = d.UpdateDevice(ctx, connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: id, Name: proto.String("mine")}))
		wantCode(t, err, connect.CodeNotFound, "changing "+id)
	}
	// With an ID that both have, it's always one's own.
	_, err := d.GetDocument(ctx, connect.NewRequest(&apiv1.GetDocumentRequest{DeviceId: "both"}))
	wantCode(t, err, connect.CodeNotFound, "a document that only the other one has")
	if got, err := d.ListTimeline(ctx, connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: "both"})); err != nil || len(got.Msg.GetEntries()) != 0 {
		t.Errorf("the timeline has %v, %v", got, err)
	}
	if _, err := d.UpdateDevice(ctx, connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "both", Name: proto.String("mine")})); err != nil {
		t.Fatal(err)
	}
	var names int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM device_names WHERE org_id = 'other'`).Scan(&names); err != nil || names != 0 {
		t.Errorf("the other organization's device got a name, %v", err)
	}
}

func TestIntegrationDocument(t *testing.T) {
	t.Parallel()
	x := newIndex(t)
	f := newFixture(t, withIndex(x))
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "ghost", "dev")
	f.device("acme", "new", "active")
	x.store(searchable("acme", "dev", 0, func(d *indexer.Device) { d.Tags = []string{"<b>"} }))
	b := f.as("acme-member")
	get := func(id string) (map[string]any, error) {
		resp, err := b.devices().GetDocument(t.Context(), connect.NewRequest(&apiv1.GetDocumentRequest{DeviceId: id}))
		if err != nil {
			return nil, err
		}
		var doc map[string]any
		return doc, json.Unmarshal([]byte(resp.Msg.GetJson()), &doc)
	}
	for _, id := range []string{"dev", "ghost"} {
		if doc, err := get(id); err != nil || doc["device_id"] != "dev" || fmt.Sprint(doc["tag"]) != "[<b>]" {
			t.Errorf("%s: %v, %v", id, doc, err)
		}
	}
	_, err := get("new")
	wantCode(t, err, connect.CodeNotFound, "a device that isn't indexed yet")

	gone := *x
	gone.name += "-missing"
	f2 := newFixture(t, withIndex(&gone))
	f2.networks()
	f2.device("acme", "dev", "active")
	_, err = f2.as("acme-member").devices().GetDocument(t.Context(), connect.NewRequest(&apiv1.GetDocumentRequest{DeviceId: "dev"}))
	wantCode(t, err, connect.CodeUnavailable, "no index")
}

func TestIntegrationUpdateDevice(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "ghost", "dev")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dev', 'mdns', 'dev.local', $1, $1)`, noon)
	b := f.as("acme-member")
	version := int64(1)
	// update makes a change, and checks that it did what it should and told everyone.
	update := func(r *apiv1.UpdateDeviceRequest, fields ...string) *apiv1.Device {
		t.Helper()
		f.exec(`DELETE FROM outbox`)
		f.clock.advance(time.Second)
		if r.GetDeviceId() == "" {
			r.DeviceId = "dev"
		}
		resp, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(r))
		if err != nil {
			t.Fatal(err)
		}
		if len(fields) > 0 {
			version++
		}
		var now int64
		if err := f.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE org_id = 'acme' AND device_id = 'dev'`).Scan(&now); err != nil || now != version {
			t.Errorf("%v: the version is %d, want %d, %v", fields, now, version, err)
		}
		rows, err := f.pool.Query(t.Context(), `SELECT subject, payload FROM outbox ORDER BY subject`)
		if err != nil {
			t.Fatal(err)
		}
		type message struct {
			Subject string
			Payload []byte
		}
		sent, err := pgx.CollectRows(rows, pgx.RowToStructByPos[message])
		if err != nil {
			t.Fatal(err)
		}
		if len(fields) == 0 {
			if len(sent) != 0 {
				t.Errorf("nothing changed, but there are messages: %v", sent)
			}
			return resp.Msg.GetDevice()
		}
		if len(sent) != 2 || sent[0].Subject != "evt.acme.device.updated" || sent[1].Subject != "idx.acme.dev" {
			t.Fatalf("%v: the messages are %v", fields, sent)
		}
		ev := &eventsv1.Event{}
		if err := proto.Unmarshal(sent[0].Payload, ev); err != nil {
			t.Fatal(err)
		}
		if d := ev.GetDeviceUpdated(); !slices.Equal(d.GetFields(), fields) || d.GetReason() != eventsv1.DeviceUpdated_REASON_USER_EDIT || ev.GetDeviceId() != "dev" {
			t.Errorf("%v: the event is %v", fields, ev)
		}
		var logged, by string
		if err := f.pool.QueryRow(t.Context(), `
			SELECT e.event_id, u.username FROM events e JOIN device_edits d USING (org_id, event_id) JOIN users u USING (org_id, user_id)
			WHERE e.occurred_at = $1`, f.clock.now()).Scan(&logged, &by); err != nil || logged != ev.GetEventId() || by != "acme-member" {
			t.Errorf("%v: logged %s by %s, %v", fields, logged, by, err)
		}
		return resp.Msg.GetDevice()
	}
	tags := func(tags ...string) *apiv1.UpdateDeviceRequest_Tags {
		return &apiv1.UpdateDeviceRequest_Tags{Tags: tags}
	}

	d := update(&apiv1.UpdateDeviceRequest{Name: proto.String("NAS"), Notes: proto.String("In the attic\nTop shelf"), Known: proto.Bool(true), Tags: tags("b", "a")},
		"name", "tags", "notes", "known")
	want := &apiv1.Edits{Name: "NAS", Notes: "In the attic\nTop shelf", Known: true, Tags: []string{"a", "b"}}
	if diff := cmp.Diff(want, d.GetEdits(), protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Edits{}, "revision")); diff != "" || d.GetName() != "NAS" {
		t.Errorf("the name is %q, and the edits (-want +got):\n%s", d.GetName(), diff)
	}
	update(&apiv1.UpdateDeviceRequest{})
	update(&apiv1.UpdateDeviceRequest{Name: proto.String(" NAS "), Known: proto.Bool(true), Tags: tags("a", "b")})
	d = update(&apiv1.UpdateDeviceRequest{Tags: tags("b", "c")}, "tags")
	if diff := cmp.Diff([]string{"b", "c"}, d.GetEdits().GetTags()); diff != "" || d.GetEdits().GetNotes() == "" {
		t.Errorf("the tags (-want +got):\n%s", diff)
	}
	update(&apiv1.UpdateDeviceRequest{DeviceId: "ghost", Known: proto.Bool(false)}, "known")
	update(&apiv1.UpdateDeviceRequest{Name: proto.String("Storage")}, "name")
	d = update(&apiv1.UpdateDeviceRequest{Name: proto.String(""), Tags: tags(), Notes: proto.String("")}, "name", "tags", "notes")
	if diff := cmp.Diff(&apiv1.Edits{}, d.GetEdits(), protocmp.Transform(), protocmp.IgnoreFields(&apiv1.Edits{}, "revision")); diff != "" || d.GetName() != "dev.local" {
		t.Errorf("the name is %q, and the edits (-want +got):\n%s", d.GetName(), diff)
	}
	var old []string
	if err := f.pool.QueryRow(t.Context(), `SELECT array_agg(name ORDER BY last_seen) FROM device_name_history WHERE source = 'user'`).Scan(&old); err != nil || !slices.Equal(old, []string{"NAS", "Storage"}) {
		t.Errorf("the old names are %v, %v", old, err)
	}

	_, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Name: proto.String("a\nb")}))
	wantCode(t, err, connect.CodeInvalidArgument, "a bad name")
}

// Two people edit at the same moment, and nothing gets lost.
// A user can say what kind of device something is, and take it back.
func TestIntegrationDeviceType(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "ghost", "dev")
	f.exec(`INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at) VALUES ('acme', 'dev', 'printer', 0.85, 'airprint',
		'[{"rule": "airprint", "type": "printer", "strength": 0.85, "because": ["x"]}, {"rule": "gone", "type": "webcam", "strength": 0.35, "because": ["y"], "overruled": true}]', 1, now())`)
	b := f.as("acme-member")
	set := func(typ string) (*apiv1.Device, error) {
		resp, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "ghost", Type: &typ}))
		if err != nil {
			return nil, err
		}
		return resp.Msg.GetDevice(), nil
	}
	d, err := b.device("dev")
	if err != nil {
		t.Fatal(err)
	}
	k := d.GetKind()
	if k.GetType() != "printer" || k.GetChosen() || k.GetWorkedOut() != "printer" || k.GetConfidence() != 0.85 || len(k.GetReasons()) != 2 ||
		k.GetReasons()[0].GetWhy() == "" || k.GetReasons()[1].GetWhy() != "" || !k.GetReasons()[1].GetOverruled() {
		t.Errorf("the rules say %v", k)
	}
	if d, err = set("WEBCAM"); err != nil {
		t.Fatal(err)
	}
	if k := d.GetKind(); k.GetType() != "webcam" || !k.GetChosen() || k.GetWorkedOut() != "printer" || d.GetEdits().GetType() != "webcam" {
		t.Errorf("after a choice: %v, %v", k, d.GetEdits())
	}
	if d, err = set(""); err != nil {
		t.Fatal(err)
	}
	if k := d.GetKind(); k.GetType() != "printer" || k.GetChosen() || d.GetEdits().GetType() != "" {
		t.Errorf("after it was taken back: %v, %v", k, d.GetEdits())
	}
	_, err = set("toaster")
	wantCode(t, err, connect.CodeInvalidArgument, "a toaster")
	f.device("acme", "plain", "active")
	if d, err = b.device("plain"); err != nil || d.GetKind().GetType() != "" || d.GetKind().GetConfidence() != 0 {
		t.Errorf("a device that nobody has looked at: %v, %v", d.GetKind(), err)
	}
}

func TestIntegrationUpdatesAtOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	b := f.as("acme-member")
	errs := make(chan error)
	for i := range 10 {
		go func() {
			_, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{
				DeviceId: "dev", Name: proto.String(fmt.Sprint("name ", i)), Notes: proto.String(fmt.Sprint("notes ", i)),
			}))
			errs <- err
		}()
	}
	for range 10 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	d, err := b.device("dev")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimPrefix(d.GetEdits().GetName(), "name ") != strings.TrimPrefix(d.GetEdits().GetNotes(), "notes ") {
		t.Errorf("one's name goes with another's notes: %v", d.GetEdits())
	}
	var version int
	if err := f.pool.QueryRow(t.Context(), `SELECT version FROM devices WHERE device_id = 'dev'`).Scan(&version); err != nil || version != 11 {
		t.Errorf("the version is %d after ten changes, %v", version, err)
	}
}

func TestIntegrationTimeline(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("acme", "rival", "active")
	f.merged("acme", "ghost", "dev")
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'rival', 'rdns', 'x', $1, $1), ('acme', 'rival', 'mdns', 'rival.local', $1, $1)`, noon)
	h := time.Hour
	n := 0
	event := func(device string, ago time.Duration, ev *eventsv1.Event) {
		n++
		ev.OrgId, ev.EventId, ev.DeviceId, ev.OccurredAt = "acme", fmt.Sprint("e", n), &device, at(ago)
		f.event(ev)
	}
	event("dev", 20*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}})
	event("ghost", 30*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceNew{DeviceNew: &eventsv1.DeviceNew{}}}) // that was another device then
	event("ghost", 19*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceHostnameChanged{DeviceHostnameChanged: &eventsv1.DeviceHostnameChanged{OldHostname: "a", NewHostname: "b"}}})
	event("dev", 18*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceMerged{DeviceMerged: &eventsv1.DeviceMerged{MergedDeviceId: "ghost"}}})
	event("dev", 17*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: at(18 * h)}}})
	event("dev", 16*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceReturned{DeviceReturned: &eventsv1.DeviceReturned{LastSeenAt: at(18 * h)}}})
	event("dev", 15*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
		AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 5}, Hosts: []*eventsv1.DeviceIpConflict_Host{{DeviceId: "dev"}, {DeviceId: "rival"}, {DeviceId: "rival"}},
		AlsoIps: [][]byte{{192, 0, 2, 6}},
	}}})
	event("dev", 14*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceIpChanged{DeviceIpChanged: &eventsv1.DeviceIpChanged{AddressSpaceId: "lan", NewIp: []byte{192, 0, 2, 5}}}}) // the bindings say so
	event("rival", 13*h, &eventsv1.Event{Detail: &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: at(0)}}})
	f.bind("acme", "dev", "lan", "192.0.2.5", noon.Add(-12*h), "", time.Time{})
	f.bind("acme", "dev", "lab", "2001:db8::5", noon.Add(-11*h), "absent", noon.Add(-10*h))
	f.bind("acme", "dev", "lab", "198.51.100.9", noon.Add(-11*h), "contested", noon.Add(-10*h))
	f.exec(`INSERT INTO passive_service_history (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen, ended_at, end_reason)
		VALUES ('acme', 'dev', 'mdns', 'tcp', 80, 'x', 'lan', '192.0.2.5', '', '{"name": "Web"}', 'east', $1, $1, $2, 'goodbye')`, noon.Add(-9*h), noon.Add(-8*h))
	f.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, reporter, first_seen, last_seen)
		VALUES ('acme', 'dev', 'netbios', 'udp', 137, '', 'lan', '192.0.2.5', '', 'east', $1, $1)`, noon.Add(-7*h))
	// What a worker found: a port that's open, one that was closed, and one that just stopped answering.
	// In between, there was another version of the first.
	f.exec(`INSERT INTO active_services (org_id, address_space_id, ip, transport, port, generation, device_id, protocol, product, service, worker_id, first_seen, since, last_seen)
		VALUES ('acme', 'lan', '192.0.2.5', 'tcp', 22, 1, 'dev', 'ssh', 'OpenSSH', '', 'w1', $1, $2, $2)`, noon.Add(-6*h), noon.Add(-5*h))
	f.exec(`INSERT INTO active_service_history (org_id, address_space_id, ip, transport, port, device_id, protocol, product, version, data, service, worker_id, since, last_seen, ended_at, end_reason) VALUES
		('acme', 'lan', '192.0.2.5', 'tcp', 22, 'dev', 'ssh', 'OpenSSH', '9.6', '', '', 'w1', $1, $1, $2, 'changed'),
		('acme', 'lan', '192.0.2.5', 'tcp', 8080, 'dev', '', '', '', '', '', 'w1', $3, $3, $4, 'closed'),
		('acme', 'lan', '192.0.2.5', 'tcp', 8443, 'dev', '', '', '', '', '', 'w1', $5, $5, $6, 'filtered')`, noon.Add(-6*h), noon.Add(-5*h), noon.Add(-4*h), noon.Add(-3*h), noon.Add(-2*h), noon.Add(-1*h))
	b := f.as("acme-member")
	if _, err := b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Known: proto.Bool(true)})); err != nil {
		t.Fatal(err)
	}

	lan, lab := &apiv1.Named{Id: "lan", Name: "acme LAN"}, &apiv1.Named{Id: "lab", Name: "acme Lab"}
	web := &apiv1.TimelineEntry_ServiceChange{Protocol: "mdns", Port: 80, Transport: "tcp", Label: "Web"}
	six := &apiv1.TimelineEntry_AddressChange{Ip: "2001:db8::5", AddressSpace: lab}
	want := []*apiv1.TimelineEntry{
		{At: at(0), What: &apiv1.TimelineEntry_Edited_{Edited: &apiv1.TimelineEntry_Edited{By: "acme-member", Fields: []string{"known"}}}},
		{At: at(1 * h), What: &apiv1.TimelineEntry_ServiceEnded{ServiceEnded: &apiv1.TimelineEntry_ServiceChange{Port: 8443, Transport: "tcp", Silent: true}}},
		{At: at(2 * h), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: &apiv1.TimelineEntry_ServiceChange{Port: 8443, Transport: "tcp"}}},
		{At: at(3 * h), What: &apiv1.TimelineEntry_ServiceEnded{ServiceEnded: &apiv1.TimelineEntry_ServiceChange{Port: 8080, Transport: "tcp"}}},
		{At: at(4 * h), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: &apiv1.TimelineEntry_ServiceChange{Port: 8080, Transport: "tcp"}}},
		{At: at(6 * h), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: &apiv1.TimelineEntry_ServiceChange{Protocol: "ssh", Port: 22, Transport: "tcp", Label: "OpenSSH"}}},
		{At: at(7 * h), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: &apiv1.TimelineEntry_ServiceChange{Protocol: "netbios", Port: 137, Transport: "udp"}}},
		{At: at(8 * h), What: &apiv1.TimelineEntry_ServiceEnded{ServiceEnded: web}},
		{At: at(9 * h), What: &apiv1.TimelineEntry_ServiceStarted{ServiceStarted: web}},
		{At: at(10 * h), What: &apiv1.TimelineEntry_AddressLost{AddressLost: six}},
		{At: at(11 * h), What: &apiv1.TimelineEntry_AddressGained{AddressGained: six}},
		{At: at(12 * h), What: &apiv1.TimelineEntry_AddressGained{AddressGained: &apiv1.TimelineEntry_AddressChange{Ip: "192.0.2.5", AddressSpace: lan}}},
		{At: at(15 * h), What: &apiv1.TimelineEntry_AddressContested_{AddressContested: &apiv1.TimelineEntry_AddressContested{
			Ip: "192.0.2.5", AddressSpace: lan, Others: []*apiv1.Named{{Id: "rival", Name: "rival.local"}}, AlsoIps: []string{"192.0.2.6"},
		}}},
		{At: at(16 * h), What: &apiv1.TimelineEntry_Returned_{Returned: &apiv1.TimelineEntry_Returned{LastSeenAt: at(18 * h)}}},
		{At: at(17 * h), What: &apiv1.TimelineEntry_WentStale_{WentStale: &apiv1.TimelineEntry_WentStale{}}},
		{At: at(18 * h), What: &apiv1.TimelineEntry_Merged_{Merged: &apiv1.TimelineEntry_Merged{DeviceId: "ghost"}}},
		{At: at(19 * h), What: &apiv1.TimelineEntry_HostnameChanged_{HostnameChanged: &apiv1.TimelineEntry_HostnameChanged{From: "a", To: "b"}}},
		{At: at(20 * h), What: &apiv1.TimelineEntry_Appeared_{Appeared: &apiv1.TimelineEntry_Appeared{}}},
	}
	for _, id := range []string{"dev", "ghost"} {
		resp, err := b.devices().ListTimeline(t.Context(), connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: id}))
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(want, resp.Msg.GetEntries(), protocmp.Transform()); diff != "" || resp.Msg.GetNextCursor() != "" {
			t.Errorf("%s: more: %v, (-want +got):\n%s", id, resp.Msg.GetNextCursor() != "", diff)
		}
	}
	_, err := b.devices().ListTimeline(t.Context(), connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: "dev", Cursor: "x"}))
	wantCode(t, err, connect.CodeInvalidArgument, "a made-up cursor")
}

// Only the worst are in there, and those that a merged device had count too.
func TestIntegrationTimelineOfVulnerabilities(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.merged("acme", "ghost", "dev")
	epss := float32(0.94)
	on := func(port uint32) *eventsv1.VulnerableService {
		return &eventsv1.VulnerableService{AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 5}, Transport: eventsv1.Transport_TRANSPORT_TCP, Port: port, Product: "nginx", Version: "1.24.0"}
	}
	list := []*eventsv1.Vulnerability{{CveId: "CVE-2999-1", Severity: "critical", Epss: &epss, Services: []*eventsv1.VulnerableService{on(80), on(443)}}}
	first := []*apiv1.TimelineEntry_Vulnerability{{CveId: "CVE-2999-1", Severity: "critical", Epss: &epss, Software: []string{"nginx 1.24.0"}}}
	many, some := slices.Clone(list), slices.Clone(first)
	for i := range 2 * maxEventVulns {
		id := fmt.Sprintf("CVE-2999-%d", 10+i)
		many = append(many, &eventsv1.Vulnerability{CveId: id, Severity: "low"})
		if len(some) < maxEventVulns {
			some = append(some, &apiv1.TimelineEntry_Vulnerability{CveId: id, Severity: "low"})
		}
	}
	for i, one := range []struct {
		device string
		event  *eventsv1.Event
	}{
		{"dev", &eventsv1.Event{Detail: &eventsv1.Event_VulnEpss{VulnEpss: &eventsv1.VulnEpss{Vulnerabilities: list, Total: 1, Threshold: 0.5}}}},
		{"dev", &eventsv1.Event{Detail: &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Vulnerabilities: list, Total: 1}}}},
		{"ghost", &eventsv1.Event{Baseline: true, Detail: &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Vulnerabilities: many, Total: 300}}}},
	} {
		one.event.OrgId, one.event.EventId, one.event.DeviceId, one.event.OccurredAt = "acme", fmt.Sprint("e", i), &one.device, at(time.Duration(i)*time.Hour)
		f.event(one.event)
	}
	want := []*apiv1.TimelineEntry{
		{At: at(0), What: &apiv1.TimelineEntry_LikelyExploited{LikelyExploited: &apiv1.TimelineEntry_Vulnerabilities{Vulnerabilities: first, Total: 1}}},
		{At: at(time.Hour), What: &apiv1.TimelineEntry_Exploited{Exploited: &apiv1.TimelineEntry_Vulnerabilities{Vulnerabilities: first, Total: 1}}},
		{At: at(2 * time.Hour), What: &apiv1.TimelineEntry_Vulnerable{Vulnerable: &apiv1.TimelineEntry_Vulnerabilities{Vulnerabilities: some, Total: 300}}},
	}
	resp := call(t, f.as("acme-member").devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: "dev"})
	if diff := cmp.Diff(want, resp.GetEntries(), protocmp.Transform()); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// Pages have every entry once, also when many happened at the same moment.
func TestIntegrationTimelinePages(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.exec(`INSERT INTO passive_services (org_id, device_id, protocol, transport, port, instance, address_space_id, ip, data, fields, reporter, first_seen, last_seen)
		SELECT 'acme', 'dev', 'mdns', 'tcp', 80, CASE WHEN n % 2 = 0 THEN 'Ä' ELSE 'b' END || n, 'lan', '192.0.2.5', '', jsonb_build_object('name', n::text), 'east',
			$1::timestamptz - (n / 60) * interval '1 minute', $1 FROM generate_series(1, 173) n`, noon)
	b := f.as("acme-member")
	seen := map[string]bool{}
	last, cursor, pages := noon.Add(time.Hour), "", 0
	for {
		resp, err := b.devices().ListTimeline(t.Context(), connect.NewRequest(&apiv1.ListTimelineRequest{DeviceId: "dev", Cursor: cursor}))
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range resp.Msg.GetEntries() {
			label := e.GetServiceStarted().GetLabel()
			if when := e.GetAt().AsTime(); seen[label] || when.After(last) {
				t.Fatalf("page %d has %s again, or out of order", pages, label)
			} else {
				last = when
			}
			seen[label] = true
		}
		if cursor = resp.Msg.GetNextCursor(); cursor == "" {
			break
		}
	}
	if len(seen) != 173 || pages != 4 {
		t.Errorf("%d entries on %d pages", len(seen), pages)
	}
}

func TestIntegrationDeviceReadings(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "device", "active")
	f.device("other", "device", "active")
	f.giveReading("device")
	f.exec(`INSERT INTO single_values(org_id,device_id,boots,readings) VALUES ('acme','device',0,'{}')`)
	f.exec(`UPDATE single_approvals SET stamps=jsonb_build_object('poll',jsonb_build_object('At',$1::timestamptz,'Sequence',1)) WHERE org_id='acme' AND device_id='device'`, f.clock.now().Add(-48*time.Hour))
	d, err := f.as("acme-admin").device("device")
	if err != nil || len(d.GetReadings()) != 1 || d.GetReadings()[0].GetKind() != "ups" || d.GetReadings()[0].GetSequence() != 1 || d.GetReadings()[0].Percent != nil || !d.GetReadings()[0].GetStale() || d.GetReadings()[0].GetValue() != "This device reports no standard UPS readings." {
		t.Fatalf("stale readings: %v, %v", d.GetReadings(), err)
	}
	d, err = f.as("other-admin").device("device")
	if err != nil || len(d.GetReadings()) != 0 {
		t.Fatalf("other organization: %v, %v", d.GetReadings(), err)
	}
}

func TestIntegrationTimelineOfWebPage(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	id := "dev"
	f.event(&eventsv1.Event{OrgId: "acme", EventId: "web", DeviceId: &id, OccurredAt: at(0), Detail: &eventsv1.Event_ServicePageChanged{ServicePageChanged: &eventsv1.ServicePageChanged{
		AddressSpaceId: "lan", Ip: []byte{192, 0, 2, 7}, Port: 443, Transport: eventsv1.Transport_TRANSPORT_TCP, Old: &eventsv1.PageSummary{Title: "Home"}, New: &eventsv1.PageSummary{Title: "Files", App: "Files", Login: true},
	}}})
	f.exec(`INSERT INTO web_pages(org_id,address_space_id,ip,port,device_id,page,since,last_seen,before_shot_id,before_event_id)
		VALUES('acme','lan','192.0.2.7',443,'dev','{}',now(),now(),'picture','web')`)
	get := func() []*apiv1.TimelineEntry {
		return call(t, f.as("acme-member").devices().ListTimeline, &apiv1.ListTimelineRequest{DeviceId: id}).GetEntries()
	}
	got := get()
	if len(got) != 1 {
		t.Fatalf("timeline: %v", got)
	}
	page := got[0].GetPageChanged()
	if page.GetBeforeScreenshotId() != "picture" {
		t.Errorf("missing previous picture: %v", page)
	}
	f.exec(`UPDATE web_pages SET before_event_id='later',before_shot_id='different'`)
	if get()[0].GetPageChanged().GetBeforeScreenshotId() != "" {
		t.Error("a later picture appears on an older change")
	}
	if page.GetIp() != "192.0.2.7" || page.GetPort() != 443 || page.GetOld().GetTitle() != "Home" || page.GetNew().GetTitle() != "Files" || !page.GetNew().GetLogin() || page.GetNew().GetApp() != "Files" {
		t.Errorf("page: %v", page)
	}
}

func TestIntegrationHideReading(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "disk", "active")
	f.giveReading("disk")
	f.exec(`UPDATE single_approvals SET kind=3, disks='{"[1]":{"Token":"first"},"[2]":{"Token":"second"}}',
 stamps=jsonb_build_object('hrStorageTable',jsonb_build_object('At',$1::timestamptz,'Sequence',1)) WHERE device_id='disk'`, f.clock.now())
	f.exec(`INSERT INTO saved_searches(org_id,search_id,name,query,normalized,shared) VALUES('acme','disk','Disk','volume:>=90','volume:>=90',true)`)
	f.exec(`INSERT INTO alert_rules(org_id,rule_id,name,search_id,mode,enabled) VALUES('acme','disk','Full','disk','new',true)`)
	f.exec(`INSERT INTO single_alerts(org_id,device_id,generation,rule_id,states) VALUES('acme','disk','temporary','disk','{"[1]":{"Pending":true},"[2]":{"Pending":true}}')`)
	dev := f.as("acme-admin").devices()
	r := &apiv1.UpdateDeviceRequest{DeviceId: "disk", Disk: &apiv1.UpdateDeviceRequest_Disk{Token: "first", Hidden: true}}
	call(t, dev.UpdateDevice, r)
	var kept bool
	if err := f.pool.QueryRow(t.Context(), `SELECT NOT (states ? '[1]') AND states ? '[2]' FROM single_alerts WHERE device_id='disk'`).Scan(&kept); err != nil || !kept {
		t.Fatal("wrong alert retired", err)
	}
	var first, second bool
	if err := f.pool.QueryRow(t.Context(), `SELECT (disks->'[1]'->>'Hidden')::boolean,(disks->'[2]'->>'Hidden')::boolean FROM single_approvals WHERE device_id='disk'`).Scan(&first, &second); err != nil || !first || second {
		t.Fatal(first, second, err)
	}
	f.exec(`UPDATE single_approvals SET disks='{}' WHERE device_id='disk'`)
	if _, err := dev.UpdateDevice(t.Context(), connect.NewRequest(r)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("obsolete token: %v", err)
	}
}

// Somebody merges a device while somebody else is changing it. The change is about what it's a part of then.
func TestIntegrationChangedDuringAMerge(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	f.device("acme", "dev", "active")
	f.device("acme", "whole", "active")
	b := f.as("acme-member")
	var resp *connect.Response[apiv1.UpdateDeviceResponse]
	err := f.meanwhile(`WITH gone AS (UPDATE devices SET status = 'merged', merged_into = 'whole' WHERE org_id = 'acme' AND device_id = 'dev')
		INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'dev', 'whole', $1)`, []any{noon}, func() (err error) {
		resp, err = b.devices().UpdateDevice(t.Context(), connect.NewRequest(&apiv1.UpdateDeviceRequest{DeviceId: "dev", Name: proto.String("Till"), Notes: proto.String("by the door")}))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for what, d := range map[string]*apiv1.Device{"the answer": resp.Msg.GetDevice(), "its page": call(t, b.devices().GetDevice, &apiv1.GetDeviceRequest{DeviceId: "dev"}).GetDevice()} {
		if d.GetDeviceId() != "whole" || d.GetName() != "Till" || d.GetEdits().GetNotes() != "by the door" {
			t.Errorf("%s says it's %s, called %q, with the notes %q", what, d.GetDeviceId(), d.GetName(), d.GetEdits().GetNotes())
		}
	}
	if got := f.reindexed("acme"); !slices.Equal(got, []string{"whole"}) {
		t.Errorf("%v are indexed again", got)
	}
}
