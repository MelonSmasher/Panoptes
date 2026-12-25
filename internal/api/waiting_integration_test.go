//go:build integration

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// waits has somebody answer at an address behind a router, so long before noon, without anyone
// knowing who.
func (f *fixture) waits(org, space, ip string, ago time.Duration) {
	f.t.Helper()
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until) VALUES ($1, $2, $3, $4, $5, $6)`,
		org, space, ip, noon.Add(-ago), noon.Add(-time.Minute), noon.Add(24*time.Hour-ago))
}

// believe gives the switches all of the addresses that they list.
func (f *fixture) believe(org string) {
	f.t.Helper()
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, router_device_id) SELECT i.org_id, i.address_space_id, i.ip, d.device_id
		FROM infrastructure_addresses i JOIN infrastructure_devices d USING (org_id, infrastructure_device_id) WHERE i.org_id = $1 ON CONFLICT DO NOTHING`, org)
}

// annexes has two networks behind routers in the LAN of each organization. border-1 and border-2
// have the first one, and only border-1 has the second one. border-2 was read just now, and
// border-1 an hour ago.
func (f *fixture) annexes() {
	f.t.Helper()
	f.networks()
	for _, org := range []string{"other", "acme"} {
		f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES
			($1, 'annex', 'hq', 'lan', 'east', 'routed', '10.1.0.0/24', '10.1.0.1'), ($1, 'barn', 'hq', 'lan', 'east', 'routed', '10.0.5.0/24', '10.0.5.1')`, org)
		for i, router := range []string{"border-1", "border-2"} {
			f.device(org, router+"-dev", "active")
			f.exec(`UPDATE devices SET kind = 'infrastructure' WHERE org_id = $1 AND device_id = $2`, org, router+"-dev")
			f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, device_id)
				VALUES ($1, $2, $3, $4, 'hq', 'lan', 'east', $5)`, org, router, org+" "+router, fmt.Sprintf("10.0.0.%d", i+1), router+"-dev")
			f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ($1, $2, 'lan', $3, 1, 24)`,
				org, router, fmt.Sprintf("10.1.0.%d", i+1))
		}
		f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ($1, 'border-1', 'lan', '10.0.5.1', 2, 24)`, org)
		f.believe(org)
		f.exec(`INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) VALUES ($1, 'border-1', $2), ($1, 'border-1', $3), ($1, 'border-2', $4)`,
			org, noon.Add(-2*time.Hour), noon.Add(-time.Hour), noon.Add(-time.Minute))
	}
}

func TestIntegrationWaitingAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.annexes()
	list := func(who string, r *apiv1.ListWaitingAddressesRequest) *apiv1.ListWaitingAddressesResponse {
		t.Helper()
		return call(t, f.as(who).devices().ListWaitingAddresses, r)
	}
	if got := list("acme-member", &apiv1.ListWaitingAddressesRequest{}); got.GetTotal() != 0 || len(got.GetRanges())+len(got.GetRouters())+len(got.GetAddresses()) != 0 {
		t.Errorf("when nobody waits, there's %v", got)
	}

	f.waits("acme", "lan", "10.1.0.77", 50*time.Minute)
	f.waits("acme", "lan", "10.0.5.9", 40*time.Minute)
	f.waits("acme", "lan", "10.1.0.78", 15*time.Minute)
	f.waits("acme", "lan", "10.1.0.79", 14*time.Minute) // it's early days
	f.waits("acme", "lan", "10.1.0.80", 45*time.Minute) // everyone knows who has this one
	f.device("acme", "known", "active")
	f.bind("acme", "known", "lan", "10.1.0.80", noon.Add(-time.Hour), "", time.Time{})
	f.waits("other", "lan", "10.1.0.99", 50*time.Minute)

	lan := &apiv1.Named{Id: "lan", Name: "acme LAN"}
	border1, border2 := &apiv1.Named{Id: "border-1-dev", Name: "acme border-1"}, &apiv1.Named{Id: "border-2-dev", Name: "acme border-2"}
	address := func(ip string, ago time.Duration, rng string, routers ...*apiv1.Named) *apiv1.WaitingAddress {
		until := noon.Add(24*time.Hour - ago)
		return &apiv1.WaitingAddress{Ip: ip, AddressSpace: lan, Since: at(ago), LastAnsweredAt: at(time.Minute), Until: timestamp(&until), RangeIds: []string{rng}, Routers: routers}
	}
	// border-2 has been read since they answered, so it doesn't know them.
	first, second, third := address("10.1.0.77", 50*time.Minute, "annex", border1), address("10.0.5.9", 40*time.Minute, "barn", border1), address("10.1.0.78", 15*time.Minute, "annex", border1)
	annex := func(n uint32) *apiv1.WaitingRange {
		return &apiv1.WaitingRange{Range: &apiv1.Named{Id: "annex", Name: "10.1.0.0/24"}, AddressSpace: lan, Count: n, Routers: []*apiv1.Named{border1}}
	}
	router := func(n uint32) *apiv1.WaitingRouter {
		return &apiv1.WaitingRouter{Router: border1, InfrastructureDeviceId: "border-1", Count: n, LastReadAt: at(time.Hour)}
	}
	all := &apiv1.ListWaitingAddressesResponse{
		Total: 3, Addresses: []*apiv1.WaitingAddress{first, second, third}, Routers: []*apiv1.WaitingRouter{router(3)},
		Ranges: []*apiv1.WaitingRange{{Range: &apiv1.Named{Id: "barn", Name: "10.0.5.0/24"}, AddressSpace: lan, Count: 1, Routers: []*apiv1.Named{border1}}, annex(2)},
	}
	for what, tt := range map[string]struct {
		r    *apiv1.ListWaitingAddressesRequest
		want *apiv1.ListWaitingAddressesResponse
	}{
		"all of them":      {&apiv1.ListWaitingAddressesRequest{}, all},
		"for the router":   {&apiv1.ListWaitingAddressesRequest{DeviceId: "border-1-dev"}, all},
		"for the other":    {&apiv1.ListWaitingAddressesRequest{DeviceId: "border-2-dev"}, &apiv1.ListWaitingAddressesResponse{}},
		"in a range":       {&apiv1.ListWaitingAddressesRequest{RangeId: "annex"}, &apiv1.ListWaitingAddressesResponse{Total: 2, Addresses: []*apiv1.WaitingAddress{first, third}, Routers: []*apiv1.WaitingRouter{router(2)}, Ranges: []*apiv1.WaitingRange{annex(2)}}},
		"in one, for both": {&apiv1.ListWaitingAddressesRequest{RangeId: "annex", DeviceId: "border-2-dev"}, &apiv1.ListWaitingAddressesResponse{}},
	} {
		if diff := cmp.Diff(tt.want, list("acme-member", tt.r), protocmp.Transform()); diff != "" {
			t.Errorf("%s (-want +got):\n%s", what, diff)
		}
	}
	if got := list("other-member", &apiv1.ListWaitingAddressesRequest{}); got.GetTotal() != 1 || got.GetAddresses()[0].GetIp() != "10.1.0.99" || got.GetRouters()[0].GetRouter().GetName() != "other border-1" {
		t.Errorf("the other organization has %v", got)
	}

	// Two routers can't be read, and one of them never was.
	f.exec(`DELETE FROM router_polls WHERE org_id = 'acme' AND infrastructure_device_id = 'border-2'`)
	got := list("acme-member", &apiv1.ListWaitingAddressesRequest{RangeId: "annex"})
	if diff := cmp.Diff([]*apiv1.Named{border1, border2}, got.GetAddresses()[0].GetRouters(), protocmp.Transform()); diff != "" {
		t.Errorf("the routers that it waits for (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]*apiv1.Named{border1, border2}, got.GetRanges()[0].GetRouters(), protocmp.Transform()); diff != "" {
		t.Errorf("the routers that the range waits for (-want +got):\n%s", diff)
	}
	if r := got.GetRouters(); len(r) != 2 || r[1].GetLastReadAt() != nil || r[1].GetCount() != 2 {
		t.Errorf("the routers are %v", r)
	}

	// The list works the routers out by itself, and has to come to the same as the view. A VRF that's
	// a second way into the LAN is another cache, which was read at another time.
	f.exec(`INSERT INTO infrastructure_vrfs (org_id, infrastructure_device_id, vrf, address_space_id) VALUES ('acme', 'border-2', 'lab', 'lan')`)
	f.exec(`INSERT INTO router_polls (org_id, infrastructure_device_id, context, polled_at) VALUES ('acme', 'border-2', '', $1), ('acme', 'border-2', 'vrf lab', $2)`,
		noon.Add(-time.Minute), noon.Add(-45*time.Minute))
	for _, a := range list("acme-member", &apiv1.ListWaitingAddressesRequest{}).GetAddresses() {
		var want string
		if err := f.pool.QueryRow(t.Context(), `SELECT array_to_string(routers, ',') FROM waiting_addresses WHERE org_id = 'acme' AND ip = $1::inet`, a.GetIp()).Scan(&want); err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, r := range a.GetRouters() {
			ids = append(ids, strings.TrimSuffix(r.GetId(), "-dev"))
		}
		if got := strings.Join(ids, ","); got != want {
			t.Errorf("%s waits for %q, and the view says %q", a.GetIp(), got, want)
		}
	}

	b := f.as("acme-member").devices()
	refused(t, "no range", b.ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{RangeId: "x"}, connect.CodeNotFound, "no such routed range")
	refused(t, "no device", b.ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{DeviceId: "x"}, connect.CodeNotFound, "")
	refused(t, "a device that isn't a router", b.ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{DeviceId: "known"}, connect.CodeFailedPrecondition, "isn't a router")
	refused(t, "nobody", f.browser().devices().ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{}, connect.CodeUnauthenticated, "")
}

// A router with a large network behind it goes away.
func TestIntegrationManyWaitingAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.annexes()
	f.exec(`INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, anchor) VALUES ('acme', 'campus', 'hq', 'lan', 'east', 'routed', '10.64.0.0/16', '10.64.0.1')`)
	f.exec(`INSERT INTO infrastructure_addresses (org_id, infrastructure_device_id, address_space_id, ip, if_index, prefix_length) VALUES ('acme', 'border-1', 'lan', '10.64.0.1', 3, 16)`)
	f.believe("acme")
	// It was read every 5 minutes for two weeks.
	f.exec(`INSERT INTO router_polls (org_id, infrastructure_device_id, polled_at) SELECT 'acme', 'border-1', $1::timestamptz - n * interval '5 minutes' FROM generate_series(13, 4000) n ON CONFLICT DO NOTHING`, noon)
	const many = 20_000
	f.exec(`INSERT INTO addresses (org_id, address_space_id, ip, claim_since, claim_last, claim_hold_until)
		SELECT 'acme', 'lan', '10.64.1.0'::inet + n, $1::timestamptz - n * interval '1 millisecond', $1, $1::timestamptz + interval '1 day' FROM generate_series(1, $2::int) n`, noon.Add(-30*time.Minute), many)
	f.exec(`ANALYZE addresses`)
	started := time.Now()
	got := call(t, f.as("acme-member").devices().ListWaitingAddresses, &apiv1.ListWaitingAddressesRequest{RangeId: "campus"})
	took := time.Since(started)
	t.Logf("listing %d addresses took %v", many, took)
	if took > 5*time.Second {
		t.Errorf("that's too long")
	}
	if got.GetTotal() != many || got.GetRanges()[0].GetCount() != many || got.GetRouters()[0].GetCount() != many || len(got.GetAddresses()) != maxWaiting {
		t.Errorf("there are %d, in the ranges %v and for %v, and %d are listed", got.GetTotal(), got.GetRanges(), got.GetRouters(), len(got.GetAddresses()))
	}
	if !slices.IsSortedFunc(got.GetAddresses(), func(a, b *apiv1.WaitingAddress) int { return a.GetSince().AsTime().Compare(b.GetSince().AsTime()) }) {
		t.Error("those that have waited longest don't come first")
	}
}

func TestIntegrationLookupOfWaitingAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.annexes()
	f.device("acme", "before", "active")
	f.bind("acme", "before", "lan", "10.1.0.78", noon.Add(-9*time.Hour), "absent", noon.Add(-8*time.Hour))
	f.waits("acme", "lan", "10.1.0.77", 50*time.Minute)
	f.waits("acme", "lan", "10.1.0.78", 2*time.Minute) // which isn't too early for somebody who asks
	f.waits("acme", "lab", "10.1.0.77", 50*time.Minute)
	f.waits("other", "lan", "10.1.0.79", 50*time.Minute)
	_, lan := f.key("acme", 1000, "lan")
	_, both := f.key("acme", 1000, "lan", "lab")

	waits := func(a answer) string {
		var out []string
		for _, w := range a.Waiting {
			s := w.Space.ID
			for _, r := range w.Routers {
				s += " " + r.ID + "=" + r.Name
			}
			out = append(out, s)
		}
		return strings.Join(out, ", ")
	}
	const forBorder1 = "lan border-1-dev=acme border-1"
	got := f.ask(lan, "/10.1.0.77", "", nil)
	f.wantLookup(got, http.StatusNotFound, "", "somebody who has never been known")
	// Whoever reads version 1 finds what was always there.
	var body map[string]json.RawMessage
	if err := json.Unmarshal([]byte(got.raw), &body); err != nil || string(body["schema_version"]) != "1" || string(body["results"]) != "[]" || string(body["ip"]) != `"10.1.0.77"` {
		t.Errorf("the answer is %s, %v", got.raw, err)
	}
	if w := waits(got.body.answer); w != forBorder1 {
		t.Fatalf("it waits for %q, want %q", w, forBorder1)
	}
	if w := got.body.Waiting[0]; !w.Since.Equal(noon.Add(-50*time.Minute)) || !w.LastAnswered.Equal(noon.Add(-time.Minute)) || !w.Until.Equal(noon.Add(23*time.Hour+10*time.Minute)) || w.Space.Name != "acme LAN" {
		t.Errorf("it waits like this: %+v", w)
	}

	// Somebody had the address before, and nobody knows whether it's the same one.
	got = f.ask(lan, "/10.1.0.78", "", nil)
	f.wantLookup(got, http.StatusOK, "lan=before stale", "somebody who's back, or another one")
	if w := waits(got.body.answer); w != forBorder1 {
		t.Errorf("it waits for %q, want %q", w, forBorder1)
	}
	tag := http.Header{"If-None-Match": got.header.Values("ETag")}
	if again := f.ask(lan, "/10.1.0.78", "", tag); again.status != http.StatusNotModified {
		t.Errorf("the same again: %d", again.status)
	}
	f.exec(`UPDATE addresses SET claim_since = NULL, claim_last = NULL, claim_hold_until = NULL WHERE ip = '10.1.0.78'`)
	if again := f.ask(lan, "/10.1.0.78", "", tag); again.status != http.StatusOK || again.body.Waiting != nil || strings.Contains(again.raw, "waiting") {
		t.Errorf("once it doesn't wait any more: %d %s", again.status, again.raw)
	}

	// A key only hears of its own address spaces, and of its own organization.
	if got := f.ask(both, "/10.1.0.77?aspace=all", "", nil); waits(got.body.answer) != forBorder1+", lab" {
		t.Errorf("in both address spaces, it waits for %q", waits(got.body.answer))
	}
	if got := f.ask(lan, "/10.1.0.77?aspace=all", "", nil); waits(got.body.answer) != forBorder1 {
		t.Errorf("a key for the LAN hears of %q", waits(got.body.answer))
	}
	if got := f.ask(lan, "/10.1.0.79", "", nil); got.status != http.StatusNotFound || strings.Contains(got.raw, "waiting") {
		t.Errorf("another organization's: %d %s", got.status, got.raw)
	}

	many := f.ask(lan, "", `{"ips": ["10.1.0.5", "10.1.0.77", "10.1.0.77"]}`, nil)
	if l := many.body.Lookups; len(l) != 3 || l[0].Waiting != nil || waits(l[1]) != forBorder1 || waits(l[2]) != forBorder1 {
		t.Errorf("several at once: %s", many.raw)
	}
	// Once it has a device, that's the answer.
	f.device("acme", "new", "active")
	f.bind("acme", "new", "lan", "10.1.0.77", noon.Add(-time.Hour), "", time.Time{})
	if got := f.ask(lan, "/10.1.0.77", "", nil); got.status != http.StatusOK || who(got.body.Results) != "lan=new" || strings.Contains(got.raw, "waiting") {
		t.Errorf("once it has a device: %d %s", got.status, got.raw)
	}
}
