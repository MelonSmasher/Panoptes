//go:build integration

package api

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// Both devices' pages say which addresses they share, until they turn out to be one.
func TestIntegrationSharedAddresses(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.networks()
	for _, id := range []string{"cable", "wifi", "printer"} {
		f.device("acme", id, "active")
	}
	f.device("other", "cable", "active")
	for _, ip := range []string{"10.0.0.7", "10.0.0.8"} {
		f.bind("acme", "cable", "lan", ip, noon.Add(-time.Hour), "", time.Time{})
		f.bind("acme", "wifi", "lan", ip, noon.Add(-30*time.Minute), "contested", noon.Add(-time.Minute))
	}
	f.bind("acme", "printer", "lan", "10.0.0.9", noon.Add(-time.Hour), "", time.Time{})
	f.bind("acme", "wifi", "lan", "10.0.0.9", noon.Add(-100*time.Hour), "contested", noon.Add(-99*time.Hour)) // that's long over
	f.exec(`UPDATE bindings SET contested = true WHERE closed_at IS NULL AND ip IN ('10.0.0.7', '10.0.0.8', '10.0.0.9')`)
	want := func(what, id string, list ...*apiv1.Device_SharedAddress) {
		t.Helper()
		d, err := f.as("acme-member").device(id)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(list, d.GetSharedAddresses(), protocmp.Transform()); diff != "" {
			t.Errorf("%s, %s (-want +got):\n%s", what, id, diff)
		}
	}
	with := func(ip, other string, has bool) *apiv1.Device_SharedAddress {
		return &apiv1.Device_SharedAddress{Ip: ip, AddressSpace: &apiv1.Named{Id: "lan", Name: "acme LAN"}, Other: &apiv1.Named{Id: other, Name: other}, HasIt: has, Since: at(30 * time.Minute)}
	}
	f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) SELECT 'acme', id, 'user', id, now(), now() FROM unnest(ARRAY['cable', 'wifi']) id`)
	want("while both answer", "cable", with("10.0.0.7", "wifi", true), with("10.0.0.8", "wifi", true))
	want("while both answer", "wifi", with("10.0.0.7", "cable", false), with("10.0.0.8", "cable", false))
	want("while both answer", "printer")

	// The page about the address names both, and when each was last seen there.
	using := func(what, ip string, at *timestamppb.Timestamp, list ...string) {
		t.Helper()
		r, err := f.as("acme-member").addresses().ListAddressHolders(t.Context(), connect.NewRequest(&apiv1.ListAddressHoldersRequest{Ip: ip, At: at}))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range r.Msg.GetAlsoUsing() {
			got = append(got, fmt.Sprintf("%s in %s, %s to %s", h.GetDevice().GetName(), h.GetAddressSpace().GetName(), noon.Sub(h.GetFrom().AsTime()), noon.Sub(h.GetLastSeenAt().AsTime())))
		}
		if !slices.Equal(got, list) {
			t.Errorf("%s, %s is used by %q too, want %q", what, ip, got, list)
		}
	}
	using("while both answer", "10.0.0.7", nil, "wifi in acme LAN, 30m0s to 1m0s")
	using("long after", "10.0.0.9", nil)
	using("at a time", "10.0.0.7", timestamppb.New(noon.Add(-time.Minute)))

	f.exec(`INSERT INTO device_aliases (org_id, old_device_id, new_device_id, merged_at) VALUES ('acme', 'wifi', 'cable', now())`)
	want("once they're one", "cable")
	using("once they're one", "10.0.0.7", nil)
}
