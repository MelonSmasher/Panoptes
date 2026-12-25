//go:build e2e

package e2e

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
)

// A host in the annex, which is only there for quietRouter.
const strangerIP, strangerMAC = "198.51.100.77", "00:11:d8:00:00:77"

// lookedUp is what the lookup API says about one address, as far as it matters here.
type lookedUp struct {
	Schema  int `json:"schema_version"`
	Results []struct {
		DeviceID string   `json:"device_id"`
		MACs     []string `json:"macs"`
	} `json:"results"`
	Waiting []struct {
		Routers []struct{ Name string } `json:"routers"`
	} `json:"waiting"`
}

// lookUp asks the lookup API, as a firewall would.
func (i *installation) lookUp(t *testing.T, secret, ip string) (status int, got lookedUp) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, i.url+"/api/v1/lookup/"+ip, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := i.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("looking up %s: %s: %v", ip, resp.Status, err)
	}
	return resp.StatusCode, got
}

// quietRouter stops the router's SNMP agent. A host behind it that nobody has seen before answers
// then. It's no device yet, and it can be seen that it waits. Once the router says who it is, it's
// a device like any other.
func (i *installation) quietRouter(t *testing.T) {
	t.Helper()
	router := i.polled(t, "router-1")
	id := router.GetInfrastructureDeviceId()
	eventually(t, "the router's caches have been read", 20*time.Second, func() error {
		read := map[string]bool{}
		for _, c := range i.polled(t, "router-1").GetCollectors() {
			read[c.GetMethod()] = c.GetLastFinishedAt() != nil && c.GetState() == "ok"
		}
		if !read["snmp_neighbors"] || !read["snmp_addresses"] {
			return fmt.Errorf("the eye has read %v", read)
		}
		return nil
	})
	space := router.GetAddressSpace().GetId()
	secret := call(t, i.keys.CreateLookupKey, &apiv1.CreateLookupKeyRequest{Name: "firewall", AddressSpaceIds: []string{space}}).GetSecret()

	call(t, i.settings.AddOwnedNetwork, &apiv1.AddOwnedNetworkRequest{Cidr: "198.51.100.0/24"})
	set := call(t, i.settings.GetSettings, &apiv1.GetSettingsRequest{}).GetRoutedDefaults()
	set.EyeId, set.Cidr = i.eye, "198.51.100.64/28" // small, so it doesn't take long
	set.GetRouted().Anchor, set.GetRouted().SweepMinutes = "198.51.100.1", 1
	annex := call(t, i.settings.CreateRange, &apiv1.CreateRangeRequest{Settings: set}).GetRange().GetRangeId()

	tell(t, "router", "snmp?answer=no")
	poll := func() {
		call(t, i.infrastructure.PollInfrastructureDevice, &apiv1.PollInfrastructureDeviceRequest{InfrastructureDeviceId: id})
	}
	poll()
	eventually(t, "the router can't be read", 20*time.Second, func() error {
		if d := i.polled(t, "router-1"); d.GetState() != apiv1.InfrastructureState_INFRASTRUCTURE_STATE_ERROR {
			return fmt.Errorf("it's %s", d.GetState())
		}
		return nil
	})
	if status, got := i.lookUp(t, secret, strangerIP); status != http.StatusNotFound || len(got.Waiting) != 0 {
		t.Errorf("before anybody is there, the lookup says %d, %+v", status, got)
	}

	tell(t, "router", "address?add="+strangerIP+"/24")
	waiting := func(r *apiv1.ListWaitingAddressesRequest) *apiv1.ListWaitingAddressesResponse {
		t.Helper()
		return call(t, i.devices.ListWaitingAddresses, r)
	}
	again := time.Time{}
	eventually(t, "the stranger is listed as waiting for the router", 40*time.Second, func() error {
		if time.Since(again) > 5*time.Second {
			i.collect(t)
			again = time.Now()
		}
		got := waiting(&apiv1.ListWaitingAddressesRequest{RangeId: annex, DeviceId: router.GetDeviceId()})
		if got.GetTotal() == 0 {
			return errors.New("nobody waits")
		}
		a := got.GetAddresses()[0]
		if got.GetTotal() != 1 || a.GetIp() != strangerIP || len(a.GetRouters()) != 1 || a.GetRouters()[0].GetName() != "router-1" ||
			got.GetRanges()[0].GetRange().GetName() != "198.51.100.64/28" || got.GetRouters()[0].GetLastReadAt() == nil {
			t.Fatalf("those that wait are %v, want only %s, for router-1", got, strangerIP)
		}
		return nil
	})
	if status, got := i.lookUp(t, secret, strangerIP); status != http.StatusNotFound || got.Schema != 1 || len(got.Results) != 0 ||
		len(got.Waiting) != 1 || len(got.Waiting[0].Routers) != 1 || got.Waiting[0].Routers[0].Name != "router-1" {
		t.Errorf("while it waits, the lookup says %d, %+v", status, got)
	}
	if n := len(call(t, i.search.Search, &apiv1.SearchRequest{Query: "ip:" + strangerIP}).GetHits()); n != 0 {
		t.Errorf("there are %d devices for it already", n)
	}

	tell(t, "router", "arp?ip="+strangerIP+"&mac="+strangerMAC)
	tell(t, "router", "snmp?answer=yes")
	poll()
	eventually(t, "the stranger is a device", 30*time.Second, func() error {
		_, err := i.find(t, fmt.Sprintf("ip:%s mac:%q status:active", strangerIP, strangerMAC))
		return err
	})
	if got := waiting(&apiv1.ListWaitingAddressesRequest{}); got.GetTotal() != 0 {
		t.Errorf("somebody still waits: %v", got)
	}
	if status, got := i.lookUp(t, secret, strangerIP); status != http.StatusOK || len(got.Waiting) != 0 || len(got.Results) != 1 || len(got.Results[0].MACs) != 1 || got.Results[0].MACs[0] != strangerMAC {
		t.Errorf("then the lookup says %d, %+v", status, got)
	}
	i.reads(t, "router-1")
}
