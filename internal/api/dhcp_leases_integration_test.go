//go:build integration

package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	apiv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1"
	"github.com/melonsmasher/panoptes/gen/go/panoptes/api/v1/apiv1connect"
)

func (b *browser) dhcpLeases() apiv1connect.DhcpLeaseServiceClient {
	return apiv1connect.NewDhcpLeaseServiceClient(b, b.f.web.URL)
}

func TestIntegrationLeaseServerKey(t *testing.T) {
	f := newFixture(t)
	f.networks()
	client := f.as("acme-admin").dhcpLeases()
	made := call(t, client.CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: " DHCP 1 ", AddressSpaceId: "lan"})
	send := func(token string, status int) {
		t.Helper()
		body := fmt.Sprintf(`{"form":1,"snapshot":"x","part":1,"parts":1,"sent_at":%q,"leases":[{"ip":"10.0.0.7","mac":"00:00:5e:00:53:77","name":"somebody"},{"ip":"10.0.0.8","mac":""}]}`, time.Now().UTC().Format(time.RFC3339))
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.web.URL+strings.TrimPrefix(leasesPattern, "POST "), strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := f.web.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != status {
			t.Fatalf("got %d, want %d", res.StatusCode, status)
		}
	}
	_, lookup := f.key("acme", 60, "lan")
	send(lookup, 401)
	if f.ask(made.GetSecret(), "/192.0.2.1", "", nil).status != 401 || f.script(made.GetSecret(), "search", nil).status != 401 {
		t.Fatal("a DHCP server's key can read the inventory")
	}
	send(made.GetSecret(), 200)
	list := call(t, client.ListLeaseServers, &apiv1.ListLeaseServersRequest{}).GetServers()
	if len(list) != 1 || list[0].GetName() != "DHCP 1" || list[0].GetHeardAt() == nil || list[0].GetLeases() != 2 || list[0].GetKnown() != 0 || list[0].GetRefused()["no_mac"] != 1 {
		t.Fatal(list)
	}
	if _, err := client.CreateLeaseServer(t.Context(), connect.NewRequest(&apiv1.CreateLeaseServerRequest{Name: "DHCP 1", AddressSpaceId: "lan"})); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Errorf("the same name again: %v", err)
	}
	if _, err := client.CreateLeaseServer(t.Context(), connect.NewRequest(&apiv1.CreateLeaseServerRequest{Name: "DHCP 2", AddressSpaceId: "nowhere"})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("nowhere: %v", err)
	}
	call(t, client.DeleteLeaseServer, &apiv1.DeleteLeaseServerRequest{ServerId: made.GetServerId()})
	send(made.GetSecret(), 401)
	if list := call(t, client.ListLeaseServers, &apiv1.ListLeaseServersRequest{}).GetServers(); len(list) != 0 {
		t.Error(list)
	}
	call(t, client.CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP 1", AddressSpaceId: "lan"}) // its name is free at once
}

func TestIntegrationLeasesOnADevicesPage(t *testing.T) {
	f := newFixture(t)
	f.networks()
	f.viewer()
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) SELECT 'acme', x, 1, 'mac', 'active', now(), false, now(), now(), now() FROM unnest(ARRAY['mine', 'other']) x`)
	f.exec(`INSERT INTO device_macs (org_id, mac, device_id) VALUES ('acme', '00:00:5e:00:53:a1', 'mine'), ('acme', '00:00:5e:00:53:a2', 'other')`)
	f.exec(`INSERT INTO lease_servers (org_id, server_id, name, address_space_id, heard_at) VALUES ('acme', 'one', 'DHCP 1', 'lan', $1::timestamptz), ('acme', 'two', 'DHCP 2', 'lan', $1::timestamptz - interval '1 minute')`, f.clock.now())
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, name, state, until_at, changed_at) VALUES
		('acme', 'one', '10.0.0.5', '00:00:5e:00:53:a1', 'pc', 'active', $1::timestamptz + interval '1 hour', NULL),
		('acme', 'two', '10.0.0.5', '00:00:5e:00:53:a1', 'pc', 'active', $1::timestamptz + interval '2 hours', NULL),
		('acme', 'one', '10.0.0.6', '00:00:5e:00:53:a1', '', 'reserved_inactive', NULL, NULL),
		('acme', 'one', '10.0.0.7', '00:00:5e:00:53:a1', 'pc', 'active', $1::timestamptz - interval '1 hour', NULL),
		('acme', 'two', '10.0.0.8', '00:00:5e:00:53:a1', 'pc', 'active', $1::timestamptz + interval '1 hour', NULL),
		('acme', 'one', '10.0.0.8', '00:00:5e:00:53:a2', 'pc2', 'active', $1::timestamptz + interval '1 hour', $1::timestamptz - interval '5 minutes')`, f.clock.now())
	// What nothing is said about: a network for visitors, a visitor, a MAC address of two devices, and another address space.
	f.exec(`INSERT INTO visitor_networks (org_id, visitor_network_id, address_space_id, cidr, marked_at) VALUES ('acme', 'guests', 'lan', '10.0.9.0/24', now())`)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, visitor_since)
		SELECT 'acme', x, 1, 'mac', 'active', now(), false, now(), now(), now(), CASE x WHEN 'guest' THEN now() END FROM unnest(ARRAY['guest', 'twin', 'its-twin', 'far']) x`)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:a3', '', 'guest'), ('acme', '00:00:5e:00:53:a4', '', 'twin'),
		('acme', '00:00:5e:00:53:a4', 'lan', 'its-twin'), ('acme', '00:00:5e:00:53:a5', 'elsewhere', 'far')`)
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state) VALUES ('acme', 'one', '10.0.9.5', '00:00:5e:00:53:a1', 'active'), ('acme', 'one', '10.0.0.13', '00:00:5e:00:53:a3', 'active'),
		('acme', 'one', '10.0.0.14', '00:00:5e:00:53:a4', 'active'), ('acme', 'one', '10.0.0.15', '00:00:5e:00:53:a5', 'active')`)
	for _, id := range []string{"guest", "twin", "its-twin", "far"} {
		if l := call(t, f.as("acme-viewer").dhcpLeases().ListDeviceLeases, &apiv1.ListDeviceLeasesRequest{DeviceId: id}).GetLeases(); len(l) != 0 {
			t.Errorf("%s has %v", id, l)
		}
	}
	// It has another MAC address too, which isn't only its own. The other server has given it the same address since.
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id) VALUES ('acme', '00:00:5e:00:53:a6', 'lan', 'mine'), ('acme', '00:00:5e:00:53:a6', 'lab', 'other')`)
	f.exec(`INSERT INTO dhcp_leases (org_id, server_id, ip, mac, state, changed_at) VALUES ('acme', 'one', '10.0.0.16', '00:00:5e:00:53:a1', 'active', NULL), ('acme', 'two', '10.0.0.16', '00:00:5e:00:53:a6', 'active', now())`)
	var got []string
	for _, l := range call(t, f.as("acme-viewer").dhcpLeases().ListDeviceLeases, &apiv1.ListDeviceLeasesRequest{DeviceId: "mine"}).GetLeases() {
		got = append(got, fmt.Sprintf("%s by %s in %s, ends %v, reserved %v, in use %v", l.GetIp(), l.GetServer().GetName(), l.GetAddressSpace().GetId(), l.GetUntil() != nil, l.GetReserved(), l.GetInUse()))
	}
	// One line for what both of a pair say, none for what has run out, and none for an address that the other one has
	// given to somebody else since.
	want := []string{"10.0.0.5 by DHCP 1 in lan, ends true, reserved false, in use true", "10.0.0.6 by DHCP 1 in lan, ends false, reserved true, in use false"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The settings lead to the device that a server is. If its lists come through a proxy, that's whoever the proxy names, and nobody if it isn't configured.
func TestIntegrationWhichDevicesTheServersAre(t *testing.T) {
	t.Parallel()
	for name, known := range map[string]bool{"a configured proxy": true, "one that isn't configured": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f, p := behindAProxy(t, known)
			f.networks()
			f.device("acme", "dc", "active")
			f.bind("acme", "dc", "lan", "203.0.113.53", noon.Add(-24*time.Hour), "", time.Time{})
			f.exec(`INSERT INTO device_names (org_id, device_id, source, name, first_seen, last_seen) VALUES ('acme', 'dc', 'dhcp', 'dc-1.example.com', now(), now())`)
			f.device("acme", "front", "active")
			f.bind("acme", "front", "lan", "127.0.0.1", noon.Add(-24*time.Hour), "", time.Time{})
			f.exec(`INSERT INTO device_facts (org_id, device_id, fact, value, confidence, probably, clue, rule, reasons) VALUES ('acme', 'front', 'reverse_proxy', 'caddy', 0.9, false, '', '', '[]')`)
			admin := f.as("acme-admin")
			dhcp := call(t, admin.dhcpLeases().CreateLeaseServer, &apiv1.CreateLeaseServerRequest{Name: "DHCP East", AddressSpaceId: "lan"})
			signIns := call(t, admin.networkSignIns().CreateSignInServer, &apiv1.CreateSignInServerRequest{Name: "DC-1"})
			p.client = "203.0.113.53"
			now := time.Now().UTC().Format(time.RFC3339)
			for pattern, one := range map[string][2]string{
				leasesPattern:      {dhcp.GetSecret(), fmt.Sprintf(`{"form":1,"snapshot":"x","part":1,"parts":1,"sent_at":%q,"leases":[{"ip":"10.0.0.7","mac":"00:00:5e:00:53:77"}]}`, now)},
				networkPostPattern: {signIns.GetSecret(), fmt.Sprintf(`{"oldest":%q,"records":[]}`, now)},
			} {
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.web.URL+strings.TrimPrefix(pattern, "POST "), strings.NewReader(one[1]))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+one[0])
				res, err := f.web.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusOK {
					t.Fatalf("%s: %d", pattern, res.StatusCode)
				}
			}
			d := call(t, admin.dhcpLeases().ListLeaseServers, &apiv1.ListLeaseServersRequest{}).GetServers()[0]
			s := call(t, admin.networkSignIns().ListSignInServers, &apiv1.ListSignInServersRequest{}).GetServers()[0]
			got := fmt.Sprintf("%s %s %v, %s %s %v", d.GetDevice().GetId(), d.GetDevice().GetName(), d.GetDeviceProbably(), s.GetDevice().GetId(), s.GetDevice().GetName(), s.GetDeviceProbably())
			want := "dc dc-1.example.com true, dc dc-1.example.com false" // the sign-in server is called like the device
			if !known {
				want = "  false,   false"
			}
			if got != want {
				t.Errorf("%q, want %q", got, want)
			}
		})
	}
}
