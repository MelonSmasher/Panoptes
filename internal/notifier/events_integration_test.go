//go:build integration

package notifier

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

func TestIntegrationWhatAlertsSay(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, nil)
	seen := timestamppb.New(time.Date(2027, 1, 14, 22, 5, 0, 0, time.UTC))
	w.exec(t, `INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'guest', 'Guests')`)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, address_space_id, site_id, poller_eye_id) VALUES ('acme', 'core', 'core-1', '192.0.2.2', 'lan', 'hq', 'east')`)
	w.exec(t, `INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen) VALUES ('acme', 'vm', 1, 'mac', 'active', now(), false, now(), now(), now())`)
	w.exec(t, `INSERT INTO device_macs (org_id, mac, device_id, vendor, presence) VALUES ('acme', '00:00:5e:00:53:0b', 'vm', '', '[
		{"space": "lan", "sources": [{"method": "arp", "reporter": "core", "last": "2027-01-15T08:00:00Z"}, {"method": "arp_sweep", "reporter": "east", "last": "2027-01-15T08:01:00Z"}]},
		{"space": "guest", "sources": [{"method": "snmp_fdb", "reporter": "core", "last": "2027-01-15T08:00:00.5Z"}]}]')`)
	w.exec(t, `INSERT INTO bindings (org_id, binding_id, address_space_id, ip, mac, device_id, generation, opened_at, last_bound, last_observed, source_interval)
		VALUES ('acme', 'vm1', 'lan', '192.0.2.11', '00:00:5e:00:53:0b', 'vm', 1, '2027-01-01', '2027-01-15', '2027-01-15', '30 minutes')`)
	changed := func(from string) func(*eventsv1.Event) {
		return func(ev *eventsv1.Event) {
			d := &eventsv1.DeviceIpChanged{AddressSpaceId: "lan", NewIp: ip("192.0.2.7")}
			if from != "" {
				d.OldIp = ip(from)
			}
			ev.Detail = &eventsv1.Event_DeviceIpChanged{DeviceIpChanged: d}
		}
	}
	for _, tt := range []struct {
		what       string
		event      *eventsv1.Event
		randomized bool
		says       []string // what's between the title and the time
		details    string
	}{
		{
			what: "a new device", event: w.newDevice("printer"),
			says: []string{
				"New device: Front Desk Printer at 192.0.2.7", "Device: Front Desk Printer", "IP address: 192.0.2.7", "IP address: 2001:db8::7",
				"MAC address: 00:00:5e:00:53:07, Example Systems", "Site: Main Office",
			},
			details: `{}`,
		},
		{
			what: "a new phone", event: w.newDevice("phone"), randomized: true,
			says: []string{"New device: 192.0.2.8", "IP address: 192.0.2.8", "MAC address: 02:00:5e:00:53:08 (random)", "Site: Lab"}, details: `{}`,
		},
		{
			what: "a new device that only has a MAC address", event: w.newDevice("bare"),
			says: []string{"New device: 00:00:5e:00:53:0a", "MAC address: 00:00:5e:00:53:0a"}, details: `{}`,
		},
		{
			what: "a new device that has been merged since", event: w.newDevice("merged"),
			says: []string{
				"New device: Front Desk Printer at 192.0.2.7", "Device: Front Desk Printer", "IP address: 192.0.2.7", "IP address: 2001:db8::7",
				"MAC address: 00:00:5e:00:53:07, Example Systems", "Site: Main Office",
			},
			details: `{}`,
		},
		{
			what: "a device that nobody knows", event: w.newDevice("nobody"),
			says: []string{"New device: a device without a name"}, details: `{}`,
		},
		{
			what: "a device that's gone",
			event: w.event("gone", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: seen}}
			}),
			says: []string{
				"Device gone: old-nas, last at 192.0.2.9", "Device: old-nas", "Last seen: 2027-01-14 22:05 UTC", "Last IP address: 192.0.2.9",
				"MAC address: 00:00:5e:00:53:09", "Site: Main Office",
			},
			details: `{"last_seen_at":"2027-01-14T22:05:00Z"}`,
		},
		{
			what: "another address", event: w.event("printer", changed("192.0.2.70")),
			says: []string{
				"IP address changed: Front Desk Printer is now at 192.0.2.7", "Device: Front Desk Printer", "Old IP address: 192.0.2.70", "New IP address: 192.0.2.7",
				"MAC address: 00:00:5e:00:53:07, Example Systems", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"new_ip":"192.0.2.7","old_ip":"192.0.2.70"}`,
		},
		{
			what: "another address for a device without a name", event: w.event("phone", changed("")), randomized: true,
			says: []string{
				"IP address changed: 02:00:5e:00:53:08 is now at 192.0.2.7", "New IP address: 192.0.2.7", "MAC address: 02:00:5e:00:53:08 (random)", "Site: Lab",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"new_ip":"192.0.2.7"}`,
		},
		{
			what: "many names on a device", event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SigninGuessing{SigninGuessing: &eventsv1.SigninGuessing{Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}, Names: 11, Nas: "ap-lobby", NasAddress: "192.0.2.1", Wifi: "Staff"}}
			}),
			says: []string{
				"Somebody may be guessing names and passwords on Front Desk Printer", "What happened: within an hour, at least 11 different names were refused there",
				"MAC address: 00:00:5e:00:53:07", "Where: ap-lobby, Wi-Fi Staff", "Site: Main Office",
			},
			details: `{"mac":"00:00:5e:00:53:07","names":11,"nas":"ap-lobby","wifi":"Staff"}`,
		},
		{
			what: "one person's name on many devices", event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SigninGuessing{SigninGuessing: &eventsv1.SigninGuessing{AccountId: "S-1-5-21-1-2-3-4", Account: `EXAMPLE\sam`, Devices: 12, NasAddress: "192.0.2.1"}}
			}),
			says: []string{
				`Somebody may be guessing the password of EXAMPLE\sam`, "What happened: within an hour, that name was refused on 12 devices where it has never been let in", "Where: 192.0.2.1",
			},
			details: `{"account":"EXAMPLE\\sam","devices":12,"nas":"192.0.2.1","wifi":""}`,
		},
		{
			what: "an address conflict",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), Hosts: []*eventsv1.DeviceIpConflict_Host{
						{DeviceId: "merged", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}}, {DeviceId: "bare", Mac: []byte{0, 0, 0x5e, 0, 0x53, 0xa}},
					},
				}}
			}),
			says: []string{
				"IP address conflict: several devices use 192.0.2.7", "IP address: 192.0.2.7", "Used by: Front Desk Printer, 00:00:5e:00:53:07",
				"Used by: 00:00:5e:00:53:0a", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"hosts":[{"device_id":"printer","mac":"00:00:5e:00:53:07","name":"Front Desk Printer"},{"device_id":"bare","mac":"00:00:5e:00:53:0a","name":""}],"ip":"192.0.2.7"}`,
		},
		{
			what: "an address conflict between two that share another address",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), AlsoIps: [][]byte{ip("192.0.2.8")}, Hosts: []*eventsv1.DeviceIpConflict_Host{
						{DeviceId: "printer", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}}, {DeviceId: "bare", Mac: []byte{0, 0, 0x5e, 0, 0x53, 0xa}},
					},
				}}
			}),
			says: []string{
				"IP address conflict: several devices use 192.0.2.7", "IP address: 192.0.2.7", "Used by: Front Desk Printer, 00:00:5e:00:53:07", "Used by: 00:00:5e:00:53:0a",
				"They also share: 192.0.2.8",
				"What it can be: mostly one machine with two network cards in the same network, such as by cable and over Wi-Fi. But somebody who answers for both looks the same",
				"What to do: if it's one machine, nothing. If you don't know both of them, find out what's there", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"also_ips":["192.0.2.8"],"hosts":[{"device_id":"printer","mac":"00:00:5e:00:53:07","name":"Front Desk Printer"},{"device_id":"bare","mac":"00:00:5e:00:53:0a","name":""}],"ip":"192.0.2.7"}`,
		},
		{
			// The first network is one where it has an address, and in the second one, only a switch has seen it.
			what: "a MAC address in several networks",
			event: w.event("vm", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceConflict{DeviceConflict: &eventsv1.DeviceConflict{Mac: []byte{0, 0, 0x5e, 0, 0x53, 0xb}, AddressSpaceIds: []string{"lan", "guest"}}}
			}),
			says: []string{
				"MAC address in several networks: 00:00:5e:00:53:0b is in LAN and Guests", "Network: LAN, at 192.0.2.11, last seen by East", "Network: Guests, last seen by core-1",
				"What it can be: one machine that's in all of them, such as a server with a leg in each or a laptop that has just moved. Or several with the same address, such as a virtual machine and its copy",
				"What to do: if they're several, give each of them a MAC address of its own. Until then, Panoptes takes them for one device",
			},
			details: `{"mac":"00:00:5e:00:53:0b","networks":[{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.11","seen_by":{"id":"east","name":"East"}},{"address_space":{"id":"guest","name":"Guests"},"seen_by":{"id":"core","name":"core-1"}}]}`,
		},
		{
			// Most of it is gone by the time that this is read.
			what: "a MAC address in many networks",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceConflict{DeviceConflict: &eventsv1.DeviceConflict{Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}, AddressSpaceIds: []string{"lan", "a", "b", "c"}}}
			}),
			says: []string{
				"MAC address in several networks: Front Desk Printer is in LAN, a and 2 more", "Device: Front Desk Printer", "MAC address: 00:00:5e:00:53:07", "Network: LAN, at 192.0.2.7", "Network: a", "Network: b", "Network: c",
				"What it can be: one machine that's in all of them, such as a server with a leg in each or a laptop that has just moved. Or several with the same address, such as a virtual machine and its copy",
				"What to do: if they're several, give each of them a MAC address of its own. Until then, Panoptes takes them for one device", "Site: Main Office",
			},
			details: `{"mac":"00:00:5e:00:53:07","networks":[{"address_space":{"id":"lan","name":"LAN"},"ip":"192.0.2.7"},{"address_space":{"id":"a","name":"a"}},{"address_space":{"id":"b","name":"b"}},{"address_space":{"id":"c","name":"c"}}]}`,
		},
		{
			what: "a device with the address of a virtual gateway",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
					AddressSpaceId: "lan", Ip: ip("192.0.2.1"), Hosts: []*eventsv1.DeviceIpConflict_Host{
						{Mac: []byte{0, 0, 0x5e, 0, 1, 10}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_VRRP4, Group: 10}}, {DeviceId: "printer", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}},
					},
				}}
			}),
			says: []string{
				"Somebody else uses the address of a gateway: 192.0.2.1", "IP address: 192.0.2.1", "Used by: the virtual gateway of VRRP group 10, 00:00:5e:00:01:0a",
				"Used by: Front Desk Printer, 00:00:5e:00:53:07", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"hosts":[{"device_id":"","gateway":{"group":10,"protocol":"vrrp"},"mac":"00:00:5e:00:01:0a","name":""},{"device_id":"printer","mac":"00:00:5e:00:53:07","name":"Front Desk Printer"}],"ip":"192.0.2.1"}`,
		},
		{
			what: "two virtual gateways at one address",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
					AddressSpaceId: "lan", Ip: ip("192.0.2.1"), Hosts: []*eventsv1.DeviceIpConflict_Host{
						{Mac: []byte{0, 0, 0x5e, 0, 1, 10}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_VRRP4, Group: 10}},
						{Mac: []byte{0, 0, 0xc, 7, 0xac, 5}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_HSRP1, Group: 5}},
					},
				}}
			}),
			says: []string{
				"Several virtual gateways use 192.0.2.1", "IP address: 192.0.2.1", "Used by: the virtual gateway of VRRP group 10, 00:00:5e:00:01:0a",
				"Used by: the virtual gateway of HSRP group 5, 00:00:0c:07:ac:05",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"hosts":[{"device_id":"","gateway":{"group":10,"protocol":"vrrp"},"mac":"00:00:5e:00:01:0a","name":""},{"device_id":"","gateway":{"group":5,"protocol":"hsrp"},"mac":"00:00:0c:07:ac:05","name":""}],"ip":"192.0.2.1"}`,
		},
		{
			what: "a device with the address of a polled router",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), PolledDeviceId: "printer", Hosts: []*eventsv1.DeviceIpConflict_Host{
						{DeviceId: "printer", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}}, {DeviceId: "bare", Mac: []byte{0, 0, 0x5e, 0, 0x53, 0xa}},
					},
				}}
			}),
			says: []string{
				"Somebody else uses the address of printer: 192.0.2.7", "IP address: 192.0.2.7", "Used by: Front Desk Printer, 00:00:5e:00:53:07",
				"Used by: 00:00:5e:00:53:0a", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"hosts":[{"device_id":"printer","mac":"00:00:5e:00:53:07","name":"Front Desk Printer"},{"device_id":"bare","mac":"00:00:5e:00:53:0a","name":""}],"ip":"192.0.2.7","polled_device":{"id":"printer","name":"printer"}}`,
		},
		{
			what: "another hostname",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceHostnameChanged{DeviceHostnameChanged: &eventsv1.DeviceHostnameChanged{OldHostname: "printer", NewHostname: "login.example.com\n"}}
			}),
			says: []string{
				`Hostname changed: printer is now login[.]example[.]com\n`, "Old hostname: printer", `New hostname: login[.]example[.]com\n`, "IP address: 192.0.2.7",
				"IP address: 2001:db8::7", "MAC address: 00:00:5e:00:53:07, Example Systems", "Site: Main Office",
			},
			details: `{"new_hostname":"login.example.com\n","old_hostname":"printer"}`,
		},
		{
			what: "no hostname any more",
			event: w.event("bare", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceHostnameChanged{DeviceHostnameChanged: &eventsv1.DeviceHostnameChanged{OldHostname: "kiosk"}}
			}),
			says: []string{"Hostname gone: kiosk", "Old hostname: kiosk", "MAC address: 00:00:5e:00:53:0a"}, details: `{"new_hostname":"","old_hostname":"kiosk"}`,
		},
		{
			what: "a DHCP server",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: &eventsv1.DhcpRogueServer{
					EyeId: "east", Interface: "vlan30", RangeId: proto.String("office"), Server: &eventsv1.DhcpRogueServer_ServerIp{ServerIp: ip("192.0.2.66")},
				}}
			}),
			says:    []string{"Unknown DHCP server: 192.0.2.66", "Server: 192.0.2.66", "Heard by: the eye East on vlan30", "Network: 192.0.2.0/24", "Site: Main Office"},
			details: `{"eye":{"id":"east","name":"East"},"interface":"vlan30","range_id":"office","server_ip":"192.0.2.66"}`,
		},
		{
			what: "a virtual gateway",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_GatewayNew{GatewayNew: &eventsv1.GatewayNew{
					AddressSpaceId: "lan", Ip: ip("192.0.2.1"), Mac: []byte{0, 0, 0x5e, 0, 1, 10}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_VRRP4, Group: 10},
					EyeId: "east", Interface: "vlan30",
				}}
			}),
			says: []string{
				"New virtual gateway: 192.0.2.1", "Address space: LAN", "Set up as: VRRP group 10, with 00:00:5e:00:01:0a", "Seen by: the eye East on vlan30",
				"What to do: nothing, if somebody has set up routers that share this address. If not, find out who wants to be the gateway there", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"eye":{"id":"east","name":"East"},"group":10,"interface":"vlan30","ip":"192.0.2.1","mac":"00:00:5e:00:01:0a","protocol":"vrrp"}`,
		},
		{
			what: "a virtual gateway that a device has announced",
			event: w.event("printer", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_GatewayNew{GatewayNew: &eventsv1.GatewayNew{
					AddressSpaceId: "lan", Ip: ip("192.0.2.1"), Mac: []byte{0, 0, 0xc, 7, 0xac, 5}, Gateway: &eventsv1.VirtualGateway{Protocol: eventsv1.VirtualGateway_PROTOCOL_HSRP2, Group: 5},
					EyeId: "east", SaidBy: []byte{0, 0, 0x5e, 0, 0x53, 7},
				}}
			}),
			says: []string{
				"New virtual gateway: 192.0.2.1", "Address space: LAN", "Set up as: HSRP group 5, with 00:00:0c:07:ac:05", "Seen by: the eye East",
				"Announced by: Front Desk Printer, 00:00:5e:00:53:07",
				"What to do: nothing, if somebody has set up routers that share this address. If not, find out who wants to be the gateway there", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"eye":{"id":"east","name":"East"},"group":5,"ip":"192.0.2.1","mac":"00:00:0c:07:ac:05","protocol":"hsrp","said_by":"00:00:5e:00:53:07"}`,
		},
		{
			what: "a DHCPv6 server that an eye heard that's gone",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: &eventsv1.DhcpRogueServer{
					EyeId: "west", Interface: "vlan30", RangeId: proto.String("old"), Server: &eventsv1.DhcpRogueServer_ServerDuid{ServerDuid: []byte{0, 1, 0xab}},
				}}
			}),
			says:    []string{"Unknown DHCP server: the DUID 0001ab", "Server: the DUID 0001ab", "Heard by: the eye west on vlan30"},
			details: `{"eye":{"id":"west","name":"west"},"interface":"vlan30","range_id":"old","server_duid":"0001ab"}`,
		},
		{
			what:  "an eye that nobody let in",
			event: w.event("", unapproved),
			says: []string{
				"Eye enrolled again without permission: East", "Eye: East, with new keys since 2027-01-14 22:05 UTC",
				"What happened: nobody had made a token for that, so whoever has the keys gets no logins of switches",
				"What to do: revoke the eye, find out who can write to the database, and then enroll it with a new token", "Site: Main Office",
			},
			details: `{"enrolled_at":"2027-01-14T22:05:00Z","eyes":[{"id":"east","name":"East"}],"state":"unapproved"}`,
		},
		{
			what: "an eye elsewhere",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeElsewhere{EyeElsewhere: &eventsv1.EyeNetworkChange{SiteId: "hq", EyeId: "east", Name: "East"}}
			}),
			says:    []string{"The eye East is in another network than before, so nothing is read there.", "Site: Main Office"},
			details: `{"eyes":[{"id":"east","name":"East"}],"state":"elsewhere"}`,
		},
		{
			what: "an eye back",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeBack{EyeBack: &eventsv1.EyeNetworkChange{SiteId: "hq", EyeId: "east", Name: "East"}}
			}),
			says:    []string{"The eye East is back.", "Site: Main Office"},
			details: `{"eyes":[{"id":"east","name":"East"}],"state":"back"}`,
		},
		{
			what: "two machines with the keys of one eye",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeCopied{EyeCopied: &eventsv1.EyeCopied{SiteId: "hq", EyeId: "east", Name: "East", StartedAt: []*timestamppb.Timestamp{
					timestamppb.New(time.Date(2027, 1, 14, 22, 5, 0, 0, time.UTC)), timestamppb.New(time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)),
				}}}
			}),
			says: []string{
				"Two machines use the keys of an eye: East", "Eye: East", "Running since: 2027-01-14 22:05 UTC, and the other one 2026-12-01 06:00 UTC",
				"What happened: somebody has copied the machine, or stolen its keys. Only one of the two hears of each change, so the other may send something to a device that you've excluded",
				"What to do: make a token for this eye, and enroll the right machine again with it. That shuts out the other one. If that one is meant to be an eye too, enroll it with a token for a new eye",
				"Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"started_at":["2027-01-14T22:05:00Z","2026-12-01T06:00:00Z"],"state":"copied"}`,
		},
		{
			what: "two eyes that see different devices",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeDisagreement{EyeDisagreement: &eventsv1.EyeDisagreement{
					Eyes: []*eventsv1.EyeDisagreement_Side{{SiteId: "hq", EyeId: "east", EyeName: "East"}, {SiteId: "lab", EyeId: "west", EyeName: "West"}}, Addresses: 34,
					AddressSpaceId: "lan", Ip: ip("192.0.2.7"), DeviceIds: []string{"printer", "bare"}, Since: seen,
				}}
			}),
			says: []string{
				"East and West report different devices at 34 addresses", "For example: 192.0.2.7, which Front Desk Printer has. The other eye sees 00:00:5e:00:53:0a there",
				"What to do: if these are separate networks, put them into address spaces of their own. If not, one of the eyes may be wrong, or somebody may have taken it over",
				"Until then: each address stays with the device that had it. The others are devices too, just without that address",
			},
			details: `{"addresses":34,"devices":[{"id":"printer","name":"Front Desk Printer"},{"id":"bare","name":""}],"eyes":[{"id":"east","name":"East"},{"id":"west","name":"West"}],"ip":"192.0.2.7","names":0,"since":"2027-01-14T22:05:00Z","state":"disagreement"}`,
		},
		{
			what: "two eyes that give a device different names",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeDisagreement{EyeDisagreement: &eventsv1.EyeDisagreement{
					Eyes: []*eventsv1.EyeDisagreement_Side{{SiteId: "hq", EyeId: "east", EyeName: "East"}, {SiteId: "hq", EyeId: "west", EyeName: "West"}}, Names: 1, DeviceIds: []string{"printer"}, Since: seen,
				}}
			}),
			says: []string{
				"East and West report different names for 1 device", "For example: Front Desk Printer",
				"What to do: look at both eyes. One of them may be wrong, or somebody may have taken it over", "Until then: each device keeps the name that it had", "Site: Main Office",
			},
			details: `{"addresses":0,"devices":[{"id":"printer","name":"Front Desk Printer"}],"eyes":[{"id":"east","name":"East"},{"id":"west","name":"West"}],"names":1,"since":"2027-01-14T22:05:00Z","state":"disagreement"}`,
		},
		{
			what: "a switch that lists the printer as its own",
			event: w.event("bare", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchClaimsHost{SwitchClaimsHost: &eventsv1.SwitchClaimsHost{
					InfrastructureDeviceId: "core", Name: "core-1", Interface: "0/9", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}, ClaimedDeviceId: "printer", PluggedIn: &eventsv1.Location{SwitchDeviceId: "sw", Port: "0/3"},
				}}
			}),
			says: []string{
				"A switch says that another device's address is its own: core-1", "It says: its interface 0/9 has 00:00:5e:00:53:07",
				"But that's: Front Desk Printer, which was last plugged into port 0/3 of sw", "What happened: the switch isn't believed, and the device stays as it is",
				"What to do: if virtual machines run on it, this is normal. Otherwise somebody may have changed its settings, or taken it over",
			},
			details: `{"claimed_device":{"id":"printer","name":"Front Desk Printer"},"interface":"0/9","mac":"00:00:5e:00:53:07","plugged_in":{"switch":{"id":"sw","name":"sw"},"port":"0/3"},"state":"claims_host"}`,
		},
		{
			what: "a switch that lists a host as its own that's somewhere behind a port",
			event: w.event("bare", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchClaimsHost{SwitchClaimsHost: &eventsv1.SwitchClaimsHost{
					InfrastructureDeviceId: "core", Name: "core-1", Interface: "0/9", Mac: []byte{0, 0, 0x5e, 0, 0x53, 7}, ClaimedDeviceId: "printer",
					PluggedIn: &eventsv1.Location{SwitchDeviceId: "sw", Port: "0/3", SomewhereBehind: true},
				}}
			}),
			says: []string{
				"A switch says that another device's address is its own: core-1", "It says: its interface 0/9 has 00:00:5e:00:53:07",
				"But that's: Front Desk Printer, which was last somewhere behind port 0/3 of sw", "What happened: the switch isn't believed, and the device stays as it is",
				"What to do: if virtual machines run on it, this is normal. Otherwise somebody may have changed its settings, or taken it over",
			},
			details: `{"claimed_device":{"id":"printer","name":"Front Desk Printer"},"interface":"0/9","mac":"00:00:5e:00:53:07","plugged_in":{"switch":{"id":"sw","name":"sw"},"port":"0/3","somewhere_behind":true},"state":"claims_host"}`,
		},
		{
			what: "an eye that was revoked, and nobody else looks there",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeLastWatch{EyeLastWatch: &eventsv1.EyeLastWatch{
					SiteId: "hq", EyeId: "east", EyeName: "East", Reason: eventsv1.EyeLastWatch_REASON_REVOKED, LeftAt: seen, Devices: 12,
				}}
			}),
			says: []string{
				"Nobody watches the network of this eye any more: East", "What happened: it was revoked at 2027-01-14 22:05 UTC",
				"Devices: 12 devices that only it had seen are stale now. Nobody can tell whether they're still there, and there's no alert for each of them",
				"What to do: to go on watching there, give its networks to another eye", "Site: Main Office",
			},
			details: `{"devices":12,"eyes":[{"id":"east","name":"East"}],"left_at":"2027-01-14T22:05:00Z","reason":"revoked","state":"last_watch"}`,
		},
		{
			what: "an eye whose range was taken away",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeLastWatch{EyeLastWatch: &eventsv1.EyeLastWatch{
					SiteId: "hq", EyeId: "east", EyeName: "East", Reason: eventsv1.EyeLastWatch_REASON_UNASSIGNED, LeftAt: seen, Devices: 1,
				}}
			}),
			says: []string{
				"Nobody watches the network of this eye any more: East", "What happened: its ranges there, or the switches that it read, were taken from it at 2027-01-14 22:05 UTC",
				"Devices: 1 device that only it had seen is stale now. Nobody can tell whether it's still there",
				"What to do: to go on watching there, give its networks to another eye", "Site: Main Office",
			},
			details: `{"devices":1,"eyes":[{"id":"east","name":"East"}],"left_at":"2027-01-14T22:05:00Z","reason":"unassigned","state":"last_watch"}`,
		},
		{
			what: "a place with too many new devices",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}, Refused: 12,
				}}
			}),
			says: []string{
				"Far too many new devices on vlan30", "Interface: vlan30, as seen by the eye East",
				"What happened: there was no room for 12 of them so far, and those aren't in the inventory. Known devices go on as before",
				"What to do: find out what makes them up there. If they're real, raise PANOPTES_INGEST_NEW_DEVICES and PANOPTES_INGEST_NEW_DEVICES_PER_HOUR", "Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","refused":12,"state":"overrun"}`,
		},
		{
			what: "a place where new devices keep coming",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}, Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_DEVICES, Early: true,
				}}
			}),
			says: []string{
				"New devices keep coming on vlan30", "Interface: vlan30, as seen by the eye East",
				"What happened: more new devices have turned up there than usual, in a short time or over some hours. All of them are in the inventory, and nothing is left out. But the next ones wait for their first scan like any other device that's due, so that they don't hold up the rest",
				"What to do: look at the new devices there. If many people have just come, or all phones have made up new addresses, it's fine. If not, something is making them up", "Site: Main Office",
			},
			details: `{"early":true,"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","state":"overrun"}`,
		},
		{
			what: "an eye with too many changes",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_CHANGES, Changes: 504000, Hosts: 254,
				}}
			}),
			says: []string{
				"Eye reports far too many changes: East",
				"What happened: in 24 hours, addresses have changed hands 504000 times, and going by IPv4, there are about 254 hosts. Even a network of phones with a few power cuts only has 40 for each",
				"What to do: look at its networks, and at the eye's host. Many phones on a network with only IPv6 can look like this. If you can't explain it, somebody else may have its keys and make it up: revoke it, and enroll it anew", "Site: Main Office",
			},
			details: `{"changes":504000,"eyes":[{"id":"east","name":"East"}],"hosts":254,"state":"too_many_changes"}`,
		},
		{
			what: "phones with too many new addresses",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES, Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"},
					Refused: 1200, LoudestMac: []byte{0, 0, 0x5e, 0, 0x53, 0xb}, LoudestPercent: 2,
				}}
			}),
			says: []string{
				"Too many new addresses on vlan30", "Interface: vlan30, as seen by the eye East",
				"What happened: there was no room for 1200 new addresses of known devices so far. The devices go on as before, and each address turns up when it's seen again and there's room",
				"What to do: mostly, that's many phones that make up new addresses each time they connect. If it's so here, raise PANOPTES_INGEST_NEW_DEVICES_PER_HOUR", "Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","mac":"00:00:5e:00:53:0b","percent":2,"refused":1200,"state":"new_addresses"}`,
		},
		{
			what: "phones with too many new addresses behind a router",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES,
					Place: &eventsv1.EyeOverrun_InfrastructureDeviceId{InfrastructureDeviceId: "core"}, Refused: 1200,
				}}
			}),
			says: []string{
				"Too many new addresses on core-1", "Switch: core-1, as seen by the eye East",
				"What happened: there was no room for 1200 new addresses of known devices so far. The devices go on as before, and each address turns up when it's seen again and there's room",
				"What to do: mostly, that's many phones that make up new addresses each time they connect. If it's so here, raise PANOPTES_INGEST_NEW_DEVICES_PER_HOUR", "Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"infrastructure_device_id":"core","refused":1200,"state":"new_addresses"}`,
		},
		{
			what: "one device with too many new addresses",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_NEW_ADDRESSES, Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"},
					Refused: 1200, LoudestMac: []byte{0, 0, 0x5e, 0, 0x53, 0xb}, LoudestPercent: 97,
				}}
			}),
			says: []string{
				"Too many new addresses on vlan30", "Interface: vlan30, as seen by the eye East", "Most of them from: 00:00:5e:00:53:0b, which has about 97%",
				"What happened: there was no room for 1200 new addresses of known devices so far. The devices go on as before, and each address turns up when it's seen again and there's room",
				"What to do: look at that device: hardly any needs so many addresses", "Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","mac":"00:00:5e:00:53:0b","percent":97,"refused":1200,"state":"new_addresses"}`,
		},
		{
			what: "a device that floods its network",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}, LoudestMac: []byte{0, 0, 0x5e, 0, 0x53, 0xb}, LoudestPercent: 97,
				}}
			}),
			says: []string{
				"Far too much traffic to listen to on vlan30, as heard by the eye East",
				"Loudest device: 00:00:5e:00:53:0b, with about 97% of it",
				"What happened: what the eye overhears there is ignored for a while. Its sweeps, its switches and its other networks go on as before",
				"What to do: look at that device first: it's faulty, or somebody floods the network with it. If it has only a small part, the addresses are probably made up, and the switch can tell which port they come from",
				"Site: Main Office",
			},
			details: `{"early":false,"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","mac":"00:00:5e:00:53:0b","percent":97,"state":"overheard"}`,
		},
		{
			what: "a noisy network, ahead of time",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, Place: &eventsv1.EyeOverrun_Interface{Interface: "vlan30"}, Early: true,
				}}
			}),
			says: []string{
				"Unusually much traffic to listen to on vlan30, as heard by the eye East",
				"What happened: for a day, more has been heard there than usual. Nothing is ignored so far",
				"What to do: find out which device there sends so many ARP, DHCP or mDNS messages, and stop it",
				"Site: Main Office",
			},
			details: `{"early":true,"eyes":[{"id":"east","name":"East"}],"interface":"vlan30","state":"overheard"}`,
		},
		{
			what: "a flood that's spread over many networks",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_OVERHEARD, Early: true, AllInterfaces: true,
				}}
			}),
			says: []string{
				"Unusually much traffic to listen to on all networks of the eye East together",
				"What happened: for a day, more has been heard on them than usual, and no single one has most of it. Nothing is ignored so far",
				"What to do: find out what sends so many ARP, DHCP or mDNS messages on several networks at once. Somebody could be spreading a flood, so that no network stands out",
				"Site: Main Office",
			},
			details: `{"all_interfaces":true,"early":true,"eyes":[{"id":"east","name":"East"}],"state":"overheard"}`,
		},
		{
			what: "an eye that sends too much",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT,
				}}
			}),
			says: []string{
				"Eye sends far too much: East",
				"What happened: what it sends is ignored for a while, so its networks aren't watched",
				"What to do: look at the eye's host. An eye that works never gets there, so if you can't explain it, somebody else may have its keys: revoke it, and enroll it anew",
				"Site: Main Office",
			},
			details: `{"early":false,"eyes":[{"id":"east","name":"East"}],"state":"sends_too_much"}`,
		},
		{
			what: "an eye that sends a lot, ahead of time",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_EyeOverrun{EyeOverrun: &eventsv1.EyeOverrun{
					SiteId: "hq", EyeId: "east", EyeName: "East", Kind: eventsv1.EyeOverrunKind_EYE_OVERRUN_KIND_SENT, Early: true,
				}}
			}),
			says: []string{
				"Eye sends unusually much: East",
				"What happened: for a day, it has used more than a quarter of what it may send. Nothing is ignored so far",
				"What to do: see what it scans and how often. If that's how it should be, raise PANOPTES_INGEST_EYE_BYTES_PER_HOUR",
				"Site: Main Office",
			},
			details: `{"early":true,"eyes":[{"id":"east","name":"East"}],"state":"sends_too_much"}`,
		},
		{
			what: "a stream that fills up",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusFilling{BusFilling: &eventsv1.BusFilling{Stream: "OBS", Bytes: 750, MaxBytes: 1000}}
			}),
			says: []string{
				"The message bus is filling up", "What's waiting: what the eyes find (stream OBS)", "How full: 75%",
				"What to do: see in the log of panoptes why it isn't keeping up",
			},
			details: `{"percent":75,"state":"bus_filling","stream":"OBS"}`,
		},
		{
			what: "a disk that will be full",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DiskFilling{DiskFilling: &eventsv1.DiskFilling{
					Holds: []string{"database", "messages"}, TotalBytes: 100 << 30, FreeBytes: 40 << 30, DaysLeft: proto.Uint32(9),
					Fastest: "history", FastestBytesPerDay: 3 << 30,
				}}
			}),
			says: []string{
				"The disk will be full in 9 days", "What's on it: the database, and messages on their way", "Free: 40 GB of 100 GB",
				"Growing fastest: the history in the database, by 3.0 GB a day",
				"What to do: keep a shorter history (PANOPTES_HISTORY_KEPT), or get a larger disk",
			},
			details: `{"days_left":9,"fastest":"history","fastest_bytes_per_day":3221225472,"free_bytes":42949672960,"holds":["database","messages"],"state":"disk_filling","total_bytes":107374182400,"urgent":false}`,
		},
		{
			what: "a disk that's nearly full, and an eye that sends a lot",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DiskFilling{DiskFilling: &eventsv1.DiskFilling{
					Holds: []string{"search"}, TotalBytes: 100 << 30, FreeBytes: 8 << 30, Urgent: true, LoudEyes: []*eventsv1.LoudEye{{EyeId: "east", Name: "East"}},
				}}
			}),
			says: []string{
				"Urgent: the disk is 92% full", "What's on it: the search index", "Free: 8.0 GB of 100 GB", "Growing fastest: nothing of Panoptes",
				"Sending far more than eyes usually do: East. Check that nobody else has got hold of it, and revoke it if you aren't sure",
				"What to do: see what else is on that disk, or get a larger one",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"free_bytes":8589934592,"holds":["search"],"state":"disk_filling","total_bytes":107374182400,"urgent":true}`,
		},
		{
			what: "a disk with room again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DiskFreed{DiskFreed: &eventsv1.DiskFreed{Holds: []string{"pictures"}, TotalBytes: 100 << 30, FreeBytes: 60 << 30}}
			}),
			says:    []string{"There's enough room on the disk again", "What's on it: screenshots", "Free: 60 GB of 100 GB"},
			details: `{"free_bytes":64424509440,"holds":["pictures"],"state":"disk_freed","total_bytes":107374182400}`,
		},
		{
			what: "old devices that will go",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeletionAnnounced{DeletionAnnounced: &eventsv1.DeletionAnnounced{
					Devices: 312, From: timestamppb.New(time.Date(2028, 3, 25, 5, 6, 0, 0, time.UTC)), KeptDays: 800, RandomizedDays: 450,
				}}
			}),
			says: []string{
				"312 old devices will be deleted for good from 2028-03-25 on", "Why: automatic deletion is on, and nobody has seen them for 800 days, or for 450 if their MAC address is randomized",
				"To keep one: give it a name, a tag or a note, or mark it as known. It also stays if it's seen again until then",
				`To stop it: turn it off under Settings, Old devices`,
			},
			details: `{"devices":312,"from":"2028-03-25T05:06:00Z","kept_days":800,"randomized_days":450,"state":"deletion_announced"}`,
		},
		{
			what: "old devices that will go, while others wait",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeletionAnnounced{DeletionAnnounced: &eventsv1.DeletionAnnounced{
					Devices: 1, Waiting: 3000, From: timestamppb.New(time.Date(2028, 3, 25, 5, 6, 0, 0, time.UTC)), KeptDays: 800, RandomizedDays: 450,
				}}
			}),
			says: []string{
				"1 old device will be deleted for good from 2028-03-25 on", "Why: automatic deletion is on, and nobody has seen them for 800 days, or for 450 if their MAC address is randomized",
				"To keep one: give it a name, a tag or a note, or mark it as known. It also stays if it's seen again until then",
				`To stop it: turn it off under Settings, Old devices`, "Not among them: 3000 old devices in networks that nobody is looking at now",
			},
			details: `{"devices":1,"from":"2028-03-25T05:06:00Z","kept_days":800,"randomized_days":450,"state":"deletion_announced","waiting":3000}`,
		},
		{
			what: "an old device that went",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeletionDone{DeletionDone: &eventsv1.DeletionDone{Devices: 1, Day: timestamppb.New(time.Date(2028, 3, 25, 0, 0, 0, 0, time.UTC))}}
			}),
			says:    []string{"1 old device was deleted on 2028-03-25", "If something is missing: only a backup from before that still has it"},
			details: `{"day":"2028-03-25","devices":1,"state":"deletion_done"}`,
		},
		{
			what: "an index that lacked many",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SearchUnreliable{SearchUnreliable: &eventsv1.SearchUnreliable{Devices: 4000, Missing: 120, Old: 1, Extra: 7}}
			}),
			says: []string{
				"The search had many devices wrong", "What was wrong: of 4000 devices, 120 were missing and 1 was out of date. 7 were still in it although they're gone",
				"What's at stake: searches and alert rules may have missed them, or found them as they once were",
				"What to do: nothing now, it's being put right. If it happens again, ask whoever runs Panoptes to run the doctor",
			},
			details: `{"again":0,"devices":4000,"extra":7,"missing":120,"old":1,"state":"search_unreliable"}`,
		},
		{
			what: "an index that has the same ones wrong again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SearchUnreliable{SearchUnreliable: &eventsv1.SearchUnreliable{Devices: 4000, Missing: 2, Again: 1}}
			}),
			says: []string{
				"The search has the same devices wrong again", "What was wrong: of 4000 devices, 2 were missing", "Not for the first time: 1 of them had been put right a day before",
				"What's at stake: searches and alert rules may have missed them, or found them as they once were",
				"What to do: ask whoever runs Panoptes to look at the log of the role indexer, and to report this as a mistake in Panoptes",
			},
			details: `{"again":1,"devices":4000,"extra":0,"missing":2,"old":0,"state":"search_unreliable"}`,
		},
		{
			what: "searches that don't work",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SearchUnreliable{SearchUnreliable: &eventsv1.SearchUnreliable{Problem: "there's no search index", Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))}}
			}),
			says: []string{
				"Searches don't work", "Why: there's no search index", "Since: 2026-03-04 05:06 UTC", "What's at stake: alert rules that go by a search find nothing. Everything else goes on",
				"What to do: ask whoever runs Panoptes to run the doctor",
			},
			details: `{"problem":"there's no search index","since":"2026-03-04T05:06:00Z","state":"search_unreliable"}`,
		},
		{
			what: "a search that's all right again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SearchReliable{SearchReliable: &eventsv1.SearchReliable{}}
			}),
			says: []string{"The search is all right again"}, details: `{"state":"search_reliable"}`,
		},
		{
			what: "a message that was put aside",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusSetAside{BusSetAside: &eventsv1.BusSetAside{Stream: "OBS", Subject: "obs.acme.hq.east.snapshot", Attempts: 3}}
			}),
			says: []string{
				"Panoptes couldn't deal with a message, and has put it aside", "Subject: obs[.]acme[.]hq[.]east[.]snapshot", "It was about: what the eyes find (stream OBS)",
				"What to do: report this as a mistake in Panoptes. If the subject names an eye or a worker, make sure that nobody else has got hold of it",
			},
			details: `{"attempts":3,"state":"bus_set_aside","stream":"OBS","subject":"obs.acme.hq.east.snapshot"}`,
		},
		{
			what: "a bus that nobody guards",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusUnguarded{BusUnguarded: &eventsv1.BusUnguarded{LastLookedAt: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))}}
			}),
			says: []string{
				"Nobody looks for floods on the message bus", "What's at stake: everything goes on, but one stolen eye or worker could stop all of Panoptes",
				"Since when: nobody has looked since 2026-03-04 05:06 UTC", "What to do: see in the log of nats-auth why it isn't at work",
			},
			details: `{"last_looked_at":"2026-03-04T05:06:00Z","state":"bus_unguarded"}`,
		},
		{
			what:    "a bus that somebody guards again",
			event:   w.event("", func(ev *eventsv1.Event) { ev.Detail = &eventsv1.Event_BusGuarded{BusGuarded: &eventsv1.BusGuarded{}} }),
			says:    []string{"Somebody looks for floods on the message bus again"},
			details: `{"state":"bus_guarded"}`,
		},
		{
			what: "a worker whose host doesn't hold it back",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_WorkerUnguarded{WorkerUnguarded: &eventsv1.WorkerUnguarded{
					WorkerId: "w1", Name: "Scanner", Problem: "hostguard's rules aren't in place: a test", Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)),
				}}
			}),
			says: []string{
				"The firewall guard on a worker's host isn't in place: Scanner", "Worker: Scanner, since 2026-03-04 05:06 UTC",
				"What's at stake: it may reach every network that its host does. It goes on, and still leaves alone what you've excluded",
				"What it says: hostguard's rules aren't in place: a test", "What to do: run panoptes-hostguard status on its host",
			},
			details: `{"problem":"hostguard's rules aren't in place: a test","since":"2026-03-04T05:06:00Z","state":"worker_unguarded","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
		{
			what: "a switch that nobody reads",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchUnread{SwitchUnread: &eventsv1.SwitchUnread{
					InfrastructureDeviceId: "core", Name: "Core", EyeId: "east", EyeName: "East", Why: "two devices have its address", Help: "give one of them another", Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)),
				}}
			}),
			says: []string{
				"Nobody reads it at the moment: Core", "Switch: Core, read by the eye East until 2026-03-04 05:06 UTC", "Why: two devices have its address. So its login isn't sent",
				"What's at stake: Panoptes doesn't notice what's plugged in there, or taken away", "What to do: give one of them another", "Site: Main Office",
			},
			details: `{"eyes":[{"id":"east","name":"East"}],"since":"2026-03-04T05:06:00Z","state":"switch_unread","switches":[{"id":"core","name":"Core"}],"why":"two devices have its address"}`,
		},
		{
			what: "a switch that's read again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchReadAgain{SwitchReadAgain: &eventsv1.SwitchReadAgain{InfrastructureDeviceId: "core", Name: "Core"}}
			}),
			says:    []string{"It's read again: Core", "Site: Main Office"},
			details: `{"state":"switch_read_again","switches":[{"id":"core","name":"Core"}]}`,
		},
		{
			what: "a port that has gone bad",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.OccurredAt = timestamppb.New(time.Date(2026, 3, 4, 8, 6, 0, 0, time.UTC))
				ev.Detail = &eventsv1.Event_SwitchPortErrors{SwitchPortErrors: &eventsv1.SwitchPortErrors{InfrastructureDeviceId: "core", Name: "Core", Total: 1, Ports: []*eventsv1.SwitchPortErrors_Port{
					{Port: "1:7", Errors: 12_345, Damaged: 9_000, Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))},
				}}}
			}),
			says:    []string{"Many errors on port 1:7 of Core", "Port: 1:7: 12,345 in 3 hours, 9,000 of them damaged frames", "What to do: try another cable", "Site: Main Office"},
			details: `{"ports":[{"damaged":9000,"errors":12345,"port":"1:7","since":"2026-03-04T05:06:00Z"}],"state":"port_errors","switches":[{"id":"core","name":"Core"}],"total":1}`,
		},
		{
			what: "more ports than are told by name",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.OccurredAt = timestamppb.New(time.Date(2026, 3, 4, 8, 6, 0, 0, time.UTC))
				ev.Detail = &eventsv1.Event_SwitchPortErrors{SwitchPortErrors: &eventsv1.SwitchPortErrors{InfrastructureDeviceId: "core", Name: "Core", Total: 3, Ports: []*eventsv1.SwitchPortErrors_Port{
					{Port: "1:7", Errors: 900, Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))},
				}}}
			}),
			says:    []string{"Many errors on 3 ports of Core", "Port: 1:7: 900 in 3 hours", "And: 2 more", "Site: Main Office"},
			details: `{"ports":[{"damaged":0,"errors":900,"port":"1:7","since":"2026-03-04T05:06:00Z"}],"state":"port_errors","switches":[{"id":"core","name":"Core"}],"total":3}`,
		},
		{
			what: "a switch that's short of power",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchPowerShort{SwitchPowerShort: &eventsv1.SwitchPowerShort{InfrastructureDeviceId: "core", Name: "Core", Units: []*eventsv1.SwitchPowerShort_Unit{{Unit: 2, UsedWatts: 700, CapacityWatts: 740}}}}
			}),
			says:    []string{"Nearly all the power for devices is used: Core", "Power of unit 2: 700 of 740 W", "Site: Main Office"},
			details: `{"state":"power_short","switches":[{"id":"core","name":"Core"}],"units":[{"capacity_watts":740,"unit":2,"used_watts":700}]}`,
		},
		{
			what: "a switch that refuses power",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_SwitchPowerRefused{SwitchPowerRefused: &eventsv1.SwitchPowerRefused{InfrastructureDeviceId: "core", Name: "Core", Total: 1, Ports: []string{"1:2"}}}
			}),
			says:    []string{"A switch refuses power to 1 device: Core", "Port: 1:2", "Site: Main Office"},
			details: `{"ports":["1:2"],"state":"power_refused","switches":[{"id":"core","name":"Core"}],"total":1}`,
		},
		{
			what: "a worker whose host holds it back again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_WorkerGuarded{WorkerGuarded: &eventsv1.WorkerGuarded{WorkerId: "w1", Name: "Scanner"}}
			}),
			says:    []string{"The firewall guard on a worker's host is in place again: Scanner"},
			details: `{"state":"worker_guarded","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
		{
			what: "a worker that's shut out",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_WorkerShutOut{WorkerShutOut: &eventsv1.WorkerShutOut{WorkerId: "w1", Name: "Scanner", Devices: 3, Since: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))}}
			}),
			says: []string{
				"Something seems to shut a worker out: Scanner", "Worker: Scanner, since 2026-03-04 05:06 UTC",
				"What happened: every port that was open on 3 devices has refused it for a day. A firewall or a security system often does that in the devices' names",
				"What it means: those ports go on counting as open until one of them answers again, so what Panoptes shows of them may be old. If some of them are left alone meanwhile, and not tried on every port any more, you don't hear of each",
				"What to do: look for the worker's address in your firewall or security system, and allow it there. Then scan one of the devices again",
			},
			details: `{"devices":3,"since":"2026-03-04T05:06:00Z","state":"worker_shut_out","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
		{
			what: "a network where several devices had trouble",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_RangeRoundsStopped{RangeRoundsStopped: &eventsv1.RangeRoundsStopped{
					AddressSpaceId: "lan", Cidr: "192.0.2.0/24", WorkerId: "w1", WorkerName: "Scanner", Devices: 3, Until: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)), EyeId: "east", SiteId: "hq",
				}}
			}),
			says: []string{
				"Not scanning every port for a day in 192.0.2.0/24", "What happened: 3 devices stopped answering within a day while Scanner scanned all of their ports",
				"What it means: it may be too much for them, or for a router on the way. It goes on by itself after 2026-03-04 05:06 UTC, and the usual scans never stopped",
				"What to do: check that the devices there work, and restart those that don't. If it happens again, leave that network out in the settings, or lower PANOPTES_ENRICH_ROUTED_RATE if a small router is on the way", "Site: Main Office",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"devices":3,"network":"192.0.2.0/24","state":"rounds_stopped","until":"2026-03-04T05:06:00Z","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
		{
			what: "a network that DHCP has nearly filled",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DhcpNetworkFull{DhcpNetworkFull: &eventsv1.DhcpNetwork{AddressSpaceId: "lan", Network: "192.0.2.0/24", InUse: 219, Free: 24, SiteId: "hq", RangeId: "office"}}
			}),
			says:    []string{"DHCP is 90% full in 192.0.2.0/24", "Free: 24 of 243 addresses", "Site: Main Office"},
			details: `{"address_space":{"id":"lan","name":"LAN"},"free":24,"in_use":219,"network":"192.0.2.0/24","state":"full"}`,
		},
		{
			what: "a network where DHCP has room again",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DhcpNetworkFreed{DhcpNetworkFreed: &eventsv1.DhcpNetwork{AddressSpaceId: "lan", Network: "192.0.2.0/24", InUse: 100, Free: 143}}
			}),
			says:    []string{"DHCP has room again in 192.0.2.0/24", "Free: 143 of 243 addresses"},
			details: `{"address_space":{"id":"lan","name":"LAN"},"free":143,"in_use":100,"network":"192.0.2.0/24","state":"freed"}`,
		},
		{
			what: "a device that has stopped answering for the first time",
			event: w.event("phone", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceRoundsOff{DeviceRoundsOff: &eventsv1.DeviceRoundsOff{AddressSpaceId: "lan", Reason: eventsv1.DeviceRoundsOff_REASON_ROUNDS, Times: 1, Until: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC))}}
			}),
			randomized: true,
			says: []string{
				"Stopped answering while every port was being scanned: 192.0.2.8", "IP address: 192.0.2.8",
				"What happened: it stopped answering while all of its ports were being scanned. It may be too much for it",
				"What it means: Panoptes leaves its other ports alone until 2026-03-04 05:06 UTC, and then goes on at a quarter of the pace. It still gets its usual scan each day",
				"What to do: check now that it works, and restart it if it doesn't. If it does something that matters, leave its range out in the settings, or switch it off for scans", "Site: Lab",
			},
			details: `{"reason":"rounds","state":"rounds_off","times":1,"until":"2026-03-04T05:06:00Z"}`,
		},
		{
			what: "a device that didn't come back after the first time",
			event: w.event("phone", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceRoundsOff{DeviceRoundsOff: &eventsv1.DeviceRoundsOff{AddressSpaceId: "lan", Reason: eventsv1.DeviceRoundsOff_REASON_ROUNDS, Times: 1}}
			}),
			randomized: true,
			says: []string{
				"Not scanning every port any more: 192.0.2.8", "IP address: 192.0.2.8",
				"What happened: it stopped answering while all of its ports were being scanned, and it was still silent in the next usual scan. It may be too much for it",
				"What it means: Panoptes leaves its other ports alone until an administrator allows it again. It still gets its usual scan each day",
				"What to do: check that it works, and restart it if it doesn't. If it only sleeps a lot, allow scanning every port again on its page", "Site: Lab",
			},
			details: `{"reason":"rounds","state":"rounds_off","times":1}`,
		},
		{
			what: "a device that stopped answering three times",
			event: w.event("phone", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_DeviceRoundsOff{DeviceRoundsOff: &eventsv1.DeviceRoundsOff{AddressSpaceId: "lan", Reason: eventsv1.DeviceRoundsOff_REASON_ROUNDS, Times: 3}}
			}),
			randomized: true,
			says: []string{
				"Not scanning every port any more: 192.0.2.8", "IP address: 192.0.2.8",
				"What happened: it has stopped answering 3 times now while all of its ports were being scanned. It may be too much for it",
				"What it means: Panoptes leaves its other ports alone until an administrator allows it again. It still gets its usual scan each day",
				"What to do: check that it works, and restart it if it doesn't. If it only sleeps a lot, allow scanning every port again on its page", "Site: Lab",
			},
			details: `{"reason":"rounds","state":"rounds_off","times":3}`,
		},
		{
			what: "a network where many devices are left alone",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_RangeRoundsStopped{RangeRoundsStopped: &eventsv1.RangeRoundsStopped{AddressSpaceId: "lan", Cidr: "192.0.2.0/24", WorkerId: "w1", WorkerName: "Scanner", Devices: 4, ForGood: true}}
			}),
			says: []string{
				"Not scanning every port any more of 4 devices in 192.0.2.0/24",
				"What happened: they stopped answering while Scanner scanned all of their ports. With so many, it's mostly a firewall or a security system that shuts the worker out",
				"What it means: Panoptes leaves their other ports alone until an administrator allows it again. If more of them follow there, you don't hear of each. They still get their usual scan each day",
				"What to do: look for the worker's address in your firewall or security system, and allow it there. Then allow scanning every port again on the devices' pages. If it isn't that, leave this network out in the settings",
			},
			details: `{"address_space":{"id":"lan","name":"LAN"},"devices":4,"network":"192.0.2.0/24","state":"rounds_off","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
		{
			what: "an eye that flooded the bus with heartbeats",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
					Who: &eventsv1.BusSuspended_EyeId{EyeId: "north"}, Name: "North pole", MessagesPerSecond: 100, Heartbeats: true,
					Until: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)),
				}}
			}),
			says: []string{
				"Eye shut out for flooding the message bus: North pole", "Eye: North pole, until 2026-03-04 05:06 UTC",
				"What happened: it sent 100 heartbeats a second. An honest one sends one every 30 seconds, a few more when something changes, and at most one a second if it keeps crashing",
				"What to do: look at its host now. If somebody else may be using it, revoke it: otherwise it's let in again after that time",
			},
			details: `{"eyes":[{"id":"north","name":"North pole"}],"heartbeats_per_second":100,"state":"suspended","until":"2026-03-04T05:06:00Z"}`,
		},
		{
			what: "an eye that logged in under another name",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
					Who: &eventsv1.BusSuspended_EyeId{EyeId: "north"}, Name: "North pole", OtherName: true,
					Until: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)),
				}}
			}),
			says: []string{
				"Eye shut out for logging in under another name: North pole", "Eye: North pole, until 2026-03-04 05:06 UTC",
				"What happened: it logged in to the message bus under another name than its own. An honest one never does that, so somebody else may have its keys",
				"What to do: revoke it, unless you know who did it, and set its host up from scratch. Otherwise it's let in again after that time",
			},
			details: `{"eyes":[{"id":"north","name":"North pole"}],"other_name":true,"state":"suspended","until":"2026-03-04T05:06:00Z"}`,
		},
		{
			what: "a worker that flooded the bus",
			event: w.event("", func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_BusSuspended{BusSuspended: &eventsv1.BusSuspended{
					Who: &eventsv1.BusSuspended_WorkerId{WorkerId: "w1"}, Name: "Scanner", MessagesPerSecond: 60_000, BytesPerSecond: 7_500_000,
					Until: timestamppb.New(time.Date(2026, 3, 4, 5, 6, 0, 0, time.UTC)),
				}}
			}),
			says: []string{
				"Worker shut out for flooding the message bus: Scanner", "Worker: Scanner, until 2026-03-04 05:06 UTC",
				"What happened: it sent 60000 messages a second, 7 MB in all, was cut off, and did it again. An honest one never sends that much",
				"What to do: look at its host now. If somebody else may be using it, revoke it: otherwise it's let in again after that time",
			},
			details: `{"bytes_per_second":7500000,"messages_per_second":60000,"state":"suspended","until":"2026-03-04T05:06:00Z","workers":[{"id":"w1","name":"Scanner"}]}`,
		},
	} {
		got, randomized, err := n.describe(t.Context(), dbtest.AppOf(w.pool), tt.event, triggerOf(tt.event))
		if err != nil {
			t.Errorf("%s: %v", tt.what, err)
			continue
		}
		a := &alert.Alert{ID: got.ID, Type: alert.Single, Title: got.Title, Event: got}
		says, _, _ := strings.Cut(a.Plain(0), "\nWhen: ")
		if lines := slices.DeleteFunc(strings.Split(says, "\n"), func(s string) bool { return s == "" }); !slices.Equal(lines, tt.says) {
			t.Errorf("%s says\n  %s\nwant\n  %s", tt.what, strings.Join(lines, "\n  "), strings.Join(tt.says, "\n  "))
		}
		if randomized != tt.randomized {
			t.Errorf("%s: randomized is %v", tt.what, randomized)
		}
		if raw, err := json.Marshal(got.Details); err != nil || string(raw) != tt.details {
			t.Errorf("%s has the details %s, %v\nwant %s", tt.what, raw, err, tt.details)
		}
		if tt.event.GetDhcpRogueServer() != nil && a.URL() != "https://panoptes.example.com/monitor/events?type=dhcp.rogue_server" {
			t.Errorf("%s leads to %q, want the list of unknown DHCP servers", tt.what, a.URL())
		}
		if got.Device != nil && got.Device.URL != "https://panoptes.example.com/device/"+got.Device.ID {
			t.Errorf("%s leads to %q", tt.what, got.Device.URL)
		}
	}
}

func unapproved(ev *eventsv1.Event) {
	ev.Detail = &eventsv1.Event_EyeUnapproved{EyeUnapproved: &eventsv1.EyeUnapproved{
		SiteId: "hq", EyeId: "east", Name: "East", EnrolledAt: timestamppb.New(time.Date(2027, 1, 14, 22, 5, 0, 0, time.UTC)),
	}}
}

func TestIntegrationWhoGetsAlerts(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	n := w.notifier(t, &outside{})
	hq, lab, all, off := w.hook(t, "hq"), w.hook(t, "lab"), w.hook(t, "all"), w.hook(t, "off")
	w.subscribe(t, channel.Subscription{ChannelID: hq.ID, Sites: []string{"hq"}}, channel.Subscription{ChannelID: lab.ID, Sites: []string{"lab"}, Randomized: channel.AsOthers},
		channel.Subscription{ChannelID: all.ID, AllSites: true, Randomized: channel.Ignored}, to(off))
	s := off.Settings
	s.Enabled = false
	if _, err := w.store.Update(t.Context(), "acme", off.ID, s, nil); err != nil {
		t.Fatal(err)
	}

	const channels = `SELECT c.name FROM alert_deliveries d JOIN notification_channels c USING (org_id, channel_id) WHERE d.alert_id = '%s' ORDER BY 1`
	conflict := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{AddressSpaceId: "lan", Ip: ip("192.0.2.8")}}
	}
	rogue := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: &eventsv1.DhcpRogueServer{EyeId: "east", Interface: "vlan30"}}
	}
	for _, tt := range []struct {
		what  string
		event *eventsv1.Event
		want  []string
	}{
		{"a device at hq", w.newDevice("printer"), []string{"all", "hq"}},
		{"a phone at lab", w.newDevice("phone"), []string{"lab"}},
		{"a device at no site", w.newDevice("bare"), []string{"all"}},
		{"a conflict that a phone is in", w.event("phone", conflict), []string{"all", "lab"}},
		{"a DHCP server that the eye at hq heard", w.event("", rogue), []string{"all", "hq"}},
		{"an eye at hq that nobody let in", w.event("", unapproved), []string{"all", "hq"}},
		{"something nobody can subscribe to", w.event("printer", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_DeviceReturned{DeviceReturned: &eventsv1.DeviceReturned{}}
		}), nil},
		{"a failed notification", w.event("", func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_NotificationFailed{NotificationFailed: &eventsv1.NotificationFailed{ChannelId: "x"}}
		}), nil},
	} {
		handle(t, n, tt.event, tt.event) // the second time changes nothing
		w.want(t, tt.what, fmt.Sprintf(channels, tt.event.GetEventId()), tt.want...)
	}
	w.want(t, "digests", `SELECT reason, trigger FROM alert_digest_items`)
}

// What goes into a digest says why. An event of a new device that isn't quiet comes at once.
func TestIntegrationWhyItsQuiet(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	all := w.hook(t, "all")
	w.subscribe(t, to(all))
	quiet := func(change func(*eventsv1.Event)) *eventsv1.Event {
		ev := w.newDevice("printer")
		ev.Baseline = true
		change(ev)
		return ev
	}
	firstScan := func(ev *eventsv1.Event) { ev.FirstScan = true }
	newData := func(ev *eventsv1.Event) { ev.NewData = true }
	newRules := func(ev *eventsv1.Event) { ev.NewRules = true }
	handle(t, n, quiet(firstScan), quiet(firstScan), quiet(newData), quiet(newRules), quiet(func(*eventsv1.Event) {}), w.newDevice("bare"))
	w.step(t, n)
	if got := o.got(); len(got) != 1 {
		t.Errorf("at once, there's %q, want only the one that isn't quiet", got)
	}
	w.want(t, "what waits", `SELECT reason, count(*) FROM alert_digest_items GROUP BY 1 ORDER BY 1`, "baseline 1", "first_scan 2", "new_data 1", "new_rules 1")
	w.pass(45 * time.Minute)
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.step(t, n)
	got := o.got()
	slices.Sort(got)
	if want := []string{
		"all |  | 1 event from better rules for finding vulnerabilities", "all |  | 1 event from new vulnerability data", "all |  | 1 event on networks that are new to Panoptes", "all |  | 2 events from first scans of new devices",
	}; !slices.Equal(got, want) {
		t.Errorf("the digests are %q, want %q", got, want)
	}
	w.want(t, "their reasons and pages", `SELECT content->'summary'->>'reason', content->'summary'->>'url' LIKE '%first=shown' FROM alerts WHERE content->>'type' = 'digest' ORDER BY 1`,
		"baseline true", "first_scan true", "new_data true", "new_rules true")
}

// Nobody is told what visitors do, not in a digest either. The first time that one is somewhere else is news.
func TestIntegrationVisitors(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "all")))
	visitor := w.newDevice("printer")
	visitor.Baseline, visitor.Visitor = true, true
	joined := w.newDevice("printer")
	joined.GetDeviceNew().VisitorSince = timestamppb.New(time.Date(2026, 3, 4, 12, 0, 0, 0, time.UTC))
	handle(t, n, visitor, joined)
	w.step(t, n)
	if got := o.got(); len(got) != 1 {
		t.Errorf("told %q, want only the one that isn't a visitor any more", got)
	}
	w.want(t, "what waits", `SELECT reason FROM alert_digest_items`)
	w.want(t, "since when it had been one", `SELECT f->'value'->0->>'text' FROM alerts, json_array_elements(content->'event'->'facts') f WHERE f->>'label' = 'Was a visitor since'`, "4 March 2026")
}

// Nobody is told what only turned out because of an update of Panoptes, not in a digest either.
func TestIntegrationOnlyByAnUpdate(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	w.subscribe(t, to(w.hook(t, "all")))
	update, first := w.newDevice("printer"), w.newDevice("printer")
	update.Baseline, update.Update, first.Baseline = true, true, true
	handle(t, n, update, first)
	w.step(t, n)
	if got := o.got(); len(got) != 0 {
		t.Errorf("told %q, want nothing", got)
	}
	w.want(t, "what waits for a digest", `SELECT reason FROM alert_digest_items`, "baseline")
}

func TestIntegrationBaselineDigest(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	a, b := w.hook(t, "a"), w.hook(t, "b")
	w.subscribe(t, to(a), channel.Subscription{ChannelID: b.ID, Sites: []string{"lab"}})

	first := func(device string) *eventsv1.Event {
		ev := w.newDevice(device)
		ev.Baseline = true
		return ev
	}
	digests := func() []string {
		t.Helper()
		if err := n.sendDigests(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.step(t, n)
		return o.got()
	}
	for _, id := range w.more(t, 120) {
		handle(t, n, first(id))
	}
	phone := first("phone")
	conflict := w.event("printer", func(ev *eventsv1.Event) {
		ev.Baseline = true
		ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{AddressSpaceId: "lan", Ip: ip("192.0.2.7")}}
	})
	handle(t, n, phone, phone, conflict)
	if got := digests(); len(got) != 0 {
		t.Errorf("while events are coming in, there's already %q", got)
	}
	w.pass(44 * time.Minute)
	handle(t, n, first("bare")) // and it isn't quiet yet
	w.pass(44 * time.Minute)
	if got := digests(); !slices.Equal(got, []string{"b |  | 1 event on networks that are new to Panoptes"}) {
		t.Errorf("44 minutes after the last event for a, and 88 after b's: %q", got)
	}
	w.pass(time.Minute)
	if got := digests(); !slices.Equal(got, []string{"a |  | 123 events on networks that are new to Panoptes"}) {
		t.Errorf("once it's quiet, the digest is %q", got)
	}
	if got := digests(); len(got) != 0 {
		t.Errorf("after that, there's another one: %q", got)
	}
	handle(t, n, phone) // delivered again by the bus, long after
	w.pass(24 * time.Hour)
	if got := digests(); len(got) != 0 {
		t.Errorf("an event that was in a digest comes again: %q", got)
	}

	var raw []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT content FROM alerts ORDER BY length(content::text) DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var d alert.Alert
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	var counts []string
	for _, c := range d.Summary.Counts {
		site := "-"
		if c.Site != nil {
			site = c.Site.Name
		}
		counts = append(counts, fmt.Sprint(c.Trigger, " ", site, " ", c.Count))
	}
	if want := []string{"new_device Main Office 120", "new_device Lab 1", "new_device - 1", "ip_conflict Main Office 1"}; !slices.Equal(counts, want) {
		t.Errorf("the digest counts %q, want %q", counts, want)
	}
	if len(d.Summary.Events) != maxListed || d.Summary.Events[0].Trigger != alert.IPConflict || !strings.Contains(d.Plain(0), "and 23 more") {
		t.Errorf("the digest lists %d events, the first one a %s, want %d and the conflict first", len(d.Summary.Events), d.Summary.Events[0].Trigger, maxListed)
	}

	// It never gets quiet, but the digest comes all the same.
	for range 13 {
		handle(t, n, first("printer"))
		w.pass(30 * time.Minute)
	}
	if got := digests(); len(got) != 1 {
		t.Errorf("after six and a half hours of events: %q, want a digest", got)
	}
}

func TestIntegrationDigestOfPhones(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	c := w.hook(t, "a")
	w.subscribe(t, to(c))
	handle(t, n, w.newDevice("phone"))
	w.pass(23 * time.Hour)
	handle(t, n, w.newDevice("phone"))
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "after 23 hours", `SELECT type FROM alerts`)
	w.pass(time.Hour)

	// Two notifiers look at the same time.
	other := w.notifier(t, o)
	errs := make(chan error, 2)
	for _, n := range []*Notifier{n, other} {
		go func() { errs <- n.sendDigests(t.Context()) }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	w.step(t, n)
	if got := o.got(); !slices.Equal(got, []string{"a |  | 2 events about devices with random MAC addresses"}) {
		t.Errorf("after a day, there's %q", got)
	}

	// Nobody is told what waited for a channel that's turned off.
	handle(t, n, w.newDevice("phone"))
	s := c.Settings
	s.Enabled = false
	if _, err := w.store.Update(t.Context(), "acme", c.ID, s, nil); err != nil {
		t.Fatal(err)
	}
	w.pass(24 * time.Hour)
	if err := n.sendDigests(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what's waiting", `SELECT event_id FROM alert_digest_items WHERE alert_id IS NULL`)
	w.want(t, "alerts", `SELECT type FROM alerts`, "digest")
}

// When there are too many alerts of one kind, the rest is summed up until it's quieter.
func TestIntegrationStorm(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	n.cfg.StormAlerts = 10
	a, mail := w.hook(t, "a"), w.mail(t, "mail", "x@example.com", "y@example.com")
	w.subscribe(t, to(a), channel.Subscription{ChannelID: mail.ID, Sites: []string{"lab"}})
	sent := func() (list []string) {
		t.Helper()
		if err := n.sendDigests(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.step(t, n)
		return o.got()
	}
	ids := w.more(t, 40)
	stale := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: ev.GetOccurredAt()}}
	}
	conflict := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceIpConflict{DeviceIpConflict: &eventsv1.DeviceIpConflict{AddressSpaceId: "lan", Ip: ip("192.0.2.7")}}
	}

	var gone []*eventsv1.Event
	for _, id := range ids {
		gone = append(gone, w.event(id, stale))
	}
	handle(t, n, gone...)
	handle(t, n, gone[0], gone[39]) // the bus delivers these again, which changes nothing
	if got := sent(); len(got) != 10 {
		t.Errorf("of 40 devices that went, %d are sent right away: %q", len(got), got)
	}
	// Other alerts have limits of their own.
	handle(t, n, w.newDevice("printer"))
	for range 22 {
		handle(t, n, w.event("printer", conflict))
	}
	if got := sent(); len(got) != 21 || strings.Contains(strings.Join(got, ""), "more alert") {
		t.Errorf("a new device and 22 conflicts are sent as %q", got)
	}
	w.pass(time.Minute)
	if got := sent(); !slices.Equal(got, []string{"a |  | 32 more alerts"}) {
		t.Errorf("a minute later, there's %q", got)
	}
	var raw []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT content FROM alerts WHERE type = 'digest'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var d alert.Alert
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	if says := d.Plain(0); d.Summary.Reason != alert.Storm || !strings.Contains(says, "Device gone: 30 at Main Office\nIP address conflict: 2 at Main Office\n") ||
		!strings.HasSuffix(says, "\nhttps://panoptes.example.com/monitor/events\n") {
		t.Errorf("the summary says\n%s", says)
	}

	// While it goes on, there's a summary every five minutes, and no single alerts.
	var all []string
	for i := range 30 {
		handle(t, n, w.event(ids[i], stale), w.event(ids[i+1], stale), w.event(ids[i+2], stale))
		w.pass(30 * time.Second)
		all = append(all, sent()...)
	}
	if want := slices.Repeat([]string{"a |  | 30 more alerts: Device gone"}, 3); !slices.Equal(all, want) {
		t.Errorf("in another 15 minutes with 6 alerts in each, there's %q, want %q", all, want)
	}

	// Few are sent one by one again.
	w.pass(5 * time.Minute)
	handle(t, n, w.event("printer", stale))
	if got := sent(); !slices.Equal(got, []string{"a |  | Device gone: Front Desk Printer, last at 192.0.2.7"}) {
		t.Errorf("once it's over, there's %q", got)
	}

	// An alert to two people is one alert.
	for range 12 {
		handle(t, n, w.event("phone", conflict))
	}
	if got := sent(); len(got) != 36 {
		t.Errorf("twelve conflicts at lab are sent as %d messages, want one for the webhook and two mails each", len(got))
	}
}

// While the clock was ahead, alerts and summaries got times that are still to come. Once it's right again, those hold up
// nothing, and don't look like a storm.
func TestIntegrationAfterAWrongClock(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	o := &outside{}
	n := w.notifier(t, o)
	n.cfg.StormAlerts = 3
	w.subscribe(t, to(w.hook(t, "a")))
	stale := func(ev *eventsv1.Event) {
		ev.Detail = &eventsv1.Event_DeviceStale{DeviceStale: &eventsv1.DeviceStale{LastSeenAt: ev.GetOccurredAt()}}
	}
	sent := func() []string {
		t.Helper()
		if err := n.sendDigests(t.Context()); err != nil {
			t.Fatal(err)
		}
		w.step(t, n)
		return o.got()
	}
	ids := w.more(t, 6)
	const ahead = 300 * 24 * time.Hour
	w.pass(ahead)
	for _, id := range ids[:4] {
		handle(t, n, w.event(id, stale))
	}
	if got := sent(); len(got) != 3 {
		t.Errorf("while the clock is ahead, there's %q, want 3 alerts", got)
	}
	w.pass(-ahead)
	if got := sent(); !slices.Equal(got, []string{"a |  | 1 more alert: Device gone"}) {
		t.Errorf("once it's right, there's %q, want the summary", got)
	}
	handle(t, n, w.event(ids[5], stale))
	if got := sent(); len(got) != 1 || !strings.HasPrefix(got[0], "a |  | Device gone: ") {
		t.Errorf("then there's %q, want a single alert", got)
	}
}
