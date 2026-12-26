package api

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/indexer"
)

// These are the examples in /api/v1/openapi.json. They're made of the same structs as the answers, and there's no such network.

const exampleQuery = "port:22 last_seen:<30d"

var (
	exampleSeen, exampleLast = time.Date(2026, 3, 1, 9, 12, 0, 0, time.UTC), time.Date(2026, 12, 23, 16, 40, 0, 0, time.UTC)
	exampleSite              = indexer.Ref{ID: "01kjmf0qy0site00000000office", Name: "Office"}
	exampleSpace             = indexer.Ref{ID: "01kjmf0qy0space0000000000main", Name: "main"}
	exampleSwitch            = indexer.Ref{ID: "01kjmf0qy0device000000switch", Name: "sw-office"}
	exampleVLAN              = 10
)

const (
	exampleDevice = "01kjmf0qy0device00000printer"
	exampleMAC    = "00:00:5e:00:53:21"
	exampleIP     = "192.0.2.10"
	exampleName   = "printer-front"
	exampleVendor = "Example Imaging"
)

func exampleHost() scriptedHost {
	site := scriptedRef(exampleSite)
	return scriptedHost{
		ID: exampleDevice, Name: exampleName, Hostname: exampleName, Status: "active", Type: "printer", Site: &site,
		Names:     []scriptedName{{Name: exampleName + ".example.com", Source: "dhcp"}},
		Addresses: []scriptedAddress{{IP: exampleIP, Space: scriptedRef(exampleSpace), Current: true, FirstSeen: exampleSeen, LastSeen: exampleLast}},
		MACs:      []string{exampleMAC}, Vendors: []string{exampleVendor}, Known: true, Tags: []string{"finance"}, RuleTags: []string{"self-signed"},
		FirstSeen: exampleSeen, LastSeen: exampleLast,
		SwitchPorts: []scriptedPort{{Switch: scriptedRef(exampleSwitch), Port: "Gi1/0/3", VLAN: &exampleVLAN, Speed: 1000, Duplex: "full", Description: "Room 2.114"}},
		Services:    []scriptedService{{Port: 22, Transport: "tcp", Protocol: "ssh", Source: "active", IP: exampleIP, Product: "OpenSSH", Version: "9.6", FirstSeen: exampleSeen, LastSeen: exampleLast}},
	}
}

func exampleSearch() searchAnswer {
	raw, err := json.Marshal(exampleHost())
	if err != nil {
		panic(err) // there's nothing in it that can't be encoded
	}
	return searchAnswer{Schema: scriptSchema, Query: exampleQuery, Found: 12, More: true, Cursor: "bmV4dC1wYWdl", Devices: []encoded[scriptedHost]{raw}}
}

func exampleLookup() answer {
	return answer{IP: exampleIP, Results: []result{{
		Space: exampleSpace, AddressLastSeen: exampleLast, DeviceID: exampleDevice, Status: "active", Hostnames: []string{exampleName}, MACs: []string{exampleMAC},
		Vendors: []string{exampleVendor}, Site: &exampleSite, Tags: []string{"finance"}, RuleTags: []string{}, Known: true, FirstSeen: exampleSeen, LastSeen: exampleLast,
		Locations: []lookupLocation{{Switch: exampleSwitch, Port: "Gi1/0/3", VLAN: &exampleVLAN}},
	}}}
}

// exampleFile has one device, and the row that says that this is all of them.
func exampleFile() string {
	known := map[string]string{
		"device_id": exampleDevice, "name": exampleName, "status": "active", "site": exampleSite.Name, "ip_addresses": exampleIP, "mac_addresses": exampleMAC, "vendors": exampleVendor,
		"tags": "finance", "open_ports": "22", "first_seen": exampleSeen.Format(time.RFC3339), "last_seen": exampleLast.Format(time.RFC3339), "incomplete": "false",
		"rule_tags": "self-signed", "hostname": exampleName,
	}
	device, end := make([]string, len(deviceColumns)), make([]string, len(deviceColumns))
	for i, column := range deviceColumns {
		device[i] = known[column]
	}
	copy(end, []string{"end", "1", "1"})
	var b strings.Builder
	w := csv.NewWriter(&b)
	_ = w.WriteAll([][]string{deviceColumns, device, end}) // it can't fail
	return b.String()
}
