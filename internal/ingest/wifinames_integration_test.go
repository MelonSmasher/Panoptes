//go:build integration

package ingest

import (
	"testing"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// What an access point says replaces what it said before, and only if it has said something. Whoever is connected through it is indexed
// again when that's something else.
func TestIntegrationNamesOfAccessPoints(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	target := &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}
	c.w.one(t, c.i, c.w.run("east", c.w.at(0), envelopev1.Method_METHOD_SNMP_INTERFACES, target, func(x *envelopev1.SnapshotChunk) {
		x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{Interfaces: []*envelopev1.InterfaceRow{c.eth(5, "wlan0", upNow, -60), c.eth(6, "ath1", upNow, -60)}}}
	}))
	name := func(ssid string, index uint32, iface string) *envelopev1.WifiNameRow {
		n := &envelopev1.WifiNameRow{Ssid: []byte(ssid), Interface: iface}
		if index > 0 {
			n.IfIndex = proto.Uint32(index)
		}
		return n
	}
	says := func(m float64, rows *envelopev1.SnmpSystemRows) {
		t.Helper()
		rows.SysName = proto.String("access-1")
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, target, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: rows}
		}))
	}
	names := func(list ...*envelopev1.WifiNameRow) *envelopev1.SnmpSystemRows {
		return &envelopev1.SnmpSystemRows{WifiNames: list, MoreWifiNames: proto.Bool(false)}
	}
	stored := func(when string, want ...string) {
		t.Helper()
		var got []string
		rows, err := c.w.pool.Query(t.Context(), `SELECT name || '@' || port || ' ' || (extract(epoch FROM since - $1::timestamptz) / 60)::integer || CASE WHEN more THEN ' +' ELSE '' END || CASE WHEN missing_since IS NULL THEN '' ELSE ' ?' END FROM infrastructure_wifi ORDER BY name COLLATE "C", port COLLATE "C"`, c.w.at(0))
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			got = append(got, line)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: there's %q, want %q", when, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: there's %q, want %q", when, got, want)
			}
		}
	}
	says(1, names(name("Home", 5, ""), name("Home", 0, "ath1"), name("Guests", 0, "ath9"), name("a\nb", 5, "")))
	stored("by number, by name, on an interface that nobody knows, and one that nobody can read", "Guests@ 1 +", "Home@ath1 1 +", "Home@wlan0 1 +")
	says(61, names(name("Home", 5, ""), name("Home", 0, "ath1"), name("Guests", 0, "ath9")))
	stored("now that's all of them", "Guests@ 61", "Home@ath1 61", "Home@wlan0 61")
	says(121, &envelopev1.SnmpSystemRows{})
	stored("it wasn't asked", "Guests@ 61", "Home@ath1 61", "Home@wlan0 61")
	says(181, names(name("Home", 5, ""), name("Home", 6, "")))
	stored("one is gone, so all of them are since then", "Home@ath1 181", "Home@wlan0 181")
	says(100, names(name("Old", 5, "")))
	stored("an older reading comes late", "Home@ath1 181", "Home@wlan0 181")
	says(241, names())
	stored("it has none, once", "Home@ath1 181 ?", "Home@wlan0 181 ?")
	says(301, names(name("Home", 5, ""), name("Home", 6, "")))
	stored("they're back", "Home@ath1 181", "Home@wlan0 181")
	says(361, names())
	says(421, names())
	stored("none, twice in a row")
	says(481, &envelopev1.SnmpSystemRows{WifiNames: []*envelopev1.WifiNameRow{name("Corp", 5, "")}, MoreWifiNames: proto.Bool(true)})
	stored("one that has room for a single name", "Corp@wlan0 481 +")
}
