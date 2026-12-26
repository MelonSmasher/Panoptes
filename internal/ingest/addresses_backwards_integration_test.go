//go:build integration

package ingest

import (
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// A switch can say its addresses backwards. What was filed from that goes away by itself once a reading has them right: from its list
// at once, and from the inventory an hour later.
func TestIntegrationWrongAddressesGoWithTheNextReading(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	clock := w.at(0)
	i := w.ingest(t, Config{Now: func() time.Time { return clock }})
	n.registerAt(t, w, w.at(-10), "core-1")
	at := func(minute float64) time.Time { clock = w.at(minute + 2); return w.at(minute) }
	w.one(t, i, only(n.read(t, w, at(0), "core-1"), envelopev1.Method_METHOD_SNMP_SYSTEM, interfaces)...)
	reads := func(minute float64, ips ...string) {
		t.Helper()
		rows := &envelopev1.SnmpAddressesRows{}
		for n, ip := range ips {
			rows.Addresses = append(rows.Addresses, &envelopev1.InterfaceAddressRow{Ip: addr(ip), IfIndex: uint32(n + 1)}) //nolint:gosec // a few
		}
		w.one(t, i, w.run("east", at(minute), envelopev1.Method_METHOD_SNMP_ADDRESSES, gearTarget("core-1"), func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: rows}
		}))
	}
	const (
		lists = `SELECT host(ip) AS a FROM infrastructure_addresses ORDER BY ip`
		holds = `SELECT host(ip) AS a FROM addresses WHERE router_device_id IS NOT NULL ORDER BY ip`
	)
	reads(5, "1.2.0.192", "7.100.51.198")
	w.want(t, "what it lists backwards", lists, "1.2.0.192", "7.100.51.198", "192.0.2.1")
	w.want(t, "what it holds then", holds, "1.2.0.192", "7.100.51.198", "192.0.2.1")
	reads(65, "192.0.2.1", "198.51.100.7")
	w.want(t, "what it lists", lists, "192.0.2.1", "198.51.100.7")
	w.want(t, "what it holds", holds, "192.0.2.1", "198.51.100.7")
	// In the inventory, it's like any address that a device has had: over once two readings in a row don't have it.
	w.deliver(t, i, w.chatter(5, 125)...)
	w.quiet(t, i, 66)
	w.want(t, "who has which address, after one reading", bindingsNow, "1.2.0.192 open", "7.100.51.198 open", "192.0.2.1 open", "198.51.100.7 open")
	reads(125, "192.0.2.1", "198.51.100.7")
	w.quiet(t, i, 126)
	w.want(t, "who has which address, after two", bindingsNow, "1.2.0.192 absent", "7.100.51.198 absent", "192.0.2.1 open", "198.51.100.7 open")
}
