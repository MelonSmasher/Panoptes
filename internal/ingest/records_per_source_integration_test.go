//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func aRecord(name, ip string) *envelopev1.MdnsRecord {
	return &envelopev1.MdnsRecord{Name: name, Type: envelopev1.DnsRecordType_DNS_RECORD_TYPE_A, Section: answer, TtlSeconds: 4500, CacheFlush: true,
		Data: &envelopev1.MdnsRecord_Ip{Ip: addr(ip)}}
}

// One host flooding mDNS names is held to its own limit and can't crowd out another host's records,
// while what's already there keeps being refreshed.
func TestIntegrationOneHostCantFillPassiveRecords(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{caps: caps{recordsPerSource: 5, recordsPerInterface: 1000}})
	now := w.at(0)

	for n := range 20 {
		w.deliver(t, i, w.mdns(now.Add(time.Duration(n)*time.Second), macB, "192.0.2.50", aRecord(fmt.Sprintf("h%d.local.", n), "192.0.2.50")))
	}
	w.want(t, "the flooding host is held to its limit", `SELECT count(*)::text AS a FROM passive_records WHERE src_mac = '`+macB+`'::macaddr`, "5")

	for n := range 3 {
		w.deliver(t, i, w.mdns(now.Add(time.Minute+time.Duration(n)*time.Second), macA, "192.0.2.10", aRecord(fmt.Sprintf("g%d.local.", n), "192.0.2.10")))
	}
	w.want(t, "another host's records still land", `SELECT count(*)::text AS a FROM passive_records WHERE src_mac = '`+macA+`'::macaddr`, "3")

	// An existing record of the flooding host keeps being refreshed, not washed out.
	later := now.Add(10 * time.Minute)
	w.deliver(t, i, w.mdns(later, macB, "192.0.2.50", aRecord("h0.local.", "192.0.2.50")))
	w.want(t, "still five: the refresh neither added nor evicted", `SELECT count(*)::text AS a FROM passive_records WHERE src_mac = '`+macB+`'::macaddr`, "5")
	w.want(t, "and the refreshed record is now the newest", `SELECT name AS a FROM passive_records WHERE src_mac = '`+macB+`'::macaddr ORDER BY heard_at DESC, name LIMIT 1`, "h0.local.")
}
