//go:build integration

package ingest

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Environment variables that point the property test at other seeds, and at more of them.
const (
	seedOffset = "PANOPTES_SEED_OFFSET"
	seedRounds = "PANOPTES_SEED_ROUNDS"
)

func number(t *testing.T, name string, def uint64) uint64 {
	t.Helper()
	s := os.Getenv(name)
	if s == "" {
		return def
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// Property: once everything has been delivered, delivering any of it again, in any order and
// any company, changes nothing. And what's stored always makes sense.
//
// There's one exception: names, services, and who repeats them. They're judged by who was known
// to have an address, and if they come again once more is known, they can be of use after all.
// So for those, it's the second delivery of everything that leaves nothing to change.
func TestIntegrationPropertyRedeliveryChangesNothing(t *testing.T) {
	t.Parallel()
	first := number(t, seedOffset, 1)
	for s := first; s < first+number(t, seedRounds, 3); s++ {
		t.Run(fmt.Sprintf("seed=%d", s), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(s, 0x6f6e6170))
			w := newWorld(t)
			w.exec(t, `INSERT INTO ranges (org_id, range_id, site_id, address_space_id, eye_id, kind, cidr, interface) VALUES
				('acme', 'office-too', 'hq', 'lan', 'west', 'attached', '192.0.2.0/24', 'eth1')`)
			i := w.ingest(t, Config{DHCPSightings: 2})
			if err := i.syncCoverage(t.Context(), "acme", w.at(-1)); err != nil {
				t.Fatal(err)
			}
			all := w.anything(r, 120)
			w.inBatches(t, r, i, all)
			w.makesSense(t)
			hosts := w.dump(t, whoIsWho)
			w.inBatches(t, r, i, all)
			sameFacts(t, "who is who after delivering everything again", hosts, w.dump(t, whoIsWho))
			w.makesSense(t)
			before := w.dump(t, everything)
			for range 3 {
				again := slices.Clone(all)
				r.Shuffle(len(again), func(a, b int) { again[a], again[b] = again[b], again[a] })
				w.inBatches(t, r, i, again[:r.IntN(len(again)+1)])
				if sameFacts(t, "after delivering some of it again", before, w.dump(t, everything)); t.Failed() {
					t.FailNow()
				}
			}
		})
	}
}

func (w *world) inBatches(t *testing.T, r *rand.Rand, i *Ingest, envs []*envelopev1.Envelope) {
	t.Helper()
	for len(envs) > 0 {
		n := 1 + r.IntN(min(len(envs), 12))
		w.deliver(t, i, envs[:n]...)
		envs = envs[n:]
	}
}

// whoIsWho is what doesn't depend on names and services, and everything is what redelivery
// mustn't change in the end.
var (
	whoIsWho = []string{
		"(SELECT device_id, kind, status, status_at, randomized, site_id, site_at, first_seen, last_seen, last_confirmed_alive, conflicts, merged_into FROM devices)",
		"(SELECT binding_id, ip, mac, earlier_macs, device_id, generation, opened_at, closed_at, close_reason, contested, last_bound, last_observed, seen, lookups FROM bindings)",
		"(SELECT * FROM events WHERE type <> 'device.hostname_changed')",
		"device_macs", "device_aliases", "device_days", "addresses", "address_answers", "sightings", "arp_sweeps", "dhcp_clients", "dhcp_segments", "dhcp_servers",
		"collection_runs", "collection_coverage", "collection_gaps", "snapshot_chunks", "address_probes", "eye_reception",
	}
	everything = append([]string{
		"devices", "bindings", "events", "device_names", "device_name_history", "passive_services", "passive_service_history", "responders", "overheard", "virtual_gateways", "outbox",
	}, whoIsWho[3:]...)
)

func (w *world) dump(t *testing.T, tables []string) []string {
	t.Helper()
	var all []string
	for _, table := range tables {
		for _, row := range w.query(t, `SELECT to_jsonb(x)::text AS a FROM `+table+` x ORDER BY 1`) {
			all = append(all, table+" "+row)
		}
	}
	return all
}

// makesSense checks what has to hold whatever happened.
func (w *world) makesSense(t *testing.T) {
	t.Helper()
	for what, sql := range map[string]string{
		"an open binding whose generation isn't its address's": `SELECT b.binding_id AS a FROM bindings b JOIN addresses a USING (org_id, address_space_id, ip)
			WHERE b.closed_at IS NULL AND b.generation <> a.generation`,
		"a merged device that still has something": `SELECT device_id AS a FROM devices d WHERE status = 'merged' AND (EXISTS (SELECT 1 FROM device_macs m WHERE m.device_id = d.device_id)
			OR EXISTS (SELECT 1 FROM bindings b WHERE b.device_id = d.device_id AND closed_at IS NULL) OR EXISTS (SELECT 1 FROM passive_services s WHERE s.device_id = d.device_id))`,
		"a merged device without an alias":  `SELECT device_id AS a FROM devices d WHERE status = 'merged' AND NOT EXISTS (SELECT 1 FROM device_aliases WHERE old_device_id = d.device_id AND new_device_id = d.merged_into)`,
		"an open binding of a stale device": `SELECT binding_id AS a FROM bindings JOIN devices USING (org_id, device_id) WHERE closed_at IS NULL AND status <> 'active'`,
		"a device that nobody announced":    `SELECT device_id AS a FROM devices WHERE device_id NOT IN (SELECT device_id FROM events WHERE type = 'device.new')`,
		"a device whose last day isn't known": `SELECT device_id AS a FROM devices d WHERE status <> 'merged' AND NOT EXISTS (SELECT 1 FROM device_days s
			WHERE s.device_id = d.device_id AND s.day = (d.last_seen AT TIME ZONE 'UTC')::date)`,
		"a device that isn't indexed":       `SELECT device_id AS a FROM devices WHERE 'idx.acme.' || device_id NOT IN (SELECT subject FROM outbox)`,
		"an event that isn't sent":          `SELECT event_id AS a FROM events WHERE event_id NOT IN (SELECT id FROM outbox)`,
		"a service with a goodbye after it": `SELECT s.instance AS a FROM passive_services s JOIN passive_service_history h USING (org_id, device_id, protocol, port, transport, instance) WHERE h.ended_at >= s.last_seen`,
	} {
		if bad := w.query(t, sql); len(bad) > 0 {
			t.Errorf("there's %s: %s", what, strings.Join(bad, ", "))
		}
	}
}

// anything makes up n messages of every kind, some hours' worth, mostly in order.
func (w *world) anything(r *rand.Rand, n int) []*envelopev1.Envelope {
	macs := []string{macA, macB, macC, macR, "da:00:5e:00:53:01", "00:00:5e:00:01:07"}
	mac := func() string { return macs[r.IntN(len(macs))] }
	ip := func() string { return fmt.Sprintf("192.0.2.%d", 10+r.IntN(6)) }
	far := func() string { return fmt.Sprintf("198.51.100.%d", 10+r.IntN(4)) }
	var all []*envelopev1.Envelope
	minute := 0.0
	for len(all) < n {
		minute += r.Float64() * 12
		if r.IntN(30) == 0 {
			minute += 120
		}
		at := w.at(minute - r.Float64()*r.Float64()*20) // some of it's late
		switch k := r.IntN(100); {
		case k < 20:
			all = append(all, w.arp(at, mac(), ip()))
		case k < 45:
			var pairs []string
			for range r.IntN(7) {
				pairs = append(pairs, mac()+" "+ip())
			}
			if r.IntN(12) == 0 {
				for h := range 20 { // something answers for everyone
					pairs = append(pairs, fmt.Sprintf("%s 192.0.2.%d", macR, 10+h))
				}
			}
			env := w.sweep(at, pairs...)
			switch r.IntN(6) {
			case 0:
				w.failed(env, envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT)
			case 1:
				env.Producer.ProducerId = "west"
				target := env.GetSnapshot().Header.Target.GetRange()
				target.RangeId, target.InterfaceName = "office-too", proto.String("eth1")
			case 2:
				all = append(all, w.chunks(env, 3)...)
				continue
			}
			all = append(all, env)
		case k < 58:
			var ips []string
			for range r.IntN(4) {
				ips = append(ips, far())
			}
			slices.Sort(ips)
			env := w.answers(at, slices.Compact(ips)...)
			env.GetSnapshot().Header.IpSweepRun.BlanketResponder = r.IntN(8) == 0
			for _, row := range env.GetSnapshot().GetIpSweep().Rows {
				if r.IntN(3) == 0 {
					row.Answer, row.TcpPort = envelopev1.IpSweepAnswer_IP_SWEEP_ANSWER_TCP_CONNECTED, proto.Uint32(443)
				}
			}
			all = append(all, env)
		case k < 66:
			all = append(all, w.arp(at, mac(), far())) // a MAC for an address that only answered
		case k < 72:
			all = append(all, w.dhcp(at, ack, mac(), func(d *envelopev1.DhcpEvent) { d.YourIp = addr(ip()) }))
		case k < 78:
			all = append(all, w.dhcp(at, request, mac(), func(d *envelopev1.DhcpEvent) {
				d.ServerIp = addr(fmt.Sprintf("192.0.2.%d", 1+r.IntN(3)))
				d.Hostname, d.VendorClass = proto.String(fmt.Sprintf("host-%d", r.IntN(3))), proto.String(fmt.Sprintf("class-%d", r.IntN(2)))
			}))
		case k < 88:
			about := ip()
			records := []*envelopev1.MdnsRecord{srv(uint32(630+r.IntN(2)), uint32(120*r.IntN(4))), txt("x"), host(about)}
			r.Shuffle(len(records), func(a, b int) { records[a], records[b] = records[b], records[a] })
			from := about
			if r.IntN(5) == 0 {
				from = ip()
			}
			all = append(all, w.mdns(at, mac(), from, records[:1+r.IntN(3)]...))
		case k < 94:
			about := ip()
			env := w.ssdp(at, mac(), about, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE, fmt.Sprintf("uuid:%d", r.IntN(3)), "http://"+about+":80/")
			if r.IntN(4) == 0 {
				env = w.ssdp(at, mac(), about, envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE, fmt.Sprintf("uuid:%d", r.IntN(3)), "")
			}
			all = append(all, env)
		case k < 98:
			all = append(all, w.run("east", at, envelopev1.Method_METHOD_REVERSE_DNS, rangeTarget("office", "192.0.2.0/24"), func(c *envelopev1.SnapshotChunk) {
				c.Rows = &envelopev1.SnapshotChunk_ReverseDns{ReverseDns: &envelopev1.ReverseDnsRows{Rows: []*envelopev1.ReverseDnsRow{{
					Ip: addr(ip()), LookedUpAt: timestamppb.New(at.Add(time.Second)), Outcome: envelopev1.ReverseDnsOutcome_REVERSE_DNS_OUTCOME_NAMES,
					Names: []string{fmt.Sprintf("name-%d.example.com.", r.IntN(3))},
				}}}}
			}))
		default:
			gap := w.message("east", envelopev1.Kind_KIND_GAP, at)
			gap.Payload = &envelopev1.Envelope_Gap{Gap: &envelopev1.GapMarker{
				Reason: envelopev1.GapReason_GAP_REASON_OUTBOX_SIZE, LostFrom: timestamppb.New(at.Add(-10 * time.Minute)), LostTo: timestamppb.New(at),
				Losses: []*envelopev1.GapLoss{{Source: &envelopev1.GapLoss_Method{Method: envelopev1.Method_METHOD_ARP_SWEEP}, Messages: 1}},
			}}
			all = append(all, gap)
		}
	}
	return all
}
