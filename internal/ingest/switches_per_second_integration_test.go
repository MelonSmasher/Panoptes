//go:build integration

package ingest

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/relay"
)

// How many messages about switches ingest takes in a second, from the bus into Postgres. Each switch has 70 ports, eight neighbors that are
// read too, six phones that only say that they're a bridge, and 120 addresses, of which some come and go. Every five minutes, it sends
// four messages. Run by itself: PANOPTES_MEASURE=1, and PANOPTES_SWITCHES for how many there are, or 140.
func TestIntegrationSwitchesPerSecond(t *testing.T) {
	if os.Getenv("PANOPTES_MEASURE") == "" {
		t.Skip("it takes a while, and only measures")
	}
	many := 140
	if n, err := strconv.Atoi(os.Getenv("PANOPTES_SWITCHES")); err == nil {
		many = n
	}
	w := newWorld(t)
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id, created_at)
		SELECT 'acme', 'sw-'||n, 'sw-'||n, '198.18.0.0'::inet + n, 'hq', 'lan', 'east', now() - interval '1 day' FROM generate_series(1, $1::int) n`, many)
	mac := func(kind, n, x int) []byte { return []byte{0, 0, 0x5e, byte(kind<<6 | n>>8), byte(n), byte(x)} }
	round := func(r int) (out []*envelopev1.Envelope) {
		began := time.Now().Add(time.Duration(5*r-30) * time.Minute).UTC().Truncate(time.Second)
		for n := 1; n <= many; n++ {
			at := began.Add(time.Duration(n*250/many) * time.Second)
			read := func(m envelopev1.Method, x *envelopev1.SnapshotChunk) {
				env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, at)
				x.ChunkCount, x.Header = 1, &envelopev1.SnapshotHeader{SnapshotId: "s" + env.GetMessageId(), Method: m, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Second)), Complete: true,
					Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: fmt.Sprintf("sw-%d", n)}}}}
				env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: x}
				out, at = append(out, env), at.Add(time.Second)
			}
			ports, links, hosts := &envelopev1.SnmpInterfacesRows{}, &envelopev1.SnmpLldpRows{}, &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE, AgingTimeSeconds: proto.Uint32(300)}
			for p := uint32(1); p <= 70; p++ {
				ports.Interfaces = append(ports.Interfaces, &envelopev1.InterfaceRow{IfIndex: p, IfName: proto.String(fmt.Sprintf("0/%d", p)), IfDescr: proto.String(fmt.Sprintf("Port %d", p)), IfType: proto.Uint32(6), Mac: mac(1, n, int(p)),
					AdminStatus: envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP.Enum(), OperStatus: envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum()})
				ports.BridgePorts = append(ports.BridgePorts, &envelopev1.BridgePortRow{BridgePort: p, IfIndex: p})
			}
			hears := func(port int, chassis []byte, remote, name string) {
				links.Neighbors = append(links.Neighbors, &envelopev1.LldpNeighborRow{LocalPortNum: uint32(port), RemoteIndex: 1, System: &envelopev1.LldpSystem{ //nolint:gosec // small
					ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: chassis},
					PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_INTERFACE_NAME, Value: []byte(remote)}, SystemName: proto.String(name),
					Capabilities: &envelopev1.LldpCapabilities{Supported: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE}, Enabled: []envelopev1.LldpCapability{envelopev1.LldpCapability_LLDP_CAPABILITY_BRIDGE}},
				}})
			}
			has := func(m []byte, port int) {
				hosts.Entries = append(hosts.Entries, &envelopev1.FdbRow{Mac: m, VlanId: proto.Uint32(1), BridgePort: proto.Uint32(uint32(port)), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum()}) //nolint:gosec // small
			}
			for k := 1; k <= 4; k++ {
				next, last := 1+(n-1+k)%many, 1+(n-1-k+many)%many
				hears(60+k, mac(1, next, 1), fmt.Sprintf("0/%d", 64+k), fmt.Sprintf("sw-%d", next))
				hears(64+k, mac(1, last, 1), fmt.Sprintf("0/%d", 60+k), fmt.Sprintf("sw-%d", last))
			}
			for p := 1; p <= 6; p++ {
				hears(p, mac(2, n, p), "1", "phone")
				has(mac(2, n, p), p)
			}
			for h := 10; h < 34; h++ {
				if (h+n+r)%12 != 0 {
					has(mac(0, n, h), h)
				}
				for k := 1; k <= 4; k++ {
					if (h+n+k+r)%12 != 0 {
						has(mac(0, 1+(n-1+k)%many, h), 60+k)
					}
				}
			}
			read(envelopev1.Method_METHOD_SNMP_INTERFACES, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: ports}})
			read(envelopev1.Method_METHOD_SNMP_ADDRESSES, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpAddresses{SnmpAddresses: &envelopev1.SnmpAddressesRows{
				Addresses: []*envelopev1.InterfaceAddressRow{{IfIndex: 1, Ip: []byte{198, 18, byte(n >> 8), byte(n)}, PrefixLength: proto.Uint32(16)}}}}})
			read(envelopev1.Method_METHOD_SNMP_LLDP, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: links}})
			read(envelopev1.Method_METHOD_SNMP_FDB, &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: hosts}})
		}
		return out
	}
	cfg := Config{Tick: time.Hour, NewDevices: 1 << 20, NewDevicesPerHour: 1 << 20, EyeBytes: 1 << 30, EyeBytesPerHour: 1 << 30} // what holds back a single eye isn't meant here
	b := newBus(t)
	left := func() int {
		s, err := b.js.Stream(t.Context(), relay.StreamObservations)
		if err != nil {
			t.Fatal(err)
		}
		return int(s.CachedInfo().State.Msgs) //nolint:gosec // small
	}
	// takes has the role work on messages until there are none left, or the time is up.
	takes := func(list []*envelopev1.Envelope, atMost time.Duration) (int, time.Duration) {
		sent := 0
		// The bus only takes so many of one eye at a time. The eye keeps the others until there's room.
		send := func() {
			for ; sent < len(list); sent++ {
				if _, err := b.js.Publish(t.Context(), subjectOf(list[sent]), encode(t, list[sent]), jetstream.WithMsgID(list[sent].GetMessageId())); err != nil {
					var full *jetstream.APIError
					if errors.As(err, &full) {
						return
					}
					t.Fatal(err)
				}
			}
		}
		send()
		_, stop := b.start(t, w.pool, cfg)
		at, n := time.Now(), 0
		for n = left(); (n > 0 || sent < len(list)) && time.Since(at) < atMost; n = left() {
			send()
			time.Sleep(20 * time.Millisecond)
		}
		took := time.Since(at)
		stop()
		return sent - n, took
	}
	for r := range 2 { // they get to know each other, and nothing of that counts
		if n, took := takes(round(r), 10*time.Minute); left() > 0 {
			t.Fatalf("only %d messages in %v", n, took)
		}
	}
	w.exec(t, `INSERT INTO device_types (org_id, device_id, type, confidence, rule, reasons, rules_version, decided_at)
		SELECT DISTINCT 'acme', device_id, 'VoIP phone', 0.9::real, 'x', '[]'::jsonb, 1, now() FROM device_macs WHERE mac BETWEEN '00:00:5e:80:00:00' AND '00:00:5e:bf:ff:ff' ON CONFLICT DO NOTHING`)
	w.exec(t, `ANALYZE`)
	n, took := takes(round(2), 2*time.Minute)
	t.Logf("%d switches, all at once: %d of %d messages in %v, %.1f a second. They send %.1f a second", many, n, 4*many, took.Round(time.Millisecond), float64(n)/took.Seconds(), float64(4*many)/300)
	if left() > 0 {
		return
	}
	i := w.ingest(t, cfg)
	alone, worst := time.Duration(0), time.Duration(0)
	some := round(3)[:80]
	for _, env := range some {
		at := time.Now()
		w.one(t, i, env)
		alone, worst = alone+time.Since(at), max(worst, time.Since(at))
	}
	each := alone / time.Duration(len(some))
	t.Logf("%d switches, one by one: %v each, %v at most, %.1f a second", many, each.Round(time.Microsecond), worst.Round(time.Millisecond), float64(time.Second)/float64(each))
	if os.Getenv("PANOPTES_LARGEST") == "" {
		return
	}
	// The longest transaction there can be: as many tables as are taken at once, as large as they may be together.
	for k, what := range []string{"none of the addresses known", "all of them known"} {
		var envs []*envelopev1.Envelope
		for _, env := range round(4 + k) {
			rows := env.GetSnapshot().GetSnmpFdb()
			if rows == nil || len(envs) == batchSize {
				continue
			}
			for h := 0; proto.Size(env) < 1<<20/batchSize; h++ {
				rows.Entries = append(rows.Entries, &envelopev1.FdbRow{Mac: []byte{0, 0, 0x5e, 0xc0, byte(h >> 8), byte(h)}, VlanId: proto.Uint32(1), BridgePort: proto.Uint32(61), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum()})
			}
			envs = append(envs, env)
		}
		at := time.Now()
		w.deliver(t, i, envs...)
		t.Logf("%d switches, %d tables of %d addresses at once, %s: %v", many, len(envs), len(envs[0].GetSnapshot().GetSnmpFdb().Entries), what, time.Since(at).Round(time.Millisecond))
	}
}
