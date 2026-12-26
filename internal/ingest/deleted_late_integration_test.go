//go:build integration

package ingest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion/deletiontest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// deletes has an administrator delete the device with a MAC address, half an hour into the story.
func (w *world) deletes(t *testing.T, d *dbtest.DB, mac string) { w.deletesAt(t, d, mac, w.at(30)) }

func (w *world) deletesAt(t *testing.T, d *dbtest.DB, mac string, at time.Time) {
	t.Helper()
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	id := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, mac)
	if len(id) != 1 {
		t.Fatalf("%q have %s", id, mac)
	}
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: id[0], How: deletion.ByHand, By: "u1"})
		if why != "" {
			t.Fatalf("it isn't deleted: %s", why)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Owner(t).Exec(t.Context(), `UPDATE deleted_macs SET deleted_at = $1`, at); err != nil {
		t.Fatal(err)
	}
}

// What an eye saw before the deletion can arrive days after it. It doesn't bring the device back. What it sees after that does.
func TestIntegrationLateEvidenceBringsNobodyBack(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.deletes(t, d, macA)
	request := func(at float64) *envelopev1.Envelope {
		return w.dhcp(w.at(at), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_REQUEST, macA, func(e *envelopev1.DhcpEvent) { e.RequestedIp = addr("192.0.2.10") })
	}
	relayed := request(12) // the packet is a router's, and it's about the client
	relayed.GetPassive().Source.Mac = hw(macR)
	// A port of the device announces the address of the whole.
	chassis := w.passive(w.at(13), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, macC, "", func(p *envelopev1.PassiveEvent) {
		p.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{System: &envelopev1.LldpSystem{ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: hw(macA)}}}}
	})
	// The eye's clock is hours ahead, so the message seems to be from after the deletion. But the bus had it before.
	ahead := w.arp(w.at(14), macA, "192.0.2.10")
	ahead.GetPassive().ObservedAt = timestamppb.New(w.at(14 + 300))
	w.deliver(t, i, w.arp(w.at(10), macA, "192.0.2.10"), request(11), relayed, chassis, ahead, w.sweep(w.at(20), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.want(t, "devices, after what's late", `SELECT mac::text AS mac FROM device_macs WHERE mac <> '`+macR+`' ORDER BY 1`, macB)
	for _, table := range []string{"sightings", "dhcp_clients", "dhcp_askers"} {
		w.want(t, table, `SELECT count(*) AS n FROM `+table+` WHERE mac = '`+macA+`'`, "0")
	}
	w.deliver(t, i, w.sweep(w.at(40), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.want(t, "devices, once it's seen again", `SELECT mac::text AS mac FROM device_macs WHERE mac <> '`+macR+`' ORDER BY 1`, macA, macB)
	w.want(t, "its first day", `SELECT count(*) AS n FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '`+macA+`' AND d.first_seen > now() - interval '12 hours' + interval '30 minutes'`, "1")
}

// A switch's table waits for its interfaces to be read again, and has a device in it that's deleted meanwhile. When it's
// worked in at last, that one stays away.
func TestIntegrationAStoredTableBringsNobodyBack(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.boxes["access-1"].first = 1001
	w.one(t, i, only(n.read(t, w, w.at(20), "core-1", "access-1"), fdb)...)
	w.want(t, "what waits", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE pending`, "access-1")
	w.deletesAt(t, d, pc, w.at(22))
	w.one(t, i, only(n.read(t, w, w.at(25), "access-1"), interfaces)...)
	w.want(t, "what waits after that", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE pending`)
	w.want(t, "where everyone is", whereEveryoneIs, pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	for _, table := range []string{"device_macs", "forwarding_runs", "locations"} {
		w.want(t, table, `SELECT count(*) AS n FROM `+table+` WHERE mac = '`+pc+`'`, "0")
	}
	// The next reading of the switch is from after the deletion, so if it's still there, it's a new device.
	w.one(t, i, only(n.read(t, w, w.at(40), "access-1"), fdb)...)
	w.want(t, "whoever is there again", `SELECT count(*) AS n FROM device_macs WHERE mac = '`+pc+`'`, "1")
}

// The switch's interfaces weren't read for over a week. By then, nobody knows any more that the device was deleted, so the table that
// has waited for so long isn't worked in at all.
func TestIntegrationATableThatWaitedForTooLong(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	n.boxes["access-1"].first = 1001
	w.one(t, i, only(n.read(t, w, w.at(20), "core-1", "access-1"), fdb)...)
	w.deletesAt(t, d, pc, w.at(22))
	for _, sql := range []string{`DELETE FROM deleted_macs`, `UPDATE deleted_devices SET deleted_at = now() - interval '8 days'`, `UPDATE infrastructure_snapshots SET received_at = now() - interval '8 days' WHERE pending`} {
		if _, err := d.Owner(t).Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	w.one(t, i, only(n.read(t, w, w.at(25), "access-1"), interfaces)...)
	for _, table := range []string{"device_macs", "forwarding_runs", "locations"} {
		w.want(t, table, `SELECT count(*) AS n FROM `+table+` WHERE mac = '`+pc+`'`, "0")
	}
	if err := i.tidySwitches(t.Context(), "acme", time.Now()); err != nil {
		t.Fatal(err)
	}
	w.want(t, "what still waits", `SELECT infrastructure_device_id AS a FROM infrastructure_snapshots WHERE pending`)
	w.one(t, i, only(n.read(t, w, w.at(40), "access-1"), fdb)...)
	w.want(t, "whoever is there again", `SELECT count(*) AS n FROM device_macs WHERE mac = '`+pc+`'`, "1")
}

// The same for every kind of list with MAC addresses in it.
func TestIntegrationLateListsLeaveADeletedDeviceOut(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.deletes(t, d, macA)
	a, b := hw(macA), hw(macB)
	chassis := func(mac []byte) *envelopev1.LldpNeighborRow {
		return &envelopev1.LldpNeighborRow{System: &envelopev1.LldpSystem{ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: mac}}}
	}
	early, late := w.at(20), w.at(40)
	for name, list := range map[string]func(at *timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int){
		"ARP sweep": func(at *timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.ArpSweepRows{Rows: []*envelopev1.ArpSweepRow{{Mac: a, RepliedAt: at}, {Mac: b, RepliedAt: at}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_ArpSweep{ArpSweep: x}}, func() int { return len(x.Rows) }
		},
		"ARP refresh": func(at *timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.ArpRefreshRows{Rows: []*envelopev1.ArpRefreshRow{{Mac: a, RepliedAt: at}, {Mac: b, RepliedAt: at}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_ArpRefresh{ArpRefresh: x}}, func() int { return len(x.Rows) }
		},
		"IPv6 probe": func(at *timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.Ipv6ProbeRows{Rows: []*envelopev1.Ipv6ProbeRow{{Mac: a, RepliedAt: at}, {Mac: b, RepliedAt: at}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_Ipv6Probe{Ipv6Probe: x}}, func() int { return len(x.Rows) }
		},
		"neighbor table": func(at *timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.NeighborTableRows{Rows: []*envelopev1.NeighborTableRow{{Mac: a, ConfirmedAt: at}, {Mac: b, ConfirmedAt: at}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_NeighborTable{NeighborTable: x}}, func() int { return len(x.Rows) }
		},
		"switch table": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.SnmpFdbRows{Entries: []*envelopev1.FdbRow{{Mac: a}, {Mac: b}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: x}}, func() int { return len(x.Entries) }
		},
		"router's cache": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.SnmpNeighborsRows{Entries: []*envelopev1.RouterNeighborRow{{Mac: a}, {Mac: b}}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: x}}, func() int { return len(x.Entries) }
		},
		"LLDP neighbors": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			x := &envelopev1.SnmpLldpRows{Neighbors: []*envelopev1.LldpNeighborRow{chassis(a), chassis(b)}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: x}}, func() int { return len(x.Neighbors) }
		},
		"LLDP telephone's port": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			phone := func(mac string) *envelopev1.LldpNeighborRow {
				return &envelopev1.LldpNeighborRow{System: &envelopev1.LldpSystem{
					ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS, Value: []byte{1, 192, 0, 2, 10}},
					PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_LOCAL, Value: []byte(strings.ToUpper(strings.ReplaceAll(mac, ":", "")) + ":P1")},
				}}
			}
			x := &envelopev1.SnmpLldpRows{Neighbors: []*envelopev1.LldpNeighborRow{phone(macA), phone(macB)}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: x}}, func() int { return len(x.Neighbors) }
		},
		"LLDP telephone's name": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			phone := func(mac string) *envelopev1.LldpNeighborRow {
				return &envelopev1.LldpNeighborRow{System: &envelopev1.LldpSystem{SystemName: proto.String("SEP" + strings.ToUpper(strings.ReplaceAll(mac, ":", "")))}}
			}
			x := &envelopev1.SnmpLldpRows{Neighbors: []*envelopev1.LldpNeighborRow{phone(macA), phone(macB)}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: x}}, func() int { return len(x.Neighbors) }
		},
		"CDP port of a different chassis": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			h := strings.ReplaceAll(macA, ":", "")
			port := h[:4] + "." + h[4:8] + "." + h[8:]
			x := &envelopev1.SnmpCdpRows{Neighbors: []*envelopev1.CdpNeighborRow{
				{LocalIfIndex: 1, System: &envelopev1.CdpSystem{DeviceId: macB, PortId: &port}},
				{LocalIfIndex: 2, System: &envelopev1.CdpSystem{DeviceId: macB}},
			}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpCdp{SnmpCdp: x}}, func() int { return len(x.Neighbors) }
		},
		"CDP neighbors": func(*timestamppb.Timestamp) (*envelopev1.SnapshotChunk, func() int) {
			cdpID := func(mac string) string { return "SEP" + strings.ToUpper(strings.ReplaceAll(mac, ":", "")) }
			x := &envelopev1.SnmpCdpRows{Neighbors: []*envelopev1.CdpNeighborRow{
				{LocalIfIndex: 1, System: &envelopev1.CdpSystem{DeviceId: cdpID(macA)}},
				{LocalIfIndex: 2, System: &envelopev1.CdpSystem{DeviceId: cdpID(macB)}},
			}}
			return &envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpCdp{SnmpCdp: x}}, func() int { return len(x.Neighbors) }
		},
	} {
		for _, when := range []struct {
			at, received time.Time
			want         int
		}{{early, w.at(60), 1}, {late, w.at(60), 2}, {late, w.at(25), 1}} { // in the last one, the eye's clock is ahead
			rows, left := list(timestamppb.New(when.at))
			if err := inventory.New(w.pool, inventory.Config{}).Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
				e := newEvidence("acme", w.at(60), &network{}, &Config{}, nil)
				if err := e.lookForDeletions(ctx, tx); err != nil {
					return err
				}
				return e.dropDeleted(ctx, tx, rows, "lan", when.at, when.at, when.received)
			}); err != nil {
				t.Fatal(err)
			}
			if left() != when.want {
				t.Errorf("%s of %s: %d rows are left, want %d", name, when.at.Sub(w.start), left(), when.want)
			}
		}
	}

	// Whoever adds a kind of list with MAC addresses has to think of this.
	known := map[string]bool{"SnmpSystem": true, "SnmpInterfaces": true, "SnmpAddresses": true, "EngineDiscovery": true, "IpSweep": true, "ReverseDns": true, // none of a host
		"Single":   true, // Only the approved device’s own values. Deletion ends its generation, so late replies cannot restore them.
		"ArpSweep": true, "ArpRefresh": true, "Ipv6Probe": true, "NeighborTable": true, "SnmpFdb": true, "SnmpNeighbors": true, "SnmpLldp": true, "SnmpCdp": true, "SnmpEdp": true}
	chunk := (&envelopev1.SnapshotChunk{}).ProtoReflect().Descriptor().Oneofs().ByName("rows").Fields()
	for n := range chunk.Len() {
		if name := camel(string(chunk.Get(n).Name())); !known[name] {
			t.Errorf("%s is a new kind of list. If it has MAC addresses of hosts in it, dropDeleted in internal/ingest/deleted.go has to know it", name)
		}
	}
}

// camel is how Go calls a field of a message.
func camel(name string) string {
	var out strings.Builder
	for part := range strings.SplitSeq(name, "_") {
		out.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return out.String()
}

// The device is deleted while ingest is in the middle of messages about it from before. Ingest had asked by then whether anybody was
// deleted, and nobody was. It asks again before it's done.
func TestIntegrationDeletedInTheMiddleOfABatch(t *testing.T) {
	t.Parallel()
	discover := func(w *world) *envelopev1.Envelope { // has no address, so nobody holds one because of it
		return w.dhcp(w.at(20), envelopev1.DhcpMessageType_DHCP_MESSAGE_TYPE_DISCOVER, macA, nil)
	}
	for name, c := range map[string]struct {
		late func(w *world) []*envelopev1.Envelope
		when func(t testing.TB, d *dbtest.DB, device string, other func() error)
	}{
		"it's gone before ingest looks for the device": {
			func(w *world) []*envelopev1.Envelope {
				return []*envelopev1.Envelope{w.sweep(w.at(20), macA+" 192.0.2.10", macB+" 192.0.2.11")}
			},
			func(t testing.TB, d *dbtest.DB, device string, other func() error) {
				deletiontest.BeforeWriting(t, d.App, d.OwnerURL, "acme", device, "collection_runs", other)
			},
		},
		"the deletion is about to be over": {
			func(w *world) []*envelopev1.Envelope { return []*envelopev1.Envelope{discover(w)} },
			func(t testing.TB, d *dbtest.DB, device string, other func() error) {
				deletiontest.InTheMiddleOf(t, d.App, "acme", device, other)
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := dbtest.New(t)
			w := newWorldOn(t, d)
			i := w.ingest(t, Config{})
			deletiontest.Allow(t, d.App, "acme")
			w.deliver(t, i, w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
			device := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macA)[0]
			c.when(t, d, device, func() error {
				w.deliver(t, i, c.late(w)...)
				return nil
			})
			w.want(t, "whoever is there", `SELECT mac::text AS mac FROM device_macs ORDER BY 1`, macB)
			for _, table := range []string{"sightings", "dhcp_clients", "dhcp_askers", "address_askers"} {
				w.want(t, table, `SELECT count(*) AS n FROM `+table+` WHERE mac = '`+macA+`'`, "0")
			}
			deletiontest.NothingLeft(t, d.App, d.OwnerURL, "acme", device)
			// If it's still there after that, it's a new one.
			w.deliver(t, i, w.sweep(time.Now().Add(2*time.Minute), macA+" 192.0.2.10", macB+" 192.0.2.11"))
			w.want(t, "whoever is there again", `SELECT mac::text AS mac FROM device_macs ORDER BY 1`, macA, macB)
		})
	}
}

// While a deletion isn't over, its MAC addresses still seem to be there. Whoever has looked at them waits for it, and then has to look
// again.
func TestIntegrationLooksAgainAfterADeletion(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	deletiontest.Allow(t, d.App, "acme")
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	device := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, macA)[0]
	about := func(mac string) error {
		tx, err := d.App.Begin(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) }()
		e := newEvidence("acme", w.at(20), &network{}, &Config{}, nil)
		if _, err := e.deletedAmong(t.Context(), tx, "lan", []identity.MAC{identity.MustParseMAC(mac)}); err != nil {
			t.Fatal(err)
		}
		return e.deletedSince(t.Context(), tx)
	}
	deletiontest.InTheMiddleOf(t, d.App, "acme", device, func() error {
		if err := about(macB); err != nil { // it goes on meanwhile
			t.Errorf("another device: %v", err)
		}
		if err := about(macA); !errors.Is(err, inventory.ErrConflict) {
			t.Errorf("it ends with %v", err)
		}
		return nil
	})
}

// If a batch has to be done again, nobody deletes anything until it's over. Otherwise it could happen each time, for as long as
// somebody goes on deleting.
func TestIntegrationTheSecondTryKeepsDeletionsOut(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE SEQUENCE tries; GRANT USAGE ON tries TO PUBLIC;
		CREATE FUNCTION fails_once() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
			IF nextval('tries') = 1 THEN RAISE serialization_failure; END IF;
			IF NOT EXISTS (SELECT 1 FROM pg_locks WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND mode = 'ShareLock' AND granted
				AND ((classid::bigint << 32) | objid::bigint) = hashtextextended('deleting acme', 0)) THEN RAISE EXCEPTION 'somebody could delete a device now'; END IF;
			RETURN NEW; END $$;
		CREATE TRIGGER fails_once BEFORE INSERT ON collection_runs FOR EACH ROW EXECUTE FUNCTION fails_once()`); err != nil {
		t.Fatal(err)
	}
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.want(t, "whoever is there", `SELECT mac::text AS mac FROM device_macs`, macA)
}

func TestIntegrationDeletionWindow(t *testing.T) {
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	now := time.Now()
	e := newEvidence("acme", now, &network{}, &Config{}, nil)
	at := now.Add(-lateReadings - time.Minute)
	if e.tooOld(at) {
		t.Fatal("no deletion")
	}
	earlier := at.Add(-time.Hour)
	e.lastDeletion = &earlier
	if e.tooOld(at) {
		t.Fatal("deletion predates the message")
	}
	e.lastDeletion = &now
	if e.trusted = now.AddDate(-1, 0, 0); e.tooOld(at) {
		t.Fatal("the clock is a year ahead, and that's taken for the time")
	}
	e.trusted = now
	if !e.tooOld(at) || e.ignored["too_old_after_deletion"] != 1 || e.tooOld(now.Add(-lateReadings)) {
		t.Fatal("wrong cutoff or count")
	}
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10"))
	w.deletesAt(t, d, macA, now.Add(-lateReadings-2*24*time.Hour))
	var n int
	if err := d.App.QueryRow(t.Context(), `SELECT count(*) FROM deleted_among('acme',ARRAY[$1::macaddr],'lan')`, macA).Scan(&n); err != nil || n != 1 {
		t.Fatalf("marker needs more than two days of margin: %d %v", n, err)
	}
}
