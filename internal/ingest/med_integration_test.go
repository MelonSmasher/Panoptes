//go:build integration

package ingest

import (
	"context"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

const storedMED = `SELECT port AS a, neighbor AS b, coalesce(mac::text, '-') AS c, port_mac AS d, coalesce(med::text, '-') AS e, current AS f FROM infrastructure_neighbors
	WHERE infrastructure_device_id = 'access-1' AND port = '0/1' ORDER BY 1, 2`

// medReading is an LLDP reading of access-1 with a telephone on a port. It goes by its IP address, as many do.
func medReading(w *world, minutes float64, ifIndex uint32, mac string, med *envelopev1.LldpMed, errs ...*envelopev1.SnapshotError) *envelopev1.Envelope {
	at := w.at(minutes)
	env := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, at.Add(time.Second))
	env.Payload = &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{
		ChunkCount: 1,
		Header: &envelopev1.SnapshotHeader{
			SnapshotId: "s" + env.GetMessageId(), Method: lldp, Complete: true, StartedAt: timestamppb.New(at), CompletedAt: timestamppb.New(at.Add(time.Second)), Errors: errs,
			Target: &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}},
		},
		Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{Neighbors: []*envelopev1.LldpNeighborRow{{
			LocalPortNum: ifIndex, RemoteIndex: 1, System: &envelopev1.LldpSystem{
				ChassisId: &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_NETWORK_ADDRESS, Value: append([]byte{1}, netip.MustParseAddr("192.0.2.77").AsSlice()...)},
				PortId:    &envelopev1.LldpPortId{Subtype: envelopev1.LldpPortIdSubtype_LLDP_PORT_ID_SUBTYPE_MAC_ADDRESS, Value: hw(mac)},
				Med:       med,
			},
		}}}},
	}}
	return env
}

func ifIndexIn(t *testing.T, envs []*envelopev1.Envelope, port string) uint32 {
	t.Helper()
	for _, i := range only(envs, interfaces)[0].GetSnapshot().GetSnmpInterfaces().Interfaces {
		if i.GetIfName() == port || i.GetIfDescr() == port {
			return i.IfIndex
		}
	}
	t.Fatalf("there's no port %s", port)
	return 0
}

// What a telephone says over LLDP-MED stays with it, whichever of the switch's tables comes first, and also if the switch can't be
// asked for it for once.
func TestIntegrationNeighborsOverLLDPMED(t *testing.T) {
	t.Parallel()
	const phone = "02:00:5e:00:77:01"
	is := &envelopev1.LldpMed{
		DeviceClass: envelopev1.LldpMedDeviceClass_LLDP_MED_DEVICE_CLASS_ENDPOINT_3, Manufacturer: proto.String("Example Phones"),
		Model: proto.String("EX 411"), SoftwareRevision: proto.String("5.9.7"), SerialNumber: proto.String("X-77"),
	}
	row := func(med string) string { return "0/1 192.0.2.77 - " + phone + " " + med + " true" }
	const all = `{"class": 3, "maker": "Example Phones", "model": "EX 411", "serial": "X-77", "software": "5.9.7"}`
	for _, order := range []string{"ports first", "neighbors first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, Config{})
			n.register(t, w, "access-1")
			cycle := n.read(t, w, w.at(0), "access-1")
			port := ifIndexIn(t, cycle, "0/1")
			if order == "ports first" {
				w.one(t, i, only(cycle, interfaces)...)
				w.one(t, i, medReading(w, 1, port, phone, is))
			} else {
				w.one(t, i, medReading(w, 1, port, phone, is))
				w.want(t, "nobody knows the port yet", storedMED)
				w.one(t, i, only(cycle, interfaces)...)
			}
			w.want(t, "what it says", storedMED, row(all))

			// One from before comes late.
			w.one(t, i, medReading(w, 0.5, port, phone, &envelopev1.LldpMed{Model: proto.String("old")}))
			w.want(t, "still", storedMED, row(all))

			// The switch only gets to the first column.
			unread := &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "no", Subject: proto.String("lldpXMedRemInventoryTable")}
			w.one(t, i, medReading(w, 15, port, phone, &envelopev1.LldpMed{Model: proto.String("EX 412")}, unread))
			w.want(t, "the rest as before", storedMED, row(`{"class": 3, "maker": "Example Phones", "model": "EX 412", "serial": "X-77", "software": "5.9.7"}`))
			w.one(t, i, medReading(w, 30, port, phone, nil, unread))
			w.one(t, i, only(n.read(t, w, w.at(31), "access-1"), interfaces)...)
			w.want(t, "all of it as before", storedMED, row(`{"class": 3, "maker": "Example Phones", "model": "EX 412", "serial": "X-77", "software": "5.9.7"}`))

			// It wasn't asked, which is no error. And one from before that comes late changes nothing.
			skipped := &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Message: rules.NotAsked + "x", Subject: proto.String("lldpXMedRemInventoryTable")}
			w.one(t, i, medReading(w, 40, port, phone, nil, skipped), medReading(w, 20, port, phone, &envelopev1.LldpMed{Model: proto.String("late")}, unread))
			w.want(t, "as before", storedMED, row(`{"class": 3, "maker": "Example Phones", "model": "EX 412", "serial": "X-77", "software": "5.9.7"}`))

			// Another telephone on the same port has nothing of the one before.
			w.one(t, i, medReading(w, 45, port, "02:00:5e:00:77:02", nil, unread))
			w.want(t, "another one", `SELECT port_mac AS a, coalesce(med::text, '-') AS b FROM infrastructure_neighbors WHERE port = '0/1' AND current`, "02:00:5e:00:77:02 -")

			// An older eye doesn't read any of it.
			w.one(t, i, medReading(w, 60, port, phone, is))
			w.one(t, i, medReading(w, 75, port, phone, nil))
			w.want(t, "nothing", `SELECT port_mac AS a, coalesce(med::text, '-') AS b FROM infrastructure_neighbors WHERE port = '0/1' AND current`, phone+" -")
		})
	}
}

// The telephone's MAC address is only in the ID of its port. When it's deleted, what it said goes too, serial number and all, and a
// reading from before doesn't bring that back.
func TestIntegrationDeletedTelephoneTakesItsWordsAlong(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "access-1")
	cycle := n.read(t, w, w.at(0), "access-1")
	port := ifIndexIn(t, cycle, "0/1")
	is := &envelopev1.LldpMed{SerialNumber: proto.String("X-77")}
	w.one(t, i, only(cycle, interfaces)...)
	w.one(t, i, w.sweep(w.at(1), macA+" 192.0.2.77"), medReading(w, 2, port, macA, is))
	w.want(t, "it's there", `SELECT med->>'serial' AS a FROM infrastructure_neighbors WHERE port = '0/1'`, "X-77")
	w.deletes(t, d, macA)
	w.want(t, "it's gone", `SELECT med->>'serial' AS a FROM infrastructure_neighbors WHERE port = '0/1'`)
	w.one(t, i, medReading(w, 20, port, macA, is))
	w.want(t, "still gone", `SELECT med->>'serial' AS a FROM infrastructure_neighbors WHERE port = '0/1'`)
	w.one(t, i, medReading(w, 45, port, macA, is))
	w.want(t, "it's back", `SELECT med->>'serial' AS a FROM infrastructure_neighbors WHERE port = '0/1'`, "X-77")
}

// For some hours after each update, eyes are newer than the center, or older. A center from before LLDP-MED takes the neighbors of a newer eye
// without it, and keeps what it doesn't understand. So once it's updated, that counts without another reading. The words of an older eye
// have none of it, and the neighbors are the same.
func TestIntegrationLLDPMEDBetweenVersions(t *testing.T) {
	t.Parallel()
	const phone = "02:00:5e:00:77:01"
	is := &envelopev1.LldpMed{Model: proto.String("EX 411"), SerialNumber: proto.String("X-77")}
	system := func(c *envelopev1.SnapshotChunk) *envelopev1.LldpSystem {
		return c.GetSnmpLldp().GetNeighbors()[0].GetSystem()
	}
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "access-1")
	cycle := n.read(t, w, w.at(0), "access-1")
	port := ifIndexIn(t, cycle, "0/1")
	w.one(t, i, only(cycle, interfaces)...)

	// To the older center, field 8 is one that it doesn't know. Here, that's a number that nobody knows.
	const later = 1008
	raw, err := proto.Marshal(is)
	if err != nil {
		t.Fatal(err)
	}
	unknown := protowire.AppendBytes(protowire.AppendTag(nil, later, protowire.BytesType), raw)
	env := medReading(w, 1, port, phone, nil)
	system(env.GetSnapshot()).ProtoReflect().SetUnknown(unknown)
	w.one(t, i, env)
	const without = "0/1 192.0.2.77 - " + phone + " - true"
	w.want(t, "at the older center", storedMED, without)

	// The update: what was kept is read with field 8.
	kept := &envelopev1.SnapshotChunk{}
	const stored = ` FROM infrastructure_snapshots WHERE infrastructure_device_id = 'access-1' AND method = 'snmp_lldp'`
	var bytes []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT snapshot`+stored).Scan(&bytes); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(bytes, kept); err != nil {
		t.Fatal(err)
	}
	num, _, tag := protowire.ConsumeTag(system(kept).ProtoReflect().GetUnknown())
	if num != later {
		t.Fatalf("the older center has thrown it away: %v", kept)
	}
	value, _ := protowire.ConsumeBytes(system(kept).ProtoReflect().GetUnknown()[tag:])
	of := system(kept)
	of.ProtoReflect().SetUnknown(protowire.AppendBytes(protowire.AppendTag(nil, 8, protowire.BytesType), value))
	if bytes, err = proto.Marshal(kept); err != nil {
		t.Fatal(err)
	}
	w.exec(t, `UPDATE infrastructure_snapshots SET snapshot = $1 WHERE infrastructure_device_id = 'access-1' AND method = 'snmp_lldp'`, bytes)
	w.one(t, i, only(n.read(t, w, w.at(5), "access-1"), interfaces)...)
	w.want(t, "after the update", storedMED, "0/1 192.0.2.77 - "+phone+` {"model": "EX 411", "serial": "X-77"} true`)

	// An older eye goes on reading the switch.
	w.one(t, i, medReading(w, 15, port, phone, nil))
	w.want(t, "from an older eye", storedMED, without)
	w.want(t, "still one neighbor since the first reading", `SELECT count(*) AS a, min(first_seen) = $$`+w.at(1).Format(time.RFC3339Nano)+`$$::timestamptz AS b FROM infrastructure_neighbors WHERE port = '0/1'`, "1 true")
}

// A gap is only filled from an earlier reading, and that stays as it is.
func TestIntegrationGapsInLLDPMEDAreFilledFromBefore(t *testing.T) {
	t.Parallel()
	const phone = "02:00:5e:00:77:01"
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "access-1")
	cycle := n.read(t, w, w.at(0), "access-1")
	port := ifIndexIn(t, cycle, "0/1")
	w.one(t, i, only(cycle, interfaces)...)
	w.one(t, i, medReading(w, 40, port, phone, &envelopev1.LldpMed{Model: proto.String("EX 411"), PowerRequired: proto.Uint32(6490)}))
	unread := &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "no", Subject: proto.String("lldpXMedRemInventoryTable")}
	filled := func(minutes float64, want string, power uint32) {
		t.Helper()
		c := medReading(w, minutes, port, phone, nil, unread).GetSnapshot()
		if err := inventory.New(w.pool, inventory.Config{}).Try(t.Context(), "acme", func(ctx context.Context, tx *inventory.Tx) error {
			s := newSwitches(tx, "acme", &network{}, nil, newEvidence("acme", w.at(61), &network{}, &Config{}, nil))
			return s.fillMED(ctx, &polled{deviceRow: deviceRow{ID: "access-1"}}, &run{header: c.Header, rows: c, started: w.at(minutes)}, c.GetSnmpLldp())
		}); err != nil {
			t.Fatal(err)
		}
		if med := c.GetSnmpLldp().Neighbors[0].System.GetMed(); med.GetModel() != want || med.GetPowerRequired() != power {
			t.Errorf("a reading of minute %v has %q and asks for %d mW, want %q and %d", minutes, med.GetModel(), med.GetPowerRequired(), want, power)
		}
	}
	filled(20, "", 0)
	filled(60, "EX 411", 6490)
	// Somebody deletes another neighbor, and the reading that named both goes.
	w.exec(t, `DELETE FROM infrastructure_snapshots WHERE method = 'snmp_lldp'`)
	filled(20, "", 0)
	filled(60, "EX 411", 6490)
}

// An eye heard a telephone before that was deleted, and only the ID of its port has its MAC address: something else passed the frame on.
func TestIntegrationLateFrameOfADeletedTelephone(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	i := w.ingest(t, Config{})
	w.one(t, i, w.sweep(w.at(0), macA+" 192.0.2.77", macB+" 192.0.2.11"))
	w.deletes(t, d, macA)
	frame := func(minutes float64) *envelopev1.Envelope {
		return w.passive(w.at(minutes), envelopev1.PassiveProtocol_PASSIVE_PROTOCOL_LLDP, macB, "", func(p *envelopev1.PassiveEvent) {
			p.Event = &envelopev1.PassiveEvent_Lldp{Lldp: &envelopev1.LldpEvent{TtlSeconds: 120, System: medReading(w, minutes, 1, macA, nil).GetSnapshot().GetSnmpLldp().Neighbors[0].System}}
		})
	}
	const heard = `SELECT count(*) AS n FROM eye_neighbors WHERE remote_port = '` + macA + `'`
	w.deliver(t, i, frame(20))
	w.want(t, "from before", heard, "0")
	w.deliver(t, i, frame(45))
	w.want(t, "from after", heard, "1")
}

// The neighbors that are there already get the address of their port, as package topology reads one.
func TestIntegrationPortAddressesOfBefore(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	owner := d.Owner(t)
	sqlDB := stdlib.OpenDB(*owner.Config().ConnConfig)
	t.Cleanup(func() { _ = sqlDB.Close() })
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	// The trains give it another number, so it goes by its name.
	before := int64(0)
	for _, s := range provider.ListSources() {
		if strings.HasSuffix(s.Path, "_ingest_lldp_med.sql") {
			break
		}
		before = s.Version
	}
	if _, err := provider.UpTo(t.Context(), before); err != nil {
		t.Fatal(err)
	}
	ports := []string{"02:00:5e:00:77:01", "02:00:5E:00:77:02", "02-00-5e-00-77-03", "0200.5e00.7704", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "01:80:c2:00:00:0e", "00:00:5e:00:01:07", "00:07:b4:03:01:02", "eth0", "02:00:5e:00:77", "x 02:00:5e:00:77:05"}
	for _, sql := range []string{
		`INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')`,
		`INSERT INTO address_spaces (org_id, address_space_id, name) VALUES ('acme', 'lan', 'LAN')`,
		`INSERT INTO sites (org_id, site_id, name, address_space_id) VALUES ('acme', 'hq', 'HQ', 'lan')`,
		`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id) VALUES ('acme', 'sw', 'sw', '192.0.2.1', 'hq', 'lan')`,
	} {
		if _, err := owner.Exec(t.Context(), sql); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	if _, err := owner.Exec(t.Context(), `INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, first_seen, last_seen, current)
		SELECT 'acme', 'sw', '1', 'lldp', 'x', p, now(), now(), true FROM unnest($1::text[]) p`, ports); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	for _, p := range ports {
		var got string
		if err := owner.QueryRow(t.Context(), `SELECT coalesce(port_mac::text, '') FROM infrastructure_neighbors WHERE remote_port = $1`, p).Scan(&got); err != nil {
			t.Fatal(err)
		}
		want := ""
		if m := (&topology.Neighbor{RemotePort: p}).PortMAC(); !m.IsZero() {
			want = m.String()
		}
		if got != want {
			t.Errorf("%s is %q in the database, and %q in what's read", p, got, want)
		}
	}
}
