//go:build integration

package ingest

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// Dropping a switch's raw snmp_fdb or snmp_lldp reading when a device is deleted must not make any
// staying device count as gone or moved until the next poll — even if interfaces are read again or
// an older out-of-order reading arrives in between.
func TestIntegrationDroppedRawReadingsLeaveOthersAlone(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	phoneGone := &box{name: "phone-gone", number: 11, first: 1, says: isPhone, silent: true}
	phoneStay := &box{name: "phone-stay", number: 12, first: 1, says: isPhone, silent: true}
	n.boxes[phoneGone.name] = phoneGone
	n.connect("access-1", 3, phoneGone.name, 1)
	n.plug(phoneGone.mac(0), "access-1", 3, 30)

	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	early := n.read(t, w, w.at(0), "core-1", "access-1")
	w.one(t, i, early...)

	// Capture an older out-of-order LLDP and FDB reading of access-1 from before phone-stay arrived.
	earlyAccess := only(n.read(t, w, w.at(5), "access-1"), lldp, fdb)

	// phone-stay plugs in and announces itself over LLDP and FDB.
	n.boxes[phoneStay.name] = phoneStay
	n.connect("access-1", 4, phoneStay.name, 1)
	n.plug(phoneStay.mac(0), "access-1", 4, 30)
	w.one(t, i, n.read(t, w, w.at(10), "core-1", "access-1")...)

	w.want(t, "locations before delete", whereEveryoneIs,
		pc+" 30 access-1:0/1 here",
		pc2+" 40 access-1:0/2 here",
		printer+" 30 core-1:0/1 here",
		phoneGone.mac(0)+" 30 access-1:0/3 here",
		phoneStay.mac(0)+" 30 access-1:0/4 here",
	)
	w.want(t, "LLDP neighbors before delete",
		`SELECT port AS a, system_name AS b, current AS c FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND protocol = 'lldp' ORDER BY 1, 2`,
		"0/3 phone-gone true", "0/4 phone-stay true", "0/7 core-1 true",
	)

	// Delete phone-gone; access-1's snmp_fdb and snmp_lldp snapshots carry its MAC and must be dropped.
	w.deletesAt(t, d, phoneGone.mac(0), w.at(20))
	w.want(t, "access-1 raw host snapshots after delete",
		`SELECT method AS a FROM infrastructure_snapshots WHERE infrastructure_device_id = 'access-1' AND method IN ('snmp_fdb', 'snmp_lldp') ORDER BY 1`,
	)
	// core-1 never saw phone-gone in its LLDP table, so core-1's snmp_lldp snapshot stays.
	w.want(t, "core-1 snmp_lldp snapshot still present",
		`SELECT method AS a FROM infrastructure_snapshots WHERE infrastructure_device_id = 'core-1' AND method = 'snmp_lldp'`,
		"snmp_lldp",
	)

	// Until the next poll: interfaces arrive again, and an older out-of-order LLDP + FDB reading
	// (from before phone-stay existed) arrives while access-1 has no stored snmp_lldp/snmp_fdb row.
	w.one(t, i, only(n.read(t, w, w.at(25), "access-1"), interfaces)...)
	w.one(t, i, earlyAccess...)

	// Neither pc, pc2, nor phone-stay may count as gone or moved.
	w.want(t, "locations after dropped snapshots and out-of-order polls", whereEveryoneIs,
		pc+" 30 access-1:0/1 here",
		pc2+" 40 access-1:0/2 here",
		printer+" 30 core-1:0/1 here",
		phoneStay.mac(0)+" 30 access-1:0/4 here",
	)
	w.want(t, "no location history recorded for staying hosts", `SELECT mac::text AS a FROM location_history`)
	w.want(t, "LLDP neighbors still current after dropped snapshot and older poll",
		`SELECT port AS a, system_name AS b, current AS c FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND protocol = 'lldp' ORDER BY 1, 2`,
		"0/4 phone-stay true", "0/7 core-1 true",
	)

	// Next fresh poll (after phone-gone is unplugged) restores access-1's raw snapshots cleanly.
	delete(n.hosts, phoneGone.mac(0))
	delete(n.boxes, phoneGone.name)
	n.cables = slices.DeleteFunc(n.cables, func(c cable) bool { return c.b == phoneGone.name })
	w.one(t, i, only(n.read(t, w, w.at(30), "access-1"), fdb, lldp)...)

	w.want(t, "access-1 raw host snapshots restored on next poll",
		`SELECT method AS a FROM infrastructure_snapshots WHERE infrastructure_device_id = 'access-1' AND method IN ('snmp_fdb', 'snmp_lldp') ORDER BY 1`,
		"snmp_fdb", "snmp_lldp",
	)
	w.want(t, "locations after next poll", whereEveryoneIs,
		pc+" 30 access-1:0/1 here",
		pc2+" 40 access-1:0/2 here",
		printer+" 30 core-1:0/1 here",
		phoneStay.mac(0)+" 30 access-1:0/4 here",
	)
	w.want(t, "LLDP neighbors after next poll",
		`SELECT port AS a, system_name AS b, current AS c FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND protocol = 'lldp' ORDER BY 1, 2`,
		"0/4 phone-stay true", "0/7 core-1 true",
	)
}

// Late raw readings arriving after a deletion must not leave the deleted device's MAC behind:
//   - an incomplete multi-chunk snapshot (chunk 0 of 2, chunk 1 never arrives) drops deleted rows before storing in snapshot_chunks;
//   - a late snmp_cdp snapshot carrying the deleted MAC in a Cisco device ID (SEP<MAC>) or dotted port ID drops that neighbor
//     before storing either infrastructure_neighbors or infrastructure_snapshots.
func TestIntegrationLateChunkAndCDPDroppedBeforeStorage(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)

	// Capture an FDB reading of access-1 from before pc is deleted, then mark it as chunk 0 of 2 so it never completes.
	lateFDB := only(n.read(t, w, w.at(10), "access-1"), fdb)[0]
	lateFDB.GetSnapshot().ChunkIndex = 0
	lateFDB.GetSnapshot().ChunkCount = 2

	// Delete pc at t=20.
	w.deletesAt(t, d, pc, w.at(20))

	// Deliver chunk 0 of 2 of the late FDB reading; chunk 1 never arrives.
	w.one(t, i, lateFDB)

	var chunkBytes []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT chunk FROM snapshot_chunks WHERE org_id = 'acme' AND snapshot_id = $1`,
		lateFDB.GetSnapshot().GetHeader().GetSnapshotId()).Scan(&chunkBytes); err != nil {
		t.Fatalf("expected incomplete chunk in snapshot_chunks: %v", err)
	}
	if bytes.Contains(chunkBytes, hw(pc)) {
		t.Errorf("stored incomplete chunk still contains deleted MAC %s", pc)
	}
	if !bytes.Contains(chunkBytes, hw(pc2)) {
		t.Errorf("stored incomplete chunk lost staying MAC %s", pc2)
	}

	// Deliver a late snmp_cdp reading (started at t=12, before deletion at t=20) carrying pc in Cisco SEP<MAC> form
	// and pc2 in a staying neighbor entry.
	cdpEnv := w.message("east", envelopev1.Kind_KIND_SNAPSHOT, w.at(25))
	goneSEP := "SEP" + strings.ToUpper(strings.ReplaceAll(pc, ":", ""))
	staySEP := "SEP" + strings.ToUpper(strings.ReplaceAll(pc2, ":", ""))
	cdpEnv.Payload = &envelopev1.Envelope_Snapshot{Snapshot: &envelopev1.SnapshotChunk{
		Header: &envelopev1.SnapshotHeader{
			SnapshotId:  "cdp-late-1",
			Method:      envelopev1.Method_METHOD_SNMP_CDP,
			Target:      &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}},
			StartedAt:   timestamppb.New(w.at(12)),
			CompletedAt: timestamppb.New(w.at(13)),
			Complete:    true,
		},
		ChunkCount: 1,
		Rows: &envelopev1.SnapshotChunk_SnmpCdp{SnmpCdp: &envelopev1.SnmpCdpRows{Neighbors: []*envelopev1.CdpNeighborRow{
			{LocalIfIndex: 1, System: &envelopev1.CdpSystem{DeviceId: goneSEP, PortId: proto.String("Port 1")}},
			{LocalIfIndex: 2, System: &envelopev1.CdpSystem{DeviceId: staySEP, PortId: proto.String("Port 1")}},
		}}},
	}}
	w.one(t, i, cdpEnv)

	// Only the staying CDP neighbor should appear in infrastructure_neighbors and infrastructure_snapshots.
	w.want(t, "CDP neighbors after late poll",
		`SELECT system_name AS a, current AS b FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND protocol = 'cdp' ORDER BY 1`,
		staySEP+" true",
	)
	var cdpSnap []byte
	if err := w.pool.QueryRow(t.Context(), `SELECT snapshot FROM infrastructure_snapshots WHERE org_id = 'acme' AND infrastructure_device_id = 'access-1' AND method = 'snmp_cdp'`).Scan(&cdpSnap); err != nil {
		t.Fatalf("reading stored snmp_cdp snapshot: %v", err)
	}
	if bytes.Contains(cdpSnap, []byte(goneSEP)) {
		t.Errorf("stored snmp_cdp snapshot still contains deleted device %s", goneSEP)
	}
	if !bytes.Contains(cdpSnap, []byte(staySEP)) {
		t.Errorf("stored snmp_cdp snapshot lost staying device %s", staySEP)
	}
}

// A poll can still take a key share on a device while a deletion waits for the switches lock.
// Conversely, a poll waits for a raw deletion to commit before it can update the same snapshots.
func TestIntegrationDeletionAndSwitchPollLockOrders(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w, n := newWorldOn(t, d), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)

	pcID := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, pc)[0]

	poll, err := w.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = poll.Rollback(t.Context()) }()
	if err := lockSwitches(t.Context(), poll, "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := poll.Exec(t.Context(), `UPDATE infrastructure_snapshots SET received_at = received_at
		WHERE org_id = 'acme' AND infrastructure_device_id = 'access-1' AND method = 'snmp_fdb'`); err != nil {
		t.Fatal(err)
	}
	var pid int32
	if err := poll.QueryRow(t.Context(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
			why, err := deletion.Delete(t.Context(), tx, deletion.Order{Org: "acme", Device: pcID, How: deletion.ByHand, By: "u1"})
			if err == nil && why != "" {
				return fmt.Errorf("delete refused: %s", why)
			}
			return err
		})
	}()
	for end := time.Now().Add(10 * time.Second); ; {
		var waiting bool
		// Not in the poll's transaction: there, the list of sessions stays as it was at the first look.
		if err := w.pool.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database()
			AND $1 = ANY (pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the deletion never waited for the poll")
		}
		select {
		case err := <-done:
			t.Fatalf("the deletion finished before the poll: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	// deletedSince takes a key share on devices, not device_macs. A reversed lock order would block here.
	if _, err := poll.Exec(t.Context(), `SELECT 1 FROM devices WHERE org_id = 'acme' AND device_id = $1 FOR KEY SHARE NOWAIT`, pcID); err != nil {
		t.Fatal(err)
	}
	if err := poll.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	// Re-populate snapshots first with a fresh FDB poll, then delete pc2 with DeleteDeferred and check that DropRaw holds off another poll.
	w.one(t, i, only(n.read(t, w, w.at(10), "access-1"), fdb)...)
	pc2ID := w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, pc2)[0]
	var parts, macs []string
	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		why, p, m, err := deletion.DeleteDeferred(t.Context(), tx, deletion.Order{Org: "acme", Device: pc2ID, How: deletion.ByHand, By: "u1"})
		if err != nil {
			return err
		}
		if why != "" {
			return fmt.Errorf("DeleteDeferred refused: %s", why)
		}
		parts, macs = p, m
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if err := pgx.BeginFunc(t.Context(), w.pool, func(tx pgx.Tx) error {
		if err := deletion.DropRaw(t.Context(), tx, "acme", parts, macs); err != nil {
			return err
		}
		var acquired bool
		if err := w.pool.QueryRow(t.Context(), `SELECT pg_try_advisory_xact_lock(hashtextextended('switches acme', 0))`).Scan(&acquired); err != nil {
			return err
		}
		if acquired {
			return fmt.Errorf("a poll could start before the raw deletion committed")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	w.one(t, i, only(n.read(t, w, w.at(20), "access-1"), fdb)...)
}

// Whoever deletes several at once leaves their raw readings for the end. Then they go, too.
func TestIntegrationDeletingManyClearsRawReadings(t *testing.T) {
	t.Parallel()
	w, n := newWorldOn(t, dbtest.New(t)), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.exec(t, `INSERT INTO users (org_id, user_id, username, role, password_hash) VALUES ('acme', 'u1', 'someone', 'admin', '$argon2id$x')`)
	w.exec(t, `INSERT INTO deletion_settings (org_id, by_hand, set_at) VALUES ('acme', true, now())`)
	named := func(when, want string) {
		t.Helper()
		for _, mac := range []string{pc, pc2} {
			w.want(t, mac+" "+when, fmt.Sprintf(`SELECT (count(*) > 0)::text AS a FROM infrastructure_snapshots WHERE method = 'snmp_fdb' AND position('\x%x'::bytea IN snapshot) > 0`, hw(mac)), want)
		}
	}
	named("before that", "true")
	var orders []deletion.Order
	for _, mac := range []string{pc, pc2} {
		orders = append(orders, deletion.Order{Org: "acme", Device: w.query(t, `SELECT device_id AS a FROM device_macs WHERE mac = $1`, mac)[0], How: deletion.ByHand, By: "u1"})
	}
	if n, err := i.delete(t.Context(), "acme", orders, nil); n != 2 || err != nil {
		t.Fatalf("%d are deleted, want 2 (%v)", n, err)
	}
	named("afterwards", "false")
}
