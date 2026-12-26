//go:build integration

package deletion

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Every MAC format (raw 6 bytes and 8 text spellings), all five host-bearing infrastructure_snapshots methods,
// and device IDs in snapshot_chunks and bus_set_aside are dropped on deletion, while non-host methods and other
// devices stay, and nothing goes of a device that wasn't deleted.
func TestIntegrationRawScrubFormatsAndMethods(t *testing.T) {
	t.Parallel()
	gone := Order{Org: "acme", Device: "gone", How: ByAge}
	for name, remove := range map[string]func(f *fixture) Refusal{
		"with the device": func(f *fixture) Refusal { return f.delete(gone) },
		"after a batch": func(f *fixture) (why Refusal) {
			var parts, macs []string
			if err := pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) (err error) {
				why, parts, macs, err = DeleteDeferred(f.Context(), tx, gone)
				return err
			}); err != nil {
				f.Fatal(err)
			}
			if err := DropRaw(f.Context(), f.app, "acme", parts, macs); err != nil {
				f.Fatal(err)
			}
			return why
		},
		"after a batch, and the switches' readings can't be deleted": func(f *fixture) (why Refusal) {
			f.super(`CREATE FUNCTION refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'not this one'; END $$`)
			f.super(`CREATE TRIGGER refuse BEFORE DELETE ON infrastructure_snapshots FOR EACH ROW EXECUTE FUNCTION refuse()`)
			var parts, macs []string
			if err := pgx.BeginFunc(f.Context(), f.app, func(tx pgx.Tx) (err error) {
				why, parts, macs, err = DeleteDeferred(f.Context(), tx, gone)
				return err
			}); err != nil {
				f.Fatal(err)
			}
			if err := DropRaw(f.Context(), f.app, "acme", parts, macs); err == nil || !strings.Contains(err.Error(), "not this one") {
				f.Errorf("nobody hears that it failed: %v", err)
			}
			return why
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rawScrubFormats(t, remove, strings.Contains(name, "can't"))
		})
	}
}

func rawScrubFormats(t *testing.T, remove func(f *fixture) Refusal, switchesFail bool) {
	f := newFixture(t)
	f.settle()
	f.exec(`INSERT INTO eyes (org_id, eye_id, name, site_id, routed_address_space_id) VALUES ('acme', 'e1', 'Eye 1', 'hq', 'lan')`)
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		VALUES ('acme', 'sw1', 'Switch 1', '192.0.2.10', 'hq', 'lan'), ('acme', 'sw2', 'Switch 2', '192.0.2.11', 'hq', 'lan')`)

	f.device("acme", "gone", "retired", true, 200*day, nil)
	f.device("acme", "stay", "active", false, time.Hour, nil)
	const goneMAC = "da:a1:19:00:53:ab"
	const stayMAC = "da:a1:19:00:53:cd"
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id)
		VALUES ('acme', $1, '', 'gone'), ('acme', $2, '', 'stay')`, goneMAC, stayMAC)

	rawGone := identity.MustParseMAC(goneMAC)
	rawStay := identity.MustParseMAC(stayMAC)

	bare := strings.ReplaceAll(goneMAC, ":", "")
	dotted := bare[:4] + "." + bare[4:8] + "." + bare[8:12]
	forms := []struct {
		name  string
		bytes []byte
	}{
		{"raw", append([]byte("hdr"), rawGone[:]...)},
		{"lower-colon", []byte("seen " + goneMAC + " here")},
		{"upper-colon", []byte("seen " + strings.ToUpper(goneMAC) + " here")},
		{"lower-hyphen", []byte("seen " + strings.ReplaceAll(goneMAC, ":", "-") + " here")},
		{"upper-hyphen", []byte("seen " + strings.ToUpper(strings.ReplaceAll(goneMAC, ":", "-")) + " here")},
		{"lower-bare", []byte("seen " + bare + " here")},
		{"upper-bare", []byte("seen " + strings.ToUpper(bare) + " here")},
		{"lower-dot", []byte("seen " + dotted + " here")},
		{"upper-dot", []byte("seen " + strings.ToUpper(dotted) + " here")},
	}

	// Binary-only methods (snmp_fdb, snmp_neighbors) carry MACs as raw 6-byte protobuf fields and only search raw bytes.
	for _, m := range []string{"snmp_fdb", "snmp_neighbors"} {
		f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
			VALUES ('acme', 'sw1', $1, '', 'e1', $2, $3, $3, $4)`, m, "snap-"+m, now, forms[0].bytes)
	}
	// Text-bearing neighbor methods (snmp_lldp, snmp_cdp, snmp_edp) match all 9 MAC forms (raw + 8 text spellings including Cisco dotted).
	textMethods := []string{"snmp_lldp", "snmp_cdp", "snmp_edp"}
	for idx, fm := range forms {
		m := textMethods[idx%len(textMethods)]
		f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
			VALUES ('acme', 'sw1', $1, $2, 'e1', $3, $4, $4, $5)`, m, "ctx-"+fm.name, "snap-"+m+"-"+fm.name, now, fm.bytes)
	}
	// Non-host methods on sw1 carry the exact same MAC bytes, and must stay.
	for _, m := range []string{"snmp_interfaces", "snmp_system", "snmp_addresses"} {
		f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
			VALUES ('acme', 'sw1', $1, '', 'e1', $2, $3, $3, $4)`, m, "keep-"+m, now, rawGone[:])
	}
	// sw2 carries only stay's MAC, and must stay.
	f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
		VALUES ('acme', 'sw2', 'snmp_fdb', '', 'e1', 'snap-stay', $1, $1, $2)`, now, rawStay[:])

	// snapshot_chunks: all 9 MAC forms + SingleTarget.DeviceId (no MAC) + a staying chunk.
	for i, fm := range forms {
		f.exec(`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk)
			VALUES ('acme', 'e1', $1, 0, 2, 1, $2, $3)`, fmt.Sprintf("c-mac-%d", i), now, fm.bytes)
	}
	singleChunk, err := proto.Marshal(&envelopev1.SnapshotChunk{
		Header: &envelopev1.SnapshotHeader{
			SnapshotId: "c-single-id",
			Target:     &envelopev1.Target{Target: &envelopev1.Target_Single{Single: &envelopev1.SingleTarget{DeviceId: "gone"}}},
		},
		ChunkIndex: 0,
		ChunkCount: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk)
		VALUES ('acme', 'e1', 'c-single-id', 0, 2, 1, $1, $2), ('acme', 'e1', 'c-stay', 0, 2, 1, $1, $3)`,
		now, singleChunk, append([]byte("stay"), rawStay[:]...))

	// bus_set_aside: all 9 MAC forms + device ID without MAC + a staying message.
	for i, fm := range forms {
		f.exec(`INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
			VALUES ('acme', 's1', $1, $2, 'ingest', $3, 3, $4)`, i+1, now, fmt.Sprintf("m-mac-%d", i), fm.bytes)
	}
	f.exec(`INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
		VALUES ('acme', 's1', 100, $1, 'ingest', 'm-id', 3, $2), ('acme', 's1', 101, $1, 'ingest', 'm-stay', 3, $3)`,
		now, []byte(`{"device_id":"gone"}`), []byte(`{"device_id":"stay","mac":"`+stayMAC+`"}`))

	// Neighbors without a MAC address of their own, as Cisco's telephones are over CDP, or if they go by their IP address over LLDP.
	stayBare := strings.ToUpper(strings.ReplaceAll(stayMAC, ":", ""))
	for i, n := range [][3]string{
		{"SEP" + strings.ToUpper(bare), "Port 1", ""}, {"192.0.2.77", bare + ":P1", ""}, {"192.0.2.78", "Port 1", "SEP" + strings.ToUpper(bare)}, {"192.0.2.79", dotted, ""},
		{"SEP" + stayBare, "Port 1", "stays"}, {"192.0.2.80", stayBare + ":P1", "stays"},
	} {
		f.exec(`INSERT INTO infrastructure_neighbors (org_id, infrastructure_device_id, port, protocol, neighbor, remote_port, system_name, first_seen, last_seen, current)
			VALUES ('acme', 'sw1', $1, 'cdp', $2, $3, $4, $5, $5, true)`, fmt.Sprint("0/", i), n[0], n[1], n[2], now)
		f.exec(`INSERT INTO eye_neighbors (org_id, eye_id, interface, protocol, neighbor, remote_port, system_name, first_seen, last_seen)
			VALUES ('acme', 'e1', 'eth0', 'cdp', $1, $2, $3, $4, $4)`, n[0], n[1], n[2], now)
	}

	// panoptes_app cannot call delete_rows_until, and the pass leaves out whoever isn't deleted.
	if _, err := f.app.Exec(t.Context(), `SELECT delete_rows_until('acme', '{stay}', '{}', '{}', '{}', now(), 3)`); err == nil {
		t.Error("panoptes_app can call delete_rows_until")
	}
	if err := DropRaw(t.Context(), f.app, "acme", []string{"stay"}, []string{stayMAC}); err != nil {
		t.Fatalf("DropRaw on non-deleted device: %v", err)
	}
	var stayed int
	if err := f.app.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM infrastructure_snapshots WHERE snapshot_id = 'snap-stay')
		+ (SELECT count(*) FROM snapshot_chunks WHERE snapshot_id = 'c-stay')
		+ (SELECT count(*) FROM bus_set_aside WHERE message_id = 'm-stay')`).Scan(&stayed); err != nil || stayed != 3 {
		t.Fatalf("it dropped rows of a device that isn't deleted: remaining=%d (%v)", stayed, err)
	}

	// Delete gone; every host-bearing raw row, chunk, and set-aside message for gone must disappear.
	if why := remove(f); why != "" {
		t.Fatalf("delete gone refused: %q", why)
	}

	rows, _ := f.app.Query(t.Context(), `SELECT infrastructure_device_id || ':' || method || ':' || context FROM infrastructure_snapshots WHERE org_id = 'acme' ORDER BY 1`)
	snaps, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	wantSnaps := "sw1:snmp_addresses: sw1:snmp_interfaces: sw1:snmp_system: sw2:snmp_fdb:"
	if got := strings.Join(snaps, " "); got != wantSnaps && !switchesFail {
		t.Errorf("remaining snapshots = %q, want %q", got, wantSnaps)
	}

	var left, staying int
	if err := f.app.QueryRow(t.Context(), `SELECT count(*), count(*) FILTER (WHERE system_name = 'stays') FROM (SELECT system_name FROM infrastructure_neighbors UNION ALL SELECT system_name FROM eye_neighbors) n`).Scan(&left, &staying); err != nil || left != 4 || staying != 4 {
		t.Errorf("of the neighbors, %d are left, and %d of those that stay (%v), want 4 and 4", left, staying, err)
	}

	rows, _ = f.app.Query(t.Context(), `SELECT snapshot_id FROM snapshot_chunks WHERE org_id = 'acme' ORDER BY 1`)
	chunks, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(chunks, " "); got != "c-stay" {
		t.Errorf("remaining snapshot_chunks = %q, want c-stay", got)
	}

	rows, _ = f.app.Query(t.Context(), `SELECT message_id FROM bus_set_aside WHERE org_id = 'acme' ORDER BY 1`)
	aside, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(aside, " "); got != "m-stay" {
		t.Errorf("remaining bus_set_aside = %q, want m-stay", got)
	}
}

// Measures and checks one-pass batch raw-reading deletion at 70 switches and 5,000 devices when 500
// devices are deleted at once.
func TestIntegrationBatchRawScrubScale(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`INSERT INTO eyes (org_id, eye_id, name, site_id, routed_address_space_id) VALUES ('acme', 'e1', 'Eye 1', 'hq', 'lan')`)

	const (
		totalSwitches = 70
		totalDevices  = 5000
		deleteCount   = 500
	)

	// 70 switches.
	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		SELECT 'acme', 'sw-' || lpad(n::text, 2, '0'), 'Switch ' || n, ('192.0.2.' || (10 + n))::inet, 'hq', 'lan'
		FROM generate_series(0, $1 - 1) n`, totalSwitches)

	// 5,000 retired devices with unique MACs and closed bindings on the watched network.
	oldAt := now.Add(-200 * day)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id, site_at)
		SELECT 'acme', 'dev-' || lpad(n::text, 4, '0'), 1, 'mac', 'retired', $2, true, $2, $2, $2, 'hq', $2
		FROM generate_series(0, $1 - 1) n`, totalDevices, oldAt)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id)
		SELECT 'acme', ('02:00:00:00:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, '', 'dev-' || lpad(n::text, 4, '0')
		FROM generate_series(0, $1 - 1) n`, totalDevices)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		SELECT 'acme', 'b-' || lpad(n::text, 4, '0'), 'lan', '192.0.2.90', 'dev-' || lpad(n::text, 4, '0'), 1, $2, $2, 'absent', $2, '5 minutes', $2
		FROM generate_series(0, $1 - 1) n`, totalDevices, oldAt)

	macOf := func(n int) [6]byte {
		return [6]byte{0x02, 0x00, 0x00, 0x00, byte(n / 256), byte(n % 256)}
	}
	macStr := func(n int) string {
		b := macOf(n)
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
	}

	// Populate infrastructure_snapshots for all 70 switches:
	// - sw-00..sw-59 hold devices 0..4499 (75 FDB entries each; all 500 deleted devices live across sw-00..sw-59).
	// - sw-60..sw-69 hold ONLY staying devices 4500..4999 (50 FDB entries each -> worst-case non-matching scan).
	// - Every switch also has an snmp_lldp snapshot (10 neighbors each).
	// - sw-00..sw-09 also act as routers with 500-entry snmp_neighbors caches (TOASTed multi-KB payloads).
	// - sw-60..sw-69 also have an snmp_edp snapshot with staying devices.
	for sw := range totalSwitches {
		swID := fmt.Sprintf("sw-%02d", sw)
		var fdbEntries []*envelopev1.FdbRow
		var lldpNeighbors []*envelopev1.LldpNeighborRow
		if sw < 60 {
			// Spread deleted devices 0..499 across sw-00..sw-59 alongside staying devices.
			for j := range 75 {
				dev := sw + j*60
				m := macOf(dev)
				fdbEntries = append(fdbEntries, &envelopev1.FdbRow{Mac: m[:], BridgePort: proto.Uint32(uint32(j + 1))})
				if j < 10 {
					lldpNeighbors = append(lldpNeighbors, &envelopev1.LldpNeighborRow{
						LocalPortNum: uint32(j + 1),
						System: &envelopev1.LldpSystem{
							ChassisId:  &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: m[:]},
							SystemName: proto.String(fmt.Sprintf("host-%04d", dev)),
						},
					})
				}
			}
		} else {
			base := 4500 + (sw-60)*50
			for j := range 50 {
				dev := base + j
				m := macOf(dev)
				fdbEntries = append(fdbEntries, &envelopev1.FdbRow{Mac: m[:], BridgePort: proto.Uint32(uint32(j + 1))})
				if j < 10 {
					lldpNeighbors = append(lldpNeighbors, &envelopev1.LldpNeighborRow{
						LocalPortNum: uint32(j + 1),
						System: &envelopev1.LldpSystem{
							ChassisId:  &envelopev1.LldpChassisId{Subtype: envelopev1.LldpChassisIdSubtype_LLDP_CHASSIS_ID_SUBTYPE_MAC_ADDRESS, Value: m[:]},
							SystemName: proto.String(fmt.Sprintf("host-%04d", dev)),
						},
					})
				}
			}
			var edpRows []*envelopev1.EdpNeighborRow
			for j := range 5 {
				m := macOf(base + j)
				id := append([]byte{0, 0}, m[:]...)
				edpRows = append(edpRows, &envelopev1.EdpNeighborRow{LocalIfIndex: uint32(j + 1), DeviceId: id, Name: proto.String(fmt.Sprintf("edp-%04d", base+j))})
			}
			edpRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpEdp{SnmpEdp: &envelopev1.SnmpEdpRows{Neighbors: edpRows}}})
			if err != nil {
				t.Fatal(err)
			}
			f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
				VALUES ('acme', $1, 'snmp_edp', '', 'e1', $2, $3, $3, $4)`, swID, "edp-"+swID, now, edpRaw)
		}
		fdbRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{Entries: fdbEntries}}})
		if err != nil {
			t.Fatal(err)
		}
		lldpRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpLldp{SnmpLldp: &envelopev1.SnmpLldpRows{Neighbors: lldpNeighbors}}})
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
			VALUES ('acme', $1, 'snmp_fdb', '', 'e1', $2, $4, $4, $5), ('acme', $1, 'snmp_lldp', '', 'e1', $3, $4, $4, $6)`,
			swID, "fdb-"+swID, "lldp-"+swID, now, fdbRaw, lldpRaw)

		if sw < 10 {
			var arpEntries []*envelopev1.RouterNeighborRow
			for j := range 500 {
				dev := sw*500 + j
				m := macOf(dev)
				arpEntries = append(arpEntries, &envelopev1.RouterNeighborRow{
					Ip:      []byte{10, byte(sw), byte(j / 256), byte(j % 256)},
					Mac:     m[:],
					IfIndex: 1,
				})
			}
			arpRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpNeighbors{SnmpNeighbors: &envelopev1.SnmpNeighborsRows{Entries: arpEntries}}})
			if err != nil {
				t.Fatal(err)
			}
			f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
				VALUES ('acme', $1, 'snmp_neighbors', '', 'e1', $2, $3, $3, $4)`, swID, "arp-"+swID, now, arpRaw)
		}
	}

	// 50 incomplete snapshot_chunks and 50 bus_set_aside messages (20 touching deleted devices, 30 staying).
	for j := range 50 {
		dev := 4500 + j
		if j < 20 {
			dev = j * 20
		}
		m := macOf(dev)
		var chunkPayload []byte
		if j%2 == 0 {
			chunkPayload = append([]byte("chunk:"), m[:]...)
		} else {
			chunkPayload = []byte(fmt.Sprintf(`{"device_id":"dev-%04d"}`, dev))
		}
		f.exec(`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk)
			VALUES ('acme', 'e1', $1, 0, 2, 1, $2, $3)`, fmt.Sprintf("chk-%02d", j), now, chunkPayload)
		asidePayload := []byte(fmt.Sprintf(`{"device_id":"dev-%04d","mac":"%s"}`, dev, macStr(dev)))
		f.exec(`INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
			VALUES ('acme', 's1', $1, $2, 'ingest', $3, 3, $4)`, j+1, now, fmt.Sprintf("aside-%02d", j), asidePayload)
	}

	f.super(`ANALYZE devices; ANALYZE device_macs; ANALYZE bindings; ANALYZE watched_days; ANALYZE network_watches; ANALYZE infrastructure_snapshots; ANALYZE snapshot_chunks; ANALYZE bus_set_aside`)

	// Delete 500 devices with DeleteDeferred, then ONE DropRaw pass for all 500 together.
	var allParts, allMACs []string
	startDelete := time.Now()
	for n := range deleteCount {
		id := fmt.Sprintf("dev-%04d", n)
		var why Refusal
		var parts, macs []string
		if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) (err error) {
			why, parts, macs, err = DeleteDeferred(t.Context(), tx, Order{Org: "acme", Device: id, How: ByAge})
			return err
		}); err != nil {
			t.Fatalf("DeleteDeferred %s: %v", id, err)
		}
		if why != "" {
			t.Fatalf("DeleteDeferred %s refused: %q", id, why)
		}
		allParts = append(allParts, parts...)
		allMACs = append(allMACs, macs...)
	}
	deleteDur := time.Since(startDelete)

	startRaw := time.Now()
	if err := DropRaw(t.Context(), f.app, "acme", allParts, allMACs); err != nil {
		t.Fatalf("DropRaw: %v", err)
	}
	rawDur := time.Since(startRaw)
	t.Logf("70 switches / 5000 devices / 500 deleted: DeleteDeferred=%s DropRaw(1 pass)=%s total=%s", deleteDur, rawDur, deleteDur+rawDur)

	// Verify ZERO traces of any of the 500 deleted devices remain in any of the 3 raw tables.
	rows, _ := f.app.Query(t.Context(), `SELECT infrastructure_device_id, method, snapshot FROM infrastructure_snapshots WHERE org_id = 'acme'`)
	type snapRow struct {
		sw, method string
		data       []byte
	}
	remainingSnaps, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (s snapRow, err error) {
		err = r.Scan(&s.sw, &s.method, &s.data)
		return
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range remainingSnaps {
		for n := range deleteCount {
			m := macOf(n)
			if bytes.Contains(s.data, m[:]) || bytes.Contains(s.data, []byte(macStr(n))) {
				t.Fatalf("snapshot %s/%s still contains deleted device dev-%04d (%s)", s.sw, s.method, n, hex.EncodeToString(m[:]))
			}
		}
	}
	// Untouched switches sw-60..sw-69 (3 methods each = 30) plus routers sw-01..sw-09 (9 snmp_neighbors, since dev 0..499 were only on sw-00) must survive.
	if len(remainingSnaps) != 39 {
		t.Errorf("remaining snapshots = %d, want 39 (10 untouched switches x 3 methods + 9 untouched router caches)", len(remainingSnaps))
	}

	var remChunks, remAside int
	if err := f.app.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM snapshot_chunks WHERE org_id = 'acme'),
		(SELECT count(*) FROM bus_set_aside WHERE org_id = 'acme')`).Scan(&remChunks, &remAside); err != nil {
		t.Fatal(err)
	}
	if remChunks != 30 || remAside != 30 {
		t.Errorf("remaining chunks=%d aside=%d, want 30 and 30", remChunks, remAside)
	}
}

// What deletion by age mostly is: none of 500 deleted devices is in any reading of 200 switches with 5,000 FDB entries each (~13 MB). Each of them is
// read to its end, and so are messages and parts of lists, but nobody else has to wait for that.
func TestIntegrationBatchRawScrubNoMatchScale(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.settle()
	f.exec(`INSERT INTO eyes (org_id, eye_id, name, site_id, routed_address_space_id) VALUES ('acme', 'e1', 'Eye 1', 'hq', 'lan')`)

	const (
		totalSwitches    = 200
		entriesPerSwitch = 5000
		deleteCount      = 500
	)

	f.exec(`INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id)
		SELECT 'acme', 'sw-' || lpad(n::text, 3, '0'), 'Switch ' || n, ('192.0.2.' || (10 + (n % 200)))::inet, 'hq', 'lan'
		FROM generate_series(0, $1 - 1) n`, totalSwitches)

	// 500 retired devices with MACs in 02:aa:... (never present in any switch snapshot).
	oldAt := now.Add(-200 * day)
	f.exec(`INSERT INTO devices (org_id, device_id, version, kind, status, status_at, randomized, first_seen, last_seen, indexed_last_seen, site_id, site_at)
		SELECT 'acme', 'gone-' || lpad(n::text, 4, '0'), 1, 'mac', 'retired', $2, true, $2, $2, $2, 'hq', $2
		FROM generate_series(0, $1 - 1) n`, deleteCount, oldAt)
	f.exec(`INSERT INTO device_macs (org_id, mac, address_space_id, device_id)
		SELECT 'acme', ('02:aa:00:00:' || lpad(to_hex(n / 256), 2, '0') || ':' || lpad(to_hex(n % 256), 2, '0'))::macaddr, '', 'gone-' || lpad(n::text, 4, '0')
		FROM generate_series(0, $1 - 1) n`, deleteCount)
	f.exec(`INSERT INTO bindings (org_id, binding_id, address_space_id, ip, device_id, generation, opened_at, closed_at, close_reason, last_observed, source_interval, relevant_until)
		SELECT 'acme', 'b-' || lpad(n::text, 4, '0'), 'lan', '192.0.2.90', 'gone-' || lpad(n::text, 4, '0'), 1, $2, $2, 'absent', $2, '5 minutes', $2
		FROM generate_series(0, $1 - 1) n`, deleteCount, oldAt)

	// Build one 5,000-entry FDB snapshot template (MACs in 02:bb:...) and insert 200 switches' worth.
	fdbEntries := make([]*envelopev1.FdbRow, entriesPerSwitch)
	for j := range entriesPerSwitch {
		m := [6]byte{0x02, 0xbb, 0x00, 0x00, byte(j / 256), byte(j % 256)}
		fdbEntries[j] = &envelopev1.FdbRow{Mac: m[:], BridgePort: proto.Uint32(uint32(j + 1))}
	}
	fdbRaw, err := proto.Marshal(&envelopev1.SnapshotChunk{Rows: &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{Entries: fdbEntries}}})
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`INSERT INTO infrastructure_snapshots (org_id, infrastructure_device_id, method, context, eye_id, snapshot_id, started_at, received_at, snapshot)
		SELECT 'acme', 'sw-' || lpad(n::text, 3, '0'), 'snmp_fdb', '', 'e1', 'fdb-' || lpad(n::text, 3, '0'), $2, $2, $3
		FROM generate_series(0, $1 - 1) n`, totalSwitches, now, fdbRaw)

	// Lists that never arrived in full, and messages that nobody could work on. Those are as large as a message can be.
	large := fdbRaw
	for len(large) < 250_000 {
		large = append(large[:len(large):len(large)], fdbRaw...)
	}
	for i := range 4 {
		f.exec(`INSERT INTO snapshot_chunks (org_id, eye_id, snapshot_id, chunk_index, chunk_count, config_version, received_at, chunk) VALUES ('acme', 'e1', $1, 0, 2, 1, $2, $3)`, fmt.Sprint("half-", i), now, large)
		f.exec(`INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data) VALUES ('acme', 's1', $1, $2, 'ingest', $1::bigint::text, 3, $3)`, i+1, now, large)
	}

	f.super(`ANALYZE devices; ANALYZE device_macs; ANALYZE bindings; ANALYZE watched_days; ANALYZE network_watches; ANALYZE infrastructure_snapshots`)

	var allParts, allMACs []string
	for n := range deleteCount {
		id := fmt.Sprintf("gone-%04d", n)
		var why Refusal
		var parts, macs []string
		if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) (err error) {
			why, parts, macs, err = DeleteDeferred(t.Context(), tx, Order{Org: "acme", Device: id, How: ByAge})
			return err
		}); err != nil {
			t.Fatalf("DeleteDeferred %s: %v", id, err)
		}
		if why != "" {
			t.Fatalf("DeleteDeferred %s refused: %q", id, why)
		}
		allParts = append(allParts, parts...)
		allMACs = append(allMACs, macs...)
	}

	startRaw := time.Now()
	var portions int
	var maxPortion time.Duration
	if err := dropRaw(t.Context(), f.app, "acme", allParts, allMACs, func(d time.Duration) {
		portions++
		if d > maxPortion {
			maxPortion = d
		}
	}); err != nil {
		t.Fatalf("DropRaw: %v", err)
	}
	rawDur := time.Since(startRaw)
	t.Logf("200 switches x 5000 FDB entries (%d bytes/row, %.1f MB total, 0 matches) / 500 deleted: DropRaw=%s (%d portions, max lock hold=%s)",
		len(fdbRaw), float64(len(fdbRaw)*totalSwitches)/(1024*1024), rawDur, portions, maxPortion)
	if portions != 0 {
		t.Errorf("the locks were taken %d times, and no reading names any of them", portions)
	}
	if maxPortion >= 5*time.Second {
		t.Errorf("max single lock hold = %s, want < 5s", maxPortion)
	}

	var remaining int
	if err := f.app.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM infrastructure_snapshots) + (SELECT count(*) FROM snapshot_chunks) + (SELECT count(*) FROM bus_set_aside)`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != totalSwitches+8 {
		t.Errorf("remaining readings = %d, want %d", remaining, totalSwitches+8)
	}
}

// The raw pass and the deletion it follows must use the same trusted time even if the clock jumps between them.
func TestIntegrationRawDeletionWithTheClockAhead(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	f.boss()
	f.device("acme", "old", "retired", true, 200*day, nil)
	f.device("acme", "gone", "active", false, day, nil)
	const mac = "00:00:5e:00:53:12"
	f.exec(`INSERT INTO device_macs (org_id, device_id, mac) VALUES ('acme', 'gone', $1)`, mac)
	f.exec(`INSERT INTO bus_set_aside (org_id, stream, seq, set_aside_at, subject, message_id, attempts, data)
		VALUES ('acme', 's1', 1, now(), 'ingest', 'm1', 3, $1)`, []byte(mac))
	var parts, macs []string
	if err := pgx.BeginFunc(t.Context(), f.app, func(tx pgx.Tx) error {
		why, p, m, err := DeleteDeferred(t.Context(), tx, Order{Org: "acme", Device: "gone", How: ByHand, By: "boss"})
		if err == nil && why != "" {
			return fmt.Errorf("delete refused: %s", why)
		}
		parts, macs = p, m
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate the clock being 60 days ahead. The retired device has only been absent for 140 trusted days.
	f.super(`UPDATE clock_state SET trusted = (now() AT TIME ZONE 'UTC')::date - 60`)
	f.told("68 days") // people were told in time all the same
	f.super(`UPDATE deleted_macs SET deleted_at = now() - interval '60 days'`)
	if why := f.delete(Order{Org: "acme", Device: "old", How: ByAge}); why != NotOld {
		t.Errorf("deletion by age returned %q, want %q", why, NotOld)
	}
	if err := DropRaw(t.Context(), f.app, "acme", parts, macs); err != nil {
		t.Fatal(err)
	}
	var left bool
	if err := f.app.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM bus_set_aside WHERE message_id = 'm1')`).Scan(&left); err != nil || left {
		t.Errorf("a recently deleted MAC was left in raw readings (%v)", err)
	}
}
