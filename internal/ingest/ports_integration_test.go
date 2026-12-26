//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// cisco is the office with switches that have a forwarding table for each VLAN.
func cisco() *lan {
	n := office()
	n.boxes["core-1"].cisco, n.boxes["access-1"].cisco = true, true
	return n
}

// about keeps the forwarding tables of some VLANs, and everything else.
func about(envs []*envelopev1.Envelope, vlans ...uint32) []*envelopev1.Envelope {
	return slices.DeleteFunc(slices.Clone(envs), func(e *envelopev1.Envelope) bool {
		h := e.GetSnapshot().GetHeader()
		return h.GetMethod() == fdb && !slices.Contains(vlans, h.GetTarget().GetDevice().GetContext().GetVlanId())
	})
}

// Cisco's switches number the bridge ports of each VLAN anew. The same number is another port in
// each table, and in the list of interfaces.
func TestIntegrationATableForEachVLAN(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:0/2 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the ports that aren't edge ports", whatPortsAre, "access-1:0/7 uplink neighbor core-1", "core-1:0/8 uplink neighbor access-1")
	w.want(t, "what waits for other interfaces", `SELECT context AS a FROM infrastructure_snapshots WHERE pending`)
}

// A VLAN whose table can't be read isn't one without hosts.
func TestIntegrationVLANThatCantBeRead(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	everyone := []string{pc + " 30 access-1:0/1 here", pc2 + " 40 access-1:0/2 here", printer + " 30 core-1:0/1 here"}
	for m := 40.0; m <= 240; m += 40 {
		// For half of the time, the switch turns the VLAN's context down, and the eye says so. After that,
		// there's nothing about it at all.
		envs := n.read(t, w, w.at(m), "access-1")
		if m > 120 {
			envs = about(envs, 1, 40)
		}
		for _, e := range envs {
			c := e.GetSnapshot()
			if c.GetHeader().GetTarget().GetDevice().GetContext().GetVlanId() != 30 {
				continue
			}
			c.Header.Complete = false
			c.Header.Errors = []*envelopev1.SnapshotError{{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_AUTH, Message: "the device doesn't have this context, or doesn't show it to the user"}}
			c.Rows = &envelopev1.SnapshotChunk_SnmpFdb{SnmpFdb: &envelopev1.SnmpFdbRows{Table: envelopev1.FdbTable_FDB_TABLE_BRIDGE}}
		}
		w.one(t, i, envs...)
		w.want(t, fmt.Sprintf("the locations after %v minutes without VLAN 30", m), whereEveryoneIs, everyone...)
	}
	w.want(t, "the hosts in its table", `SELECT mac AS a FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND vlan = 30 AND last_at IS NULL ORDER BY 1`, pc, printer)

	// Once the switch doesn't have the VLAN any more, that's different.
	n.boxes["access-1"].gone = []int{30}
	w.one(t, i, n.read(t, w, w.at(270), "access-1")...)
	w.want(t, "the hosts in the table of a VLAN that's gone", `SELECT mac AS a FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND vlan = 30 AND last_at IS NULL`)
	w.want(t, "the locations after that", whereEveryoneIs, pc+" 30 access-1:0/1 quiet", everyone[1], everyone[2])
	w.want(t, "the news", news)
}

// A switch that has shown a table for each VLAN only shows the one of VLAN 1 for some hours, because it's busy, because it leaves out
// its list of VLANs, because the eye has started anew and hasn't had an answer yet, or because it's a Nexus with a version now that isn't
// asked for the others. Nobody in the other VLANs is gone.
func TestIntegrationOnlyVLAN1ForAWhile(t *testing.T) {
	t.Parallel()
	for name, how := range map[string]struct {
		noList bool
		nexus  string
	}{"with a list of VLANs": {}, "without a list of VLANs": {noList: true}, "a Nexus that isn't asked any more": {nexus: "8.4(3)"}} {
		// Each has another table with all VLANs in the end.
		whole := map[bool]envelopev1.FdbTable{false: envelopev1.FdbTable_FDB_TABLE_Q_BRIDGE, true: envelopev1.FdbTable_FDB_TABLE_EXTREME}[how.noList]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), cisco()
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
			hosts := `SELECT mac AS a, vlan AS b FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND vlan > 1 AND last_at IS NULL ORDER BY 1, 2`
			before := w.query(t, hosts)
			if len(before) == 0 {
				t.Fatal("nobody is in the other VLANs")
			}
			n.boxes["access-1"].nexus = how.nexus
			for m := 40.0; m <= 240; m += 40 {
				envs := n.read(t, w, w.at(m), "access-1")
				if how.nexus != "" { // this one is as the eye has read it
					w.one(t, i, envs...)
					w.want(t, fmt.Sprintf("who's in the other VLANs after %v minutes", m), hosts, before...)
					continue
				}
				envs = about(envs, 1)
				for _, e := range envs {
					c := e.GetSnapshot()
					if c.GetHeader().GetMethod() == fdb {
						c.Header.Target.GetDevice().Context = nil
						for _, row := range c.GetSnmpFdb().GetEntries() {
							row.VlanId = nil
						}
					}
					if rows := c.GetSnmpInterfaces(); rows != nil && how.noList {
						rows.Vlans = nil
						c.Header.Errors = append(c.Header.Errors, &envelopev1.SnapshotError{
							Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Subject: proto.String("vtpVlanTable"), Message: "the device doesn't have this table",
						})
					}
				}
				w.one(t, i, envs...)
				w.want(t, fmt.Sprintf("who's in the other VLANs after %v minutes", m), hosts, before...)
			}
			// Somebody turned it into a switch with one table for all VLANs. That says who's still there.
			n.boxes["access-1"].nexus = ""
			envs := about(n.read(t, w, w.at(280), "access-1"), 1)
			for _, e := range envs {
				if c := e.GetSnapshot(); c.GetHeader().GetMethod() == fdb {
					c.Header.Target.GetDevice().Context = nil
					rows := c.GetSnmpFdb()
					rows.Table = whole
					rows.Entries = append(rows.Entries[:0:0], &envelopev1.FdbRow{
						Mac: []byte{2, 0, 0x5e, 0, 0, 0x77}, VlanId: proto.Uint32(1), BridgePort: proto.Uint32(rows.BridgePorts[0].BridgePort), Status: envelopev1.FdbStatus_FDB_STATUS_LEARNED.Enum(),
					})
				}
			}
			w.one(t, i, envs...)
			w.want(t, "who's in the other VLANs once one table has them all", hosts)
		})
	}
}

// If a switch doesn't say any more which of its ports are trunks, what they carried until then stays.
func TestIntegrationTrunksThatNobodyKnows(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	carried := `SELECT name AS a, tagged_vlans AS b, untagged_vlans AS c FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' ORDER BY 1`
	before := w.query(t, carried)
	if !slices.ContainsFunc(before, func(s string) bool { return strings.Contains(s, "30") }) {
		t.Fatalf("no port carries anything: %v", before)
	}
	envs := n.read(t, w, w.at(20), "access-1")
	c := only(envs, interfaces)[0].GetSnapshot()
	for _, v := range c.GetSnmpInterfaces().Vlans {
		v.Ports = nil
	}
	c.Header.Errors = append(c.Header.Errors, &envelopev1.SnapshotError{
		Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_UNSUPPORTED, Subject: proto.String("vlanTrunkPortTable"), Message: "the device doesn't have this table",
	})
	w.one(t, i, envs...)
	w.want(t, "what the ports carry", carried, before...)
}

// Somebody who gives a port another name doesn't move the hosts on it.
func TestIntegrationPortsWithAnotherName(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), office()
	n.boxes["access-1"].lag, n.boxes["core-1"].lag = []int{6, 7}, []int{7, 8}
	n.connect("core-1", 7, "access-1", 6)
	i := w.ingest(t, Config{})
	n.register(t, w, "core-1", "access-1")
	w.exec(t, `INSERT INTO port_overrides (org_id, infrastructure_device_id, port, treat_as) VALUES ('acme', 'access-1', '0/2', 'edge'), ('acme', 'core-1', '0/1', 'edge')`)
	w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
	since := `SELECT mac AS a, since AS b FROM locations ORDER BY 1`
	before := w.query(t, since)
	version := `SELECT m.mac AS a, d.version AS b FROM devices d JOIN device_macs m USING (org_id, device_id) WHERE m.mac = '` + pc + `'`
	indexed := w.query(t, version)

	n.boxes["access-1"].names = map[int]string{1: "Reception", 2: "Desk 4", 7: "Up"}
	w.one(t, i, n.read(t, w, w.at(20), "access-1", "core-1")...)
	w.want(t, "the locations", whereEveryoneIs, pc+" 30 access-1:Reception here", pc2+" 40 access-1:Desk 4 here", printer+" 30 core-1:0/1 here")
	w.want(t, "since when", since, before...)
	w.want(t, "the news", news)
	w.want(t, "what an administrator said about ports", `SELECT infrastructure_device_id AS a, port AS b, treat_as AS c FROM port_overrides ORDER BY 1, 2`, "access-1 Desk 4 edge", "core-1 0/1 edge")
	w.want(t, "the ports that aren't edge ports", whatPortsAre,
		"access-1:0/6 uplink neighbor core-1", "access-1:lag1 uplink neighbor core-1", "access-1:Up uplink neighbor core-1",
		"core-1:0/7 uplink neighbor access-1", "core-1:0/8 uplink neighbor access-1", "core-1:lag1 uplink neighbor access-1")
	w.want(t, "what's left under the old names", `SELECT port AS a FROM forwarding_runs WHERE infrastructure_device_id = 'access-1' AND port IN ('0/1', '0/2', '0/7')
		UNION SELECT port FROM infrastructure_neighbors WHERE infrastructure_device_id = 'access-1' AND port IN ('0/1', '0/2', '0/7')
		UNION SELECT name FROM infrastructure_interfaces WHERE infrastructure_device_id = 'access-1' AND name IN ('0/1', '0/2', '0/7')`)
	if slices.Equal(indexed, w.query(t, version)) {
		t.Error("a host on a port with another name isn't indexed again")
	}

	// A cable that's moved is still news, also to a port that's called what the other one was.
	n.boxes["access-1"].names = map[int]string{1: "Reception", 2: "Desk 4", 3: "0/1", 7: "Up"}
	n.plug(pc, "access-1", 3, 30)
	w.one(t, i, n.read(t, w, w.at(60), "access-1", "core-1")...)
	w.want(t, "the locations after a move", whereEveryoneIs, pc+" 30 access-1:0/1 here", pc2+" 40 access-1:Desk 4 here", printer+" 30 core-1:0/1 here")
	w.want(t, "the news after a move", news, "device.moved "+pc, "device.new_on_port "+pc)
}

// What a switch can't be asked for right now is what it was.
func TestIntegrationGapsInTheInterfaces(t *testing.T) {
	t.Parallel()
	w, n := newWorld(t), cisco()
	i := w.ingest(t, Config{})
	n.register(t, w, "access-1")
	read := func(m float64, change func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows)) {
		t.Helper()
		envs := n.read(t, w, w.at(m), "access-1")
		c := only(envs, interfaces)[0].GetSnapshot()
		change(c.Header, c.GetSnmpInterfaces())
		w.one(t, i, envs...)
	}
	is := `SELECT i.name AS a, i.alias AS b, i.speed_bps AS c, i.mtu AS d, i.oper_status AS e, i.mlag_id AS f, v.name AS g FROM infrastructure_interfaces i, infrastructure_vlans v WHERE i.name = '0/1' AND v.vlan = 30`
	alias, peer := "To the reception", "core-2"
	read(0, func(_ *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		rows.Interfaces[0].IfAlias = &alias
		rows.MlagPorts = []*envelopev1.MlagPortRow{{IfIndex: 1, MlagId: 7}}
		rows.MlagPeers = []*envelopev1.MlagPeerRow{{Name: peer}}
	})
	w.want(t, "the port", is, "0/1 To the reception 1000000000 1500 up 7 VLAN0030")

	for range 2 { // the second time, it's a gap that was filled
		read(20, func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
			for _, r := range rows.Interfaces {
				r.IfAlias, r.SpeedBps, r.Mtu, r.OperStatus = nil, nil, nil, nil
			}
			for _, v := range rows.Vlans {
				v.Name = nil
			}
			subject := "extremeMlagPortTable"
			h.Errors = append(h.Errors, &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_TIMEOUT, Message: "no answer", Subject: &subject})
		})
		w.want(t, "the port with gaps", is, "0/1 To the reception 1000000000 1500 up 7 VLAN0030")
	}

	// The same for VLANs, and the ports that carry them.
	carries := `SELECT i.pvid AS a, i.tagged_vlans AS b, i.untagged_vlans AS c, (SELECT string_agg(vlan || ' ' || v.name, ', ' ORDER BY vlan) FROM infrastructure_vlans v) AS d
		FROM infrastructure_interfaces i WHERE i.name = '0/1'`
	unread := func(h *envelopev1.SnapshotHeader, table string) {
		h.Errors = append(h.Errors, &envelopev1.SnapshotError{Code: envelopev1.SnapshotErrorCode_SNAPSHOT_ERROR_CODE_BAD_ANSWER, Message: "the device answered with the error GenErr", Subject: &table})
	}
	whole := w.query(t, carries)
	if len(whole) != 1 || !strings.Contains(whole[0], "1 VLAN0001, 30 VLAN0030, 40 VLAN0040") || !strings.Contains(whole[0], "[30]") {
		t.Fatalf("the VLANs on the port are %v", whole)
	}
	read(25, func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		unread(h, "dot1qVlanCurrentTable")
		rows.Vlans = rows.Vlans[:1]
		rows.Vlans[0].Ports = nil
		for _, b := range rows.BridgePorts {
			b.Pvid = nil
		}
	})
	w.want(t, "the port when the VLANs can't be read", carries, whole...)
	read(27, func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		unread(h, "ieee8021QBridgeVlanCurrentTable")
		rows.Vlans = rows.Vlans[:1]
		rows.Vlans[0].Ports = nil
		for _, b := range rows.BridgePorts {
			b.Pvid = nil
		}
	})
	w.want(t, "the port when IEEE VLANs can't be read", carries, whole...)
	// A switch that says which VLANs it has, but not which ports they're on, has no others.
	read(30, func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		unread(h, "vlanTrunkPortTable")
		rows.Vlans = rows.Vlans[:2]
		rows.Vlans[0].Ports, rows.Vlans[1].Ports = nil, nil
	})
	w.want(t, "the port when a VLAN is gone", carries, strings.Replace(whole[0], ", 40 VLAN0040", "", 1))
	// Numbers from before a restart are of no use.
	read(35, func(h *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		unread(h, "dot1qVlanCurrentTable")
		rows.Vlans = nil
		rows.BridgePorts[0].IfIndex, rows.BridgePorts[1].IfIndex = rows.BridgePorts[1].IfIndex, rows.BridgePorts[0].IfIndex
		rows.BridgePorts[0].Pvid, rows.BridgePorts[1].Pvid = nil, nil
	})
	w.want(t, "the port after a restart", carries, "- [] [] 1 VLAN0001, 30 VLAN0030")

	empty := ""
	read(40, func(_ *envelopev1.SnapshotHeader, rows *envelopev1.SnmpInterfacesRows) {
		for _, v := range rows.Vlans {
			v.Name = &empty
		}
	})
	w.want(t, "the port when nothing is there any more", is, "0/1  1000000000 1500 up - ")
}

// While a VLAN is unknown, locations stores vlan=0 (unknown) and keeps the last confirmed VLAN
// apart for comparison once known again — both after 1 hour and after 48 hours. When an unknown
// location ends (VLAN change, port move, or rewired), location_history gets two rows: the known
// VLAN segment [since..last_known_vlan_at] and the unknown segment [last_known_vlan_at..ended_at].
func TestIntegrationUnknownVLANStoredSeparately(t *testing.T) {
	t.Parallel()
	const (
		pcSame    = "00:00:5e:00:53:41"
		pcVLAN    = "00:00:5e:00:53:42"
		pcPort    = "00:00:5e:00:53:43"
		pcRewired = "00:00:5e:00:53:44"
	)
	for _, tc := range []struct {
		name        string
		unknownAt   float64 // minutes after t=0 (past 1h Linger, or past 48h run retention)
		knownBackAt float64
	}{
		{"after 1 hour", 75, 90},
		{"after 48 hours", 49 * 60, 49*60 + 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, n := newWorld(t), office()
			i := w.ingest(t, Config{})
			n.register(t, w, "core-1", "access-1")
			w.one(t, i,
				w.arp(w.at(0), pcSame, "192.0.2.41"),
				w.arp(w.at(0), pcVLAN, "192.0.2.42"),
				w.arp(w.at(0), pcPort, "192.0.2.43"),
				w.arp(w.at(0), pcRewired, "192.0.2.44"),
			)

			// Baseline: all four hosts seen on VLAN 30 at access-1 ports 1..4 at t=0 and confirmed again at t=10m.
			n.plug(pcSame, "access-1", 1, 30)
			n.plug(pcVLAN, "access-1", 2, 30)
			n.plug(pcPort, "access-1", 3, 30)
			n.plug(pcRewired, "access-1", 4, 30)
			w.one(t, i, n.read(t, w, w.at(0), "core-1", "access-1")...)
			w.one(t, i, n.read(t, w, w.at(10), "access-1")...)

			var t0Since, t0Confirmed time.Time
			if err := w.pool.QueryRow(t.Context(), `SELECT since, last_seen FROM locations WHERE mac = $1::macaddr`, pcSame).Scan(&t0Since, &t0Confirmed); err != nil {
				t.Fatalf("baseline location missing: %v", err)
			}
			// locations.last_seen is not updated on stay while current; use access-1's latest FDB poll timestamp (= t=10m poll).
			if err := w.pool.QueryRow(t.Context(), `SELECT forwarding_at FROM infrastructure_state WHERE infrastructure_device_id = 'access-1'`).Scan(&t0Confirmed); err != nil {
				t.Fatalf("baseline infrastructure_state missing: %v", err)
			}
			if !t0Confirmed.After(t0Since) {
				t.Fatalf("expected t0Confirmed (%v) > t0Since (%v)", t0Confirmed, t0Since)
			}

			queryRows := func(sql string, args ...any) []string {
				t.Helper()
				rows, err := w.pool.Query(t.Context(), sql, args...)
				if err != nil {
					t.Fatal(err)
				}
				defer rows.Close()
				var out []string
				for rows.Next() {
					vals, err := rows.Values()
					if err != nil {
						t.Fatal(err)
					}
					parts := make([]string, len(vals))
					for idx, v := range vals {
						if v == nil {
							parts[idx] = "-"
						} else {
							parts[idx] = fmt.Sprint(v)
						}
					}
					out = append(out, strings.Join(parts, " "))
				}
				if err := rows.Err(); err != nil {
					t.Fatal(err)
				}
				return out
			}

			stored := `SELECT mac::text, vlan, coalesce(last_known_vlan, -1),
				(last_known_vlan_at = $1::timestamptz), (since = $2::timestamptz), current
				FROM locations WHERE mac IN (
					'00:00:5e:00:53:41'::macaddr, '00:00:5e:00:53:42'::macaddr,
					'00:00:5e:00:53:43'::macaddr, '00:00:5e:00:53:44'::macaddr
				) ORDER BY mac`
			histDetail := `SELECT mac::text, vlan, end_reason,
				(since = $1::timestamptz) AS since_is_t0,
				(ended_at = $2::timestamptz) AS ended_is_t0,
				(since = $2::timestamptz) AS since_is_confirmed,
				(ended_at > $2::timestamptz) AS ended_after_confirmed
				FROM location_history
				WHERE mac IN (
					'00:00:5e:00:53:41'::macaddr, '00:00:5e:00:53:42'::macaddr,
					'00:00:5e:00:53:43'::macaddr, '00:00:5e:00:53:44'::macaddr
				) ORDER BY mac, ended_at, vlan DESC`
			vlanEvents := `SELECT type AS a FROM events WHERE type = 'device.vlan_changed'`

			// Switch stops reporting VLANs past 1h (Linger), and for the 48h case keeps reporting
			// unknown past 48h (after forwarding_runs retention).
			sendUnknown := func(atMin float64) {
				envs := n.read(t, w, w.at(atMin), "access-1")
				for _, env := range envs {
					c := env.GetSnapshot()
					if ifRows := c.GetSnmpInterfaces(); ifRows != nil {
						ifRows.Vlans = nil
						for _, bp := range ifRows.BridgePorts {
							bp.Pvid = nil
						}
					}
					if fdbRows := c.GetSnmpFdb(); fdbRows != nil {
						fdbRows.Table = envelopev1.FdbTable_FDB_TABLE_BRIDGE
						fdbRows.Vlans = nil
						for _, e := range fdbRows.Entries {
							e.FdbId = nil
						}
					}
				}
				w.one(t, i, envs...)
			}
			sendUnknown(75)
			if tc.unknownAt > 75 {
				sendUnknown(tc.unknownAt)
			}

			got := queryRows(stored, t0Confirmed, t0Since)
			wantUnknown := []string{
				pcSame + " 0 30 true true true",
				pcVLAN + " 0 30 true true true",
				pcPort + " 0 30 true true true",
				pcRewired + " 0 30 true true true",
			}
			if !slices.Equal(got, wantUnknown) {
				t.Fatalf("while unknown:\n  got  %v\n  want %v", got, wantUnknown)
			}
			if h := queryRows(histDetail, t0Since, t0Confirmed); len(h) != 0 {
				t.Fatalf("expected no history while unknown, got %v", h)
			}
			w.want(t, "no vlan_changed event while unknown", vlanEvents)

			// 1. pcSame returns to VLAN 30 on port 1 -> keeps original since, zero history rows, no event.
			// 2. pcVLAN appears in VLAN 40 on port 2 -> VLAN change, two history rows (30 + 0, moved), vlan_changed event.
			// 3. pcPort moves to port 5 (VLAN 30) -> port move, two history rows (30 + 0, moved).
			// 4. pcRewired's port 4 becomes an uplink to core-1 -> rewired, two history rows (30 + 0, rewired).
			n.plug(pcSame, "access-1", 1, 30)
			n.plug(pcVLAN, "access-1", 2, 40)
			n.plug(pcPort, "access-1", 5, 30)
			n.connect("core-1", 4, "access-1", 4)
			w.one(t, i, n.read(t, w, w.at(tc.knownBackAt), "core-1", "access-1")...)

			gotAfter := queryRows(stored, t0Confirmed, t0Since)
			wantAfter := []string{
				pcSame + " 30 -1 - true true",
				pcVLAN + " 40 -1 - false true",
				pcPort + " 30 -1 - false true",
			}
			if !slices.Equal(gotAfter, wantAfter) {
				t.Fatalf("after end:\n  got  %v\n  want %v", gotAfter, wantAfter)
			}
			gotHist := queryRows(histDetail, t0Since, t0Confirmed)
			wantHist := []string{
				// pcSame: ZERO rows!
				// pcVLAN: VLAN 30 [t0..t0Confirmed] + VLAN 0 [t0Confirmed..change]
				pcVLAN + " 30 moved true true false false",
				pcVLAN + " 0 moved false false true true",
				// pcPort: VLAN 30 [t0..t0Confirmed] + VLAN 0 [t0Confirmed..change]
				pcPort + " 30 moved true true false false",
				pcPort + " 0 moved false false true true",
				// pcRewired: VLAN 30 [t0..t0Confirmed] + VLAN 0 [t0Confirmed..change]
				pcRewired + " 30 rewired true true false false",
				pcRewired + " 0 rewired false false true true",
			}
			if !slices.Equal(gotHist, wantHist) {
				t.Fatalf("location_history:\n  got  %v\n  want %v", gotHist, wantHist)
			}
			w.want(t, "vlan_changed emitted for 30->40", vlanEvents, "device.vlan_changed")
			ev := w.lastEvent(t, "device.vlan_changed")
			if ev == nil || ev.GetDeviceVlanChanged().GetFrom().GetVlan() != 30 || ev.GetDeviceVlanChanged().GetTo().GetVlan() != 40 {
				t.Errorf("device.vlan_changed detail = %v, want 30 -> 40", ev.GetDeviceVlanChanged())
			}
		})
	}
}
