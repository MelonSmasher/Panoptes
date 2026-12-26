//go:build integration

package ingest

import (
	"fmt"
	"net"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

func stpMAC(s string) []byte {
	m, err := net.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return m
}

func stpEth(ifIdx uint32, name string, mac string) *envelopev1.InterfaceRow {
	r := &envelopev1.InterfaceRow{
		IfIndex:     ifIdx,
		IfName:      proto.String(name),
		IfType:      proto.Uint32(6),
		AdminStatus: envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP.Enum(),
		OperStatus:  envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP.Enum(),
		SpeedBps:    proto.Uint64(1e9),
	}
	if mac != "" {
		r.Mac = stpMAC(mac)
	}
	return r
}

// stpInterfaces is a reading of a switch's interfaces, with what it says about spanning tree.
func (w *world) stpInterfaces(devID string, minute float64, rows *envelopev1.SnmpInterfacesRows) *envelopev1.Envelope {
	return w.run("east", w.at(minute), envelopev1.Method_METHOD_SNMP_INTERFACES,
		&envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: devID}}},
		func(x *envelopev1.SnapshotChunk) {
			x.Header.CompletedAt = timestamppb.New(w.at(minute).Add(time.Second))
			x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
		})
}

func sendSTPInterfaces(t *testing.T, w *world, i *Ingest, devID string, minute float64, rows *envelopev1.SnmpInterfacesRows) {
	t.Helper()
	w.one(t, i, w.stpInterfaces(devID, minute, rows))
}

// Triangle of three switches: sw-core (root), sw-office, sw-attic (blocked link to sw-office).
// Root resolution works even when sw-attic is ingested before sw-core.
func TestIntegrationSTPTriangleAndRootResolution(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	for idx, id := range []string{"sw-core", "sw-office", "sw-attic"} {
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, $2::inet, 'hq', 'lan', 'east')`, id, fmt.Sprintf("192.0.2.%d", 10+idx))
	}

	const (
		macCore   = "02:00:5e:00:01:01"
		macOffice = "02:00:5e:00:01:02"
		macAttic  = "02:00:5e:00:01:03"
	)

	// Ingest sw-attic FIRST (before sw-core is seen), with Gi1/0/2 blocked by spanning tree.
	sendSTPInterfaces(t, w, i, "sw-attic", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(10, "Gi1/0/1", "02:00:5e:00:11:01"),
			stpEth(20, "Gi1/0/2", "02:00:5e:00:11:02"),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 10},
			{BridgePort: 2, IfIndex: 20},
		},
		StpBridgeMac:               stpMAC(macAttic),
		StpRootMac:                 stpMAC(macCore),
		StpRootPriority:            proto.Uint32(4096),
		StpRootPort:                proto.Uint32(1),
		StpTimeSinceTopologyChange: proto.Uint32(60_000), // 10 minutes ago
		StpTopologyChanges:         proto.Uint32(2),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 2, State: envelopev1.StpPortState_STP_PORT_STATE_BLOCKING},
		},
	})

	// Now ingest sw-office and sw-core (the root!).
	sendSTPInterfaces(t, w, i, "sw-office", 1, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(10, "Gi1/0/1", "02:00:5e:00:12:01"),
			stpEth(20, "Gi1/0/2", "02:00:5e:00:12:02"),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 10},
			{BridgePort: 2, IfIndex: 20},
		},
		StpBridgeMac:               stpMAC(macOffice),
		StpRootMac:                 stpMAC(macCore),
		StpRootPriority:            proto.Uint32(4096),
		StpRootPort:                proto.Uint32(1),
		StpTimeSinceTopologyChange: proto.Uint32(66_000),
		StpTopologyChanges:         proto.Uint32(2),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 2, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
		},
	})
	sendSTPInterfaces(t, w, i, "sw-core", 2, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(10, "Gi1/0/1", "02:00:5e:00:10:01"),
			stpEth(20, "Gi1/0/2", "02:00:5e:00:10:02"),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 10},
			{BridgePort: 2, IfIndex: 20},
		},
		StpBridgeMac:               stpMAC(macCore),
		StpRootMac:                 stpMAC(macCore),
		StpRootPriority:            proto.Uint32(4096),
		StpRootPort:                proto.Uint32(0),
		StpTimeSinceTopologyChange: proto.Uint32(72_000),
		StpTopologyChanges:         proto.Uint32(2),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 2, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
		},
	})

	w.want(t, "switch root resolution and freshness",
		`SELECT infrastructure_device_id AS a, coalesce(stp_root_infrastructure_device_id, '-') AS b, stp_is_root AS c, stp_root_port AS d, (stp_read_at = interfaces_at) AS e
		 FROM infrastructure_state ORDER BY 1`,
		"sw-attic sw-core false Gi1/0/1 true",
		"sw-core sw-core true  true",
		"sw-office sw-core false Gi1/0/1 true",
	)
	w.want(t, "attic port states",
		`SELECT port AS a, state AS b, is_root_port AS c, (since = first_read) AS d
		 FROM stp_port_states WHERE infrastructure_device_id = 'sw-attic' ORDER BY 1`,
		"Gi1/0/1 forwarding true true",
		"Gi1/0/2 blocking false true",
	)

	// When STP is intentionally skipped on a throttled slow switch, stp_checked_at advances
	// with interfaces_at while stp_read_at keeps the original reading's time.
	sendSTPInterfaces(t, w, i, "sw-attic", 15, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(10, "Gi1/0/1", "02:00:5e:00:11:01"),
			stpEth(20, "Gi1/0/2", "02:00:5e:00:11:02"),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 10},
			{BridgePort: 2, IfIndex: 20},
		},
		StpSkipped: proto.Bool(true),
	})
	w.want(t, "stp_skipped advances stp_checked_at while preserving stp_read_at",
		`SELECT infrastructure_device_id AS a, (stp_checked_at = interfaces_at) AS b, (stp_read_at < interfaces_at) AS c FROM infrastructure_state WHERE infrastructure_device_id = 'sw-attic'`,
		"sw-attic true true",
	)

	// Its root port goes down, so it has opened the port that it blocked. That it was blocked doesn't count any more, also not once
	// the root port is up again, until spanning tree has been read again.
	counts := `SELECT infrastructure_device_id AS a, (stp_checked_at = interfaces_at) AS b FROM infrastructure_state WHERE infrastructure_device_id = 'sw-attic'`
	for _, x := range []struct {
		what   string
		minute float64
		status envelopev1.InterfaceOperStatus
	}{
		{"its root port is down", 16, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN},
		{"its root port is up again", 17, envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP},
	} {
		rootPort := stpEth(10, "Gi1/0/1", "02:00:5e:00:11:01")
		rootPort.OperStatus = x.status.Enum()
		sendSTPInterfaces(t, w, i, "sw-attic", x.minute, &envelopev1.SnmpInterfacesRows{
			Interfaces:  []*envelopev1.InterfaceRow{rootPort, stpEth(20, "Gi1/0/2", "02:00:5e:00:11:02")},
			BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 10}, {BridgePort: 2, IfIndex: 20}},
			StpSkipped:  proto.Bool(true),
		})
		w.want(t, x.what, counts, "sw-attic false")
	}

	// When sw-attic stops reporting STP without stp_skipped, stp_checked_at stays behind interfaces_at.
	sendSTPInterfaces(t, w, i, "sw-attic", 30, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(10, "Gi1/0/1", "02:00:5e:00:11:01"),
			stpEth(20, "Gi1/0/2", "02:00:5e:00:11:02"),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 10},
			{BridgePort: 2, IfIndex: 20},
		},
	})
	w.want(t, "stp_checked_at falls behind interfaces_at when STP is absent",
		`SELECT infrastructure_device_id AS a, (stp_checked_at = interfaces_at) AS b FROM infrastructure_state WHERE infrastructure_device_id = 'sw-attic'`,
		"sw-attic false",
	)
}

// A switch without spanning tree stores no STP rows; one with several trees stores unknown, never forwarding.
// Also checks that root port 0 without a root MAC is not root, and StpRootIfIndex wins over StpRootPort.
func TestIntegrationSTPNoneAndMultipleTrees(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	for idx, id := range []string{"sw-plain", "sw-mstp", "sw-no-root-mac", "sw-exos-domain"} {
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, $2::inet, 'hq', 'lan', 'east')`, id, fmt.Sprintf("192.0.2.%d", 20+idx))
	}

	sendSTPInterfaces(t, w, i, "sw-plain", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{stpEth(1, "Gi1/0/1", "")},
	})
	sendSTPInterfaces(t, w, i, "sw-mstp", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces:       []*envelopev1.InterfaceRow{stpEth(10, "Gi1/0/1", ""), stpEth(20, "Gi1/0/2", "")},
		BridgePorts:      []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 10}, {BridgePort: 2, IfIndex: 20}},
		StpRootMac:       stpMAC("02:00:5e:00:02:01"),
		StpRootPort:      proto.Uint32(1),
		StpMultipleTrees: proto.Bool(true),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_UNKNOWN},
			{BridgePort: 2, State: envelopev1.StpPortState_STP_PORT_STATE_BLOCKING},
		},
	})
	// Root port 0 with no root MAC must NOT claim to be root.
	sendSTPInterfaces(t, w, i, "sw-no-root-mac", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces:  []*envelopev1.InterfaceRow{stpEth(10, "Gi1/0/1", "")},
		BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 10}},
		StpRootPort: proto.Uint32(0),
		StpPorts:    []*envelopev1.StpPortRow{{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING}},
	})
	// StpRootIfIndex (domain root port) wins over StpRootPort=0.
	sendSTPInterfaces(t, w, i, "sw-exos-domain", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces:     []*envelopev1.InterfaceRow{stpEth(1001, "1:1", "")},
		StpBridgeMac:   stpMAC("02:00:5e:00:02:09"),
		StpRootMac:     stpMAC("02:00:5e:00:02:01"),
		StpRootPort:    proto.Uint32(0),
		StpRootIfIndex: proto.Uint32(1001),
		StpPorts:       []*envelopev1.StpPortRow{{IfIndex: proto.Uint32(1001), State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING}},
	})

	w.want(t, "switch STP metadata and root flags",
		`SELECT infrastructure_device_id AS a, stp_read_at IS NOT NULL AS b, stp_is_root AS c, stp_root_port AS d, stp_multiple_trees AS e FROM infrastructure_state ORDER BY 1`,
		"sw-exos-domain true false 1:1 false",
		"sw-mstp true false Gi1/0/1 true",
		"sw-no-root-mac true false  false",
		"sw-plain false false  false",
	)
	w.want(t, "mstp port states",
		`SELECT port AS a, state AS b FROM stp_port_states WHERE infrastructure_device_id = 'sw-mstp' ORDER BY 1`,
		"Gi1/0/1 unknown",
		"Gi1/0/2 blocking",
	)
}

// A flapping port that changes state every minute updates state and since in place without growing rows.
func TestIntegrationSTPFlappingPortBounded(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'sw-flap', 'sw-flap', '192.0.2.30'::inet, 'hq', 'lan', 'east')`)

	poll := func(min float64, st envelopev1.StpPortState) {
		sendSTPInterfaces(t, w, i, "sw-flap", min, &envelopev1.SnmpInterfacesRows{
			Interfaces:  []*envelopev1.InterfaceRow{stpEth(10, "Gi1/0/1", "")},
			BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 10}},
			StpRootMac:  stpMAC("02:00:5e:00:03:01"),
			StpPorts:    []*envelopev1.StpPortRow{{BridgePort: 1, State: st}},
		})
	}

	// Initial state, then repeated unchanged polls: since stays at first_read.
	poll(0, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING)
	poll(1, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING)
	poll(2, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING)
	w.want(t, "since stays at first_read on unchanged polls",
		fmt.Sprintf(`SELECT state AS a, (since = first_read) AS b, round(extract(epoch FROM since - '%s'::timestamptz) / 60) AS c FROM stp_port_states`, w.at(0).Format(time.RFC3339)),
		"blocking true 0",
	)

	// Flap every minute for 12 minutes: still 1 row per port, since moves to last real change.
	for m := 1; m <= 12; m++ {
		st := envelopev1.StpPortState_STP_PORT_STATE_FORWARDING
		if m%2 == 0 {
			st = envelopev1.StpPortState_STP_PORT_STATE_BLOCKING
		}
		poll(float64(2+m), st)
	}
	w.want(t, "flapping keeps one row with latest real change",
		fmt.Sprintf(`SELECT count(*) AS a, max(state) AS b, bool_and(since > first_read) AS c, max(round(extract(epoch FROM since - '%s'::timestamptz) / 60)) AS d FROM stp_port_states`, w.at(0).Format(time.RFC3339)),
		"1 blocking true 14",
	)

	// Retention cleanup removes ports missing longer than HistoryKept.
	w.exec(t, `UPDATE stp_port_states SET missing_since = $1`, w.at(0))
	if err := i.tidySwitches(t.Context(), "acme", w.at(0).Add(i.cfg.HistoryKept+24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	w.want(t, "expired missing ports cleaned up", `SELECT count(*) AS a FROM stp_port_states`, "0")
}

// A stack maps non-matching bridge ports across members and preserves STP state across port renames.
func TestIntegrationSTPStackAndRename(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
		VALUES ('acme', 'sw-stack', 'sw-stack', '192.0.2.40'::inet, 'hq', 'lan', 'east')`)

	sendSTPInterfaces(t, w, i, "sw-stack", 0, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(1001, "Gi1/0/1", ""),
			stpEth(2001, "Gi2/0/1", ""),
			stpEth(2002, "Gi2/0/2", ""),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 1001},
			{BridgePort: 49, IfIndex: 2001},
			{BridgePort: 50, IfIndex: 2002},
		},
		StpRootMac:  stpMAC("02:00:5e:00:04:01"),
		StpRootPort: proto.Uint32(49),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 49, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 50, State: envelopev1.StpPortState_STP_PORT_STATE_BLOCKING},
		},
	})
	w.want(t, "stack root port and blocked port",
		`SELECT port AS a, state AS b, is_root_port AS c FROM stp_port_states WHERE infrastructure_device_id = 'sw-stack' ORDER BY 1`,
		"Gi1/0/1 forwarding false",
		"Gi2/0/1 forwarding true",
		"Gi2/0/2 blocking false",
	)

	// Rename Gi2/0/2 (same ifIndex 2002) and verify state/since follows the port.
	sendSTPInterfaces(t, w, i, "sw-stack", 10, &envelopev1.SnmpInterfacesRows{
		Interfaces: []*envelopev1.InterfaceRow{
			stpEth(1001, "Gi1/0/1", ""),
			stpEth(2001, "Gi2/0/1", ""),
			stpEth(2002, "Uplink-2", ""),
		},
		BridgePorts: []*envelopev1.BridgePortRow{
			{BridgePort: 1, IfIndex: 1001},
			{BridgePort: 49, IfIndex: 2001},
			{BridgePort: 50, IfIndex: 2002},
		},
		StpRootMac:  stpMAC("02:00:5e:00:04:01"),
		StpRootPort: proto.Uint32(49),
		StpPorts: []*envelopev1.StpPortRow{
			{BridgePort: 1, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 49, State: envelopev1.StpPortState_STP_PORT_STATE_FORWARDING},
			{BridgePort: 50, State: envelopev1.StpPortState_STP_PORT_STATE_BLOCKING},
		},
	})
	w.want(t, "renamed port keeps state",
		`SELECT port AS a, state AS b, missing_since IS NULL AS c FROM stp_port_states WHERE infrastructure_device_id = 'sw-stack' ORDER BY 1`,
		"Gi1/0/1 forwarding true",
		"Gi2/0/1 forwarding true",
		"Uplink-2 blocking true",
	)
}

// After a pause, several readings of a switch come in together, and only the first one of them has spanning tree: the eye left it
// out of the others to spare a slow switch, or the switch doesn't have it any more. What the first one said isn't lost.
func TestIntegrationSTPSeveralReadingsAtOnce(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	i := w.ingest(t, Config{})
	for idx, id := range []string{"sw-slow", "sw-new", "sw-off"} {
		w.exec(t, `INSERT INTO infrastructure_devices (org_id, infrastructure_device_id, name, address, site_id, address_space_id, poller_eye_id)
			VALUES ('acme', $1, $1, $2::inet, 'hq', 'lan', 'east')`, id, fmt.Sprintf("192.0.2.%d", 50+idx))
	}
	plain := func() *envelopev1.SnmpInterfacesRows {
		return &envelopev1.SnmpInterfacesRows{
			Interfaces:  []*envelopev1.InterfaceRow{stpEth(10, "Gi1/0/1", "")},
			BridgePorts: []*envelopev1.BridgePortRow{{BridgePort: 1, IfIndex: 10}},
		}
	}
	says := func(root string, st envelopev1.StpPortState) *envelopev1.SnmpInterfacesRows {
		rows := plain()
		rows.StpRootMac, rows.StpPorts = stpMAC(root), []*envelopev1.StpPortRow{{BridgePort: 1, State: st}}
		return rows
	}
	leftOut := func() *envelopev1.SnmpInterfacesRows {
		rows := plain()
		rows.StpSkipped = proto.Bool(true)
		return rows
	}
	const before, after = "02:00:5e:00:05:01", "02:00:5e:00:05:02"
	together := func(envs ...*envelopev1.Envelope) {
		t.Helper()
		for _, d := range w.deliver(t, i, envs...) {
			if d.refused != nil {
				t.Fatalf("refused: %v", d.refused)
			}
		}
	}
	sendSTPInterfaces(t, w, i, "sw-slow", 0, says(before, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING))
	sendSTPInterfaces(t, w, i, "sw-off", 0, says(before, envelopev1.StpPortState_STP_PORT_STATE_BLOCKING))
	together(
		w.stpInterfaces("sw-slow", 65, says(after, envelopev1.StpPortState_STP_PORT_STATE_FORWARDING)), w.stpInterfaces("sw-slow", 80, leftOut()), w.stpInterfaces("sw-slow", 95, leftOut()),
		w.stpInterfaces("sw-new", 65, says(after, envelopev1.StpPortState_STP_PORT_STATE_FORWARDING)), w.stpInterfaces("sw-new", 80, leftOut()),
		w.stpInterfaces("sw-off", 65, says(after, envelopev1.StpPortState_STP_PORT_STATE_FORWARDING)), w.stpInterfaces("sw-off", 80, plain()),
	)
	w.want(t, "what was read, when, and whether it counts",
		fmt.Sprintf(`SELECT s.infrastructure_device_id AS a, s.stp_root_mac AS b, p.state AS c, round(extract(epoch FROM s.stp_read_at - '%s'::timestamptz) / 60) AS d, coalesce(s.stp_checked_at = s.interfaces_at, false) AS e
			FROM infrastructure_state s JOIN stp_port_states p USING (org_id, infrastructure_device_id) ORDER BY 1`, w.at(0).Format(time.RFC3339)),
		"sw-new "+after+" forwarding 65 true",
		"sw-off "+after+" forwarding 65 false",
		"sw-slow "+after+" forwarding 65 true",
	)
}
