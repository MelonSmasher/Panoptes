//go:build integration

package ingest

import (
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// health delivers a reading of the switch's interfaces that says how its ports are doing.
func (c *clocked) health(t *testing.T, m float64, fill func(*envelopev1.SnmpInterfacesRows)) {
	t.Helper()
	c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}, func(x *envelopev1.SnapshotChunk) {
		x.Header.CompletedAt = timestamppb.New(c.w.at(m).Add(time.Second))
		rows := &envelopev1.SnmpInterfacesRows{UpTime: proto.Uint32(uint32((m - c.started) * 6000)), UpTimeReadAfter: proto.Uint32(0)}
		fill(rows)
		x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: rows}
	}))
}

// How many frames went wrong on each port is kept by day, and never more of them than there were.
func TestIntegrationErrorsOnPorts(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	read := func(m float64, name string, in, out, damaged uint32) {
		t.Helper()
		c.health(t, m, func(rows *envelopev1.SnmpInterfacesRows) {
			bad, idle, vlan := c.eth(1, name, upNow, never), c.eth(2, "0/2", upNow, never), c.eth(9, "Vlan1", upNow, never)
			bad.InErrors, bad.OutErrors, bad.FcsErrors = &in, &out, &damaged
			idle.InErrors, idle.OutErrors = proto.Uint32(70), proto.Uint32(0)
			vlan.IfType, vlan.InErrors, vlan.OutErrors = proto.Uint32(53), &in, &out
			rows.Interfaces = []*envelopev1.InterfaceRow{bad, idle, vlan}
		})
	}
	errors := func(when string, want ...string) {
		t.Helper()
		c.w.want(t, when, `SELECT port AS a, sum(errors) AS b, sum(damaged) AS c FROM port_errors GROUP BY port ORDER BY port`, want...)
	}
	read(0, "0/1", 5_000, 10, 4_000)
	errors("the first reading")
	read(60, "0/1", 5_020, 11, 4_015)
	errors("20 and one", "0/1 21 15")
	// Most readings don't ask for them.
	c.read(t, 75, c.eth(1, "0/1", upNow, never), c.eth(2, "0/2", upNow, never))
	c.read(t, 90, c.eth(1, "0/1", downNow, 80), c.eth(2, "0/2", upNow, never))
	// Nor does half a port count, as an eye from before could send it.
	c.health(t, 105, func(rows *envelopev1.SnmpInterfacesRows) {
		half := c.eth(1, "0/1", upNow, never)
		half.InErrors = proto.Uint32(5_020)
		rows.Interfaces = []*envelopev1.InterfaceRow{half, c.eth(2, "0/2", upNow, never)}
	})
	read(120, "0/1", 5_030, 11, 4_015)
	errors("ten more", "0/1 31 15")
	c.w.want(t, "since when they're counted", `SELECT port AS a, round(extract(epoch FROM counted_since - '`+c.w.at(0).Format(time.RFC3339)+`'::timestamptz) / 60) AS b FROM port_counters ORDER BY port`, "0/1 0", "0/2 0")
	c.w.want(t, "the days", `SELECT count(*) AS a FROM port_errors WHERE day NOT IN ($$`+c.w.at(60).Format(time.DateOnly)+`$$::date, $$`+c.w.at(120).Format(time.DateOnly)+`$$::date)`, "0")
	c.started = 150
	read(180, "0/1", 90_000, 90_000, 90_000)
	errors("after a restart", "0/1 31 15")
	read(240, "0/1", 90_001, 90_000, 90_000)
	errors("after the reading that came next", "0/1 32 15")
	read(300, "0/1", 3, 0, 0)
	errors("somebody has set them back", "0/1 32 15")
	// It's the same port under another name.
	read(360, "uplink", 13, 0, 0)
	errors("another name", "uplink 42 15")
	c.w.want(t, "whose counters are kept", `SELECT port AS a, in_errors AS b FROM port_counters ORDER BY port`, "0/2 70", "uplink 13")
	c.w.want(t, "what anybody is told", `SELECT count(*) AS a FROM events WHERE type LIKE 'switch.p%'`, "0")

	tidy := func(after time.Duration) {
		t.Helper()
		if err := c.i.tidySwitches(t.Context(), "acme", c.w.at(360).Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	tidy(c.i.cfg.HistoryKept - 48*time.Hour)
	errors("as long as history is kept", "uplink 42 15")
	c.w.want(t, "whose counters are kept", `SELECT count(*) AS a FROM port_counters`, "0")
	tidy(c.i.cfg.HistoryKept + 48*time.Hour)
	errors("after that")
}

// Somebody hears of the ports that go bad, all at once, and of too little power.
func TestIntegrationBadPortsAreTold(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	read := func(m float64, in, used, denied uint32) {
		t.Helper()
		c.health(t, m, func(rows *envelopev1.SnmpInterfacesRows) {
			for p := range uint32(12) {
				row := c.eth(1001+p, fmt.Sprintf("1:%d", p+1), upNow, never)
				row.InErrors, row.OutErrors, row.FcsErrors = proto.Uint32(in*(p+1)), proto.Uint32(0), proto.Uint32(in)
				rows.Interfaces = append(rows.Interfaces, row)
			}
			rows.PowerPorts = []*envelopev1.PowerPortRow{
				{Group: 1, Port: 1, State: envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING, Class: proto.Uint32(4), Denied: proto.Uint32(0), Milliwatts: proto.Uint32(12_300)},
				{Group: 1, Port: 2, State: envelopev1.PowerPortState_POWER_PORT_STATE_SEARCHING, Denied: &denied},
			}
			rows.PowerUnits = []*envelopev1.PowerUnitRow{{Group: 1, CapacityWatts: proto.Uint32(100), UsedWatts: &used, State: envelopev1.PowerUnitState_POWER_UNIT_STATE_ON}}
		})
	}
	told := func(when string, want ...string) {
		t.Helper()
		c.w.want(t, when, `SELECT type AS a FROM events WHERE type LIKE 'switch.p%' ORDER BY occurred_at, type`, want...)
	}
	read(0, 0, 12, 0)
	c.w.exec(t, `UPDATE port_counters SET clean_since = clean_since - interval '8 days'`)
	c.w.want(t, "the power", `SELECT port AS a, state AS b, class AS c, milliwatts AS d, unit AS e FROM port_power ORDER BY port`, "1:1 delivering 4 12300 1", "1:2 searching - - 1")
	c.w.want(t, "the units", `SELECT unit AS a, used AS b, capacity AS c FROM power_units`, "1 12 100")
	read(60, 200, 95, 1)
	told("the first hour")
	read(120, 400, 96, 2)
	told("the second one", "switch.power_refused", "switch.power_short")
	read(180, 600, 97, 3)
	told("the third one", "switch.power_refused", "switch.power_short", "switch.port_errors")
	read(240, 800, 97, 4)
	told("the fourth one", "switch.power_refused", "switch.power_short", "switch.port_errors")

	bad := c.w.lastEvent(t, "switch.port_errors").GetSwitchPortErrors()
	if bad.GetTotal() != 12 || len(bad.GetPorts()) != 10 || bad.GetInfrastructureDeviceId() != "access-1" || bad.GetName() == "" {
		t.Errorf("it's about %v", bad)
	}
	if p := bad.GetPorts()[0]; p.GetPort() != "1:12" || p.GetErrors() != 3*200*12 || p.GetDamaged() != 3*200 || !p.GetSince().AsTime().Equal(c.w.at(0)) {
		t.Errorf("the worst port: %v", p)
	}
	if short := c.w.lastEvent(t, "switch.power_short").GetSwitchPowerShort(); len(short.GetUnits()) != 1 || short.GetUnits()[0].GetUsedWatts() != 96 || short.GetUnits()[0].GetCapacityWatts() != 100 {
		t.Errorf("short of power: %v", short)
	}
	if refused := c.w.lastEvent(t, "switch.power_refused").GetSwitchPowerRefused(); refused.GetTotal() != 1 || len(refused.GetPorts()) != 1 || refused.GetPorts()[0] != "1:2" {
		t.Errorf("refused power: %v", refused)
	}
	c.w.want(t, "what's sent", `SELECT subject AS a FROM outbox WHERE subject LIKE 'evt.acme.switch.p%' ORDER BY subject`, "evt.acme.switch.port_errors", "evt.acme.switch.power_refused", "evt.acme.switch.power_short")
}
