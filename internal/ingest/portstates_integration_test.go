//go:build integration

package ingest

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// clocked is a switch in a story, with a clock.
type clocked struct {
	w       *world
	i       *Ingest
	started float64 // in minutes of the story
}

const (
	upNow   = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_UP
	downNow = envelopev1.InterfaceOperStatus_INTERFACE_OPER_STATUS_DOWN
	enabled = envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_UP
	offNow  = envelopev1.InterfaceAdminStatus_INTERFACE_ADMIN_STATUS_DOWN
)

// eth is a port that's up or down, and that has changed at some minute, by the switch's word. never is 0.
func (c *clocked) eth(index uint32, name string, oper envelopev1.InterfaceOperStatus, changed float64) *envelopev1.InterfaceRow {
	ticks := uint32(0)
	if changed > c.started {
		ticks = uint32((changed - c.started) * 6000)
	}
	return &envelopev1.InterfaceRow{
		IfIndex: index, IfName: &name, IfType: proto.Uint32(6), AdminStatus: enabled.Enum(), OperStatus: oper.Enum(), LastChange: &ticks,
	}
}

const never = -1e9

// read delivers a reading of the switch's interfaces, which takes a second.
func (c *clocked) read(t *testing.T, m float64, rows ...*envelopev1.InterfaceRow) {
	t.Helper()
	c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_INTERFACES, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}, func(x *envelopev1.SnapshotChunk) {
		x.Header.CompletedAt = timestamppb.New(c.w.at(m).Add(time.Second))
		x.Rows = &envelopev1.SnapshotChunk_SnmpInterfaces{SnmpInterfaces: &envelopev1.SnmpInterfacesRows{
			Interfaces: rows, UpTime: proto.Uint32(uint32((m - c.started) * 6000)), UpTimeReadAfter: proto.Uint32(0),
		}}
	}))
}

// minutes turns a time into minutes of the story.
const minutes = `round(extract(epoch FROM %s - '%s'::timestamptz) / 60, 1)`

func (c *clocked) since(t *testing.T, want ...string) {
	t.Helper()
	col := func(name string) string {
		return fmt.Sprintf("coalesce("+minutes+"::text, '?')", name, c.w.at(0).Format(time.RFC3339))
	}
	c.w.want(t, "since when", `SELECT port AS a, link AS b, `+col("link_after")+` || ' to ' || `+col("link_by")+` AS c, link_basis AS d FROM port_states ORDER BY 1`, want...)
}

func (c *clocked) changes(t *testing.T, want ...string) {
	t.Helper()
	c.w.want(t, "the changes", fmt.Sprintf(`SELECT port AS a, x.what AS b, `+minutes+` AS c, x.unsure AS d FROM port_changes, unnest(at, unsure, what) WITH ORDINALITY AS x (at, unsure, what, n)
		ORDER BY port, month, x.n`, "((month::timestamp AT TIME ZONE 'UTC') + x.at * interval '1 second')", c.w.at(0).Format(time.RFC3339)), want...)
}

func newClocked(t *testing.T) *clocked {
	t.Helper()
	w, n := newWorld(t), office()
	i := w.ingest(t, Config{})
	n.register(t, w, "access-1")
	return &clocked{w: w, i: i, started: -10 * 24 * 60}
}

// A port is down since the switch says so, or since it was seen to be, whichever is known better.
func TestIntegrationSinceWhenPortsAreDown(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	lag := c.eth(54, "lag1", downNow, -60)
	lag.IfType = proto.Uint32(161)
	old := c.eth(4, "0/4", downNow, -90)
	old.IfType = proto.Uint32(117) // as some older switches have it
	c.read(t, 0, c.eth(1, "0/1", upNow, -60), c.eth(2, "0/2", downNow, never), c.eth(3, "0/3", upNow, -30), old, lag)
	c.since(t, "0/1 up -60.0 to -60.0 ", "0/2 down ? to -14398.6 start", "0/3 up -30.0 to -30.0 ", "0/4 down -90.0 to -90.0 ")
	c.changes(t)

	// 0/1 goes down, and the switch says when. For 0/3, it has no time to say so.
	three := c.eth(3, "0/3", downNow, 0)
	three.LastChange = nil
	c.read(t, 15, c.eth(1, "0/1", downNow, 7), c.eth(2, "0/2", downNow, never), three, old, lag)
	c.since(t, "0/1 down 7.0 to 7.0 ", "0/2 down ? to -14398.6 start", "0/3 down 0.0 to 15.0 ", "0/4 down -90.0 to -90.0 ")
	c.changes(t, "0/1 2 7.0 2", "0/3 2 15.0 901")

	// An older reading that comes late says nothing about now, and neither does one without the states.
	c.read(t, 10, c.eth(1, "0/1", upNow, -60), c.eth(2, "0/2", upNow, 9))
	silent := func(index uint32, name string) *envelopev1.InterfaceRow {
		r := c.eth(index, name, downNow, 0)
		r.OperStatus, r.AdminStatus, r.LastChange = nil, nil, nil
		return r
	}
	c.read(t, 20, silent(1, "0/1"), silent(2, "0/2"), silent(3, "0/3"), silent(4, "0/4"))
	c.since(t, "0/1 down 7.0 to 7.0 ", "0/2 down ? to -14398.6 start", "0/3 down 0.0 to 15.0 ", "0/4 down -90.0 to -90.0 ")

	// Somebody was on 0/2 for a moment, and switched 0/3 off. 0/4 isn't there.
	three = c.eth(3, "0/3", downNow, 5)
	three.AdminStatus = offNow.Enum()
	c.read(t, 30, c.eth(1, "0/1", downNow, 7), c.eth(2, "0/2", downNow, 26), three)
	c.since(t, "0/1 down 7.0 to 7.0 ", "0/2 down 26.0 to 26.0 ", "0/3 down 5.0 to 5.0 ", "0/4 down -90.0 to -90.0 ")
	c.changes(t, "0/1 2 7.0 2", "0/2 2 26.0 2", "0/3 2 15.0 901", "0/3 4 30.0 901")
	c.w.want(t, "the ports that are missing, or switched off", fmt.Sprintf(`SELECT port AS a, enabled AS b, `+minutes+` AS c FROM port_states WHERE NOT enabled OR missing_since IS NOT NULL ORDER BY 1`,
		"coalesce(missing_since, enabled_by)", c.w.at(0).Format(time.RFC3339)), "0/3 false 30.0", "0/4 true 15.0")

	// A port with another name is the same port.
	c.read(t, 45, c.eth(1, "Reception", downNow, 7), c.eth(2, "0/2", downNow, 26), three, old)
	c.since(t, "0/2 down 26.0 to 26.0 ", "0/3 down 5.0 to 5.0 ", "0/4 down -90.0 to -90.0 ", "Reception down 7.0 to 7.0 ")
	c.changes(t, "0/2 2 26.0 2", "0/3 2 15.0 901", "0/3 4 30.0 901", "Reception 2 7.0 2")

	state := fmt.Sprintf(`SELECT `+minutes+` AS a, last_change_wrong AS b FROM infrastructure_state`, "started_at", c.w.at(0).Format(time.RFC3339))
	c.w.want(t, "when it started", state, "-14400.0 false")

	// It turns out not to know at all. Only what was seen counts from then on.
	c.read(t, 60, c.eth(1, "Reception", upNow, 7), c.eth(2, "0/2", downNow, 26), three, old)
	c.w.want(t, "whether it's believed", state, "-14400.0 true")
	c.since(t, "0/2 down 26.0 to 26.0 ", "0/3 down 5.0 to 5.0 ", "0/4 down ? to 0.0 first", "Reception up 45.0 to 60.0 ")

	// With another version, it gets another chance.
	system := func(m float64, version string, units ...*envelopev1.PhysicalUnitRow) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysDescr: &version, Units: units}}
		}))
	}
	system(61, "Example OS 2")
	c.w.want(t, "whether it's believed after an upgrade", state, "-14400.0 false")

	// Once nobody polls it any more, there's nothing left of it.
	c.w.exec(t, `DELETE FROM infrastructure_devices`)
	c.w.want(t, "what's left", `SELECT port AS a FROM port_states UNION SELECT port FROM port_changes`)
}

// The lists of changes stay in order across months, short, and go when their time is up.
func TestIntegrationPortChangesStaySmall(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	c.read(t, 0, c.eth(1, "0/1", upNow, -60))
	c.w.exec(t, `INSERT INTO port_changes (org_id, infrastructure_device_id, port, month, at, unsure, what)
		SELECT 'acme', 'access-1', '0/1', date_trunc('month', $1::timestamptz AT TIME ZONE 'UTC')::date, array_agg(n), array_agg(0), array_agg(1 + n % 2) FROM generate_series(1, $2) n`, c.w.at(0), changesKept)
	c.read(t, 15, c.eth(1, "0/1", downNow, 5))
	c.read(t, 30, c.eth(1, "0/1", upNow, 20))
	c.w.want(t, "the list", `SELECT cardinality(at) AS a, at[1] AS b, what[cardinality(what) - 1] AS c, what[cardinality(what)] AS d, left_out AS e FROM port_changes`, fmt.Sprintf("%d 3 2 1 2", changesKept))

	// 40 days later, it's another month.
	const later = 40 * 24 * 60
	c.read(t, later, c.eth(1, "0/1", upNow, 20))
	c.read(t, later+15, c.eth(1, "0/1", downNow, later+3))
	c.w.want(t, "the lists", `SELECT count(*) AS a, count(DISTINCT month) AS b FROM port_changes`, "2 2")
	rows := c.w.query(t, fmt.Sprintf(`SELECT port AS a, x.what AS b, `+minutes+` AS c FROM port_changes, unnest(at, what) AS x (at, what) ORDER BY month DESC LIMIT 1`,
		"((month::timestamp AT TIME ZONE 'UTC') + x.at * interval '1 second')", c.w.at(0).Format(time.RFC3339)))
	// Its clock can be off by a minute or so, by then.
	if want := fmt.Sprintf("0/1 2 %d.0", later+3); !slices.Equal(rows, []string{want}) {
		t.Errorf("the newest is %q, want %q", rows, want)
	}
	if err := c.i.tidySwitches(t.Context(), "acme", c.w.at(0).Add(c.i.cfg.HistoryKept+33*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.w.want(t, "the lists after two years", `SELECT count(*) AS a FROM port_changes`, "1")
}

// Every switch of a stack has its own serial number, and one that didn't have time to say so hasn't lost
// any.
func TestIntegrationWhatASwitchIsMadeOf(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	system := func(m float64, units ...*envelopev1.PhysicalUnitRow) {
		t.Helper()
		c.w.one(t, c.i, c.w.run("east", c.w.at(m), envelopev1.Method_METHOD_SNMP_SYSTEM, &envelopev1.Target{Target: &envelopev1.Target_Device{Device: &envelopev1.DeviceTarget{InfrastructureDeviceId: "access-1"}}}, func(x *envelopev1.SnapshotChunk) {
			x.Rows = &envelopev1.SnapshotChunk_SnmpSystem{SnmpSystem: &envelopev1.SnmpSystemRows{SysDescr: proto.String("Example OS"), Units: units}}
		}))
	}
	chassis := func(index uint32, serial string) *envelopev1.PhysicalUnitRow {
		return &envelopev1.PhysicalUnitRow{
			Index: index, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_CHASSIS, ContainedIn: proto.Uint32(1), Name: proto.String(fmt.Sprint("Switch ", index)),
			Model: proto.String("  EX-24\x1b "), SerialNumber: &serial, SoftwareVersion: proto.String("4.5"), FirmwareVersion: proto.String("N/A"),
		}
	}
	stack := &envelopev1.PhysicalUnitRow{Index: 1, Class: envelopev1.PhysicalClass_PHYSICAL_CLASS_STACK, Model: proto.String("Not Specified")}
	units := `SELECT unit AS a, class AS b, coalesce(contained_in::text, '-') AS c, name AS d, model AS e, serial_number AS f, software_version AS g, firmware_version AS h FROM infrastructure_units ORDER BY 1`
	both := []string{"1 stack -     ", "1000 chassis 1 Switch 1000 EX-24 EXAMPLE1 4.5 ", "2000 chassis 1 Switch 2000 EX-24 EXAMPLE2 4.5 "}
	system(0, stack, chassis(1000, "EXAMPLE1"), chassis(2000, "EXAMPLE2"))
	c.w.want(t, "the units", units, both...)
	system(60)
	c.w.want(t, "the units after a reading without them", units, both...)
	// One is replaced, and one leaves.
	system(120, stack, chassis(1000, "EXAMPLE3"))
	c.w.want(t, "the units after a change", units, both[0], strings.Replace(both[1], "EXAMPLE1", "EXAMPLE3", 1))

	if err := c.i.tidySwitches(t.Context(), "acme", c.w.at(120).Add(unitsKept-time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.w.want(t, "the units after a while", units, both[0], strings.Replace(both[1], "EXAMPLE1", "EXAMPLE3", 1))
	if err := c.i.tidySwitches(t.Context(), "acme", c.w.at(120).Add(unitsKept+time.Hour)); err != nil {
		t.Fatal(err)
	}
	c.w.want(t, "the units once it hasn't said so for long", units)
}

// The duplex mode isn't always asked about. It's known until the port changes.
func TestIntegrationDuplex(t *testing.T) {
	t.Parallel()
	c := newClocked(t)
	port := func(oper envelopev1.InterfaceOperStatus, d envelopev1.InterfaceDuplex) *envelopev1.InterfaceRow {
		r := c.eth(1, "0/1", oper, -60)
		if d != 0 {
			r.Duplex = &d
		}
		return r
	}
	for i, tt := range []struct {
		row  *envelopev1.InterfaceRow
		want string
	}{
		{port(upNow, envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_HALF), "half"},
		{port(upNow, 0), "half"},
		{port(upNow, envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_FULL), "full"},
		{port(downNow, 0), ""},
		{port(downNow, envelopev1.InterfaceDuplex_INTERFACE_DUPLEX_UNKNOWN), "unknown"},
		{port(upNow, 0), ""},
	} {
		c.read(t, float64(15*i), tt.row)
		c.w.want(t, fmt.Sprintf("the duplex mode after reading %d", i), `SELECT '"' || duplex || '"' AS a FROM infrastructure_interfaces`, `"`+tt.want+`"`)
	}
}
