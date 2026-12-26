package ingest

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/ingest/porthealth"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
	"github.com/melonsmasher/panoptes/internal/snmp/rules"
)

// portsTold is how many ports of a switch somebody is told by name.
const portsTold = 10

// counterRow is a row of port_counters.
type counterRow struct {
	Port        string     `json:"port"`
	In          uint32     `json:"in_errors"`
	Out         uint32     `json:"out_errors"`
	Damaged     *uint32    `json:"damaged"`
	Reset       *uint32    `json:"reset_at"`
	Read        time.Time  `json:"read_at"`
	Started     *time.Time `json:"started_at"`
	Judged      time.Time  `json:"judged_at"`
	New         uint64     `json:"new_errors"`
	NewDamaged  uint64     `json:"new_damaged"`
	Counted     *time.Time `json:"counted_since"`
	Clean       time.Time  `json:"clean_since"`
	Few         uint64     `json:"few"`
	Many        int        `json:"many"`
	ManySince   *time.Time `json:"many_since"`
	ManyErrors  uint64     `json:"many_errors"`
	ManyDamaged uint64     `json:"many_damaged"`
	Told        bool       `json:"told"`
}

// powerRow is a row of port_power.
type powerRow struct {
	Port       string     `json:"port"`
	Read       time.Time  `json:"read_at"`
	Unit       uint32     `json:"unit"`
	State      string     `json:"state"`
	Class      *uint32    `json:"class"`
	Milliwatts *uint32    `json:"milliwatts"`
	Denied     *uint32    `json:"denied"`
	DeniedAt   time.Time  `json:"denied_at"`
	Started    *time.Time `json:"started_at"`
	Refused    int        `json:"refused"`
	RefusedAt  *time.Time `json:"refused_at"`
	Told       bool       `json:"told"`
}

// unitRow is a row of power_units.
type unitRow struct {
	Unit     uint32     `json:"unit"`
	Read     time.Time  `json:"read_at"`
	Capacity uint32     `json:"capacity"`
	Used     uint32     `json:"used"`
	Short    int        `json:"short"`
	ShortAt  *time.Time `json:"short_at"`
	Told     bool       `json:"told"`
}

// takePortHealth works in how many frames went wrong on each port, and how much power each gives. Most readings don't say
// anything about that, because a switch is asked about once an hour.
func (s *switches) takePortHealth(ctx context.Context, p *polled, rows *envelopev1.SnmpInterfacesRows, at time.Time) error {
	r := porthealth.Reading{At: at}
	if p.states != nil {
		r.Started = p.states.Clock.Started()
	}
	name := func(index uint32) string {
		if port := p.ports.ByIndex(index); port != nil && port.Physical() {
			return port.Name
		}
		return ""
	}
	for _, i := range rows.GetInterfaces() {
		if port := name(i.GetIfIndex()); port != "" && i.InErrors != nil && i.OutErrors != nil {
			r.Errors = append(r.Errors, porthealth.Errors{Port: port, Counters: porthealth.Counters{In: i.GetInErrors(), Out: i.GetOutErrors(), Damaged: i.FcsErrors, Reset: i.CountersReset}})
		}
	}
	said := map[string]*envelopev1.PowerPortRow{}
	power := rules.PowerPorts(rows.GetPowerPorts(), rows.GetInterfaces())
	for _, index := range slices.Sorted(maps.Keys(power)) {
		if port, row := name(index), power[index]; port != "" {
			said[port] = row
			r.Power = append(r.Power, porthealth.Power{Port: port, Giving: gives(row), Denied: row.Denied})
		}
	}
	for _, u := range rows.GetPowerUnits() {
		if u.CapacityWatts != nil && u.UsedWatts != nil {
			r.Units = append(r.Units, porthealth.Unit{Number: u.GetGroup(), Used: u.GetUsedWatts(), Capacity: u.GetCapacityWatts()})
		}
	}
	if len(r.Errors)+len(r.Power)+len(r.Units) == 0 {
		return nil
	}
	known, err := s.loadPortHealth(ctx, p.ID)
	if err != nil {
		return err
	}
	out := r.Take(known)
	if err := s.storePortHealth(ctx, p.ID, at, out, said); err != nil {
		return err
	}
	for _, x := range out.Days { // these are only new ones
		s.worse[topology.Place{Device: p.ID, Port: x.Port}] = true
	}
	s.tellPortHealth(p, at, out)
	return nil
}

// gives is whether a port gives power. Some makers only have a table that says how much.
func gives(row *envelopev1.PowerPortRow) bool {
	return row.GetState() == envelopev1.PowerPortState_POWER_PORT_STATE_DELIVERING || row.GetState() == 0 && row.GetMilliwatts() > 0
}

// healthRows reads a switch's rows of one of the tables here.
func healthRows[T any](ctx context.Context, s *switches, table, device string) ([]T, error) {
	rows, _ := s.Query(ctx, `SELECT to_jsonb(x) FROM `+table+` x WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, device)
	list, err := pgx.CollectRows(rows, pgx.RowTo[T])
	if err != nil {
		return nil, fmt.Errorf("ingest: reading how ports are doing: %w", err)
	}
	return list, nil
}

func (s *switches) loadPortHealth(ctx context.Context, device string) (known porthealth.Known, err error) {
	known = porthealth.Known{Ports: map[string]porthealth.PortState{}, Power: map[string]porthealth.PowerState{}, Units: map[uint32]porthealth.UnitState{}}
	counters, err := healthRows[counterRow](ctx, s, "port_counters", device)
	if err != nil {
		return known, err
	}
	for _, x := range counters {
		known.Ports[x.Port] = porthealth.PortState{
			Errors: porthealth.Errors{Port: x.Port, Counters: porthealth.Counters{In: x.In, Out: x.Out, Damaged: x.Damaged, Reset: x.Reset}},
			Since:  porthealth.Since{At: x.Read, Started: zeroOr(x.Started)},
			Judged: x.Judged, New: x.New, NewDamaged: x.NewDamaged, Counted: zeroOr(x.Counted), Clean: x.Clean, Few: x.Few,
			Many: x.Many, ManySince: zeroOr(x.ManySince), ManyErrors: x.ManyErrors, ManyDamaged: x.ManyDamaged, Told: x.Told,
		}
	}
	power, err := healthRows[powerRow](ctx, s, "port_power", device)
	if err != nil {
		return known, err
	}
	for _, x := range power {
		known.Power[x.Port] = porthealth.PowerState{
			Power:   porthealth.Power{Port: x.Port, Denied: x.Denied},
			Since:   porthealth.Since{At: x.DeniedAt, Started: zeroOr(x.Started)},
			Refused: x.Refused, Last: zeroOr(x.RefusedAt), Told: x.Told,
		}
	}
	units, err := healthRows[unitRow](ctx, s, "power_units", device)
	if err != nil {
		return known, err
	}
	for _, x := range units {
		known.Units[x.Unit] = porthealth.UnitState{Unit: porthealth.Unit{Number: x.Unit, Used: x.Used, Capacity: x.Capacity}, Short: x.Short, Last: zeroOr(x.ShortAt), Told: x.Told}
	}
	return known, nil
}

func (s *switches) storePortHealth(ctx context.Context, device string, at time.Time, r porthealth.Result, said map[string]*envelopev1.PowerPortRow) error {
	counters, power, units := make([]counterRow, len(r.Ports)), make([]powerRow, len(r.Power)), make([]unitRow, len(r.Units))
	for i, x := range r.Ports {
		counters[i] = counterRow{
			Port: x.Port, In: x.In, Out: x.Out, Damaged: x.Damaged, Reset: x.Reset, Read: x.At, Started: nilOr(x.Started),
			Judged: x.Judged, New: x.New, NewDamaged: x.NewDamaged, Counted: nilOr(x.Counted), Clean: x.Clean, Few: x.Few,
			Many: x.Many, ManySince: nilOr(x.ManySince), ManyErrors: x.ManyErrors, ManyDamaged: x.ManyDamaged, Told: x.Told,
		}
	}
	for i, x := range r.Power {
		row := said[x.Port]
		power[i] = powerRow{
			Port: x.Port, Read: at, Unit: row.GetGroup(), Class: row.Class, Milliwatts: row.Milliwatts,
			Denied: x.Denied, DeniedAt: x.At, Started: nilOr(x.Started), Refused: x.Refused, RefusedAt: nilOr(x.Last), Told: x.Told,
		}
		if row.GetState() != 0 {
			power[i].State = enumName(row.GetState(), "POWER_PORT_STATE_")
		}
	}
	for i, x := range r.Units {
		units[i] = unitRow{Unit: x.Number, Read: at, Capacity: x.Capacity, Used: x.Used, Short: x.Short, ShortAt: nilOr(x.Last), Told: x.Told}
	}
	type dayRow struct {
		Port    string `json:"port"`
		Day     string `json:"day"`
		Errors  uint64 `json:"errors"`
		Damaged uint64 `json:"damaged"`
	}
	days := make([]dayRow, len(r.Days))
	for i, x := range r.Days {
		days[i] = dayRow{Port: x.Port, Day: x.Day.Format(time.DateOnly), Errors: x.Errors, Damaged: x.Damaged}
	}
	for _, q := range []struct {
		rows any
		n    int
		sql  string
	}{
		{counters, len(counters), `INSERT INTO port_counters (org_id, infrastructure_device_id, port, in_errors, out_errors, damaged, reset_at, read_at, started_at, judged_at, new_errors, new_damaged,
				counted_since, clean_since, few, many, many_since, many_errors, many_damaged, told)
			SELECT $1::text, $2::text, port, in_errors, out_errors, damaged, reset_at, read_at, started_at, judged_at, new_errors, new_damaged,
				counted_since, clean_since, few, many, many_since, many_errors, many_damaged, told FROM jsonb_populate_recordset(NULL::port_counters, $3)
			ON CONFLICT (org_id, infrastructure_device_id, port) DO UPDATE SET in_errors = EXCLUDED.in_errors, out_errors = EXCLUDED.out_errors, damaged = EXCLUDED.damaged,
				reset_at = EXCLUDED.reset_at, read_at = EXCLUDED.read_at, started_at = EXCLUDED.started_at, judged_at = EXCLUDED.judged_at, new_errors = EXCLUDED.new_errors,
				new_damaged = EXCLUDED.new_damaged, counted_since = EXCLUDED.counted_since, clean_since = EXCLUDED.clean_since, few = EXCLUDED.few, many = EXCLUDED.many, many_since = EXCLUDED.many_since,
				many_errors = EXCLUDED.many_errors, many_damaged = EXCLUDED.many_damaged, told = EXCLUDED.told`},
		{days, len(days), `INSERT INTO port_errors AS o (org_id, infrastructure_device_id, port, day, errors, damaged)
			SELECT $1::text, $2::text, port, day, errors, damaged FROM jsonb_populate_recordset(NULL::port_errors, $3)
			ON CONFLICT (org_id, infrastructure_device_id, port, day) DO UPDATE SET errors = o.errors + EXCLUDED.errors, damaged = o.damaged + EXCLUDED.damaged`},
		{power, len(power), `INSERT INTO port_power (org_id, infrastructure_device_id, port, read_at, unit, state, class, milliwatts, denied, denied_at, started_at, refused, refused_at, told)
			SELECT $1::text, $2::text, port, read_at, unit, state, class, milliwatts, denied, denied_at, started_at, refused, refused_at, told FROM jsonb_populate_recordset(NULL::port_power, $3)
			ON CONFLICT (org_id, infrastructure_device_id, port) DO UPDATE SET read_at = EXCLUDED.read_at, unit = EXCLUDED.unit, state = EXCLUDED.state, class = EXCLUDED.class,
				milliwatts = EXCLUDED.milliwatts, denied = EXCLUDED.denied, denied_at = EXCLUDED.denied_at, started_at = EXCLUDED.started_at, refused = EXCLUDED.refused,
				refused_at = EXCLUDED.refused_at, told = EXCLUDED.told`},
		{units, len(units), `INSERT INTO power_units (org_id, infrastructure_device_id, unit, read_at, capacity, used, short, short_at, told)
			SELECT $1::text, $2::text, unit, read_at, capacity, used, short, short_at, told FROM jsonb_populate_recordset(NULL::power_units, $3)
			ON CONFLICT (org_id, infrastructure_device_id, unit) DO UPDATE SET read_at = EXCLUDED.read_at, capacity = EXCLUDED.capacity, used = EXCLUDED.used, short = EXCLUDED.short,
				short_at = EXCLUDED.short_at, told = EXCLUDED.told`},
	} {
		if q.n == 0 {
			continue
		}
		doc, err := json.Marshal(q.rows)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if _, err := s.Exec(ctx, q.sql, s.org, device, doc); err != nil {
			return fmt.Errorf("ingest: storing how ports are doing: %w", err)
		}
	}
	return nil
}

// tellPortHealth tells of ports that have gone bad, and of too little power.
func (s *switches) tellPortHealth(p *polled, at time.Time, r porthealth.Result) {
	tell := func(ev *eventsv1.Event) {
		if ev.OccurredAt = timestamppb.New(at); p.Device != "" {
			ev.DeviceId = &p.Device
		}
		s.Event(ev)
	}
	if len(r.Bad) > 0 {
		slices.SortStableFunc(r.Bad, func(a, b porthealth.PortState) int { return cmp.Compare(b.ManyErrors, a.ManyErrors) })
		ev := &eventsv1.SwitchPortErrors{InfrastructureDeviceId: p.ID, Name: p.Name, Total: uint32(len(r.Bad))} //nolint:gosec // a switch has a few hundred
		for _, x := range r.Bad[:min(len(r.Bad), portsTold)] {
			ev.Ports = append(ev.Ports, &eventsv1.SwitchPortErrors_Port{Port: x.Port, Errors: x.ManyErrors, Damaged: x.ManyDamaged, Since: timestamppb.New(x.ManySince)})
		}
		tell(&eventsv1.Event{Detail: &eventsv1.Event_SwitchPortErrors{SwitchPortErrors: ev}})
	}
	if len(r.Short) > 0 {
		ev := &eventsv1.SwitchPowerShort{InfrastructureDeviceId: p.ID, Name: p.Name}
		for _, u := range r.Short {
			ev.Units = append(ev.Units, &eventsv1.SwitchPowerShort_Unit{Unit: u.Number, UsedWatts: u.Used, CapacityWatts: u.Capacity})
		}
		tell(&eventsv1.Event{Detail: &eventsv1.Event_SwitchPowerShort{SwitchPowerShort: ev}})
	}
	if len(r.Refused) > 0 {
		ev := &eventsv1.SwitchPowerRefused{InfrastructureDeviceId: p.ID, Name: p.Name, Total: uint32(len(r.Refused))} //nolint:gosec // a switch has a few hundred
		for _, x := range r.Refused[:min(len(r.Refused), portsTold)] {
			ev.Ports = append(ev.Ports, x.Port)
		}
		tell(&eventsv1.Event{Detail: &eventsv1.Event_SwitchPowerRefused{SwitchPowerRefused: ev}})
	}
}

// pluggedInto is an SQL query for the devices that are plugged into ports, which are in bad with a device and a port. Members of a LAG stand
// for it. Behind an access point or another switch, that's only the one itself, by the same rule that the index has for how a port runs:
// hundreds can be connected through an access point, and its cable isn't theirs.
const pluggedInto = `SELECT DISTINCT m.device_id FROM (SELECT DISTINCT bad.device, coalesce(p.lag, bad.port) AS port FROM bad
			LEFT JOIN infrastructure_interfaces p ON p.org_id = $1 AND p.infrastructure_device_id = bad.device AND p.name = bad.port) b
		LEFT JOIN infrastructure_interfaces i ON i.org_id = $1 AND i.infrastructure_device_id = b.device AND i.name = b.port
		LEFT JOIN LATERAL announced_on_port($1, b.device, b.port, NULL) n ON true
		JOIN locations l ON l.org_id = $1 AND l.infrastructure_device_id = b.device AND l.port = b.port AND l.exact IS NOT FALSE
		JOIN device_macs m ON m.org_id = $1 AND m.mac = l.mac
		WHERE (i.leads_on OR n.how_many = 1 AND (n.access_point OR n.polled IS NOT NULL AND n.device_id IS NOT NULL)) IS NOT TRUE OR n.device_id = m.device_id`

// touchWorse has the devices indexed again that are plugged into a port with new errors. That's known once an hour, and only a few ports
// have any. Nothing about the wiring changes because of it.
func (s *switches) touchWorse(ctx context.Context) error {
	if len(s.worse) == 0 {
		return nil
	}
	devices, ports := columnsOf(s.worse)
	rows, _ := s.Query(ctx, `WITH bad AS MATERIALIZED (SELECT * FROM unnest($2::text[], $3::text[]) AS b (device, port)) `+pluggedInto, s.org, devices, ports)
	return s.touchAll(rows)
}

// ageErrors has the devices indexed again that are on a port with errors from a day that has just dropped out of those that count.
// Nothing else happens then. After a start, it goes back over some days, because nobody knows for how long it hasn't run.
func (i *Ingest) ageErrors(ctx context.Context, org string, now time.Time) error {
	today := now.UTC().Truncate(daily)
	done, known := i.aged[org]
	if !known {
		done = today.AddDate(0, 0, -inventory.ErrorDays)
	}
	if !done.Before(today) {
		return nil
	}
	if err := i.store.Update(ctx, identity.OrgID(org), func(ctx context.Context, tx *inventory.Tx) error {
		rows, _ := tx.Query(ctx, `WITH bad AS MATERIALIZED (SELECT DISTINCT infrastructure_device_id AS device, port FROM port_errors
			WHERE org_id = $1 AND errors > 0 AND day > $2::date - $4::int AND day <= $3::date - $4::int) `+pluggedInto,
			org, done.Format(time.DateOnly), today.Format(time.DateOnly), inventory.ErrorDays)
		list, err := pgx.CollectRows(rows, pgx.RowTo[identity.DeviceID])
		if err != nil {
			return fmt.Errorf("ingest: looking for errors on ports that are too old by now: %w", err)
		}
		for _, id := range list {
			tx.Touch(id)
		}
		return nil
	}); err != nil {
		return err
	}
	if i.aged == nil {
		i.aged = map[string]time.Time{}
	}
	i.aged[org] = today
	return nil
}
