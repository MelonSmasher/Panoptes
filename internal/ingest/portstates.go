package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/portlog"
	"github.com/melonsmasher/panoptes/internal/ingest/topology"
)

const (
	// changesKept is how many changes of a port are kept for one month. Then there are 16 a day.
	changesKept = 500
	// unitsKept is how long a switch doesn't have to say what it's made of before it's forgotten. It's
	// asked about once a day.
	unitsKept = 30 * 24 * time.Hour
	// sameStart is how far apart two moments can be that a switch counts from, and still be the same one. Its clock doesn't go
	// exactly like the eye's. For its start, see portlog.Clock.SameStart.
	sameStart = 2 * time.Minute
)

// statesOf is what a reading says about when ports have changed, before anybody completes it from the
// one before. After that, nobody could tell what's from now.
func statesOf(r *run) *portlog.Reading {
	rows := r.rows.GetSnmpInterfaces()
	if rows == nil {
		return nil
	}
	out := &portlog.Reading{Began: r.started, Ended: r.finished, Clock: portlog.ReadClock(rows, r.started, r.finished)}
	for _, i := range rows.Interfaces {
		// The names come later, once it's known which ones are taken.
		out.Ports = append(out.Ports, portlog.Said{Index: i.IfIndex, Status: i.GetOperStatus(), Admin: i.GetAdminStatus(), LastChange: i.LastChange})
	}
	return out
}

// takePortStates works out since when the ports of a device are as they are. before is when the reading
// before this one began, or zero.
func (s *switches) takePortStates(ctx context.Context, p *polled, before time.Time) error {
	r := p.states
	if r == nil {
		return nil
	}
	r.Before, r.Liar = before, p.liar
	r.Ports = slices.DeleteFunc(r.Ports, func(x portlog.Said) bool {
		port := p.ports.ByIndex(x.Index)
		return port == nil || !port.Physical()
	})
	for i := range r.Ports {
		r.Ports[i].Port = p.ports.ByIndex(r.Ports[i].Index).Name
	}
	known, err := s.loadPortStates(ctx, p.ID)
	if err != nil {
		return err
	}
	out := r.Take(known)
	p.liar = out.Liar
	for _, is := range out.States {
		if was := known[is.Port]; is.Link == portlog.Up && was.Link == portlog.Up && !was.Since.By.Equal(is.Since.By) {
			s.relinked = append(s.relinked, relinked{topology.Place{Device: p.ID, Port: is.Port}, was.Since.By, is.Since.By})
		}
	}
	if at := r.Clock.Started(); !at.IsZero() && !r.Clock.SameStart(p.started) {
		p.started = at
		if _, err := s.Exec(ctx, `INSERT INTO infrastructure_starts (org_id, infrastructure_device_id, started_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, s.org, p.ID, at); err != nil {
			return fmt.Errorf("ingest: writing down when a device started: %w", err)
		}
	}
	return s.storePortStates(ctx, p.ID, out)
}

// loadClock reads what's known of when a device started, and how far to believe it.
func (s *switches) loadClock(ctx context.Context, p *polled) error {
	var started, units *time.Time
	err := s.QueryRow(ctx, `SELECT started_at, last_change_wrong, units_at FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, p.ID).
		Scan(&started, &p.liar, &units)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("ingest: reading when a device started: %w", err)
	}
	p.started, p.unitsAt = zeroOr(started), zeroOr(units)
	p.indexedStart = p.started
	return nil
}

func (s *switches) storeClock(ctx context.Context, p *polled) error {
	if _, err := s.Exec(ctx, `UPDATE infrastructure_state SET started_at = $3, last_change_wrong = $4, units_at = $5
		WHERE org_id = $1 AND infrastructure_device_id = $2 AND (started_at, last_change_wrong, units_at) IS DISTINCT FROM ($3::timestamptz, $4::boolean, $5::timestamptz)`,
		s.org, p.ID, nilOr(p.started), p.liar, nilOr(p.unitsAt)); err != nil {
		return fmt.Errorf("ingest: storing when a device started: %w", err)
	}
	if p.Device != "" && !p.started.Equal(p.indexedStart) {
		s.Touch(identity.DeviceID(p.Device))
	}
	return nil
}

func (s *switches) loadPortStates(ctx context.Context, device string) (map[string]portlog.State, error) {
	rows, _ := s.Query(ctx, `SELECT port, status, link, link_after, link_by, link_basis, last_change, enabled, enabled_after, enabled_by, first_read, missing_since
		FROM port_states WHERE org_id = $1 AND infrastructure_device_id = $2`, s.org, device)
	known := map[string]portlog.State{}
	var x portlog.State
	var status string
	var change *int64
	var after, enabledAfter, enabledBy, missing *time.Time
	_, err := pgx.ForEachRow(rows, []any{&x.Port, &status, &x.Link, &after, &x.Since.By, &x.Since.Basis, &change, &x.Enabled, &enabledAfter, &enabledBy, &x.FirstRead, &missing}, func() error {
		x.Status = envelopev1.InterfaceOperStatus(envelopev1.InterfaceOperStatus_value[operPrefix+strings.ToUpper(status)])
		x.Since.After, x.EnabledSince.After, x.EnabledSince.By, x.Missing = zeroOr(after), zeroOr(enabledAfter), zeroOr(enabledBy), zeroOr(missing)
		x.Since.By, x.FirstRead = x.Since.By.UTC(), x.FirstRead.UTC()
		if x.LastChange = nil; change != nil {
			n := uint32(*change) //nolint:gosec // it was one
			x.LastChange = &n
		}
		if x.Enabled != nil {
			is := *x.Enabled
			x.Enabled = &is
			if x.EnabledSince.Basis = portlog.Watched; enabledAfter == nil {
				x.EnabledSince.Basis = portlog.FromFirst
			}
		} else {
			x.EnabledSince = portlog.Span{}
		}
		known[x.Port] = x
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("ingest: reading the states of ports: %w", err)
	}
	return known, nil
}

func zeroOr(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func nilOr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

const operPrefix = "INTERFACE_OPER_STATUS_"

func (s *switches) storePortStates(ctx context.Context, device string, r portlog.Result) error {
	type row struct {
		Port         string        `json:"port"`
		Status       string        `json:"status"`
		Link         portlog.Link  `json:"link"`
		After        *time.Time    `json:"link_after"`
		By           time.Time     `json:"link_by"`
		Basis        portlog.Basis `json:"link_basis"`
		LastChange   *uint32       `json:"last_change"`
		Enabled      *bool         `json:"enabled"`
		EnabledAfter *time.Time    `json:"enabled_after"`
		EnabledBy    *time.Time    `json:"enabled_by"`
		FirstRead    time.Time     `json:"first_read"`
		Missing      *time.Time    `json:"missing_since"`
	}
	if len(r.States) > 0 {
		list := make([]row, len(r.States))
		for i, x := range r.States {
			list[i] = row{
				Port: x.Port, Status: enumName(x.Status, operPrefix), Link: x.Link, After: nilOr(x.Since.After), By: x.Since.By, Basis: x.Since.Basis, LastChange: x.LastChange,
				Enabled: x.Enabled, EnabledAfter: nilOr(x.EnabledSince.After), EnabledBy: nilOr(x.EnabledSince.By), FirstRead: x.FirstRead, Missing: nilOr(x.Missing),
			}
		}
		doc, err := json.Marshal(list)
		if err != nil {
			return fmt.Errorf("ingest: %w", err)
		}
		if _, err := s.Exec(ctx, `
			INSERT INTO port_states (org_id, infrastructure_device_id, port, status, link, link_after, link_by, link_basis, last_change, enabled, enabled_after, enabled_by, first_read, missing_since)
			SELECT $1::text, $2::text, port, status, link, link_after, link_by, link_basis, last_change, enabled, enabled_after, enabled_by, first_read, missing_since
			FROM jsonb_populate_recordset(NULL::port_states, $3)
			ON CONFLICT (org_id, infrastructure_device_id, port) DO UPDATE SET status = EXCLUDED.status, link = EXCLUDED.link, link_after = EXCLUDED.link_after, link_by = EXCLUDED.link_by,
				link_basis = EXCLUDED.link_basis, last_change = EXCLUDED.last_change, enabled = EXCLUDED.enabled, enabled_after = EXCLUDED.enabled_after, enabled_by = EXCLUDED.enabled_by,
				first_read = EXCLUDED.first_read, missing_since = EXCLUDED.missing_since`, s.org, device, doc); err != nil {
			return fmt.Errorf("ingest: storing the states of ports: %w", err)
		}
	}
	return s.noteChanges(ctx, device, r.Changes)
}

// noteChanges adds changes to the lists of their months.
func (s *switches) noteChanges(ctx context.Context, device string, changes []portlog.Change) error {
	if len(changes) == 0 {
		return nil
	}
	var ports []string
	var months []time.Time
	var at, unsure []int32
	var what []int16
	for _, c := range changes {
		by := c.By.UTC()
		month := time.Date(by.Year(), by.Month(), 1, 0, 0, 0, 0, time.UTC)
		// A month has 2.7 million seconds, and what isn't known can't be longer than the history.
		ports, months, what = append(ports, c.Port), append(months, month), append(what, int16(c.What))
		at, unsure = append(at, int32(by.Sub(month).Seconds())), append(unsure, int32(min(by.Sub(c.After), 10*365*24*time.Hour).Seconds())) //nolint:gosec // see above
	}
	_, err := s.Exec(ctx, `
		WITH new AS (SELECT port, month, array_agg(at ORDER BY n) AS at, array_agg(unsure ORDER BY n) AS unsure, array_agg(what ORDER BY n) AS what
			FROM unnest($3::text[], $4::date[], $5::integer[], $6::integer[], $7::smallint[]) WITH ORDINALITY AS x (port, month, at, unsure, what, n) GROUP BY port, month)
		INSERT INTO port_changes AS o (org_id, infrastructure_device_id, port, month, at, unsure, what)
		SELECT $1::text, $2::text, port, month, at, unsure, what FROM new
		ON CONFLICT (org_id, infrastructure_device_id, port, month) DO UPDATE SET
			-- The newest ones are worth the most.
			at = (o.at || EXCLUDED.at)[greatest(cardinality(o.at) + cardinality(EXCLUDED.at) - $8 + 1, 1):],
			unsure = (o.unsure || EXCLUDED.unsure)[greatest(cardinality(o.at) + cardinality(EXCLUDED.at) - $8 + 1, 1):],
			what = (o.what || EXCLUDED.what)[greatest(cardinality(o.at) + cardinality(EXCLUDED.at) - $8 + 1, 1):],
			left_out = o.left_out + greatest(cardinality(o.at) + cardinality(EXCLUDED.at) - $8, 0)`,
		s.org, device, ports, months, at, unsure, what, changesKept)
	if err != nil {
		return fmt.Errorf("ingest: noting changes of ports: %w", err)
	}
	return nil
}

// meaningless is what devices put where they have no serial number, or no model. One character over and over is meaningless too.
var meaningless = []string{"", "n/a", "na", "none", "null", "unknown", "not specified", "not available", "not applicable", "default string", "to be filled by o.e.m.", "to be filled by oem", "system serial number", "serial number", "0123456789", "0"}

func meaning(text string) string {
	text = topology.Line(text)
	if low := strings.ToLower(text); slices.Contains(meaningless, low) || strings.Trim(low, low[:1]+" -.:") == "" {
		return ""
	}
	return text
}

// takeUnits stores what a device is made of, if it has said so this time.
func (s *switches) takeUnits(ctx context.Context, p *polled, units []*envelopev1.PhysicalUnitRow, at time.Time) error {
	if len(units) == 0 {
		return nil
	}
	p.unitsAt = at
	type row struct {
		Unit        uint32  `json:"unit"`
		Class       string  `json:"class"`
		In          *uint32 `json:"contained_in"`
		Name        string  `json:"name"`
		Description string  `json:"description"`
		Model       string  `json:"model"`
		Serial      string  `json:"serial_number"`
		Software    string  `json:"software_version"`
		Firmware    string  `json:"firmware_version"`
	}
	var list []row
	seen := map[uint32]bool{}
	for _, u := range units {
		class := enumName(u.Class, "PHYSICAL_CLASS_")
		if seen[u.Index] || !slices.Contains([]string{"stack", "chassis", "module"}, class) {
			continue
		}
		seen[u.Index] = true
		list = append(list, row{
			Unit: u.Index, Class: class, In: u.ContainedIn, Name: topology.Line(u.GetName()), Description: topology.Line(u.GetDescription()),
			Model: meaning(u.GetModel()), Serial: meaning(u.GetSerialNumber()), Software: meaning(u.GetSoftwareVersion()), Firmware: meaning(u.GetFirmwareVersion()),
		})
	}
	doc, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	for _, sql := range []string{
		`DELETE FROM infrastructure_units WHERE org_id = $1 AND infrastructure_device_id = $2 AND unit NOT IN (SELECT unit FROM jsonb_populate_recordset(NULL::infrastructure_units, $3))`,
		`INSERT INTO infrastructure_units AS o (org_id, infrastructure_device_id, unit, class, contained_in, name, description, model, serial_number, software_version, firmware_version)
			SELECT $1::text, $2::text, unit, class, contained_in, name, description, model, serial_number, software_version, firmware_version FROM jsonb_populate_recordset(NULL::infrastructure_units, $3)
			ON CONFLICT (org_id, infrastructure_device_id, unit) DO UPDATE SET class = EXCLUDED.class, contained_in = EXCLUDED.contained_in, name = EXCLUDED.name, description = EXCLUDED.description,
				model = EXCLUDED.model, serial_number = EXCLUDED.serial_number, software_version = EXCLUDED.software_version, firmware_version = EXCLUDED.firmware_version
			WHERE (o.class, o.contained_in, o.name, o.description, o.model, o.serial_number, o.software_version, o.firmware_version) IS DISTINCT FROM
				(EXCLUDED.class, EXCLUDED.contained_in, EXCLUDED.name, EXCLUDED.description, EXCLUDED.model, EXCLUDED.serial_number, EXCLUDED.software_version, EXCLUDED.firmware_version)`,
	} {
		if _, err := s.Exec(ctx, sql, s.org, p.ID, doc); err != nil {
			return fmt.Errorf("ingest: storing what a device is made of: %w", err)
		}
	}
	return nil
}
