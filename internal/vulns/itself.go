package vulns

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// MadeBy returns who has surely made a device, as people call the company. It's empty if nobody knows.
func MadeBy(ctx context.Context, q db.Querier, org, device string) (maker string, err error) {
	err = q.QueryRow(ctx, `SELECT value FROM device_facts_now WHERE org_id = $1 AND device_id = $2 AND fact = 'maker' AND NOT probably`, org, device).Scan(&maker)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("reading who has made it: %w", err)
	}
	return maker, nil
}

// typeOf returns what kind of device it is. It's empty if nobody knows.
func typeOf(ctx context.Context, q db.Querier, org, device string) (typ string, err error) {
	err = q.QueryRow(ctx, `SELECT type FROM device_types_now WHERE org_id = $1 AND device_id = $2`, org, device).Scan(&typ)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("vulns: reading what kind of device it is: %w", err)
	}
	return typ, nil
}

// FirmwareOf says whether the software on a device comes with its firmware. That's only for what somebody should do about it, so a
// maker that's only probable counts as well, as package classify has it.
func FirmwareOf(ctx context.Context, q db.Querier, org, device string) (classify.Comes, error) {
	typ, err := typeOf(ctx, q, org, device)
	if err != nil {
		return classify.NoFirmware, err
	}
	var maker, system string
	var probably bool
	if err := q.QueryRow(ctx, `
		SELECT coalesce(max(value) FILTER (WHERE fact = 'maker'), ''), coalesce(bool_or(probably) FILTER (WHERE fact = 'maker'), false), coalesce(max(value) FILTER (WHERE fact = 'os' AND NOT probably), '')
		FROM device_facts_now WHERE org_id = $1 AND device_id = $2 AND fact IN ('maker', 'os')`, org, device).Scan(&maker, &probably, &system); err != nil {
		return classify.NoFirmware, fmt.Errorf("vulns: reading whether it has a firmware: %w", err)
	}
	return classify.FirmwareOf(typ, maker, probably, system), nil
}

// ItselfOf returns what a device runs itself, if it has said so in one voice and its versions can be compared, and where that's
// known from, in the words of device_facts. If somebody says that it's another system, that counts, and nobody knows the version
// of that one.
func ItselfOf(ctx context.Context, q db.Querier, org, device string) (it match.Itself, clue string, ok bool, err error) {
	all, err := itselfOf(ctx, q, org, []string{device})
	have, ok := all[device]
	return have.Itself, have.clue, ok, err
}

// ownSystem is what a device runs itself, and where that's known from.
type ownSystem struct {
	match.Itself
	clue string
}

// itselfOf is ItselfOf for many devices. Those of which it isn't known aren't in there.
func itselfOf(ctx context.Context, q db.Querier, org string, devices []string) (map[string]ownSystem, error) {
	type machine struct {
		match.Machine
		from map[string]string // where each is known from
	}
	all := map[string]*machine{}
	rows, _ := q.Query(ctx, `
		SELECT f.device_id, f.fact, f.value, f.several, f.version, f.clue, f.probably, coalesce(t.type, '')
		FROM device_facts f JOIN device_facts_now n USING (org_id, device_id, fact) LEFT JOIN device_types_now t USING (org_id, device_id)
		WHERE f.org_id = $1 AND f.device_id = ANY ($2) AND f.fact IN ('maker', 'model', 'firmware', 'os') AND (f.value <> '' OR f.fact = 'model') AND n.value = f.value`, org, devices)
	var device, fact, value, version, by, typ string
	var several []string // the models of a stack
	var probably bool
	if _, err := pgx.ForEachRow(rows, []any{&device, &fact, &value, &several, &version, &by, &probably, &typ}, func() error {
		m := all[device]
		if m == nil {
			m = &machine{Machine: match.Machine{Type: typ}, from: map[string]string{}}
			all[device] = m
		}
		switch {
		case fact == classify.Model:
			m.Model, m.Units, m.ModelIsSure = value, slices.Clone(several), !probably // a stack of several models has no value
		case probably:
		case fact == classify.OS:
			m.System, m.Version = value, version
		case fact == classify.Maker:
			m.Maker = value
		case fact == classify.Firmware:
			m.Firmware = value
		}
		m.from[fact] = by
		return nil
	}); err != nil {
		return nil, fmt.Errorf("vulns: reading what a device is: %w", err)
	}
	out := map[string]ownSystem{}
	for id, m := range all {
		it, ok := match.Runs(m.Machine)
		if !ok {
			continue
		}
		out[id] = ownSystem{it, m.from[classify.OS]}
		if it.ByFirmware {
			out[id] = ownSystem{it, m.from[classify.Firmware]}
		}
	}
	return out, nil
}
