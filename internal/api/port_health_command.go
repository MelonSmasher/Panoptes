package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db/secrets"
	"github.com/melonsmasher/panoptes/internal/enroll/server"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// PortHealth turns on and off that switches are asked how many errors their ports have, and how much power they give. It's for a
// command: nothing in the interface does that.
type PortHealth struct{ s *Server }

// NewPortHealth returns one for a command. It reads the settings that eyes' configs are made from, which are the role api's.
func NewPortHealth(env *roles.Env) (*PortHealth, error) {
	cfg := Config{Log: env.Log, ReadsGear: env.Settings.On("GEAR_READS_ITSELF")}
	var err error
	if cfg.Pool, err = env.DB(); err != nil {
		return nil, err
	}
	if cfg.Configs, err = configsFromSettings(env.Settings); err != nil {
		return nil, err
	}
	if cfg.Configs == nil {
		return nil, errors.New("the setting " + roles.EnvPrefix + "CURVE_KEY is missing, so no eye would hear of it; run this where the role api runs")
	}
	if cfg.Secrets, err = secrets.FromSettings(env.Settings); err != nil {
		return nil, err
	}
	s, err := New(cfg)
	if err != nil {
		return nil, err
	}
	return &PortHealth{s}, nil
}

// HealthSwitch is a switch that it was turned on or off for. Same is whether it was so already.
type HealthSwitch struct {
	Name string
	Same bool
	// Read is whether an eye reads it.
	Read bool
}

// ToldEye is an eye, and the version of the config that was written for it. That's 0 if it's shut out. It gets one once it enrolls again.
type ToldEye struct {
	ID, Name string
	Version  uint64
}

// All stands for every switch.
const All = "all"

// Set turns it on or off, and writes the configs of the eyes that read these switches, all in one transaction. A switch goes by its name, its
// address or its ID. The configs are also written if nothing has changed, so whoever repeats it can be sure.
func (p *PortHealth) Set(ctx context.Context, on bool, which []string) (switches []HealthSwitch, eyes []ToldEye, err error) {
	orgID, err := (&SwitchImport{infrastructureService{p.s}}).organization(ctx)
	for try := 1; err == nil; try++ {
		if err = pgx.BeginFunc(ctx, p.s.pool, func(tx pgx.Tx) error { // nobody is signed in on the host
			if err := lockSwitchSettings(ctx, tx, orgID); err != nil {
				return err
			}
			var err error
			switches, eyes, err = p.set(ctx, tx, orgID, on, which)
			return err
		}); err == nil {
			break
		}
		if try < manyTries && retryChange(err) {
			err = nil // Postgres has ended it because it and another change waited for each other
		}
	}
	if why, ok := refusal(err); err != nil && ok {
		err = errors.New(why)
	}
	return switches, eyes, err
}

func (p *PortHealth) set(ctx context.Context, tx pgx.Tx, orgID string, on bool, which []string) (switches []HealthSwitch, eyes []ToldEye, err error) {
	type device struct {
		ID, Name, Address, EyeID, Eye string
		On, Gone                      bool
	}
	rows, _ := tx.Query(ctx, `
		SELECT d.infrastructure_device_id, d.name, host(d.address), coalesce(d.poller_eye_id, ''), coalesce(e.name, ''), s.port_health, d.out_of_service_at IS NOT NULL
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		LEFT JOIN eyes e ON e.org_id = d.org_id AND e.eye_id = d.poller_eye_id
		WHERE d.org_id = $1 ORDER BY lower(d.name), d.infrastructure_device_id`, orgID)
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[device])
	if err != nil {
		return nil, nil, fmt.Errorf("looking for switches: %w", err)
	}
	chosen := map[string]bool{}
	for _, name := range which {
		n := 0
		for _, d := range all {
			// One that has taken the place of another can have its name and its address.
			if name == All || name == d.ID || !d.Gone && (name == d.Address || strings.EqualFold(name, d.Name)) {
				chosen[d.ID] = true
				n++
			}
		}
		switch {
		case name == All:
		case n == 0:
			return nil, nil, fmt.Errorf("there's no switch with the name, address or ID %q", name)
		case n > 1:
			return nil, nil, fmt.Errorf("%d switches go by %q; use the address or the ID", n, name)
		}
	}
	names := map[string]string{} // of the eyes
	for _, d := range all {
		if !chosen[d.ID] {
			continue
		}
		switches = append(switches, HealthSwitch{Name: d.Name, Same: d.On == on, Read: d.EyeID != ""})
		if d.EyeID != "" {
			names[d.EyeID] = d.Eye
		}
		if d.On == on {
			continue
		}
		if err := p.s.writeLogged(ctx, tx, orgID, "host", "", "", logged{"switch.changed", d.ID, d.Name, compare(facts{"errors_and_power": yesOrNo(d.On)}, facts{"errors_and_power": yesOrNo(on)})}); err != nil {
			return nil, nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE infrastructure_snmp SET port_health = $3 WHERE org_id = $1 AND infrastructure_device_id = ANY ($2) AND port_health <> $3`,
		orgID, slices.Collect(maps.Keys(chosen)), on); err != nil {
		return nil, nil, fmt.Errorf("saving what switches are asked: %w", err)
	}
	for _, id := range slices.Sorted(maps.Keys(names)) { // everyone locks them in this order
		version, err := p.s.cfg.Configs.Write(ctx, tx, orgID, id, 0)
		if err != nil && !errors.Is(err, server.ErrNotEnrolled) {
			return nil, nil, fmt.Errorf("telling an eye about a change: %w", err)
		}
		eyes = append(eyes, ToldEye{ID: id, Name: names[id], Version: version})
	}
	slices.SortStableFunc(eyes, func(a, b ToldEye) int { return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
	return switches, eyes, nil
}

// Took is whether an eye goes by a config, or a newer one, by its own word.
func (p *PortHealth) Took(ctx context.Context, eye ToldEye) (bool, error) {
	var took bool
	err := p.s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM eye_heartbeats WHERE eye_id = $1 AND applied_config_version >= $2)`, eye.ID, int64(eye.Version)).Scan(&took) //nolint:gosec // it came from there
	if err != nil {
		return false, fmt.Errorf("looking for what an eye goes by: %w", err)
	}
	return took, nil
}
