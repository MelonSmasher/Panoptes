package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"

	enrollv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enroll/v1"
	"github.com/melonsmasher/panoptes/internal/enroll"
)

// keepScopes is how long to keep what a config allowed, after there's one that allows something else. An
// eye that's cut off goes on under its old config for as long as that lasts, and then sends what it has
// found in the last 7 days.
const keepScopes = 60 * 24 * time.Hour

// noteScope notes down what a config lets the eye look at, if that's something else than before.
func noteScope(ctx context.Context, tx pgx.Tx, config *enrollv1.EyeConfig) error {
	scope, err := proto.MarshalOptions{Deterministic: true}.Marshal(enroll.Scope(config))
	if err != nil {
		return fmt.Errorf("enroll: encoding what a config allows: %w", err)
	}
	if scope == nil {
		scope = []byte{} // nothing, which isn't NULL
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO eye_config_scopes (org_id, eye_id, version, scope) SELECT $1, $2, $3, $4
		WHERE $4 IS DISTINCT FROM (SELECT scope FROM eye_config_scopes WHERE org_id = $1 AND eye_id = $2 ORDER BY version DESC LIMIT 1)`,
		config.GetOrgId(), config.GetEyeId(), int64(config.GetVersion()), scope) //nolint:gosec // it came from there
	if err == nil {
		_, err = tx.Exec(ctx, `
			DELETE FROM eye_config_scopes s WHERE org_id = $1 AND eye_id = $2 AND EXISTS (
				SELECT 1 FROM eye_config_scopes n WHERE n.org_id = s.org_id AND n.eye_id = s.eye_id AND n.version > s.version AND n.created_at < now() - $3::interval)`,
			config.GetOrgId(), config.GetEyeId(), keepScopes)
	}
	if err != nil {
		return fmt.Errorf("enroll: noting what a config allows: %w", err)
	}
	return nil
}

// noteScopes does that for every eye whose newest config is from before anybody noted it down. A config is
// written along with every change to what's in it, so what the database says now is what that one says.
func (f *Finisher) noteScopes(ctx context.Context) error {
	type eye struct{ OrgID, EyeID string }
	rows, err := f.Pool.Query(ctx, `
		SELECT org_id, eye_id FROM eyes e WHERE EXISTS (SELECT 1 FROM eye_configs c WHERE c.org_id = e.org_id AND c.eye_id = e.eye_id)
			AND NOT EXISTS (SELECT 1 FROM eye_config_scopes s WHERE s.org_id = e.org_id AND s.eye_id = e.eye_id)
			AND EXISTS (SELECT 1 FROM eye_keys k WHERE k.org_id = e.org_id AND k.eye_id = e.eye_id AND k.revoked_at IS NULL)`)
	if err != nil {
		return fmt.Errorf("enroll: looking for what configs allow: %w", err)
	}
	eyes, err := pgx.CollectRows(rows, pgx.RowToStructByPos[eye])
	if err != nil {
		return fmt.Errorf("enroll: looking for what configs allow: %w", err)
	}
	var problems []error
	for _, e := range eyes {
		problems = append(problems, pgx.BeginFunc(ctx, f.Pool, func(tx pgx.Tx) error {
			if err := LockSettings(ctx, tx, e.OrgID); err != nil {
				return err
			}
			config, _, _, err := f.Configs.build(ctx, tx, e.OrgID, e.EyeID)
			if errors.Is(err, ErrNotEnrolled) {
				return nil // shut out in the meantime
			}
			if err != nil {
				return fmt.Errorf("enroll: what eye %s may look at: %w", e.EyeID, err)
			}
			if err := tx.QueryRow(ctx, `SELECT max(version) FROM eye_configs WHERE org_id = $1 AND eye_id = $2`, e.OrgID, e.EyeID).Scan(&config.Version); err != nil {
				return fmt.Errorf("enroll: looking for the newest config of eye %s: %w", e.EyeID, err)
			}
			return noteScope(ctx, tx, config)
		}))
	}
	return errors.Join(problems...)
}
