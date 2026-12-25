package server

import (
	"context"
	"fmt"
	"time"
)

// clockSlack is more than the clocks of the servers are apart.
const clockSlack = 10 * time.Minute

// revokeEarlyTokens revokes the unused tokens that were made while the server's clock was ahead. They'd
// be good until it gets there, and not for the hour or so that somebody meant.
func (f *Finisher) revokeEarlyTokens(ctx context.Context) error {
	for _, table := range []string{"enrollment_tokens", "worker_tokens"} {
		done, err := f.Pool.Exec(ctx, `UPDATE `+table+` SET revoked_at = now()
			WHERE used_at IS NULL AND revoked_at IS NULL AND created_at > now() + $1::interval`, clockSlack)
		if err != nil {
			return fmt.Errorf("enroll: revoking tokens from while the clock was wrong: %w", err)
		}
		if n := done.RowsAffected(); n > 0 {
			f.Log.WarnContext(ctx, "revoked unused tokens that were made while this server's clock was ahead; make new ones", "tokens", n)
		}
	}
	return nil
}
