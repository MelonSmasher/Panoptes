// Package learned is for services that Panoptes has learned to recognize better, while nothing has happened to them. A trigger on
// active_services can't tell: it takes every other name for news about the device. Then an update of Panoptes would cause an
// alert for every device at once.
package learned

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
)

// Write has write change some services of an organization in this transaction, and takes back what the trigger notes of
// that. Their devices are compared again as after new rules, and what comes of it goes into a digest. places are the services, as
// vuln_place names them. Whoever calls it has their rows locked. What was news about them before stays news.
func Write(ctx context.Context, tx db.Querier, org string, places []string, write func() error) error {
	rows, _ := tx.Query(ctx, `SELECT what FROM vuln_news WHERE org_id = $1 AND what = ANY ($2)`, org, places)
	before, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("learned: what's news already: %w", err)
	}
	if err := write(); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		WITH noted AS (DELETE FROM vuln_news WHERE org_id = $1 AND what = ANY ($2) AND what <> ALL ($3) RETURNING device_id)
		UPDATE vuln_queue SET renewed = true, round = NULL WHERE org_id = $1 AND device_id IN (SELECT device_id FROM noted)`,
		org, places, append([]string{}, before...)); err != nil {
		return fmt.Errorf("learned: taking back what's no news: %w", err)
	}
	return nil
}
