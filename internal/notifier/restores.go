package notifier

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/channel"
)

// restored is an organization whose data was brought back from a backup.
type restored struct {
	OrgID          string
	At, BackupFrom time.Time
}

// tellOfRestores sends an alert through every channel after a restore, whatever it's subscribed to.
// Channels can have changed since the backup, and their passwords and keys too. Nobody should find out
// about that when it matters.
func (n *Notifier) tellOfRestores(ctx context.Context) error {
	err := pgx.BeginFunc(ctx, n.pool, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `
			WITH new AS (UPDATE restores SET told_at = $1 WHERE told_at IS NULL RETURNING org_id, restored_at, backup_from)
			SELECT DISTINCT ON (org_id) org_id, restored_at, backup_from FROM new ORDER BY org_id, restored_at DESC`, n.cfg.Now())
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[restored])
		if err != nil {
			return err
		}
		for _, r := range list {
			channels, err := n.channels.On(tx).List(ctx, r.OrgID)
			if err != nil {
				return err
			}
			for _, c := range channels {
				if !c.Enabled {
					continue
				}
				if err := channel.Queue(ctx, tx, r.OrgID, n.aboutRestore(r), c); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("notifier: telling of a restore: %w", err)
	}
	return nil
}

func (n *Notifier) aboutRestore(r restored) *alert.Alert {
	from := r.BackupFrom.UTC()
	what := &alert.Event{
		ID: db.NewID(), Trigger: alert.EyeOffline, OccurredAt: r.At.UTC(),
		Title: alert.Say("Restored from a backup of " + from.Format("2006-01-02 15:04 MST") + ". This channel works."),
		Facts: []alert.Fact{
			{Label: "What's lost", Value: alert.Say("what was found since then, and every change to the settings")},
			{Label: "What to do", Value: alert.Say("remove again what you've removed since then: eyes, workers, people, channels and keys are back. And see whether this came through every channel")},
		},
		Details: map[string]any{"state": "restored", "backup_from": from},
	}
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + "/monitor/channels"
	}
	return &alert.Alert{ID: what.ID, Type: alert.Single, CreatedAt: n.cfg.Now().UTC(), Title: what.Title, Event: what}
}
