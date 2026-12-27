package keepaway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// RestoreStaging is the format understood by both the restore script and the
// migrator. Both archives carry the ID of the restore they belong to.
const RestoreStaging = "limits-v2"

// During maintenance no other writer runs. Keep one durable undo record for
// the whole installation until every file and every restore marker is written.
// A nil value means the organization had no local file before this attempt.
type originals map[string][]byte

type pendingLimits struct {
	Replay string    `json:"replay"`
	Before originals `json:"before"`
}

func (f File) undoName() string { return filepath.Join(f.Dir, ".limits-undo") }

// RecoverRestore runs before reading any local limits, including on a retry with
// different organizations. If recovery fails the undo record is left for retry.
func (f File) RecoverRestore() error {
	pending, err := f.pending()
	if err != nil || pending == nil {
		return err
	}
	return f.undo(pending.Before)
}

func (f File) pending() (*pendingLimits, error) {
	if f.Dir == "" {
		return nil, nil
	}
	raw, err := readFile(f.undoName(), patience)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var pending pendingLimits
	if err := json.Unmarshal(raw, &pending); err != nil || len(pending.Before) == 0 || pending.Replay == "" {
		return nil, errors.New("keepaway: invalid limits undo record")
	}
	return &pending, nil
}

// AcknowledgeRestore runs on the first normal startup. Only restore.sh can clear
// its pending token after checking every marker. Until then, another restore must
// be able to undo the entire attempt, even if the migration itself succeeded.
func (f File) AcknowledgeRestore(ctx context.Context, pool *pgxpool.Pool) error {
	pending, err := f.pending()
	if err != nil || pending == nil {
		return err
	}
	for org := range pending.Before {
		var completed bool
		if err := pool.QueryRow(ctx, `SELECT replay_id IS NOT DISTINCT FROM $2::text::uuid AND replayed_at IS NOT NULL
			FROM restores WHERE org_id=$1 ORDER BY restored_at DESC LIMIT 1`, org, pending.Replay).Scan(&completed); err != nil {
			return fmt.Errorf("keepaway: checking completed restore: %w", err)
		}
		if !completed {
			return errors.New("keepaway: the database does not match the pending restore")
		}
	}
	return f.acknowledge()
}

func (f File) acknowledge() error {
	if err := os.Remove(f.undoName()); err != nil {
		return err
	}
	return f.syncDir()
}

func (f File) undo(before originals) error {
	for org, raw := range before {
		name, err := f.name(org)
		if err != nil {
			return err
		}
		if raw == nil {
			err = f.remove(org)
		} else {
			err = deletion.WriteWhole(name, raw)
		}
		if err != nil {
			return err
		}
	}
	// Persist removals too before discarding the only record of them.
	if err := f.syncDir(); err != nil {
		return err
	}
	if err := os.Remove(f.undoName()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return f.syncDir()
}

func (f File) syncDir() error {
	d, err := os.Open(f.Dir) //nolint:gosec // the installation's own directory
	if err != nil {
		return err
	}
	return errors.Join(d.Sync(), d.Close())
}

// PublishRestore runs after RecoverRestore and deletion replay, in maintenance mode.
func (f File) PublishRestore(orgs []string, replay string, publish func() error) error {
	if len(orgs) == 0 {
		return publish()
	}
	before := originals{}
	for _, org := range orgs {
		name, err := f.name(org)
		if err != nil {
			return err
		}
		raw, err := readFile(name, patience)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		before[org] = raw
	}
	raw, err := json.Marshal(pendingLimits{Replay: replay, Before: before})
	if err != nil {
		return err
	}
	if err := deletion.WriteWhole(f.undoName(), raw); err != nil {
		return err
	}
	if err := publish(); err != nil {
		return errors.Join(err, f.undo(before))
	}
	// A normal startup acknowledges this only after the script's final check.
	return nil
}
