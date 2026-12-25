package disk

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/blob"
	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Setting names directories on the disks of services whose data nobody else gets to see, such as
// "database=/run/panoptes/disks/database,messages=/run/panoptes/disks/messages". They're empty, and
// only there to ask how much room there is.
const Setting = "DISKS"

// Meter measures. What's nil or empty is left out.
type Meter struct {
	Pool   *pgxpool.Pool
	NATS   *nats.Conn
	Search *opensearch.Client
	// Dirs are directories on the disk of each service, by what's on it.
	Dirs map[string]string
	// PictureDir is where the pictures are.
	PictureDir string
}

// NewMeter reads Setting, blob.Setting and what opensearch.FromSettings does.
func NewMeter(s *roles.Settings, pool *pgxpool.Pool, nc *nats.Conn) (*Meter, error) {
	m := &Meter{Pool: pool, NATS: nc, Dirs: map[string]string{}, PictureDir: s.String(blob.Setting, "")}
	for _, item := range s.List(Setting) {
		what, dir, ok := strings.Cut(item, "=")
		if !ok || (what != Database && what != Messages) || !filepath.IsAbs(dir) {
			return nil, fmt.Errorf("%s%s: %q isn't like database=/some/directory or messages=/some/directory", roles.EnvPrefix, Setting, item)
		}
		m.Dirs[what] = dir
	}
	if m.PictureDir != "" {
		m.Dirs[Pictures] = m.PictureDir
	}
	var err error
	m.Search, err = opensearch.FromSettings(s)
	return m, err
}

// space is the room where something is.
type space struct {
	what        string
	total, free int64
}

// Measure returns the disks, each once, with all that's on it. The error is about what couldn't be
// measured, and the rest is there anyway.
func (m *Meter) Measure(ctx context.Context, now time.Time) ([]Sample, error) {
	var spaces []space
	var errs []error
	for _, what := range []string{Database, Messages, Pictures} {
		dir := m.Dirs[what]
		if dir == "" {
			continue
		}
		var s unix.Statfs_t
		if err := unix.Statfs(dir, &s); err != nil {
			errs = append(errs, fmt.Errorf("disk: the space for %s: %w", what, err))
			continue
		}
		spaces = append(spaces, space{what, int64(s.Blocks) * s.Bsize, int64(s.Bavail) * s.Bsize}) //nolint:gosec // no disk is that large
	}
	parts := map[string]map[string]int64{Database: {}, Messages: {}, Pictures: {}, Search: {}}
	if m.Search != nil {
		s, size, err := m.search(ctx)
		if err != nil {
			errs = append(errs, err)
		} else {
			spaces, parts[Search][Search] = append(spaces, s), size
		}
	}
	if m.Dirs[Database] != "" {
		// Tables that are split by time are what grows with it.
		var all, history int64
		if err := m.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database()), coalesce((SELECT sum(pg_total_relation_size(i.inhrelid))
			FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhparent WHERE c.relkind = 'p' AND c.relnamespace = 'public'::regnamespace), 0)::bigint`).Scan(&all, &history); err != nil {
			errs = append(errs, fmt.Errorf("disk: the size of the database: %w", err))
		} else {
			parts[Database][History], parts[Database][Database] = history, all-history
		}
	}
	if m.Dirs[Messages] != "" && m.NATS != nil && m.NATS.IsConnected() {
		if size, err := m.messages(ctx); err != nil {
			errs = append(errs, err)
		} else {
			parts[Messages][Messages] = size
		}
	}
	if m.PictureDir != "" {
		if size, err := sizeOf(ctx, m.PictureDir); err != nil {
			errs = append(errs, fmt.Errorf("disk: the size of the pictures: %w", err))
		} else {
			parts[Pictures][Pictures] = size
		}
	}
	return merge(now, spaces, parts), errors.Join(errs...)
}

// merge puts together what's on the same disk. Only the sizes show that. They were read at nearly the
// same time, so they're nearly the same.
func merge(now time.Time, spaces []space, parts map[string]map[string]int64) []Sample {
	var all []Sample
	for _, s := range spaces {
		i := slices.IndexFunc(all, func(o Sample) bool {
			return o.Total == s.total && max(o.Free-s.free, s.free-o.Free) <= s.total/100
		})
		if i < 0 {
			all = append(all, Sample{At: now, Total: s.total, Free: s.free, Parts: map[string]int64{}})
			i = len(all) - 1
		}
		all[i].Holds = append(all[i].Holds, s.what)
		all[i].Free = min(all[i].Free, s.free)
		for part, size := range parts[s.what] {
			all[i].Parts[part] = size
		}
	}
	return all
}

// search asks OpenSearch, which can be on machines of its own. Of several, the fullest counts.
func (m *Meter) search(ctx context.Context) (space, int64, error) {
	var nodes struct {
		Nodes map[string]struct {
			FS struct {
				Total struct {
					Total     int64 `json:"total_in_bytes"`
					Available int64 `json:"available_in_bytes"`
				}
			}
			Indices struct {
				Store struct {
					Size int64 `json:"size_in_bytes"`
				}
			}
		}
	}
	if err := m.Search.Do(ctx, http.MethodGet, "/_nodes/stats/fs,indices/store", nil, &nodes); err != nil {
		return space{}, 0, fmt.Errorf("disk: %w", err)
	}
	s, size := space{what: Search, free: -1}, int64(0)
	for _, n := range nodes.Nodes {
		size += n.Indices.Store.Size
		if t := n.FS.Total; t.Total > 0 && (s.free < 0 || t.Available < s.free) {
			s.total, s.free = t.Total, t.Available
		}
	}
	if s.free < 0 {
		return space{}, 0, errors.New("disk: OpenSearch doesn't say how much room it has")
	}
	return s, size, nil
}

func (m *Meter) messages(ctx context.Context) (int64, error) {
	js, err := jetstream.New(m.NATS)
	if err != nil {
		return 0, fmt.Errorf("disk: %w", err)
	}
	account, err := js.AccountInfo(ctx)
	if err != nil {
		return 0, fmt.Errorf("disk: the size of the messages: %w", err)
	}
	return int64(account.Store), nil //nolint:gosec // no disk is that large
}

func sizeOf(ctx context.Context, dir string) (size int64, err error) {
	err = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // it was just deleted
		}
		if err != nil || !d.Type().IsRegular() {
			return errors.Join(err, ctx.Err())
		}
		info, err := d.Info()
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		size += info.Size()
		return nil
	})
	return size, err
}
