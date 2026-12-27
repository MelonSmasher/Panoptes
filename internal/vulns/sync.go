package vulns

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// source is where the data comes from. feed.Client is one. nil: from bundles, so there's nothing to ask.
type source interface {
	NVD(ctx context.Context, w *feed.Window, start int) (*feed.Page, error)
	KEV(ctx context.Context) (*feed.KEV, error)
	Support(ctx context.Context) (*feed.Support, error)
	EPSS(ctx context.Context) (*feed.EPSS, error)
	Debian(ctx context.Context, since time.Time, etag string) (*feed.DistroFixes, error)
	Ubuntu(ctx context.Context, since time.Time, state string) (*feed.DistroFixes, error)
}

// syncer keeps the data up to date.
type syncer struct {
	pool    *pgxpool.Pool
	catalog *catalog.Catalog
	from    source
	log     *slog.Logger
	now     func() time.Time
	// jitter spreads daily distro downloads to a random minute. Zero: 0..59m59s.
	jitter func() time.Duration
}

// How long after a success to ask again. The NVD wants to be asked at most every two hours. The
// other two are out once a day, at a time that isn't quite fixed.
var every = map[string]time.Duration{
	catalog.Support:   24 * time.Hour,
	catalog.Debian:    24 * time.Hour,
	catalog.Ubuntu:    24 * time.Hour,
	catalog.NVD:       2 * time.Hour,
	catalog.Exploited: 3 * time.Hour,
	catalog.Scores:    3 * time.Hour,
}

func (s *syncer) dailyJitter(name string) time.Duration {
	if name != catalog.Debian && name != catalog.Ubuntu {
		return 0
	}
	if s.jitter != nil {
		return s.jitter()
	}
	n, err := rand.Int(rand.Reader, big.NewInt(3600))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64()) * time.Second
}

const (
	// syncLock is the advisory lock of the one process that fetches.
	syncLock int64 = 0x70616e6f_00000602
	// firstWait and lastWait are how long to wait after a failure, at first and at most.
	firstWait, lastWait = 30 * time.Second, time.Hour
	// restarts is how often a load starts again because the list has changed under it.
	restarts = 5
)

// run fetches what's due, until ctx is cancelled, and reads statements again when they have to be. Of several
// processes, one does it.
func (s *syncer) run(ctx context.Context) {
	for ctx.Err() == nil {
		err := s.lead(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			s.log.WarnContext(ctx, "can't keep the vulnerability data up to date right now", "error", err)
		}
		pause(ctx, time.Minute)
	}
}

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// lead fetches for as long as it has the lock. It returns nil if somebody else has it.
func (s *syncer) lead(ctx context.Context) error {
	lock, err := db.TryLock(ctx, s.pool, "$1", syncLock)
	if lock == nil || err != nil {
		return err
	}
	defer lock.Release(ctx)
	if s.from == nil {
		_, _, err := s.nvd(ctx)
		return err
	}
	failures := map[string]int{}
	next := map[string]time.Time{}
	have, err := s.catalog.Sources(ctx)
	if err != nil {
		return err
	}
	for name, d := range every {
		if name == catalog.NVD && (have[name].Version != vendor.Edition || !have[name].Kept) {
			continue // all of it has to be read again by other rules, or fetched again
		}
		if at := have[name].AppliedAt; !at.IsZero() {
			next[name] = at.Add(d + s.dailyJitter(name))
		}
	}
	for {
		for _, name := range []string{catalog.Exploited, catalog.Scores, catalog.Support, catalog.Debian, catalog.Ubuntu, catalog.NVD} { // the quick ones first
			if s.now().Before(next[name]) {
				continue
			}
			more, err := s.fetch(ctx, name)
			if ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, feed.ErrNotModified) {
				if e := s.catalog.Tried(ctx, name, nil); e != nil {
					return e
				}
				failures[name], next[name] = 0, s.now().Add(every[name]+s.dailyJitter(name))
				continue
			}
			if e := s.catalog.Tried(ctx, name, err); e != nil {
				return e
			}
			switch {
			case err != nil:
				wait := min(firstWait<<min(failures[name], 10), lastWait)
				if e, ok := errors.AsType[*feed.StatusError](err); ok {
					wait = max(wait, e.Wait)
				}
				failures[name]++
				next[name] = s.now().Add(wait)
				s.log.WarnContext(ctx, "getting vulnerability data failed; the data stays as it was", "source", name, "error", err, "retry_in", wait)
			case more:
				failures[name], next[name] = 0, time.Time{}
			default:
				failures[name], next[name] = 0, s.now().Add(every[name]+s.dailyJitter(name))
			}
		}
		pause(ctx, time.Second)
		if ctx.Err() != nil {
			return nil
		}
		if err := lock.Held(ctx); err != nil {
			return fmt.Errorf("vulns: %w", err)
		}
	}
}

// fetch brings one source up to date. more says that there's still some to fetch.
func (s *syncer) fetch(ctx context.Context, name string) (more bool, err error) {
	var out *catalog.Outcome
	switch name {
	case catalog.Support:
		k, err := s.from.Support(ctx)
		if err != nil {
			return false, err
		}
		if out, err = s.catalog.ApplySupport(ctx, k); err != nil {
			return false, err
		}
	case catalog.Exploited:
		k, err := s.from.KEV(ctx)
		if err != nil {
			return false, err
		}
		if out, err = s.catalog.ApplyKEV(ctx, k); err != nil {
			return false, err
		}
	case catalog.Scores:
		e, err := s.from.EPSS(ctx)
		if err != nil {
			return false, err
		}
		if out, err = s.catalog.ApplyEPSS(ctx, e); err != nil {
			return false, err
		}
	case catalog.Debian:
		have, err := s.catalog.Sources(ctx)
		if err != nil {
			return false, err
		}
		d, err := s.from.Debian(ctx, have[catalog.Debian].AsOf, have[catalog.Debian].Version)
		if err != nil {
			return false, err
		}
		if out, err = s.catalog.ApplyDistroFixes(ctx, d); err != nil {
			return false, err
		}
	case catalog.Ubuntu:
		have, err := s.catalog.Sources(ctx)
		if err != nil {
			return false, err
		}
		u, err := s.from.Ubuntu(ctx, have[catalog.Ubuntu].AsOf, have[catalog.Ubuntu].Version)
		if err != nil {
			return false, err
		}
		if out, err = s.catalog.ApplyDistroFixes(ctx, u); err != nil {
			return false, err
		}
	default:
		if out, more, err = s.nvd(ctx); err != nil {
			return false, err
		}
	}
	s.log.InfoContext(ctx, "the vulnerability data is up to date", "source", name, "records", out.Records, "changes_that_matter", out.Changed, "devices", out.Devices)
	return more, nil
}

// nvd goes on with a load, up to its end. Without a source, that's only one that reads statements again.
func (s *syncer) nvd(ctx context.Context) (*catalog.Outcome, bool, error) {
	start := s.catalog.NextLoad
	if s.from == nil {
		start = s.catalog.NextAgain
	}
	for range restarts {
		load, err := start(ctx)
		if err != nil || load == nil {
			return nil, false, err
		}
		if load.Again && load.Next == 0 {
			s.log.InfoContext(ctx, "the rules for what vendors write have changed; the CVEs that are here are read once more, and nothing is fetched for that")
		}
		for load.Again && !load.Done() && err == nil {
			began := time.Now()
			var more *catalog.Load
			if more, err = s.catalog.ReadAgain(ctx, load); err == nil {
				load = more
				// Half of the time is for whoever compares devices. On a small machine, that's the same processor.
				pause(ctx, time.Since(began))
			}
		}
		for !load.Done() && err == nil {
			var page *feed.Page
			if page, err = s.from.NVD(ctx, load.Window, load.Next); err != nil {
				return nil, false, err // it goes on from here the next time
			}
			for _, skipped := range page.Skipped {
				s.log.WarnContext(ctx, "the NVD has a record that can't be read; it's left out", "cve", skipped.ID, "error", skipped.Err)
			}
			var next *catalog.Load
			if next, err = s.catalog.Add(ctx, load, page); err == nil {
				load = next
				s.log.DebugContext(ctx, "fetching CVEs", "done", load.Next, "of", load.Total)
			}
		}
		if errors.Is(err, catalog.ErrMoved) {
			if err := s.catalog.Drop(ctx, load); err != nil {
				return nil, false, err
			}
			continue
		}
		var out *catalog.Outcome
		if err == nil {
			out, err = s.catalog.Finish(ctx, load)
			if err == nil && load.Unclear > 0 {
				s.log.InfoContext(ctx, "some versions that vendors name aren't clear; they're left out", "versions", load.Unclear)
			}
			if err == nil && load.Again {
				s.log.InfoContext(ctx, "the CVEs that are here have been read once more", "read", load.Next, "changed", out.Records, "devices", out.Devices)
				continue // with what has changed at the NVD since
			}
		}
		if errors.Is(err, catalog.ErrGone) {
			continue // somebody has imported a bundle, and it goes on from that
		}
		if errors.Is(err, catalog.ErrRefused) {
			err = errors.Join(err, s.catalog.Drop(ctx, load))
		}
		return out, load.Behind(s.now(), every[catalog.NVD]), err
	}
	return nil, false, errors.New("vulns: the list of CVEs has changed each time while it was being fetched")
}
