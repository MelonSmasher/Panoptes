package vulns

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/sync/errgroup"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

const (
	// idle is how long the engine waits when there's nothing in the queue.
	idle = 2 * time.Second
	// portion is how many devices it takes from the queue at a time.
	portion = 50
	// patience is how long an upgrade can take. Until then, an old process and a new one can both be there.
	patience = 15 * time.Minute
)

// Role returns the role vulndata.
//
// It's the only one that connects to the internet, and only to six hosts, over HTTPS:
// services.nvd.nist.gov, www.cisa.gov, epss.empiricalsecurity.com, endoflife.date,
// security-tracker.debian.org and security-metadata.canonical.com. So it's best off in a
// process of its own. PANOPTES_DB_URL has to have a login of its own too, the one that's in
// PANOPTES_VULNDATA_DB_URL when "panoptes migrate" runs. Its other settings:
//
//	VULNDATA_FETCH    "off" where there's no internet. The data comes from bundles then, and a new version of
//	                  Panoptes reads what's there once more by its own rules.
//	VULNDATA_NVD_KEY  a key for the NVD's API. The first load takes about half an hour without one.
//	VULNDATA_ALARM    from which EPSS score on people get told, between 0 and 1 (default 0.5)
func Role() roles.Role {
	return roles.Role{
		Name:    "vulndata",
		Summary: "keeps the data about vulnerabilities up to date, and finds the devices that have them",
		// It needs a way to the internet, which the other central services needn't have. And
		// nobody's tests should make it fetch gigabytes.
		OptIn: true,
		Setup: setup,
	}
}

func setup(env *roles.Env) (roles.RunFunc, error) {
	pool, err := env.DB()
	if err != nil {
		return nil, err
	}
	alarm, err := alarmOf(env.Settings)
	if err != nil {
		return nil, err
	}
	fetching := true
	switch env.Settings.String("VULNDATA_FETCH", "on") {
	case "on":
	case "off":
		fetching = false
	default:
		return nil, errors.New(roles.EnvPrefix + "VULNDATA_FETCH has to be on or off")
	}
	key := env.Settings.String("VULNDATA_NVD_KEY", "")
	env.Ready("vulndata", func(ctx context.Context) error { return mayWrite(ctx, pool) })
	engine := NewEngine(pool, Config{Alarm: alarm}, env.Log)
	return func(ctx context.Context) error {
		group, ctx := errgroup.WithContext(ctx)
		group.Go(func() error { engine.run(ctx); return nil })
		s := &syncer{pool: pool, catalog: catalog.New(pool, catalog.Config{Alarm: alarm}), log: env.Log, now: time.Now}
		if fetching {
			s.from = feed.NewClient(key)
		}
		group.Go(func() error { s.run(ctx); return nil })
		return group.Wait()
	}, nil
}

// mayWrite reports whether the database's login is the one for this role.
func mayWrite(ctx context.Context, pool *pgxpool.Pool) error {
	var may bool
	if err := pool.QueryRow(ctx, `SELECT has_table_privilege('vuln_cves', 'INSERT')`).Scan(&may); err != nil {
		return fmt.Errorf("vulns: %w", err)
	}
	if !may {
		return errors.New("the login in " + roles.EnvPrefix + "DB_URL can't write vulnerability data. Use the one that panoptes migrate makes from " + roles.EnvPrefix + "VULNDATA_DB_URL")
	}
	return nil
}

// alarmOf reads the threshold for EPSS scores.
func alarmOf(s *roles.Settings) (float32, error) {
	text := s.String("VULNDATA_ALARM", "0.5")
	v, err := strconv.ParseFloat(text, 32)
	if err != nil || !(v > 0 && v <= 1) {
		return 0, errors.New(roles.EnvPrefix + "VULNDATA_ALARM has to be a number above 0, and at most 1")
	}
	return float32(v), nil
}

// run works through the queue until ctx is cancelled.
func (e *Engine) run(ctx context.Context) {
	var looked time.Time
	var left behind
	last := ""
	for ctx.Err() == nil {
		var n, done int
		var err error
		if time.Since(looked) > time.Minute {
			// There can be new organizations, and somebody can have taken the rules back.
			if n, err = e.Renew(ctx); n > 0 {
				e.log.InfoContext(ctx, "the rules for comparing versions have changed; every device is compared again", "devices", n)
			}
			if err == nil {
				_, err = e.Expire(ctx)
			}
			if err == nil {
				err = e.lookBack(ctx, &left)
			}
			if err == nil {
				looked = time.Now()
			}
		}
		if err == nil {
			done, err = e.Step(ctx, portion)
		}
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			last = ""
		case err.Error() != last:
			last = err.Error()
			e.log.WarnContext(ctx, "comparing devices with vulnerabilities failed; it's tried again", "error", err)
		}
		if done == 0 || err != nil {
			pause(ctx, idle)
		}
	}
}

// Newer returns how many organizations were last compared by newer rules than this program has. It leaves their
// devices alone. While Panoptes is upgraded, that's right, because the new version sees to them.
func Newer(ctx context.Context, q db.Querier) (organizations int, err error) {
	return newer(ctx, q, match.Rules)
}

func newer(ctx context.Context, q db.Querier, rules int) (n int, err error) {
	if err := q.QueryRow(ctx, `SELECT count(*) FROM vuln_rules WHERE rules > $1`, rules).Scan(&n); err != nil {
		return 0, fmt.Errorf("vulns: reading by which rules devices were compared: %w", err)
	}
	return n, nil
}

// Retake is what to do if that newer version is gone for good. upgrade.sh --back does the same.
const Retake = `docker compose -f deploy/compose/compose.yaml exec postgres psql -U panoptes_owner -d panoptes -c 'UPDATE vuln_rules SET rules = 0'`

// behind is since when a newer version has seen to some devices, and whether anybody was told that this takes
// too long.
type behind struct {
	since time.Time
	told  bool
}

// lookBack warns once if this process has left devices alone for longer than an upgrade takes. Then somebody has
// returned to it from a newer version, and nobody compares those devices any more.
func (e *Engine) lookBack(ctx context.Context, b *behind) error {
	n, err := newer(ctx, e.pool, e.rules)
	if err != nil {
		return err
	}
	now := e.cfg.Now()
	switch {
	case n == 0:
		*b = behind{}
	case b.since.IsZero():
		b.since = now
	case !b.told && now.Sub(b.since) >= patience:
		b.told = true
		e.log.WarnContext(ctx, "a newer version of Panoptes was here, and so this one doesn't look for vulnerabilities; if that one is gone, this has it start again",
			"organizations", n, "command", Retake)
	}
	return nil
}
