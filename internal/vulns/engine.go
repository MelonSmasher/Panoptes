// Package vulns finds out which devices have known vulnerabilities, from what their services say
// about themselves. It never connects to a device.
//
// Two things go on in the role vulndata. One keeps the data about vulnerabilities up to date: see
// packages feed and catalog. The other goes through a queue of devices for which something has
// changed: a service, a CVE, a score or a suppression. It compares the device's services with the
// CVEs, by the rules in package match, and tells people what's new.
//
// # Reading
//
// vuln_matches has the vulnerabilities of each service in active_services, and says why. They
// belong to whoever the service belongs to. Whether one is suppressed is in vuln_suppressions:
// Suppressed is the condition for that.
//
// # Changing services
//
// Nobody else has to do anything. Triggers on active_services, bindings, devices and device_aliases put the
// device in the queue. The view service_holders says which services are a device's.
package vulns

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/classify/proxies"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enrich/about"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
	"github.com/melonsmasher/panoptes/internal/outbox"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
)

// Config says how the engine works. Zero values mean the defaults.
type Config struct {
	// Alarm is the EPSS score from which on people get told. Default 0.5.
	Alarm float32
	// Now is the clock. Default time.Now.
	Now func() time.Time
	// trusted is inventory.TrustedAtFirst, unless a simulation says that its own time can be trusted.
	trusted func(context.Context, db.Querier, time.Time) (time.Time, error)
	// Turn is how much software is compared with CVEs before it's another device's turn, in pairs of a service
	// and a CVE. Default 10,000. That takes a few seconds, and most devices need a hundredth of it.
	Turn int
}

// Engine works through the queue. Any number of them can, in any number of processes.
type Engine struct {
	pool  *pgxpool.Pool
	store *inventory.Store
	cfg   Config
	log   *slog.Logger
	// rules are the ones that this process compares by: match.Rules, unless a test plays another one. weigh is
	// what they are.
	rules int
	weigh func(s match.Software, cve string, nvd, vendor []match.Configuration) (match.Match, bool)
}

// NewEngine returns an engine for this database.
func NewEngine(pool *pgxpool.Pool, cfg Config, log *slog.Logger) *Engine {
	if cfg.Alarm <= 0 {
		cfg.Alarm = 0.5
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.trusted == nil {
		cfg.trusted = inventory.TrustedAtFirst
	}
	if cfg.Turn <= 0 {
		cfg.Turn = 10_000
	}
	return &Engine{pool: pool, store: inventory.New(pool, inventory.Config{}), cfg: cfg, log: log, rules: match.Rules,
		weigh: match.Software.Consider}
}

const (
	// maxNamed is how many vulnerabilities an event names, and maxPlaces how many services it
	// gives for each.
	maxNamed  = 100
	maxPlaces = 10
	// calm is how far below the alarm threshold a score has to fall before crossing it again is
	// news: down to this share of it.
	calm = 0.8
	// settled is how long after the first look at an address what's found there is still just what
	// was there all along.
	settled = time.Hour
	// pace is how much work a device may cause in a second, in written matches. What's more makes it wait, once
	// it's ahead by more than credit. Less than little isn't noted.
	pace   = 1000
	credit = 5 * time.Second
	little = 500
)

// Renew puts every device in the queue whose organization was last compared by older rules than those
// in package match now. It returns how many. What comes of that goes into a digest, because nothing
// has happened to the devices.
//
// While Panoptes is upgraded, processes with both rules can run at the same time. Rules only ever go up, and
// whoever has older ones than an organization leaves its devices alone: see look.
func (e *Engine) Renew(ctx context.Context) (int, error) {
	// First, or those services would be compared without the names that they get here.
	if _, err := e.learnPages(ctx); err != nil {
		return 0, err
	}
	var devices int
	err := pgx.BeginFunc(ctx, e.pool, func(tx pgx.Tx) (err error) {
		devices, err = e.renew(ctx, tx)
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("vulns: comparing everything again: %w", err)
	}
	return devices, nil
}

func (e *Engine) renew(ctx context.Context, tx pgx.Tx) (devices int, err error) {
	// Whoever comes second waits here, and then finds that there's nothing left to do.
	rows, _ := tx.Query(ctx, `
		INSERT INTO vuln_rules AS r (org_id, rules) SELECT org_id, $1 FROM organizations ORDER BY 1
		ON CONFLICT (org_id) DO UPDATE SET rules = EXCLUDED.rules WHERE r.rules < EXCLUDED.rules RETURNING org_id, xmax = 0`, e.rules)
	var orgs, unseen []string
	var org string
	var inserted bool // or else there was a row already, and Postgres notes who has changed it
	if _, err := pgx.ForEachRow(rows, []any{&org, &inserted}, func() error {
		if orgs = append(orgs, org); inserted {
			unseen = append(unseen, org)
		}
		return nil
	}); err != nil || len(orgs) == 0 {
		return 0, err
	}
	// A notice can have come in with these rules, for a CVE that has been here for long and names no product. Loads file the others.
	var cves, vendors, products []string
	for _, cve := range match.WithNotices() {
		for _, p := range match.Noticed(cve) {
			cves, vendors, products = append(cves, cve), append(vendors, p.Vendor), append(products, p.Name)
		}
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_cve_products (vendor, product, cve_id)
		SELECT n.vendor, n.product, n.cve_id FROM unnest($1::text[], $2::text[], $3::text[]) AS n (vendor, product, cve_id) JOIN vuln_cves c USING (cve_id)
		WHERE c.status <> $4 ON CONFLICT DO NOTHING`, vendors, products, cves, feed.Rejected); err != nil {
		return 0, err
	}
	// Where nobody has had any rules, nothing has been compared by others, unless that was before there was a table
	// for them. In all other organizations, somebody with older rules can be looking at a device right now, even
	// if there's no sign of that yet.
	// On a freshly restored database, keep each lookup on the full key even before there are statistics.
	done, err := tx.Exec(ctx, `
		INSERT INTO vuln_queue AS q (org_id, device_id, rematch, renewed, baseline)
		SELECT u.org_id, u.device_id, true, true, false
		FROM (
			SELECT s.org_id, h.device_id
			FROM active_services s CROSS JOIN LATERAL (
				SELECT device_id FROM service_holders
				WHERE org_id = s.org_id AND address_space_id = s.address_space_id AND ip = s.ip AND generation = s.generation
				OFFSET 0
			) h
			WHERE s.org_id = ANY ($1) AND s.cpes <> '{}'
			UNION
			SELECT s.org_id, d.device_id
			FROM (SELECT DISTINCT org_id, device_id FROM device_last_services WHERE org_id = ANY ($1) AND cpes <> '{}') s
			CROSS JOIN LATERAL (
				SELECT device_id FROM devices
				WHERE org_id = s.org_id AND status IN ('active', 'stale')
					AND device_id = coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = s.org_id AND old_device_id = s.device_id), s.device_id)
				OFFSET 0
			) d
			UNION
			SELECT m.org_id, m.device_id
			FROM vuln_device_matches m
			WHERE m.org_id = ANY ($1)
			UNION
			SELECT f.org_id, f.device_id
			FROM device_facts f CROSS JOIN LATERAL (
				SELECT FROM devices WHERE org_id = f.org_id AND device_id = f.device_id AND status IN ('active', 'stale') OFFSET 0
			) d
			WHERE f.org_id = ANY ($1) AND (f.fact = 'os' AND f.version <> '' OR f.fact = 'firmware' AND f.value <> '')
		) u
		WHERE u.org_id <> ALL ($2) OR EXISTS (SELECT 1 FROM vuln_device_products p WHERE p.org_id = u.org_id) ORDER BY 1, 2
		`+again+`, round = NULL`, orgs, append([]string{}, unseen...))
	return int(done.RowsAffected()), err
}

// again is for putting devices in the queue that may be in there already. It keeps what others want.
const again = `ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = q.rematch OR EXCLUDED.rematch, reindex = q.reindex OR EXCLUDED.reindex,
	baseline = q.baseline OR EXCLUDED.baseline, renewed = q.renewed OR EXCLUDED.renewed, stamp = EXCLUDED.stamp`

// job is a row of the queue.
type job struct {
	org identity.OrgID
	id  identity.DeviceID
	// rematch says to compare the services with the CVEs again, reindex that something else has changed
	// that the index shows, bulk that new data is about many devices, and renewed that the rules are other
	// ones. Then only what's in vuln_news is news.
	rematch, reindex, bulk, renewed bool
	stamp                           int64
	// round is the stamp under which the services have had their turns so far, from is where that began, and at
	// how far it has got. See vuln_queue.
	round    int64
	from, at string
}

// underway reports whether some of the services have had their turn, and nothing has changed since.
func (j *job) underway() bool { return j.round != 0 && j.round == j.stamp }

// interrupted reports whether something has changed before all of them had.
func (j *job) interrupted() bool { return j.round != j.stamp && j.at != "" }

// Step looks at the devices at the head of the queue, at most as many as given, and returns how
// many have had their turn. Those that have taken much work lately wait, and aren't looked at. The error is about the first one that failed; the others are done.
func (e *Engine) Step(ctx context.Context, most int) (int, error) {
	rows, _ := e.pool.Query(ctx, `
		SELECT q.org_id, q.device_id FROM vuln_queue q LEFT JOIN vuln_spent s USING (org_id, device_id)
		WHERE s.until IS NULL OR s.until <= $2 ORDER BY q.stamp LIMIT $1`, most, e.cfg.Now().Add(credit))
	jobs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (j job, err error) {
		return j, row.Scan(&j.org, &j.id)
	})
	if err != nil {
		return 0, fmt.Errorf("vulns: reading the queue: %w", err)
	}
	done := 0
	var first error
	for _, j := range jobs {
		look := func() error {
			return e.store.Update(ctx, j.org, func(ctx context.Context, tx *inventory.Tx) error { return e.look(ctx, tx, j) })
		}
		err := look()
		if errors.Is(err, errOlder) {
			// It's new, or nobody has seen to it since the upgrade.
			if _, err = e.Renew(ctx); err == nil {
				err = look()
			}
		}
		switch {
		case ctx.Err() != nil:
			return done, ctx.Err()
		case errors.Is(err, errTaken), errors.Is(err, errNewer), errors.Is(err, errOlder): // it's still in the queue
		case err != nil:
			first = cmp.Or(first, fmt.Errorf("vulns: device %s: %w", j.id, err))
			// It goes to the end, so that one bad device doesn't hold up the others.
			if _, err := e.pool.Exec(ctx, `UPDATE vuln_queue SET stamp = nextval('vuln_queue_stamp') WHERE org_id = $1 AND device_id = $2`, j.org, j.id); err != nil {
				return done, fmt.Errorf("vulns: %w", err)
			}
		default:
			done++
		}
	}
	return done, first
}

var (
	errTaken = errors.New("somebody else has it")
	errNewer = errors.New("a newer version of Panoptes sees to this organization")
	errOlder = errors.New("this organization was last compared by older rules")
)

// look does everything for one device of the queue.
func (e *Engine) look(ctx context.Context, tx *inventory.Tx, j job) error {
	var mine bool
	if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('vulns ' || $1 || ' ' || $2, 0))`, j.org, j.id).Scan(&mine); err != nil {
		return err
	}
	if !mine {
		return errTaken
	}
	if err := catalog.Hold(ctx, tx); err != nil {
		return err
	}
	// The rules and the job have to come from one statement. If somebody renews the organization after it, they
	// put the device in the queue once more, under another stamp, and it stays there below. Between two
	// statements, that would be the stamp which is taken for the one that was there before.
	var rules int
	var waiting bool
	if err := tx.QueryRow(ctx, `
		SELECT coalesce(r.rules, 0), q.org_id IS NOT NULL, coalesce(q.rematch, false), coalesce(q.reindex, false), coalesce(q.baseline, false),
			coalesce(q.renewed, false), coalesce(q.stamp, 0), coalesce(q.round, 0), coalesce(q.round_from, ''), coalesce(q.round_at, '')
		FROM (SELECT $1::text AS org_id, $2::text AS device_id) j LEFT JOIN vuln_rules r USING (org_id) LEFT JOIN vuln_queue q USING (org_id, device_id)`,
		j.org, j.id).Scan(&rules, &waiting, &j.rematch, &j.reindex, &j.bulk, &j.renewed, &j.stamp, &j.round, &j.from, &j.at); err != nil {
		return err
	}
	switch {
	case rules > e.rules:
		return errNewer
	case rules < e.rules:
		return errOlder
	case !waiting:
		return nil
	}
	// Whatever comes in after this has another stamp, and stays for the next look.
	news, err := newsAbout(ctx, tx, j)
	if err != nil {
		return err
	}
	var status string
	// The lock keeps anybody from deleting it before what's found here is written. Nobody would find that again.
	err = tx.QueryRow(ctx, `SELECT status FROM devices WHERE org_id = $1 AND device_id = $2 FOR KEY SHARE`, j.org, j.id).Scan(&status)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return err
	case status == "active" || status == "stale":
		v := &visit{engine: e, Tx: tx, job: j, now: e.cfg.Now().UTC(), news: map[string]bool{}}
		for _, n := range news {
			v.news[n.What] = true
		}
		if over, err := v.work(ctx); err != nil || !over {
			return err
		}
	case status == "retired":
		// Clear device-level matches and products so retired devices never skew Bulk or resurface on un-retire.
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_device_matches WHERE org_id = $1 AND device_id = $2`, j.org, j.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_device_products WHERE org_id = $1 AND device_id = $2`, j.org, j.id); err != nil {
			return err
		}
		tx.Touch(j.id)
	case status == "merged":
		// Somebody meant what's in the one that it's part of now.
		if _, err := tx.Exec(ctx, `
			INSERT INTO vuln_news AS n (org_id, device_id, what)
			SELECT a.org_id, a.new_device_id, n.what FROM vuln_news n JOIN device_aliases a ON a.org_id = n.org_id AND a.old_device_id = n.device_id
			WHERE n.org_id = $1 AND n.device_id = $2 ORDER BY 3
			ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp`, j.org, j.id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO vuln_queue AS q (org_id, device_id, rematch, reindex, baseline, renewed)
			SELECT org_id, new_device_id, $3, $4, $5, $6 FROM device_aliases WHERE org_id = $1 AND old_device_id = $2 `+again,
			j.org, j.id, j.rematch, j.reindex, j.bulk, j.renewed); err != nil {
			return err
		}
	}
	if err := e.forget(ctx, tx, j.org, news); err != nil {
		return err
	}
	// If somebody is putting this one back in right now, they have a lock on it, and it stays.
	_, err = tx.Exec(ctx, `DELETE FROM vuln_queue WHERE (org_id, device_id) IN (
		SELECT org_id, device_id FROM vuln_queue WHERE org_id = $1 AND device_id = $2 AND stamp = $3 FOR UPDATE SKIP LOCKED)`, j.org, j.id, j.stamp)
	return err
}

// piece is a row of vuln_news.
type piece struct {
	Device, What string
	Stamp        int64
}

// newsAbout returns what's news about a device, or about one that's a part of it now.
func newsAbout(ctx context.Context, tx pgx.Tx, j job) ([]piece, error) {
	rows, _ := tx.Query(ctx, `
		SELECT device_id, what, stamp FROM vuln_news WHERE org_id = $1
			AND (device_id = $2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))`, j.org, j.id)
	news, err := pgx.CollectRows(rows, pgx.RowToStructByPos[piece])
	if err != nil {
		return nil, fmt.Errorf("reading what's news: %w", err)
	}
	return news, nil
}

// forget takes news away that people have heard of, unless there's more of the same since.
func (e *Engine) forget(ctx context.Context, tx pgx.Tx, org identity.OrgID, news []piece) error {
	if len(news) == 0 {
		return nil
	}
	devices, whats, stamps := make([]string, len(news)), make([]string, len(news)), make([]int64, len(news))
	for i, n := range news {
		devices[i], whats[i], stamps[i] = n.Device, n.What, n.Stamp
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM vuln_news WHERE ctid IN (SELECT n.ctid FROM vuln_news n
			JOIN unnest($2::text[], $3::text[], $4::bigint[]) AS s (device_id, what, stamp) USING (device_id, what, stamp)
			WHERE n.org_id = $1 FOR UPDATE OF n SKIP LOCKED)`, org, devices, whats, stamps); err != nil {
		return fmt.Errorf("forgetting what was news: %w", err)
	}
	return nil
}

// visit is a look at one device.
type visit struct {
	*inventory.Tx
	job
	engine *Engine
	now    time.Time
	// news has what's in vuln_news about the device.
	news     map[string]bool
	services []*service
	// maker is who has surely made it, or empty.
	maker string
	// spent is how much work it has been, in written matches.
	spent int
}

// place is where a service is.
type place struct {
	space, ip, transport string
	port                 int
}

// String is what vuln_place makes of it in the database.
func (p place) String() string { return fmt.Sprintf("%s %s %s %d", p.space, p.ip, p.transport, p.port) }

type service struct {
	place
	product, version, os, data string
	cpes                       []string
	// behind also applies to a port that only names an operating system.
	behind bool
	// passedOn are those of the cpes that a proxy on the port surely passes on.
	passedOn []string
	// http2 is whether it has shown that it speaks HTTP/2.
	http2 match.HTTP2State
	// ssh is what it has offered there.
	ssh match.SSHState
	// fromSnapshot says that this is what the device was last known to run, and not what it runs now. warm says that this doesn't
	// count at the moment: its matches are only there so that nothing is missing in the moment when it does.
	fromSnapshot, warm bool
	// clue is set for what the device runs itself, and says where that's known from, in the words of device_facts. It's in here
	// like a service, but it has no place. itself has the rest of what's known about it.
	clue   string
	itself match.Itself
	// fresh says that the address has only just been looked at for the first time, and news that something has
	// happened to the service.
	fresh, news bool
	// older says that its matches are still those that older rules found.
	older   bool
	matches map[string]found
}

const (
	// itself is what vuln_news and vuln_device_matches call what a device runs itself.
	itself = "system"
	// ofFirmware is what vuln_news calls another firmware. That's only news about what goes by the firmware.
	ofFirmware = "firmware"
)

// String is the place of a service, or itself.
func (s *service) String() string {
	if s.clue != "" {
		return itself
	}
	return s.place.String()
}

// kept returns the kind of the matches in vuln_device_matches, or nothing for those in vuln_matches.
func (s *service) kept() string {
	switch {
	case s.clue != "":
		return itself
	case s.fromSnapshot:
		return "last_service"
	}
	return ""
}

// found is a match as it's stored.
type found struct {
	Source, Confidence, Platform, CPE string
	Caveats                           []string
	Criterion                         match.Criterion
}

func (f found) equal(o found) bool {
	return f.Source == o.Source && f.Confidence == o.Confidence && f.Platform == o.Platform && f.CPE == o.CPE &&
		slices.Equal(f.Caveats, o.Caveats) && f.Criterion == o.Criterion
}

// work gives the device its turn, and reports whether the round is over. If not, it's back in the queue.
func (v *visit) work(ctx context.Context) (over bool, err error) {
	interrupted := v.interrupted()
	if err := v.adopt(ctx); err != nil {
		return false, err
	}
	if err := v.load(ctx); err != nil {
		return false, err
	}
	// A scan can have been here since the first look at the news, and then its services are among those. The news
	// itself stays for the next look, because there may be more of it by then.
	more, err := newsAbout(ctx, v.Tx, v.job)
	if err != nil {
		return false, err
	}
	for _, n := range more {
		v.news[n.What] = true
	}
	shows := v.reindex || !v.rematch
	over = true
	if v.rematch {
		var changed bool
		if changed, over, err = v.compare(ctx); err != nil {
			return false, err
		}
		shows = shows || changed
	}
	if !over {
		// The index and people hear of it once, when the round is over.
		waits, err := v.goOn(ctx, shows)
		if err != nil {
			return false, err
		}
		shows = shows && !waits
	}
	if shows {
		v.Touch(v.id)
	}
	// If something changes all the time, no round ever ends. Then they hear of it in between.
	if over || interrupted {
		if err := v.tell(ctx); err != nil {
			return false, err
		}
	}
	return over, v.pay(ctx)
}

// goOn puts the device back into the queue for the rest of the round, and reports whether it has. If somebody is
// putting it back in right now, it leaves the row alone: there's another round then anyway.
func (v *visit) goOn(ctx context.Context, shows bool) (bool, error) {
	done, err := v.Exec(ctx, `
		WITH next AS MATERIALIZED (SELECT nextval('vuln_queue_stamp') AS stamp),
			mine AS (SELECT org_id, device_id FROM vuln_queue WHERE org_id = $1 AND device_id = $2 FOR UPDATE SKIP LOCKED)
		UPDATE vuln_queue q SET round_from = $4, round_at = $5, reindex = q.reindex OR $6, round = CASE WHEN q.stamp = $3 THEN next.stamp ELSE q.round END,
			stamp = CASE WHEN q.stamp = $3 THEN next.stamp ELSE q.stamp END
		FROM next, mine WHERE q.org_id = mine.org_id AND q.device_id = mine.device_id`, v.org, v.id, v.stamp, v.from, v.at, shows)
	if err != nil {
		return false, fmt.Errorf("putting off the rest: %w", err)
	}
	return done.RowsAffected() > 0, nil
}

// pay notes how much work this was, if it was much.
func (v *visit) pay(ctx context.Context) error {
	if v.spent < little {
		return nil
	}
	if _, err := v.Exec(ctx, `
		INSERT INTO vuln_spent AS s (org_id, device_id, until) VALUES ($1, $2, $3::timestamptz + make_interval(secs => $4))
		ON CONFLICT (org_id, device_id) DO UPDATE SET until = greatest(s.until, $3) + make_interval(secs => $4)`,
		v.org, v.id, v.now, float64(v.spent)/pace); err != nil {
		return fmt.Errorf("noting how much work it was: %w", err)
	}
	return nil
}

// adopt takes over what people were told about devices that are a part of this one now.
func (v *visit) adopt(ctx context.Context) error {
	const old = `(SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2)`
	for _, sql := range []string{
		`INSERT INTO vuln_device_cves AS c (org_id, device_id, cve_id, first_seen, told_new, told_kev, told_possible, epss_high)
			SELECT $1, $2::text, cve_id, min(first_seen), bool_or(told_new), bool_or(told_kev), bool_or(told_possible), bool_or(epss_high) FROM vuln_device_cves
			WHERE org_id = $1 AND device_id IN ` + old + ` GROUP BY cve_id
			ON CONFLICT (org_id, device_id, cve_id) DO UPDATE SET first_seen = least(c.first_seen, EXCLUDED.first_seen),
				told_new = c.told_new OR EXCLUDED.told_new, told_kev = c.told_kev OR EXCLUDED.told_kev,
				told_possible = c.told_possible OR EXCLUDED.told_possible, epss_high = c.epss_high OR EXCLUDED.epss_high`,
		`DELETE FROM vuln_device_cves WHERE org_id = $1 AND device_id IN ` + old,
		`DELETE FROM vuln_device_products WHERE org_id = $1 AND device_id IN ` + old,
		`DELETE FROM vuln_device_matches WHERE org_id = $1 AND device_id IN ` + old,
	} {
		if _, err := v.Exec(ctx, sql, v.org, v.id); err != nil {
			return fmt.Errorf("adopting merged devices: %w", err)
		}
	}
	return nil
}

// ServicesOf is a query for the services of the device $2 of the organization $1. They're the ones that a search
// finds it by: the view service_holders says whose a service is, and package indexer reads the same.
const ServicesOf = `SELECT DISTINCT s.address_space_id, s.ip, s.transport, s.port ` + fromServices

// fromServices goes from the device's addresses to what's there, and each address is looked up once. If Postgres may
// choose, it can start with everything that the organization has, or go through all of it for each service. It does
// so without statistics, as after a restore, and with a plan from when there wasn't much yet. A device can have
// hundreds of services, and tens of thousands of matches.
// Where it's what a device was last known to run that counts, it has none of these: see device_last_scans_now.
const fromServices = `
	FROM live_service_holders h LEFT JOIN enriched_addresses e USING (org_id, address_space_id, ip) CROSS JOIN LATERAL (
		SELECT * FROM active_services s WHERE s.org_id = h.org_id AND s.address_space_id = h.address_space_id AND s.ip = h.ip AND s.generation = h.generation OFFSET 0) s
	WHERE h.org_id = $1 AND h.device_id = $2`

// load reads the device's services: those that count now, and those that it was last known to run, whether they count or not. These
// are never fresh. Whoever has the address by now can have had their first look there a minute ago, and that says nothing about this device.
func (v *visit) load(ctx context.Context) error {
	rows, _ := v.Query(ctx, `
		SELECT s.address_space_id, host(s.ip), s.transport, s.port, s.product, s.version, s.os, s.data, s.cpes,
			CASE WHEN s.protocol = 'http' AND (s.cpes <> '{}' OR s.os <> '') OR s.protocol = 'ssh' AND s.cpes <> '{}' THEN s.service END,
			s.first_seen <= coalesce(e.first_looked_at, s.first_seen) AND coalesce(e.first_looked_at, s.first_seen) > $3::timestamptz, false, false `+fromServices+`
		UNION ALL
		SELECT s.address_space_id, host(s.ip), s.transport, s.port, s.product, s.version, s.os, s.data, s.cpes,
			s.signs, false, true, NOT s.in_use
		FROM device_last_services_now s
		WHERE s.org_id = $1 AND s.device_id = $2
		ORDER BY 12, 1, 2, 4, 3`, v.org, v.id, v.now.Add(-settled))
	// Package results keeps signs under the same condition as here: see hasSigns.
	var err error
	v.services, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*service, error) {
		s := &service{matches: map[string]found{}}
		var whole []byte // it isn't kept, because there can be a page in it. Of what was last known, it's proxies.Signs.
		if err := row.Scan(&s.space, &s.ip, &s.transport, &s.port, &s.product, &s.version, &s.os, &s.data, &s.cpes, &whole, &s.fresh, &s.fromSnapshot, &s.warm); err != nil {
			return nil, err
		}
		if x := (&enrichv1.Service{}); len(whole) > 0 && proto.Unmarshal(whole, x) == nil {
			proxy := proxies.Of(x)
			s.behind, s.passedOn = proxy.Behind(), proxy.PassedOn(s.cpes)
			for _, name := range about.Default().PassedOn(x, s.cpes) {
				if !slices.Contains(s.passedOn, name) {
					s.passedOn = append(s.passedOn, name)
				}
			}
			s.http2 = match.StateOfHTTP2(x.GetHttp() != nil, x.GetSsl().GetAlpn(), x.GetData())
			s.ssh = match.StateOfSSH(x.GetSsh().GetKexAlgorithms(), x.GetSsh().GetCiphers(), x.GetSsh().GetMacs())
		}
		return s, nil
	})
	if err != nil {
		return fmt.Errorf("reading services: %w", err)
	}
	if v.maker, err = MadeBy(ctx, v.Tx, string(v.org), string(v.id)); err != nil {
		return err
	}
	return v.loadSystem(ctx)
}

// loadSystem adds what the device runs itself to its services.
func (v *visit) loadSystem(ctx context.Context) error {
	s, err := systemOf(ctx, v.Tx, string(v.org), string(v.id))
	if s != nil {
		v.services = append(v.services, s)
	}
	return err
}

// systemOf returns what a device runs itself, or nil if that isn't known or can't be compared. See ItselfOf.
func systemOf(ctx context.Context, q db.Querier, org, device string) (*service, error) {
	it, clue, ok, err := ItselfOf(ctx, q, org, device)
	if err != nil || !ok {
		return nil, err
	}
	return &service{product: it.Product, version: it.Version, clue: cmp.Or(clue, "device"), cpes: []string{it.CPE}, itself: it, matches: map[string]found{}}, nil
}

// matchesOf reads the matches that some of the services have.
func (v *visit) matchesOf(ctx context.Context, some []int) error {
	at := map[place]*service{}
	spaces, ips, ports := map[string]bool{}, map[string]bool{}, map[int32]bool{}
	snapAt := map[string]*service{}
	for _, i := range some {
		s := v.services[i]
		if s.kept() != "" {
			snapAt[s.String()] = s
			continue
		}
		at[s.place], spaces[s.space], ips[s.ip], ports[int32(s.port)] = s, true, true, true //nolint:gosec // a port
	}
	if len(at) > 0 {
		// This finds a few others, too, but Postgres can only go through the table once for it, whatever it knows.
		rows, _ := v.Query(ctx, `
			SELECT m.address_space_id, host(m.ip), m.transport, m.port, m.cve_id, m.confidence, m.platform, m.cpe, m.caveats, m.criterion, m.source
			FROM vuln_matches m WHERE m.org_id = $1 AND m.address_space_id = ANY ($2) AND m.ip = ANY ($3::text[]::inet[]) AND m.port = ANY ($4)`,
			v.org, slices.Collect(maps.Keys(spaces)), slices.Collect(maps.Keys(ips)), slices.Collect(maps.Keys(ports)))
		_, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
			var p place
			var cve string
			var f found
			var criterion []byte
			err := row.Scan(&p.space, &p.ip, &p.transport, &p.port, &cve, &f.Confidence, &f.Platform, &f.CPE, &f.Caveats, &criterion, &f.Source)
			if err == nil {
				err = json.Unmarshal(criterion, &f.Criterion)
			}
			if s := at[p]; s != nil {
				s.matches[cve] = f
			}
			return struct{}{}, err
		})
		if err != nil {
			return fmt.Errorf("reading matches: %w", err)
		}
	}
	if len(snapAt) > 0 {
		rows, _ := v.Query(ctx, `
			SELECT m.subject_key, m.cve_id, m.confidence, m.platform, m.cpe, m.caveats, m.criterion, m.source
			FROM vuln_device_matches m WHERE m.org_id = $1 AND m.device_id = $2 AND m.subject_key = ANY ($3)`,
			v.org, v.id, slices.Collect(maps.Keys(snapAt)))
		_, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (struct{}, error) {
			var key, cve string
			var f found
			var criterion []byte
			err := row.Scan(&key, &cve, &f.Confidence, &f.Platform, &f.CPE, &f.Caveats, &criterion, &f.Source)
			if err == nil {
				err = json.Unmarshal(criterion, &f.Criterion)
			}
			if s := snapAt[key]; s != nil {
				s.matches[cve] = f
			}
			return struct{}{}, err
		})
		if err != nil {
			return fmt.Errorf("reading device matches: %w", err)
		}
	}
	return nil
}

// candidate is a CVE that's about software that the device has.
type candidate struct {
	id          string
	words       match.Words
	nvd, vendor []match.Configuration
	products    []string
	exploited   bool
}

// compare brings the matches of some services up to date, as many as fit into a turn. It reports whether that
// changed any, and whether the round is over.
func (v *visit) compare(ctx context.Context) (changed, over bool, err error) {
	said := make([]match.Service, len(v.services))
	for i, s := range v.services {
		said[i] = match.Service{CPEs: s.cpes, OS: s.os, Banner: s.data, Behind: s.behind, PassedOn: s.passedOn, HTTP2: s.http2, SSH: s.ssh, On: match.SystemBy(v.maker)}
		if s.clue != "" {
			said[i] = s.itself.Service()
		}
	}
	software := match.Device(said, classify.MakesAppliances(v.maker))
	names := make([][]string, len(v.services))
	vendors, products := []string{}, []string{}
	for i := range v.services {
		for _, p := range software[i].Products() {
			name := p.Vendor + ":" + p.Name
			names[i] = append(names[i], name)
			vendors, products = append(vendors, p.Vendor), append(products, p.Name)
		}
	}
	for _, sql := range []string{
		`DELETE FROM vuln_device_products p WHERE org_id = $1 AND device_id = $2
			AND NOT EXISTS (SELECT 1 FROM unnest($3::text[], $4::text[]) AS n (vendor, product) WHERE n.vendor = p.vendor AND n.product = p.product)`,
		`INSERT INTO vuln_device_products (org_id, device_id, vendor, product)
			SELECT DISTINCT $1::text, $2::text, n.vendor, n.product FROM unnest($3::text[], $4::text[]) AS n (vendor, product) ON CONFLICT DO NOTHING`,
	} {
		if _, err := v.Exec(ctx, sql, v.org, v.id, vendors, products); err != nil {
			return false, false, fmt.Errorf("noting the software: %w", err)
		}
	}

	from, at := v.from, v.at
	some, over, err := v.turn(ctx, names, vendors, products)
	if err != nil {
		return false, false, err
	}
	if v.renewed && !over {
		// Whoever puts it in the queue for new rules takes the round away. So if there's one, that's by these rules.
		for _, s := range v.services {
			key := s.turnKey()
			s.older = !had(key, v.from, v.at) && (v.round == 0 || !had(key, from, at))
		}
	}
	if err := v.matchesOf(ctx, some); err != nil {
		return false, false, err
	}
	// Many ports can have the same software, and then it's the same for each.
	result := make([]map[string]found, len(some))
	first := map[string]int{} // the first of these with this software
	var different []int       // these
	vendors, products = []string{}, []string{}
	seenDistro := map[cpe.DistroKey]bool{}
	var distroKeys []cpe.DistroKey
	for n, i := range some {
		key := software[i].Key()
		if k, ok := first[key]; ok {
			result[n] = result[k]
			continue
		}
		first[key], result[n] = n, map[string]found{}
		different = append(different, n)
		if dp, ok := software[i].DistroPackage(); ok && !seenDistro[dp.DistroKey] {
			seenDistro[dp.DistroKey] = true
			distroKeys = append(distroKeys, dp.DistroKey)
		}
		for _, name := range names[i] {
			vendor, product, _ := strings.Cut(name, ":")
			vendors, products = append(vendors, vendor), append(products, product)
		}
	}
	distroFixes, err := v.loadDistroFixes(ctx, distroKeys)
	if err != nil {
		return false, false, err
	}
	rows, _ := v.Query(ctx, `
		SELECT c.cve_id, left(c.description, 600), c.published_at, c.configurations, c.vendor_configurations, w.products, k.cve_id IS NOT NULL FROM (
			SELECT p.cve_id, array_agg(DISTINCT p.vendor || ':' || p.product) AS products
			FROM vuln_cve_products p JOIN (SELECT DISTINCT * FROM unnest($1::text[], $2::text[]) AS n (vendor, product)) n USING (vendor, product)
			GROUP BY p.cve_id) w
		JOIN vuln_cves c USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)`, vendors, products)
	var c candidate
	var nvd, vendor []byte
	_, err = pgx.ForEachRow(rows, []any{&c.id, &c.words.Description, &c.words.Published, &nvd, &vendor, &c.products, &c.exploited}, func() error {
		c.nvd, c.vendor, c.words.ID = nil, nil, c.id
		if err := errors.Join(json.Unmarshal(nvd, &c.nvd), json.Unmarshal(vendor, &c.vendor)); err != nil {
			return fmt.Errorf("%s: %w", c.id, err)
		}
		for _, n := range different {
			i := some[n]
			if !slices.ContainsFunc(names[i], func(n string) bool { return slices.Contains(c.products, n) }) {
				continue
			}
			v.spent += compared
			if m, ok := v.engine.weigh(software[i].At(c.words.Published), c.id, c.nvd, c.vendor); ok {
				if m, ok = software[i].Speaking(m.Reconsider(c.words), c.words); !ok {
					continue
				}
				if m, ok = software[i].ByDistro(m, c.id, distroFixes); !ok {
					continue
				}
				if c.exploited && m.WithoutRepair() {
					m.Confidence = match.Likely // attackers don't wait until somebody names one
				}
				result[n][c.id] = foundOf(m)
			}
		}
		return nil
	})
	if err != nil {
		return false, false, fmt.Errorf("comparing with CVEs: %w", err)
	}
	v.spent /= written
	changed, err = v.replace(ctx, some, result, over)
	return changed, over, err
}

// loadDistroFixes fetches the published package-level repair rows for one device's exact Debian/Ubuntu banners.
func (v *visit) loadDistroFixes(ctx context.Context, keys []cpe.DistroKey) (map[cpe.DistroKey]match.PackageFixes, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	distros, releases, pkgs := make([]string, len(keys)), make([]string, len(keys)), make([]string, len(keys))
	for i, k := range keys {
		distros[i], releases[i], pkgs[i] = k.Distro, k.Release, k.Package
	}
	stale := map[string]bool{}
	srows, _ := v.Query(ctx, `SELECT source, as_of FROM vuln_sources WHERE source = ANY ($1)`, distros)
	var src string
	var asOf *time.Time
	if _, err := pgx.ForEachRow(srows, []any{&src, &asOf}, func() error {
		stale[src] = asOf == nil || v.now.Sub(asOf.UTC()) > 7*24*time.Hour
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading distro source freshness: %w", err)
	}
	rows, _ := v.Query(ctx, `
		SELECT f.distro, f.release, f.package, f.cve_id, f.status, f.fixed_version
		FROM vuln_distro_fixes f
		JOIN (SELECT DISTINCT * FROM unnest($1::text[], $2::text[], $3::text[]) AS k (distro, release, package)) k
			USING (distro, release, package)`, distros, releases, pkgs)
	grouped := map[cpe.DistroKey][]match.PackageFixRow{}
	var k cpe.DistroKey
	var r match.PackageFixRow
	if _, err := pgx.ForEachRow(rows, []any{&k.Distro, &k.Release, &k.Package, &r.CVE, &r.Status, &r.FixedVersion}, func() error {
		grouped[k] = append(grouped[k], r)
		return nil
	}); err != nil {
		return nil, fmt.Errorf("reading distro package fixes: %w", err)
	}
	out := make(map[cpe.DistroKey]match.PackageFixes, len(grouped))
	for k, list := range grouped {
		out[k] = match.BuildPackageFixes(list, stale[k.Distro])
	}
	return out, nil
}

// A saved service and a live one can have the same address and port. Each has its own turn.
func (s *service) turnKey() string {
	if s.fromSnapshot {
		return "last:" + s.String()
	}
	return s.String()
}

// had reports whether a service has had its turn, if the round began after the first of these and has got to the second.
func had(service, from, at string) bool {
	switch {
	case at == "":
		return false
	case from < at:
		return from < service && service <= at
	}
	return service > from || service <= at
}

// A comparison takes about a tenth of the time that writing a match does.
const compared, written = 1, 10

// turn returns the services whose turn it is, and notes how far that gets the round. names are those of each
// service's software, and vendors and products all of them. The first service has a turn however much it is.
func (v *visit) turn(ctx context.Context, names [][]string, vendors, products []string) (some []int, over bool, err error) {
	rows, _ := v.Query(ctx, `
		SELECT p.vendor || ':' || p.product, count(*) FROM vuln_cve_products p JOIN (SELECT DISTINCT * FROM unnest($1::text[], $2::text[]) AS n (vendor, product)) n USING (vendor, product)
		GROUP BY 1`, vendors, products)
	candidates := map[string]int{}
	var name string
	var count int
	if _, err := pgx.ForEachRow(rows, []any{&name, &count}, func() error { candidates[name] = count; return nil }); err != nil {
		return nil, false, fmt.Errorf("counting CVEs: %w", err)
	}

	// The round goes from the first service after its beginning to the last one, and then on from the very first.
	type turn struct {
		at string
		i  int
	}
	order := make([]turn, len(v.services))
	for i, s := range v.services {
		order[i] = turn{s.turnKey(), i}
	}
	slices.SortFunc(order, func(a, b turn) int { return cmp.Compare(a.at, b.at) })
	after := func(at string) int { // the first one that comes after it, which may be gone by now
		n := slices.IndexFunc(order, func(t turn) bool { return t.at > at })
		if n < 0 {
			return len(order)
		}
		return n
	}
	next := 0 // how many have had their turn
	if v.underway() {
		if next = after(v.at) - after(v.from); v.at <= v.from {
			next += len(order)
		}
	} else {
		v.from = v.at
	}
	begins, cost := after(v.from), 0
	for ; next < len(order); next++ {
		t := order[(begins+next)%len(order)]
		for _, name := range names[t.i] {
			cost += candidates[name]
		}
		if len(some) > 0 && cost > v.engine.cfg.Turn {
			return some, false, nil
		}
		some, v.at = append(some, t.i), t.at
	}
	return some, true, nil
}

func foundOf(m match.Match) found {
	f := found{Source: string(m.Source), Confidence: string(m.Confidence), Platform: string(m.Platform), CPE: m.CPE, Criterion: m.Criterion, Caveats: []string{}}
	for _, c := range m.Caveats {
		f.Caveats = append(f.Caveats, string(c))
	}
	return f
}

// row is a match in the form that vuln_matches takes it.
type row struct {
	Space      string          `json:"space"`
	IP         string          `json:"ip"`
	Transport  string          `json:"transport"`
	Port       int             `json:"port"`
	CVE        string          `json:"cve"`
	Confidence string          `json:"confidence,omitempty"`
	Caveats    []string        `json:"caveats,omitempty"`
	Platform   string          `json:"platform"`
	CPE        string          `json:"cpe"`
	Criterion  json.RawMessage `json:"criterion,omitempty"`
	Source     string          `json:"source"`
}

// deviceRow is a match in the form that vuln_device_matches takes it.
type deviceRow struct {
	Subject    string          `json:"subject"`
	CVE        string          `json:"cve"`
	Kind       string          `json:"kind"`
	Space      string          `json:"space"`
	IP         string          `json:"ip,omitempty"`
	Transport  string          `json:"transport"`
	Port       int             `json:"port"`
	Product    string          `json:"product"`
	Version    string          `json:"version"`
	Evidence   string          `json:"evidence"`
	SourceClue string          `json:"source_clue"`
	Confidence string          `json:"confidence"`
	Caveats    []string        `json:"caveats,omitempty"`
	Platform   string          `json:"platform"`
	CPE        string          `json:"cpe"`
	Criterion  json.RawMessage `json:"criterion,omitempty"`
	Source     string          `json:"source"`
}

const (
	// rowsOf has them as a table.
	rowsOf = `jsonb_to_recordset($2) AS n (space text, ip inet, transport text, port integer, cve text, confidence text, caveats text[], platform text, cpe text, criterion jsonb, source text)`
	// deviceRowsOf has device-level matches as a table.
	deviceRowsOf = `jsonb_to_recordset($3) AS n (subject text, cve text, kind text, space text, ip inet, transport text, port integer, product text, version text, evidence text, source_clue text, confidence text, caveats text[], platform text, cpe text, criterion jsonb, source text)`
	// maxRows is how many go into one statement. A device can have tens of thousands.
	maxRows = 5000
)

// replace writes the matches of some services that are different now. now has those of each, by their CVEs.
// At the end of a round, matches of what the device isn't known to run any more go as well.
func (v *visit) replace(ctx context.Context, some []int, now []map[string]found, over bool) (changed bool, err error) {
	var gone, other []row
	var devGone, devOther []deviceRow
	for i, n := range some {
		s := v.services[n]
		if kind := s.kept(); kind != "" {
			sub, evidence, clue := s.String(), Evidence, "scan"
			if kind == itself {
				// Whatever it said is among its facts, with the reasons.
				evidence, clue = func(_, _, _, _ string) string { return "" }, s.clue
			}
			for cve := range s.matches {
				if _, ok := now[i][cve]; !ok {
					devGone = append(devGone, deviceRow{Subject: sub, CVE: cve})
				}
			}
			for cve, f := range now[i] {
				if old, ok := s.matches[cve]; ok && old.equal(f) {
					continue
				}
				criterion, err := json.Marshal(f.Criterion)
				if err != nil {
					return false, err
				}
				devOther = append(devOther, deviceRow{
					Subject: sub, CVE: cve, Kind: kind, Space: s.space, IP: s.ip, Transport: s.transport, Port: s.port,
					Product: s.product, Version: s.version, Evidence: evidence(s.product, s.version, s.data, f.CPE), SourceClue: clue,
					Confidence: f.Confidence, Caveats: f.Caveats, Platform: f.Platform, CPE: f.CPE, Criterion: criterion, Source: f.Source,
				})
			}
			continue
		}
		at := row{Space: s.space, IP: s.ip, Transport: s.transport, Port: s.port}
		for cve := range s.matches {
			if _, ok := now[i][cve]; !ok {
				at.CVE = cve
				gone = append(gone, at)
			}
		}
		for cve, f := range now[i] {
			if old, ok := s.matches[cve]; ok && old.equal(f) {
				continue
			}
			criterion, err := json.Marshal(f.Criterion)
			if err != nil {
				return false, err
			}
			other = append(other, row{s.space, s.ip, s.transport, s.port, cve, f.Confidence, f.Caveats, f.Platform, f.CPE, criterion, f.Source})
		}
	}
	v.spent += len(gone) + len(other) + len(devGone) + len(devOther)
	for list := range slices.Chunk(gone, maxRows) {
		if _, err := v.Exec(ctx, `DELETE FROM vuln_matches m USING `+rowsOf+`
			WHERE m.org_id = $1 AND (m.address_space_id, m.ip, m.transport, m.port, m.cve_id) = (n.space, n.ip, n.transport, n.port, n.cve)`, v.org, list); err != nil {
			return false, fmt.Errorf("removing matches: %w", err)
		}
	}
	for list := range slices.Chunk(other, maxRows) {
		if _, err := v.Exec(ctx, `
			INSERT INTO vuln_matches (org_id, address_space_id, ip, transport, port, cve_id, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
			SELECT $1, n.space, n.ip, n.transport, n.port, n.cve, n.confidence, coalesce(n.caveats, '{}'), n.platform, n.cpe, n.criterion, $3, n.source FROM `+rowsOf+`
			ON CONFLICT (org_id, address_space_id, ip, transport, port, cve_id) DO UPDATE SET confidence = EXCLUDED.confidence, caveats = EXCLUDED.caveats,
				platform = EXCLUDED.platform, cpe = EXCLUDED.cpe, criterion = EXCLUDED.criterion, source = EXCLUDED.source`, v.org, list, v.now); err != nil {
			return false, fmt.Errorf("writing matches: %w", err)
		}
	}
	for list := range slices.Chunk(devGone, maxRows) {
		if _, err := v.Exec(ctx, `DELETE FROM vuln_device_matches m USING `+deviceRowsOf+`
			WHERE m.org_id = $1 AND m.device_id = $2 AND (m.subject_key, m.cve_id) = (n.subject, n.cve)`, v.org, v.id, list); err != nil {
			return false, fmt.Errorf("removing device matches: %w", err)
		}
	}
	for list := range slices.Chunk(devOther, maxRows) {
		if _, err := v.Exec(ctx, `
			INSERT INTO vuln_device_matches (org_id, device_id, subject_key, cve_id, kind, address_space_id, ip, transport, port,
				product, version, evidence, source_clue, confidence, caveats, platform, cpe, criterion, first_matched_at, source)
			SELECT $1, $2, n.subject, n.cve, n.kind, n.space, n.ip, n.transport, n.port,
				n.product, n.version, n.evidence, n.source_clue, n.confidence, coalesce(n.caveats, '{}'), n.platform, n.cpe, n.criterion, $4, n.source FROM `+deviceRowsOf+`
			ON CONFLICT (org_id, device_id, subject_key, cve_id) DO UPDATE SET
				address_space_id = EXCLUDED.address_space_id, ip = EXCLUDED.ip, transport = EXCLUDED.transport, port = EXCLUDED.port,
				product = EXCLUDED.product, version = EXCLUDED.version, evidence = EXCLUDED.evidence, source_clue = EXCLUDED.source_clue,
				confidence = EXCLUDED.confidence, caveats = EXCLUDED.caveats, platform = EXCLUDED.platform, cpe = EXCLUDED.cpe,
				criterion = EXCLUDED.criterion, source = EXCLUDED.source`, v.org, v.id, list, v.now); err != nil {
			return false, fmt.Errorf("writing device matches: %w", err)
		}
	}
	pruned := int64(0)
	if over {
		keep := []string{}
		for _, s := range v.services {
			if s.kept() != "" {
				keep = append(keep, s.String())
			}
		}
		tag, err := v.Exec(ctx, `
			DELETE FROM vuln_device_matches
			WHERE org_id = $1 AND device_id = $2 AND NOT (subject_key = ANY ($3::text[]))`,
			v.org, v.id, keep)
		if err != nil {
			return false, fmt.Errorf("pruning stale device matches: %w", err)
		}
		pruned = tag.RowsAffected()
	}
	return len(gone)+len(other)+len(devGone)+len(devOther) > 0 || pruned > 0, nil
}

// Suppressed is an SQL condition: that the CVE cve on the port, of the device, is suppressed at the
// moment now. All of them are SQL expressions.
func Suppressed(org, device, cve, port, now string) string {
	return `EXISTS (SELECT 1 FROM vuln_suppressions x WHERE x.org_id = ` + org + ` AND x.cve_id = ` + cve + ` AND x.ended_at IS NULL
		AND (x.expires_at IS NULL OR x.expires_at > ` + now + `) AND (x.port IS NULL OR x.port = ` + port + `)
		AND (x.device_id = ` + device + ` OR x.device_id IN (SELECT a.old_device_id FROM device_aliases a WHERE a.org_id = ` + org + ` AND a.new_device_id = ` + device + `)))`
}

// known is a CVE that the device has for sure, as far as its versions tell, and that nobody has
// suppressed. Forwarded matches can also need a warning about exploitation or a reset of an earlier alarm.
type known struct {
	id, severity string
	cvss, epss   *float32
	kev          bool
	// places are the first services that have it, by their number in the visit.
	places []int
	// fresh says that all of the services are, news that something has happened to the CVE or one of them, and
	// unrepaired that nobody has named a version that repairs it, for any of them.
	fresh, news, unrepaired bool
	// passedOn says that all of the services are passed on. People only hear that it's exploited: nobody else may have seen it.
	passedOn bool
	// possible says that it's possible for all of the services, and that its maker names the version. If it's exploited, it goes into a digest.
	possible bool
	// resetOnly keeps an earlier EPSS alarm from staying high while there are other doubts about the match.
	resetOnly bool
	// says is what the vendor writes about the versions, if nobody can tell whether this one is among them.
	says string
	// called has the software at each of the places, if that isn't what the service itself is called.
	called map[int]software

	// What people were told already, and whether anything about that has to be written. toldPossible is apart from toldKEV, because whoever
	// was only told that it's possible has to hear of it once it's sure.
	toldNew, toldKEV, toldPossible, high bool
	change                               bool
}

// software is a program and its version, as people call them.
type software struct{ product, version string }

// likely returns the CVEs that the device has for sure, as far as its versions tell, and that nobody has
// suppressed. There can be hundreds of thousands of matches, so it only keeps what the events need of them. While new
// rules are on their way through the services, what older ones found doesn't count: nobody can take an alert back.
func (v *visit) likely(ctx context.Context) (map[string]*known, error) {
	hidden, err := suppressedOn(ctx, v.Tx, v.org, v.id, v.now)
	if err != nil {
		return nil, err
	}
	at := map[place]int{}
	spaces, ips := map[string]bool{}, map[string]bool{}
	snapAt := map[string]int{}
	for i, s := range v.services {
		s.news = v.news[s.String()] || s.clue != "" && s.itself.ByFirmware && v.news[ofFirmware]
		if s.kept() != "" {
			if !s.warm { // or else the same port would be in there twice, and a first scan would be no first scan
				snapAt[s.String()] = i
			}
			continue
		}
		at[s.place], spaces[s.space], ips[s.ip] = i, true, true
	}
	about := map[string]*known{}
	// A direct match comes first, then a forwarded one with no other doubts, a possible one, and what only ends an alarm.
	rank := func(passedOn, possible, resetOnly bool) int {
		switch {
		case resetOnly:
			return 3
		case possible:
			return 2
		case passedOn:
			return 1
		}
		return 0
	}
	record := func(i, port int, cve string, unrepaired, passedOn, possible, resetOnly bool) {
		if v.services[i].older || hidden[onPort{cve, 0}] || hidden[onPort{cve, port}] {
			return
		}
		k, now := about[cve], rank(passedOn, possible, resetOnly)
		if k == nil || rank(k.passedOn, k.possible, k.resetOnly) > now {
			k = &known{fresh: true, unrepaired: true, news: v.news[cve], passedOn: passedOn, possible: possible, resetOnly: resetOnly}
			about[cve] = k
		}
		if rank(k.passedOn, k.possible, k.resetOnly) < now {
			return
		}
		s := v.services[i]
		k.fresh, k.news, k.unrepaired = k.fresh && s.fresh, k.news || s.news, k.unrepaired && unrepaired // that's the only doubt which leaves it likely
		if n, _ := slices.BinarySearch(k.places, i); n < maxPlaces {
			k.places = slices.Insert(k.places, n, i)
			k.places = k.places[:min(len(k.places), maxPlaces)]
		}
	}
	// What a proxy passes on isn't likely, but people hear of it if attackers use it. And an earlier alarm about its EPSS score has to end.
	// The same goes for what's only possible, if the maker's own ranges name this version.
	const why = `m.cve_id, m.caveats && '{every_version,unrepaired}', m.confidence <> 'likely' AND m.caveats @> '{passed_on}', m.confidence <> 'likely' AND NOT m.caveats @> '{passed_on}',
		m.confidence <> 'likely' AND m.caveats @> '{passed_on}' AND NOT (m.caveats <@ '{passed_on,every_version,unrepaired}')`
	doubts := make([]string, len(match.Whether))
	for i, c := range match.Whether {
		doubts[i] = string(c)
	}
	counts := `(m.confidence = 'likely' OR NOT m.caveats @> '{passed_on}' AND m.source <> 'nvd' AND NOT m.caveats && '{` + strings.Join(doubts, ",") + `}'
			AND EXISTS (SELECT 1 FROM vuln_kev x WHERE x.cve_id = m.cve_id)
		OR m.caveats @> '{passed_on}' AND (m.caveats <@ '{passed_on,every_version,unrepaired}' AND EXISTS (SELECT 1 FROM vuln_kev x WHERE x.cve_id = m.cve_id)
		OR EXISTS (SELECT 1 FROM vuln_device_cves d WHERE d.org_id = $1 AND d.device_id = $2 AND d.cve_id = m.cve_id AND d.epss_high)))`
	var cve string
	var unrepaired, passedOn, possible, resetOnly bool
	if len(at) > 0 {
		rows, _ := v.Query(ctx, `
			SELECT m.address_space_id, host(m.ip), m.transport, m.port, `+why+` FROM vuln_matches m
			WHERE m.org_id = $1 AND m.address_space_id = ANY ($3) AND m.ip = ANY ($4::text[]::inet[]) AND `+counts,
			v.org, v.id, slices.Collect(maps.Keys(spaces)), slices.Collect(maps.Keys(ips)))
		var p place
		if _, err := pgx.ForEachRow(rows, []any{&p.space, &p.ip, &p.transport, &p.port, &cve, &unrepaired, &passedOn, &possible, &resetOnly}, func() error {
			if i, ok := at[p]; ok {
				record(i, p.port, cve, unrepaired, passedOn, possible, resetOnly)
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("reading what's likely: %w", err)
		}
	}
	if len(snapAt) > 0 {
		rows, _ := v.Query(ctx, `
			SELECT m.subject_key, m.port, `+why+` FROM vuln_device_matches m WHERE m.org_id = $1 AND m.device_id = $2 AND `+counts, v.org, v.id)
		var key string
		var port int
		if _, err := pgx.ForEachRow(rows, []any{&key, &port, &cve, &unrepaired, &passedOn, &possible, &resetOnly}, func() error {
			if i, ok := snapAt[key]; ok {
				record(i, port, cve, unrepaired, passedOn, possible, resetOnly)
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("reading likely device matches: %w", err)
		}
	}
	return about, nil
}

// tell sends the events for what's new.
func (v *visit) tell(ctx context.Context) error {
	about, err := v.likely(ctx)
	if err != nil {
		return err
	}
	maybe, err := v.named(ctx, about)
	if err != nil {
		return err
	}
	// Once a score is calm again, it can be news again. That also holds while the match is only possible, or suppressed.
	// But whoever was told of one that nobody can compare yet isn't told again when it turns out to be true.
	if _, err := v.Exec(ctx, `
		UPDATE vuln_device_cves d SET epss_high = false WHERE d.org_id = $1 AND d.device_id = $2 AND d.epss_high
			AND NOT EXISTS (SELECT 1 FROM vuln_epss e WHERE e.cve_id = d.cve_id AND e.score >= $3::real)
			AND NOT EXISTS (SELECT 1 FROM vuln_cve_named n WHERE n.cve_id = d.cve_id)`, v.org, v.id, v.engine.cfg.Alarm*calm); err != nil {
		return fmt.Errorf("noting which scores have fallen: %w", err)
	}
	rows, _ := v.Query(ctx, `
		SELECT c.cve_id, c.severity, c.cvss, e.score, k.cve_id IS NOT NULL, coalesce(v.told_new, false), coalesce(v.told_kev, false), coalesce(v.told_possible, false), coalesce(v.epss_high, false)
		FROM vuln_cves c LEFT JOIN vuln_epss e USING (cve_id) LEFT JOIN vuln_kev k USING (cve_id)
		LEFT JOIN vuln_device_cves v ON v.org_id = $1 AND v.device_id = $2 AND v.cve_id = c.cve_id WHERE c.cve_id = ANY ($3)`, v.org, v.id, slices.Collect(maps.Keys(about)))
	var id string
	var from known
	_, err = pgx.ForEachRow(rows, []any{&id, &from.severity, &from.cvss, &from.epss, &from.kev, &from.toldNew, &from.toldKEV, &from.toldPossible, &from.high}, func() error {
		k := about[id]
		k.id, k.severity, k.cvss, k.epss, k.kev, k.toldNew, k.toldKEV, k.toldPossible, k.high = id, from.severity, from.cvss, from.epss, from.kev, from.toldNew, from.toldKEV, from.toldPossible, from.high
		from.cvss, from.epss = nil, nil // the next one gets its own
		return nil
	})
	if err != nil {
		return fmt.Errorf("reading what's known about the CVEs: %w", err)
	}
	list := slices.Collect(maps.Values(about))
	slices.SortFunc(list, worst)

	news := false
	if slices.ContainsFunc(slices.Concat(list, maybe), func(k *known) bool { return k.fresh }) {
		if news, err = v.arrivalWasNews(ctx); err != nil {
			return err
		}
	}
	// Those that are told of together.
	var fresh, exploited, likely, unclear [5][]*known
	var doubted []*known
	for _, k := range maybe {
		why := v.why(k, news)
		if why == firstScan {
			why = loud
		}
		// Once it's clear that the version has it, that's no news any more, whatever its score is by then. If the score
		// is low, the next look takes the last one back without a word.
		unclear[why], k.toldNew, k.toldKEV, k.high, k.change = append(unclear[why], k), true, true, true, true
	}
	for _, k := range list {
		if k.possible {
			if k.kev && !k.toldKEV && !k.toldPossible {
				doubted, k.toldPossible, k.change = append(doubted, k), true, true
			}
			continue
		}
		why := v.why(k, news)
		firstDirect := !k.toldNew && !k.passedOn
		if firstDirect {
			fresh[why], k.toldNew, k.change = append(fresh[why], k), true, true
		}
		alarm := v.engine.cfg.Alarm
		if !k.passedOn && k.epss != nil && *k.epss >= alarm && !k.high {
			likely[why], k.high, k.change = append(likely[why], k), true, true
		}
		// A previous warning about a forwarded answer did not say the device itself was affected.
		if k.kev && !k.resetOnly && (!k.toldKEV || firstDirect) {
			if why == firstScan {
				why = loud
			}
			exploited[why], k.toldKEV, k.change = append(exploited[why], k), true, true
		}
	}
	for why := range fresh {
		if list := fresh[why]; len(list) > 0 {
			v.event(reason(why), func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNew{VulnNew: &eventsv1.VulnNew{Vulnerabilities: v.describe(list), Total: uint32(len(list))}} //nolint:gosec // few
			})
		}
		if list := exploited[why]; len(list) > 0 {
			v.event(reason(why), func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnKev{VulnKev: &eventsv1.VulnKev{Vulnerabilities: v.describe(list), Total: uint32(len(list))}} //nolint:gosec // few
			})
		}
		if list := likely[why]; len(list) > 0 {
			v.event(reason(why), func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnEpss{VulnEpss: &eventsv1.VulnEpss{
					Vulnerabilities: v.describe(list), Total: uint32(len(list)), Threshold: v.engine.cfg.Alarm, //nolint:gosec // few
				}}
			})
		}
		if list := unclear[why]; len(list) > 0 {
			v.event(reason(why), func(ev *eventsv1.Event) {
				ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: &eventsv1.VulnNamed{Vulnerabilities: v.describe(list), Total: uint32(len(list))}} //nolint:gosec // few
			})
		}
	}
	if len(doubted) > 0 {
		v.event(onlyPossible, func(ev *eventsv1.Event) {
			ev.Detail = &eventsv1.Event_VulnNamed{VulnNamed: &eventsv1.VulnNamed{Vulnerabilities: v.describe(doubted), Total: uint32(len(doubted))}} //nolint:gosec // few
			outbox.Quieten(ev, eventsv1.QuietReason_QUIET_REASON_ONLY_POSSIBLE)
		})
	}
	return v.remember(ctx, slices.Concat(list, maybe))
}

// why returns why people don't hear of a CVE at once, if they don't. news says that the device itself was news.
func (v *visit) why(k *known, news bool) reason {
	// What comes from the first look at an address, or from a bulk change, is no news about this one
	// device. But if the device itself was, then somebody has just connected it, and if attackers know a
	// way into it, that can't wait.
	switch {
	case k.fresh && news:
		return firstScan
	case k.fresh:
		return baseline
	case v.bulk && !k.news:
		return newData
	case v.renewed && !k.news:
		return newRules
	}
	return loud
}

// reason is why people don't hear of something at once.
type reason int

const (
	// loud: they do.
	loud reason = iota
	// baseline: it was there when Panoptes first looked at that network.
	baseline
	// firstScan: the first scan of a device found it, after people have heard of the device.
	firstScan
	// newData: there's new data.
	newData
	// newRules: versions are compared in another way.
	newRules
	// onlyPossible: attackers use it, and the device may have it.
	onlyPossible
)

// arrivalWasNews reports whether people have heard that this device is new. If that's so long ago that
// nobody knows any more, it wasn't. Package results asks the same about open databases.
func (v *visit) arrivalWasNews(ctx context.Context) (bool, error) {
	var quiet bool
	err := v.QueryRow(ctx, `
		SELECT baseline FROM events WHERE org_id = $1 AND type = 'device.new'
			AND (device_id = $2 OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))
		ORDER BY occurred_at DESC, event_id DESC LIMIT 1`, v.org, v.id).Scan(&quiet)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("looking for when it was new: %w", err)
	}
	return !quiet, nil
}

// worst sorts the worst first.
func worst(a, b *known) int {
	rank := func(k *known) int {
		return slices.Index([]string{"critical", "high", "medium", "low", "unknown"}, k.severity)
	}
	value := func(v *float32) float32 {
		if v == nil {
			return -1
		}
		return *v
	}
	exploited := func(k *known) int {
		if k.kev {
			return 0
		}
		return 1
	}
	return cmp.Or(cmp.Compare(exploited(a), exploited(b)), cmp.Compare(rank(a), rank(b)), cmp.Compare(value(b.cvss), value(a.cvss)),
		cmp.Compare(value(b.epss), value(a.epss)), cmp.Compare(b.id, a.id))
}

func (v *visit) event(why reason, detail func(*eventsv1.Event)) {
	id := string(v.id)
	ev := &eventsv1.Event{OccurredAt: timestamppb.New(v.now), DeviceId: &id, Baseline: why != loud, FirstScan: why == firstScan,
		NewData: why == newData, NewRules: why == newRules}
	detail(ev)
	v.Event(ev)
}

func (v *visit) describe(list []*known) []*eventsv1.Vulnerability {
	var out []*eventsv1.Vulnerability
	for _, k := range list[:min(len(list), maxNamed)] {
		one := &eventsv1.Vulnerability{CveId: k.id, Severity: k.severity, Cvss: k.cvss, Epss: k.epss, Kev: k.kev, Unrepaired: k.unrepaired, PassedOn: k.passedOn, VendorSays: k.says}
		for _, i := range k.places {
			s := v.services[i]
			if s.clue != "" {
				one.Software = s.product + " " + s.version
				continue
			}
			called, ok := k.called[i]
			if !ok {
				called = software{s.product, s.version}
			}
			ip, _ := netip.ParseAddr(s.ip) // Postgres only has valid ones
			transport := eventsv1.Transport_TRANSPORT_TCP
			if s.transport == "udp" {
				transport = eventsv1.Transport_TRANSPORT_UDP
			}
			one.Services = append(one.Services, &eventsv1.VulnerableService{
				AddressSpaceId: s.space, Ip: ip.AsSlice(), Transport: transport, Port: uint32(s.port), Product: called.product, Version: called.version, //nolint:gosec // a port
			})
		}
		out = append(out, one)
	}
	return out
}

// remember writes down what people have been told.
func (v *visit) remember(ctx context.Context, list []*known) error {
	var ids []string
	var told, kev, possible, high []bool
	for _, k := range list {
		if k.change {
			ids, told, kev, possible, high = append(ids, k.id), append(told, k.toldNew), append(kev, k.toldKEV), append(possible, k.toldPossible), append(high, k.high)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := v.Exec(ctx, `
		INSERT INTO vuln_device_cves (org_id, device_id, cve_id, first_seen, told_new, told_kev, told_possible, epss_high)
		SELECT $1, $2, n.cve_id, $8, n.told, n.kev, n.possible, n.high FROM unnest($3::text[], $4::boolean[], $5::boolean[], $6::boolean[], $7::boolean[]) AS n (cve_id, told, kev, possible, high)
		ON CONFLICT (org_id, device_id, cve_id) DO UPDATE SET told_new = EXCLUDED.told_new, told_kev = EXCLUDED.told_kev, told_possible = EXCLUDED.told_possible,
			epss_high = EXCLUDED.epss_high`,
		v.org, v.id, ids, told, kev, possible, high, v.now); err != nil {
		return fmt.Errorf("remembering what people were told: %w", err)
	}
	return nil
}
