// Package catalog keeps what's known about vulnerabilities in Postgres, and finds out which
// devices a change matters for.
//
// New data is checked as a whole before any of it counts, and then replaces the old in one
// transaction. If something is wrong with it, everything stays as it was.
//
// Changes that decide who has a vulnerability are told apart from those that only say more about
// it, such as a new score. The first kind puts devices in the queue to be compared again, and
// the second only to be shown again.
package catalog

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/vulns/cpe"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/match"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

// Config says how it works. Zero values mean the defaults.
type Config struct {
	// Bulk is how many changed CVEs that matter for some device make a change a bulk one.
	// Whatever comes out of it goes into a digest. Default 50.
	Bulk int
	// Alarm is the EPSS score from which on people get told. Default 0.5.
	Alarm float32
	// Least is how many records the whole list of a source has to have, by its name. With fewer,
	// something is missing, and on a new installation there's nothing else that would tell. Default:
	// a bit more than half of what there was at the end of 2026. The lists only grow.
	Least map[string]int
	// Piece is how many CVEs ReadAgain reads at a time. Default 1000.
	Piece int
	// Now is the clock. Default time.Now.
	Now func() time.Time
}

// database is a pool, or a transaction.
type database interface {
	db.Querier
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Catalog is the data in a database.
type Catalog struct {
	db  database
	cfg Config
	// older allows data that's older than what's there.
	older bool
}

// New returns the catalog of this database.
func New(pool *pgxpool.Pool, cfg Config) *Catalog {
	if cfg.Bulk <= 0 {
		cfg.Bulk = 50
	}
	if cfg.Alarm <= 0 {
		cfg.Alarm = 0.5
	}
	if cfg.Least == nil {
		cfg.Least = map[string]int{Support: 800, NVD: 250_000, Exploited: 1000, Scores: 250_000, Debian: 20, Ubuntu: 20}
	}
	if cfg.Piece <= 0 {
		cfg.Piece = 1000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Catalog{db: pool, cfg: cfg}
}

// Within returns the same catalog, which does everything in a transaction. If older is set, it
// takes data that's older than what's there.
func (c *Catalog) Within(tx pgx.Tx, older bool) *Catalog {
	return &Catalog{db: tx, cfg: c.cfg, older: older}
}

// The sources, as they're called in vuln_sources.
const (
	NVD       = "nvd"
	Support   = "endoflife"
	Exploited = "kev"
	Scores    = "epss"
	Debian    = "debian"
	Ubuntu    = "ubuntu"
)

// shrink is how much smaller data can be than what it replaces. More than that is no change, but
// something missing.
const shrink = 0.1

// noise is how far a score has to move to be written.
const noise = 0.01

// ErrRefused means that something is wrong with the data, and that it wasn't applied.
var ErrRefused = errors.New("the data was refused")

// enough checks that a whole list of a source has as many records as it has to.
func (c *Catalog) enough(source string, records int) error {
	if least := c.cfg.Least[source]; records < least {
		return refuse("it has only %d records, and a whole list has %d at the very least", records, least)
	}
	return nil
}

func refuse(format string, args ...any) error {
	return fmt.Errorf("catalog: %w: "+format, append([]any{ErrRefused}, args...)...)
}

// lockID is the advisory lock that keeps the data still. Whoever changes it holds the lock alone,
// and whoever compares a device with it shares it. Otherwise a device could be compared with the
// old data while it's not yet known to be one that the new data is about.
const lockID int64 = 0x70616e6f_00000601

// Lock keeps others from changing the data until the transaction ends, and waits for those who are.
func Lock(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockID); err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	return nil
}

// Hold keeps the data as it is until the transaction ends.
func Hold(ctx context.Context, tx pgx.Tx) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, lockID); err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	return nil
}

// Support dates can change independently of a vulnerability import. Take this
// lock before any device row that replacement may need to queue for indexing.
const supportLockID int64 = 0x70616e6f_00000603

// LockSupport serializes replacements of the support snapshot.
func LockSupport(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, supportLockID)
	return err
}

// HoldSupport keeps the snapshot stable during classification and system edits.
func HoldSupport(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared($1)`, supportLockID)
	return err
}

// Source says how new the data of one source is.
type Source struct {
	Name    string
	Version string
	// AsOf is up to when it's complete. Zero: there's none yet.
	AsOf      time.Time
	Records   int
	AppliedAt time.Time
	TriedAt   time.Time
	Error     string // of the last try
	// Unread are the CVEs of the last whole load, and of those since, that nobody here can read.
	Unread []string
	// Kept says that the statements of vendors are there for every CVE, and not only what came out of them.
	Kept bool
}

// Age is what the date of a source's data means.
type Age int

const (
	// Current data is as new as it gets.
	Current Age = iota
	// Old data is probably behind what the source has.
	Old
	// Quiet is what the source has, but that's been the same for a month. Its address may have moved.
	Quiet
)

// Age says whether the data is behind. Its date alone doesn't: CISA adds nothing to its catalog for days around a holiday.
func (s Source) Age(now time.Time) Age {
	const (
		fresh = 3 * 24 * time.Hour
		// Support dates are only asked for once a day, and that can take a while.
		asked = 26 * time.Hour
		quiet = 30 * 24 * time.Hour
	)
	age := now.Sub(s.AsOf)
	switch {
	case s.AsOf.IsZero():
		return Old
	case age < fresh:
		return Current
	case s.Error != "" || now.Sub(s.TriedAt).Abs() > asked || !s.TriedAt.After(s.AppliedAt):
		return Old // nobody has asked lately, or it was a bundle, and that says nothing about the source
	case age > quiet:
		return Quiet
	}
	return Current
}

// Sources returns what's there, by name.
func Sources(ctx context.Context, q db.Querier) (map[string]Source, error) {
	rows, _ := q.Query(ctx, `SELECT source, version, as_of, records, applied_at, tried_at, error, unread, coalesce(kept_as_of = as_of, false) FROM vuln_sources`)
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (s Source, err error) {
		var asOf, applied, tried *time.Time
		err = row.Scan(&s.Name, &s.Version, &asOf, &s.Records, &applied, &tried, &s.Error, &s.Unread, &s.Kept)
		s.AsOf, s.AppliedAt, s.TriedAt = orZero(asOf), orZero(applied), orZero(tried)
		return s, err
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: %w", err)
	}
	out := map[string]Source{}
	for _, s := range list {
		out[s.Name] = s
	}
	return out, nil
}

func orZero(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return t.UTC()
}

func orNull(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// Sources returns what's there, by name.
func (c *Catalog) Sources(ctx context.Context) (map[string]Source, error) {
	return Sources(ctx, c.db)
}

// Tried records that a source was asked, and what went wrong. nil: nothing did.
func (c *Catalog) Tried(ctx context.Context, source string, problem error) error {
	text := ""
	if problem != nil {
		text = strings.ToValidUTF8(strings.ReplaceAll(problem.Error(), "\x00", ""), "")
		text = text[:min(len(text), 500)]
		text = strings.ToValidUTF8(text, "")
	}
	if _, err := c.db.Exec(ctx, `UPDATE vuln_sources SET tried_at = $2, error = $3 WHERE source = $1`, source, c.cfg.Now(), text); err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	return nil
}

// applied writes down how new a source's data is now.
func (c *Catalog) applied(ctx context.Context, tx pgx.Tx, source, version string, asOf time.Time, records int) error {
	if _, err := tx.Exec(ctx, `
		UPDATE vuln_sources SET version = $2, as_of = $3, records = $4, applied_at = $5, tried_at = $5, error = '' WHERE source = $1`,
		source, version, asOf, records, c.cfg.Now()); err != nil {
		return fmt.Errorf("catalog: %w", err)
	}
	return nil
}

// Load is a load of CVEs that isn't complete yet.
type Load struct {
	// number is another one for each load. The data can be replaced while pages are being fetched, by a
	// bundle for example, and then the load counts for nothing any more.
	number int64
	// Window is the time that it's about, or nil for every CVE there is.
	Window *feed.Window
	// To is when it was started, and CompleteTo up to when the data is complete once it's done. The NVD's
	// clock decides if it's behind this one, because then it hasn't got the changes until To yet.
	// CompleteTo is zero before anything has been fetched.
	To, CompleteTo time.Time
	// Next is the position of the next record to fetch, and Total how many there are. Total is -1
	// before anybody knows.
	Next, Total int
	// Again says that there's nothing to fetch: the statements that are there are read once more, because the
	// rules or the names have changed. See ReadAgain.
	Again bool
	// Unclear is how many versions and ranges of software that Panoptes knows couldn't be read, since this process has gone on
	// with the load. It's for the log.
	Unclear int
	// readTo is the last CVE that this has been done for.
	readTo string
}

// Behind reports whether there's more to fetch after this, as of now.
func (l *Load) Behind(now time.Time, by time.Duration) bool {
	return !l.CompleteTo.Before(l.To) && now.Sub(l.To) > by
}

// Done reports whether everything has been fetched.
func (l *Load) Done() bool { return l.Total >= 0 && l.Next >= l.Total }

// overlap is how much earlier than the end of the last load the next one starts. The NVD's clock
// needn't agree with this one.
const overlap = time.Hour

// Ahead is how far in the future data can be. Its source's clock, or this one, may be off by a bit, and
// some only give a day. Whatever is from later can't be right, and would keep out all that comes before.
const Ahead = 24 * time.Hour

// NextLoad returns the load to go on with. If there's none, it starts one with what has changed
// since the last, or with everything the first time. Whenever vendors are read in another way, it's one that
// reads their statements again.
func (c *Catalog) NextLoad(ctx context.Context) (*Load, error) { return c.nextLoad(ctx, true) }

// NextAgain is NextLoad where nothing can be fetched. It returns nil if there are no statements to read again.
func (c *Catalog) NextAgain(ctx context.Context) (*Load, error) { return c.nextLoad(ctx, false) }

func (c *Catalog) nextLoad(ctx context.Context, fetching bool) (*Load, error) {
	var load *Load
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		if err := Lock(ctx, tx); err != nil {
			return err
		}
		l := &Load{Total: -1}
		// What was read by other rules is of no use any more. Nor is what somebody has begun to fetch, where that can't go on.
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_load WHERE edition <> $1 OR read_to IS NULL AND NOT $2`, vendor.Edition, fetching); err != nil {
			return err
		}
		var from, complete *time.Time
		var total *int
		err := tx.QueryRow(ctx, `SELECT number, changed_from, changed_to, complete_to, next_index, total, read_to IS NOT NULL, coalesce(read_to, '') FROM vuln_nvd_load`).
			Scan(&l.number, &from, &l.To, &complete, &l.Next, &total, &l.Again, &l.readTo)
		if err == nil {
			l.To, l.CompleteTo = l.To.UTC(), orZero(complete)
			if from != nil {
				l.Window = &feed.Window{From: *from, To: l.To}
			}
			if total != nil {
				l.Total = *total
			}
			load = l
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var asOf *time.Time
		var version string
		var kept bool
		if err := tx.QueryRow(ctx, `SELECT as_of, version, coalesce(kept_as_of = as_of, false) FROM vuln_sources WHERE source = 'nvd'`).Scan(&asOf, &version, &kept); err != nil {
			return err
		}
		l.To = c.cfg.Now().UTC().Truncate(time.Millisecond)
		l.Again = kept && version != vendor.Edition
		if !l.Again && !fetching {
			return nil
		}
		if !kept {
			// Nobody has kept the statements, or a version of Panoptes that doesn't was here since.
			asOf = nil
		}
		if asOf != nil && !asOf.Before(l.To.Add(overlap)) {
			// The clock was wrong then, or it is now. Nobody knows which changes are missing.
			asOf = nil
		}
		if asOf != nil && !l.Again {
			start := asOf.Add(-overlap)
			if l.To.Sub(start) > feed.MaxWindow {
				l.To = start.Add(feed.MaxWindow) // the rest comes after it
			}
			l.Window = &feed.Window{From: start, To: l.To}
			from = &start
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_incoming`); err != nil {
			return err
		}
		load = l
		return tx.QueryRow(ctx, `INSERT INTO vuln_nvd_load (changed_from, changed_to, edition, read_to) VALUES ($1, $2, $3, CASE WHEN $4 THEN '' END) RETURNING number`,
			from, l.To, vendor.Edition, l.Again).Scan(&l.number)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: starting a load: %w", err)
	}
	return load, nil
}

// Drop forgets a load, and what it has fetched. If it's gone already, whatever is there is somebody
// else's, and stays.
func (c *Catalog) Drop(ctx context.Context, l *Load) error {
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		if err := Lock(ctx, tx); err != nil {
			return err
		}
		done, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_load WHERE number = $1`, l.number)
		if err != nil || done.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM vuln_nvd_incoming`)
		return err
	})
	if err != nil {
		return fmt.Errorf("catalog: dropping a load: %w", err)
	}
	return nil
}

// ErrMoved means that the list of CVEs has changed while it was being fetched, so that some may
// have been missed. The load has to start again.
var ErrMoved = errors.New("catalog: the list has changed while it was being fetched")

// ErrGone means that a load isn't there any more, because a bundle has replaced the data, or somebody
// else has gone on with it. What it has fetched counts for nothing.
var ErrGone = errors.New("catalog: the load isn't there any more")

// Add keeps a page of a load, and returns how far the load is with it.
func (c *Catalog) Add(ctx context.Context, l *Load, page *feed.Page) (*Load, error) {
	if page.Start != l.Next {
		return nil, fmt.Errorf("catalog: got the page from %d on, not from %d", page.Start, l.Next)
	}
	if l.Window == nil {
		if err := c.enough(NVD, page.Total); err != nil {
			return nil, err
		}
	}
	// Records leave a window when they change again, and those after them move up. New CVEs only
	// ever come after all the others.
	if l.Total >= 0 && (page.Total < l.Total || l.Window != nil && page.Total != l.Total) {
		return nil, ErrMoved
	}
	got := len(page.CVEs) + len(page.Skipped)
	if got == 0 && page.Start < page.Total {
		return nil, refuse("a page in the middle of the list is empty")
	}
	next := &Load{number: l.number, Window: l.Window, To: l.To, CompleteTo: l.CompleteTo, Next: l.Next + got, Total: page.Total, Unclear: l.Unclear}
	for i := range page.CVEs {
		next.Unclear += vendor.Unclear(page.CVEs[i].Statements)
	}
	if next.CompleteTo.IsZero() {
		if next.CompleteTo = l.To; !page.At.IsZero() && page.At.Before(l.To) {
			next.CompleteTo = page.At
		}
	}
	unread := []string{}
	for _, s := range page.Skipped {
		unread = append(unread, s.ID)
	}
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		// This doesn't need the lock, and with it, no device could be looked at while pages are written:
		// whoever wants to take the load away waits for this row, and if they were first, it's gone here.
		done, err := tx.Exec(ctx, `UPDATE vuln_nvd_load SET next_index = $2, total = $3, complete_to = $4, unread = unread || $5::text[] WHERE next_index = $1 AND number = $6`,
			l.Next, next.Next, next.Total, next.CompleteTo, unread, l.number)
		if err != nil {
			return err
		}
		if done.RowsAffected() != 1 {
			return ErrGone
		}
		return addIncoming(ctx, tx, page.CVEs)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: keeping a page: %w", err)
	}
	return next, nil
}

// ReadAgain goes on with a load that reads statements again, and returns how far it is then. It holds nobody up:
// the CVEs for which something else comes out are only put aside, until Finish. That's few of them, and whoever
// compares a device goes by what was there before until then.
func (c *Catalog) ReadAgain(ctx context.Context, l *Load) (*Load, error) {
	next := *l
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT cve_id, statements, vendor_configurations, configurations <> '[]', coalesce(n.named, '[]')
			FROM vuln_cves LEFT JOIN `+namedOf+` n USING (cve_id) WHERE cve_id > $1 ORDER BY cve_id LIMIT $2`, l.readTo, c.cfg.Piece)
		var others []string
		read := 0
		var id string
		var statements, before, named []byte
		var settled bool
		if _, err := pgx.ForEachRow(rows, []any{&id, &statements, &before, &settled, &named}, func() error {
			read++
			next.readTo = id
			cve, had := feed.CVE{}, feed.CVE{}
			if err := errors.Join(json.Unmarshal(statements, &cve.Statements), json.Unmarshal(before, &had.Vendor), json.Unmarshal(named, &had.Named)); err != nil {
				return fmt.Errorf("%s: %w", id, err)
			}
			if settled { // what the NVD says is the same for both, and long, so it only matters that there's something
				cve.Configurations = make([]match.Configuration, 1)
				had.Configurations = cve.Configurations
			}
			if len(cve.Statements) == 0 {
				return nil // if anything has come out of some, it's older than they are here, and the NVD doesn't have it any more
			}
			cve.Read()
			next.Unclear += vendor.Unclear(cve.Statements)
			same, err := sameMatches(&cve, &had)
			if !same {
				others = append(others, id)
			}
			return err
		}); err != nil {
			return err
		}
		next.Next += read
		var total *int // not known before the end
		if read < c.cfg.Piece {
			next.Total, total = next.Next, &next.Next
		}
		done, err := tx.Exec(ctx, `UPDATE vuln_nvd_load SET read_to = $3, next_index = $4, total = $5 WHERE number = $1 AND read_to = $2`,
			l.number, l.readTo, next.readTo, next.Next, total)
		if err != nil {
			return err
		}
		if done.RowsAffected() != 1 {
			return ErrGone
		}
		if len(others) == 0 {
			return nil
		}
		var cves []feed.CVE
		if err := CVEs(ctx, tx, others, func(cve *feed.CVE) error {
			cve.Read()
			cves = append(cves, *cve)
			return nil
		}); err != nil {
			return err
		}
		return addIncoming(ctx, tx, cves)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: reading statements again: %w", err)
	}
	return &next, nil
}

// sameMatches reports whether two records say the same about who has the CVE, and about who might.
func sameMatches(a, b *feed.CVE) (bool, error) {
	one, err1 := a.MatchHash()
	other, err2 := b.MatchHash()
	return bytes.Equal(one, other) && slices.Equal(a.Named, b.Named), errors.Join(err1, err2)
}

// namedOf has the products that each CVE only names, in the form and the order that package vendor gives them.
const namedOf = `(SELECT cve_id, jsonb_agg(jsonb_build_object('vendor', vendor, 'product', product, 'says', says) ORDER BY vendor COLLATE "C", product COLLATE "C") AS named
	FROM vuln_cve_named GROUP BY cve_id)`

// CVEs hands records to f as they are here, in the order of their IDs: those with these IDs, or all if it's nil.
func CVEs(ctx context.Context, q db.Querier, ids []string, f func(*feed.CVE) error) error {
	rows, _ := q.Query(ctx, `SELECT cve_id, status, published_at, modified_at, description, cvss_version, cvss, cvss_vector, severity, cwes, links,
			configurations, vendor_configurations, statements, coalesce(n.named, '[]')
		FROM vuln_cves LEFT JOIN `+namedOf+` n USING (cve_id) WHERE $1 OR cve_id = ANY ($2) ORDER BY cve_id`, ids == nil, ids)
	defer rows.Close()
	for rows.Next() {
		var c feed.CVE
		var version, vector *string
		var score *float32
		var severity string
		var configurations, vendors, statements, named []byte
		if err := rows.Scan(&c.ID, &c.Status, &c.Published, &c.Modified, &c.Description, &version, &score, &vector, &severity, &c.CWEs, &c.Links,
			&configurations, &vendors, &statements, &named); err != nil {
			return err
		}
		c.Published, c.Modified = c.Published.UTC(), c.Modified.UTC()
		if score != nil && version != nil && vector != nil {
			// As it was, and not as the nearest number with 24 bits.
			value, err := strconv.ParseFloat(strconv.FormatFloat(float64(*score), 'g', -1, 32), 64)
			if err != nil {
				return err
			}
			c.Score = &feed.Score{Version: *version, Value: value, Vector: *vector, Severity: severity}
		}
		if err := errors.Join(json.Unmarshal(configurations, &c.Configurations), json.Unmarshal(vendors, &c.Vendor), json.Unmarshal(statements, &c.Statements), json.Unmarshal(named, &c.Named)); err != nil {
			return fmt.Errorf("%s: %w", c.ID, err)
		}
		if err := f(&c); err != nil {
			return err
		}
	}
	return rows.Err()
}

var incomingColumns = []string{"cve_id", "published_at", "modified_at", "status", "description", "cvss_version", "cvss", "cvss_vector",
	"severity", "cwes", "links", "configurations", "vendor_configurations", "statements", "match_hash", "vendors", "products", "named"}

// addIncoming adds records to those that are waiting. One that's there already is replaced.
func addIncoming(ctx context.Context, tx pgx.Tx, cves []feed.CVE) error {
	last := map[string]int{}
	ids := make([]string, len(cves))
	for i, c := range cves {
		last[c.ID], ids[i] = i, c.ID
	}
	if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_incoming WHERE cve_id = ANY($1)`, ids); err != nil {
		return err
	}
	var rows [][]any
	for i, c := range cves {
		if last[c.ID] != i {
			continue
		}
		raw, err := json.Marshal(append([]match.Configuration{}, c.Configurations...)) // [] and not null
		if err != nil {
			return err
		}
		vendors, err := json.Marshal(append([]match.Configuration{}, c.Vendor...))
		if err != nil {
			return err
		}
		named, err := json.Marshal(append([]vendor.Named{}, c.Named...))
		if err != nil {
			return err
		}
		statements, err := json.Marshal(append([]vendor.Statement{}, c.Statements...))
		if err != nil {
			return err
		}
		hash, err := c.MatchHash()
		if err != nil {
			return err
		}
		var version, vector *string
		var score *float32
		if s := c.Score; s != nil {
			v := float32(s.Value)
			version, vector, score = &s.Version, &s.Vector, &v
		}
		makers, products := []string{}, []string{}
		about := c.Products()
		if c.Status != feed.Rejected {
			about = append(about, match.Noticed(c.ID)...)
		}
		for _, p := range about {
			makers, products = append(makers, p.Vendor), append(products, p.Name)
		}
		rows = append(rows, []any{c.ID, c.Published, c.Modified, c.Status, c.Description, version, score, vector,
			c.Severity(), append([]string{}, c.CWEs...), append([]string{}, c.Links...), json.RawMessage(raw), json.RawMessage(vendors), json.RawMessage(statements), hash, makers, products, json.RawMessage(named)})
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_nvd_incoming"}, incomingColumns, pgx.CopyFromRows(rows))
	return err
}

// Outcome says what came of new data.
type Outcome struct {
	Records int // in the new data
	// Changed is how many CVEs changed in a way that decides who has them, and matter for some
	// device.
	Changed int
	// Devices is how many devices will be looked at again.
	Devices int
	// Bulk says that it's too much to tell people about one by one.
	Bulk bool
}

// Finish applies a load that's complete.
func (c *Catalog) Finish(ctx context.Context, l *Load) (*Outcome, error) {
	if !l.Done() {
		return nil, errors.New("catalog: the load isn't complete")
	}
	var out *Outcome
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		if err := Lock(ctx, tx); err != nil {
			return err
		}
		var there bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vuln_nvd_load WHERE number = $1 AND next_index = $2)`, l.number, l.Next).Scan(&there); err != nil {
			return err
		}
		if !there {
			return ErrGone
		}
		if l.Again {
			// The data is as old as before, and nothing has happened to anybody's devices.
			var err error
			if out, err = c.applyIncoming(ctx, tx, false, true, vendor.Edition, time.Time{}, 0); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `DELETE FROM vuln_nvd_load`)
			return err
		}
		// What can be read now isn't in there any more, and a whole load starts from nothing.
		if _, err := tx.Exec(ctx, `
			UPDATE vuln_sources SET unread = ARRAY(
				SELECT unnest(l.unread) UNION SELECT u FROM unnest(vuln_sources.unread) AS u
				WHERE l.changed_from IS NOT NULL AND u NOT IN (SELECT cve_id FROM vuln_nvd_incoming) ORDER BY 1)
			FROM vuln_nvd_load l WHERE source = 'nvd'`); err != nil {
			return err
		}
		if err := keptUntil(ctx, tx, l.CompleteTo); err != nil {
			return err
		}
		var err error
		if out, err = c.applyIncoming(ctx, tx, l.Window == nil, l.Window == nil, vendor.Edition, l.CompleteTo, l.Total); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM vuln_nvd_load`)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: applying a load: %w", err)
	}
	return out, nil
}

// keptUntil notes that every CVE has its statements, up to the time that the data is from. Zero: they aren't there.
func keptUntil(ctx context.Context, tx pgx.Tx, asOf time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE vuln_sources SET kept_as_of = $1 WHERE source = 'nvd'`, orNull(asOf))
	return err
}

// ApplyAll replaces every CVE with those that next returns, until it returns none. s says how new they are where
// they're from, how many there are, and whether they have their statements.
func (c *Catalog) ApplyAll(ctx context.Context, s Source, next func() ([]feed.CVE, error)) (*Outcome, error) {
	var out *Outcome
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		first, err := c.replaceable(ctx, tx, NVD, s.Records, s.AsOf)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_load`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_incoming`); err != nil {
			return err
		}
		for {
			cves, err := next()
			if err != nil {
				return err
			}
			if len(cves) == 0 {
				break
			}
			if err := addIncoming(ctx, tx, cves); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE vuln_sources SET unread = $1 WHERE source = 'nvd'`, append([]string{}, s.Unread...)); err != nil {
			return err
		}
		kept := s.AsOf
		if !s.Kept {
			kept = time.Time{}
		}
		if err := keptUntil(ctx, tx, kept); err != nil {
			return err
		}
		out, err = c.applyIncoming(ctx, tx, true, first, s.Version, s.AsOf, s.Records)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: applying CVEs: %w", err)
	}
	return out, nil
}

// applyIncoming puts the waiting records in place. everything says that there should be all CVEs
// among them, and first that there were none before, or that what changes isn't news for another reason. expected is
// how many the source said there are. If asOf is zero, the data is as old as it was.
func (c *Catalog) applyIncoming(ctx context.Context, tx pgx.Tx, everything, first bool, version string, asOf time.Time, expected int) (*Outcome, error) {
	out := &Outcome{}
	var have int
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM vuln_nvd_incoming), (SELECT count(*) FROM vuln_cves)`).Scan(&out.Records, &have); err != nil {
		return nil, err
	}
	// Some can't be read, and some are there twice, if the list has grown meanwhile. But not many.
	if float64(out.Records) < float64(expected)*(1-feed.MaxSkipped)-1 {
		return nil, refuse("there are %d CVEs, and there should be %d", out.Records, expected)
	}
	if everything {
		// It has to be promised, and to be there.
		if err := c.enough(NVD, min(expected, out.Records)); err != nil {
			return nil, err
		}
	}
	if everything && float64(out.Records) < float64(have)*(1-shrink) {
		return nil, refuse("there are only %d CVEs, after %d", out.Records, have)
	}
	if !c.older {
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_nvd_incoming i USING vuln_cves c WHERE c.cve_id = i.cve_id AND c.modified_at > i.modified_at`); err != nil {
			return nil, err
		}
	}

	// Whom it's about has to be known before the old products are gone.
	if err := tx.QueryRow(ctx, `
		WITH changed AS (
			SELECT i.cve_id FROM vuln_nvd_incoming i LEFT JOIN vuln_cves c USING (cve_id) WHERE c.match_hash IS DISTINCT FROM i.match_hash
		), about AS (
			SELECT i.cve_id, p.vendor, p.product FROM vuln_nvd_incoming i JOIN changed USING (cve_id), unnest(i.vendors, i.products) AS p (vendor, product)
			UNION SELECT cve_id, vendor, product FROM vuln_cve_products JOIN changed USING (cve_id)
		)
		SELECT count(DISTINCT cve_id) FROM about WHERE EXISTS (
			SELECT 1 FROM vuln_device_products d WHERE d.vendor = about.vendor AND d.product = about.product)`).Scan(&out.Changed); err != nil {
		return nil, err
	}
	out.Bulk = first || out.Changed > c.cfg.Bulk
	// Which CVEs they are only matters if there are few. Leaving them out makes the first load much faster.
	rematch, err := devicesOf(ctx, tx, `
		WITH changed AS (
			SELECT i.cve_id FROM vuln_nvd_incoming i LEFT JOIN vuln_cves c USING (cve_id) WHERE c.match_hash IS DISTINCT FROM i.match_hash
		), about AS (
			SELECT CASE WHEN NOT $1::boolean THEN cve_id END AS cve_id, p.vendor, p.product
				FROM vuln_nvd_incoming i JOIN changed USING (cve_id), unnest(i.vendors, i.products) AS p (vendor, product)
			UNION SELECT CASE WHEN NOT $1::boolean THEN cve_id END, vendor, product FROM vuln_cve_products JOIN changed USING (cve_id)
		)
		SELECT d.org_id, d.device_id, coalesce(array_agg(DISTINCT about.cve_id) FILTER (WHERE about.cve_id IS NOT NULL), '{}')
		FROM vuln_device_products d JOIN about USING (vendor, product) GROUP BY 1, 2`, out.Bulk)
	if err != nil {
		return nil, err
	}
	var fresh []device
	if everything && out.Bulk {
		if fresh, err = c.publishedSince(ctx, tx); err != nil {
			return nil, err
		}
	}
	shown, err := devicesOf(ctx, tx, `
		WITH changed AS (
			SELECT i.cve_id FROM vuln_nvd_incoming i JOIN vuln_cves c USING (cve_id)
			WHERE (c.cvss, c.severity) IS DISTINCT FROM (i.cvss, i.severity)
		)
		`+devicesWith)
	if err != nil {
		return nil, err
	}

	// Those that attackers use, and that name software of a device since now.
	named, err := devicesOf(ctx, tx, `
		WITH changed AS (
			SELECT i.cve_id, n.vendor, n.product FROM vuln_kev k JOIN vuln_nvd_incoming i USING (cve_id), jsonb_to_recordset(i.named) AS n (vendor text, product text)
			WHERE NOT EXISTS (SELECT 1 FROM vuln_cve_named o WHERE (o.vendor, o.product, o.cve_id) = (n.vendor, n.product, i.cve_id))
		)
		SELECT d.org_id, d.device_id, array_agg(DISTINCT changed.cve_id) FROM changed JOIN vuln_device_products d USING (vendor, product) GROUP BY 1, 2`)
	if err != nil {
		return nil, err
	}

	for _, sql := range []string{
		`DELETE FROM vuln_cve_products p USING vuln_nvd_incoming i, vuln_cves c
			WHERE p.cve_id = i.cve_id AND c.cve_id = i.cve_id AND c.match_hash <> i.match_hash`,
		`INSERT INTO vuln_cves (` + cveColumns + `) SELECT ` + cveColumns + ` FROM vuln_nvd_incoming
			ON CONFLICT (cve_id) DO UPDATE SET ` + cveUpdates,
		`INSERT INTO vuln_cve_products (vendor, product, cve_id)
			SELECT p.vendor, p.product, i.cve_id FROM vuln_nvd_incoming i, unnest(i.vendors, i.products) AS p (vendor, product) ON CONFLICT DO NOTHING`,
		// These only say what somebody can't tell yet. No device is compared for that: its page asks. Only if attackers use
		// one, it's looked at.
		`DELETE FROM vuln_cve_named n USING vuln_nvd_incoming i WHERE n.cve_id = i.cve_id`,
		`INSERT INTO vuln_cve_named (vendor, product, cve_id, says)
			SELECT n.vendor, n.product, i.cve_id, coalesce(n.says, '') FROM vuln_nvd_incoming i, jsonb_to_recordset(i.named) AS n (vendor text, product text, says text)`,
		`DELETE FROM vuln_nvd_incoming`,
	} {
		if _, err := tx.Exec(ctx, sql); err != nil {
			return nil, err
		}
	}
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM vuln_cves`).Scan(&total); err != nil {
		return nil, err
	}
	if asOf.IsZero() {
		if _, err := tx.Exec(ctx, `UPDATE vuln_sources SET version = $1 WHERE source = 'nvd'`, version); err != nil {
			return nil, err
		}
	} else if err := c.applied(ctx, tx, NVD, version, asOf, total); err != nil {
		return nil, err
	}
	if err := announce(ctx, tx, fresh); err != nil {
		return nil, err
	}
	about := map[[2]string]bool{}
	for _, list := range []struct {
		devices          []device
		rematch, reindex bool
	}{{rematch, true, false}, {shown, false, true}, {named, false, true}} {
		for _, d := range list.devices {
			about[[2]string{d.org, d.id}] = true
		}
		if err := enqueue(ctx, tx, list.devices, list.rematch, list.reindex, out.Bulk); err != nil {
			return nil, err
		}
	}
	out.Devices = len(about)
	return out, nil
}

// publishedSince returns the devices that a waiting CVE matters for which was published after the data that's here, and
// isn't in it. When everything is replaced, most of what changes has happened to nobody's devices, and goes into a digest.
// These are news all the same. If they're more than would be told one by one otherwise, or if there's no data yet, there are none.
func (c *Catalog) publishedSince(ctx context.Context, tx pgx.Tx) ([]device, error) {
	devices, err := devicesOf(ctx, tx, `
		SELECT d.org_id, d.device_id, array_agg(DISTINCT i.cve_id)
		FROM vuln_sources s JOIN vuln_nvd_incoming i ON i.published_at > s.as_of - make_interval(secs => $1)
			CROSS JOIN LATERAL unnest(i.vendors, i.products) AS p (vendor, product)
			JOIN vuln_device_products d ON d.vendor = p.vendor AND d.product = p.product
		WHERE s.source = 'nvd' AND NOT EXISTS (SELECT 1 FROM vuln_cves c WHERE c.cve_id = i.cve_id) GROUP BY 1, 2`, overlap.Seconds())
	if err != nil {
		return nil, err
	}
	cves := map[string]bool{}
	for _, d := range devices {
		for _, cve := range d.cves {
			cves[cve] = true
		}
	}
	if len(cves) > c.cfg.Bulk {
		return nil, nil
	}
	return devices, nil
}

var cveColumns, cveUpdates = func() (string, string) {
	columns := slices.DeleteFunc(slices.Clone(incomingColumns), func(c string) bool { return c == "vendors" || c == "products" || c == "named" })
	var updates []string
	for _, c := range columns[1:] {
		updates = append(updates, c+" = EXCLUDED."+c)
	}
	return strings.Join(columns, ", "), strings.Join(updates, ", ")
}()

// device is one of an organization's, and the CVEs that it's about.
type device struct {
	org, id string
	cves    []string
}

// devicesWith selects the devices with a match for one of the CVEs in "changed".
const devicesWith = `SELECT org_id, device_id, array_agg(DISTINCT cve_id) FROM (
	SELECT h.org_id, h.device_id, m.cve_id FROM changed JOIN vuln_matches m USING (cve_id)
	JOIN active_services s USING (org_id, address_space_id, ip, transport, port)
	JOIN live_service_holders h USING (org_id, address_space_id, ip, generation)
	UNION ALL
	SELECT m.org_id, m.device_id, m.cve_id FROM changed JOIN active_device_vulns m USING (cve_id)
) all_matches GROUP BY 1, 2`

func devicesOf(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]device, error) {
	rows, _ := tx.Query(ctx, sql, args...)
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (d device, err error) { return d, row.Scan(&d.org, &d.id, &d.cves) })
}

// enqueue puts devices in the queue. rematch says to compare them again, and reindex that something else has
// changed that shows. bulk says that they're there because of a bulk change. Otherwise, the CVEs are news.
//
// It has to come last in a transaction. Whoever changes one of these devices' services waits until it
// ends, and the first load takes a minute to write.
func enqueue(ctx context.Context, tx pgx.Tx, devices []device, rematch, reindex, bulk bool) error {
	orgs, ids := make([]string, len(devices)), make([]string, len(devices))
	for i, d := range devices {
		orgs[i], ids[i] = d.org, d.id
	}
	if !bulk {
		if err := announce(ctx, tx, devices); err != nil {
			return err
		}
	}
	// A merged device's products and matches are still there until somebody looks at the other one.
	_, err := tx.Exec(ctx, `
		INSERT INTO vuln_queue AS q (org_id, device_id, rematch, reindex, baseline)
		SELECT DISTINCT d.org_id, coalesce(a.new_device_id, d.id), $3::boolean, $4::boolean, $5::boolean FROM unnest($1::text[], $2::text[]) AS d (org_id, id)
		LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.id ORDER BY 1, 2
		ON CONFLICT (org_id, device_id) DO UPDATE SET rematch = q.rematch OR EXCLUDED.rematch, reindex = q.reindex OR EXCLUDED.reindex,
			baseline = q.baseline OR EXCLUDED.baseline, stamp = EXCLUDED.stamp`, orgs, ids, rematch, reindex, bulk)
	return err
}

// announce is Announce for each device's CVEs.
func announce(ctx context.Context, tx pgx.Tx, devices []device) error {
	var orgs, ids, cves []string
	for _, d := range devices {
		for _, cve := range d.cves {
			orgs, ids, cves = append(orgs, d.org), append(ids, d.id), append(cves, cve)
		}
	}
	return Announce(ctx, tx, orgs, ids, cves)
}

// Announce notes that something has happened to a CVE that matters for a device, one of each at a time. So it
// stays news even if the device is in the queue for a bulk change as well. The device has to be put in the
// queue after that.
func Announce(ctx context.Context, tx pgx.Tx, orgs, devices, cves []string) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO vuln_news AS n (org_id, device_id, what)
		SELECT DISTINCT d.org_id, coalesce(a.new_device_id, d.id), d.cve_id FROM unnest($1::text[], $2::text[], $3::text[]) AS d (org_id, id, cve_id)
		LEFT JOIN device_aliases a ON a.org_id = d.org_id AND a.old_device_id = d.id ORDER BY 1, 2, 3
		ON CONFLICT (org_id, device_id, what) DO UPDATE SET stamp = EXCLUDED.stamp`, orgs, devices, cves); err != nil {
		return fmt.Errorf("noting what's news: %w", err)
	}
	return nil
}

// ApplyKEV replaces the catalog of exploited vulnerabilities.
func (c *Catalog) ApplyKEV(ctx context.Context, k *feed.KEV) (*Outcome, error) {
	if err := k.Check(); err != nil {
		return nil, refuse("%v", err)
	}
	n := len(k.Entries)
	ids, names, actions := make([]string, n), make([]string, n), make([]string, n)
	added, due, ransomware := make([]time.Time, n), make([]*time.Time, n), make([]bool, n)
	for i, e := range k.Entries {
		ids[i], names[i], actions[i], added[i], due[i], ransomware[i] = e.ID, e.Name, e.Action, e.Added, orNull(e.Due), e.Ransomware
	}
	var out *Outcome
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		out = &Outcome{Records: n}
		first, err := c.replaceable(ctx, tx, Exploited, n, k.Released)
		if err != nil {
			return err
		}
		// Only whether a CVE is in it shows anywhere but on its own page.
		rows, _ := tx.Query(ctx, `
			SELECT n.cve_id FROM unnest($1::text[]) AS n (cve_id) WHERE NOT EXISTS (SELECT 1 FROM vuln_kev k WHERE k.cve_id = n.cve_id)
			UNION ALL SELECT cve_id FROM vuln_kev WHERE cve_id <> ALL ($1)`, ids)
		changed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vuln_kev WHERE cve_id <> ALL ($1)`, ids); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO vuln_kev (cve_id, name, added_on, due_on, action, ransomware)
			SELECT * FROM unnest($1::text[], $2::text[], $3::date[], $4::date[], $5::text[], $6::boolean[])
			ON CONFLICT (cve_id) DO UPDATE SET name = EXCLUDED.name, added_on = EXCLUDED.added_on, due_on = EXCLUDED.due_on,
				action = EXCLUDED.action, ransomware = EXCLUDED.ransomware`, ids, names, added, due, actions, ransomware); err != nil {
			return err
		}
		if err := c.applied(ctx, tx, Exploited, k.Version, k.Released, n); err != nil {
			return err
		}
		// Those that nobody has repaired are likely once they're in the catalog, and only possible before that.
		return c.enqueueChanged(ctx, tx, changed, true, first, out)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: applying the KEV catalog: %w", err)
	}
	return out, nil
}

// replaceable takes the lock, and checks new data of a source against what's there. first says
// that there's nothing yet.
func (c *Catalog) replaceable(ctx context.Context, tx pgx.Tx, source string, records int, asOf time.Time) (first bool, err error) {
	lock := Lock
	if source == Support {
		lock = LockSupport
	}
	if err := lock(ctx, tx); err != nil {
		return false, err
	}
	var had int
	var before *time.Time
	if err := tx.QueryRow(ctx, `SELECT records, as_of FROM vuln_sources WHERE source = $1`, source).Scan(&had, &before); err != nil {
		return false, err
	}
	if err := c.enough(source, records); err != nil {
		return false, err
	}
	latest := c.cfg.Now().Add(Ahead)
	if asOf.After(latest) {
		return false, refuse("it's from %s, which is in the future; is this machine's clock right?", asOf.Format(time.DateOnly))
	}
	switch {
	case before == nil:
		return true, nil
	case asOf.Before(*before) && !c.older && !before.After(latest): // or else somebody's clock was wrong
		return false, refuse("it's from %s, and there's data from %s", asOf.Format(time.DateOnly), before.UTC().Format(time.DateOnly))
	case float64(records) < float64(had)*(1-shrink):
		return false, refuse("it has only %d records, after %d", records, had)
	}
	return false, nil
}

// enqueueChanged has the devices shown again that have one of these CVEs, and maybe compared again.
func (c *Catalog) enqueueChanged(ctx context.Context, tx pgx.Tx, cves []string, rematch, bulk bool, out *Outcome) error {
	if len(cves) == 0 {
		return nil
	}
	// Who has software that a CVE only names hears of it once attackers use that.
	const byName = `FROM vuln_cve_named n JOIN vuln_device_products d USING (vendor, product) WHERE n.cve_id = ANY ($1)`
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT cve_id) FROM (SELECT cve_id FROM vuln_matches WHERE cve_id = ANY ($1)
		UNION ALL SELECT cve_id FROM vuln_device_matches WHERE cve_id = ANY ($1)
		UNION ALL SELECT n.cve_id `+byName+` AND $2) x`, cves, rematch).Scan(&out.Changed); err != nil {
		return err
	}
	out.Bulk = bulk || out.Changed > c.cfg.Bulk
	devices, err := devicesOf(ctx, tx, `WITH changed AS (SELECT unnest($1::text[]) AS cve_id) `+devicesWith, cves)
	if err != nil {
		return err
	}
	about := map[[2]string]bool{}
	for _, d := range devices {
		about[[2]string{d.org, d.id}] = true
	}
	if rematch {
		named, err := devicesOf(ctx, tx, `SELECT d.org_id, d.device_id, array_agg(DISTINCT n.cve_id) `+byName+` GROUP BY 1, 2`, cves)
		if err != nil {
			return err
		}
		for _, d := range named {
			about[[2]string{d.org, d.id}] = true
		}
		if err := enqueue(ctx, tx, named, false, true, out.Bulk); err != nil {
			return err
		}
	}
	out.Devices = len(about)
	return enqueue(ctx, tx, devices, rematch, true, out.Bulk)
}

// ApplyEPSS brings the scores up to date. It writes only those that have moved by at least a
// hundredth, or across the alarm threshold. Otherwise nearly every device would have to be indexed
// again every day.
func (c *Catalog) ApplyEPSS(ctx context.Context, e *feed.EPSS) (*Outcome, error) {
	if err := e.Check(); err != nil {
		return nil, refuse("%v", err)
	}
	n := len(e.Scores)
	ids, scores, percentiles := make([]string, n), make([]float32, n), make([]float32, n)
	for i, s := range e.Scores {
		ids[i], scores[i], percentiles[i] = s.ID, s.Score, s.Percentile
	}
	var out *Outcome
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		out = &Outcome{Records: n}
		first, err := c.replaceable(ctx, tx, Scores, n, e.Day)
		if err != nil {
			return err
		}
		var model string
		if err := tx.QueryRow(ctx, `SELECT version FROM vuln_sources WHERE source = 'epss'`).Scan(&model); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `
			WITH new AS (SELECT * FROM unnest($1::text[], $2::real[], $3::real[]) AS n (cve_id, score, percentile)),
			gone AS (DELETE FROM vuln_epss o WHERE NOT EXISTS (SELECT 1 FROM new WHERE new.cve_id = o.cve_id) RETURNING cve_id),
			written AS (
				INSERT INTO vuln_epss AS o (cve_id, score, percentile) SELECT * FROM new
				ON CONFLICT (cve_id) DO UPDATE SET score = EXCLUDED.score, percentile = EXCLUDED.percentile
				WHERE abs(o.score - EXCLUDED.score) >= $4::real OR (o.score >= $5::real) <> (EXCLUDED.score >= $5::real)
				RETURNING cve_id)
			SELECT cve_id FROM gone UNION ALL SELECT cve_id FROM written`, ids, scores, percentiles, float32(noise), c.cfg.Alarm)
		changed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if err := c.applied(ctx, tx, Scores, e.Model, e.Day, n); err != nil {
			return err
		}
		return c.enqueueChanged(ctx, tx, changed, false, first || model != e.Model, out)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: applying the EPSS scores: %w", err)
	}
	return out, nil
}

// ApplySupport replaces one complete snapshot. A date correction, including a
// withdrawn date, only needs a fresh search document. It never creates news.
func (c *Catalog) ApplySupport(ctx context.Context, s *feed.Support) (*Outcome, error) {
	if err := s.Check(); err != nil {
		return nil, refuse("%v", err)
	}
	out := &Outcome{Records: len(s.Cycles)}
	data, err := json.Marshal(s.Cycles)
	if err != nil {
		return nil, err
	}
	err = pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		if _, err := c.replaceable(ctx, tx, Support, out.Records, s.Generated); err != nil {
			return err
		}
		before, err := indexedDates(ctx, tx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM vuln_support"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO vuln_support SELECT x->>'Product',x->>'Name',x FROM jsonb_array_elements($1) x`, data); err != nil {
			return err
		}
		after, err := indexedDates(ctx, tx)
		if err != nil {
			return err
		}
		for key, date := range after {
			if before[key] == date {
				delete(before, key)
			} else {
				before[key] = date
			}
		}
		// What remains is new, changed or withdrawn. Lock live devices in queue order.
		orgs, ids := make([]string, 0, len(before)), make([]string, 0, len(before))
		for key := range before {
			orgs = append(orgs, key.org)
			ids = append(ids, key.id)
		}
		queued, err := tx.Exec(ctx, `
        WITH live AS (
            SELECT d.org_id,d.device_id FROM unnest($1::text[],$2::text[]) k(org_id,device_id)
            JOIN devices d USING(org_id,device_id)
            WHERE d.status NOT IN ('merged','retired') ORDER BY 1,2 FOR KEY SHARE OF d
        )
        INSERT INTO vuln_queue (org_id,device_id,rematch,reindex,baseline)
        SELECT org_id,device_id,false,true,false FROM live ORDER BY 1,2
        ON CONFLICT (org_id,device_id) DO UPDATE SET reindex=true,stamp=excluded.stamp`, orgs, ids)
		if err != nil {
			return err
		}
		out.Devices = int(queued.RowsAffected())
		return c.applied(ctx, tx, Support, s.Version, s.Generated, out.Records)
	})
	return out, err
}

type supportKey struct{ org, id string }
type dates struct{ regular, end string }

// Only certain dates are indexed. A changed flag or an earlier edition's
// date that leaves the last deadline unchanged requires no new document.
func indexedDates(ctx context.Context, tx pgx.Tx) (map[supportKey]dates, error) {
	rows, err := tx.Query(ctx, `SELECT org_id, device_id, coalesce(regular::text,''), ends::text FROM device_support WHERE NOT probable`)
	if err != nil {
		return nil, err
	}
	out := map[supportKey]dates{}
	var k supportKey
	var d dates
	_, err = pgx.ForEachRow(rows, []any{&k.org, &k.id, &d.regular, &d.end}, func() error { out[k] = d; return nil })
	return out, err
}

// ApplyDistroFixes replaces the package-level repair verdicts for one distribution (or for the
// releases listed in f.Releases). Devices with affected products are queued for re-matching; the
// first load or a large change counts as bulk so nothing floods alerts.
func (c *Catalog) ApplyDistroFixes(ctx context.Context, f *feed.DistroFixes) (*Outcome, error) {
	if err := f.Check(); err != nil {
		return nil, refuse("%v", err)
	}
	n := len(f.Entries)
	releases, pkgs, cves, statuses, fixed := make([]string, n), make([]string, n), make([]string, n), make([]string, n), make([]string, n)
	products := map[cpe.Product]bool{}
	for i, e := range f.Entries {
		releases[i], pkgs[i], cves[i], statuses[i], fixed[i] = e.Release, e.Package, e.CVE, e.Status, e.FixedVersion
		if p := (cpe.DistroKey{Distro: f.Distro, Release: e.Release, Package: e.Package}).Product(); p.Name != "" {
			products[p] = true
		}
	}
	var out *Outcome
	err := pgx.BeginFunc(ctx, c.db, func(tx pgx.Tx) error {
		kept := 0
		if len(f.Releases) > 0 {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM vuln_distro_fixes WHERE distro = $1 AND release <> ALL ($2)`, f.Distro, f.Releases).Scan(&kept); err != nil {
				return err
			}
		}
		total := kept + n
		out = &Outcome{Records: total}
		first, err := c.replaceable(ctx, tx, f.Distro, total, f.AsOf)
		if err != nil {
			return err
		}
		scope := len(f.Releases) > 0
		rows, _ := tx.Query(ctx, `
			WITH incoming AS (
				SELECT * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::text[]) AS n (release, package, cve_id, status, fixed_version)
			),
			gone AS (
				DELETE FROM vuln_distro_fixes o
				WHERE o.distro = $1 AND (NOT $7::boolean OR o.release = ANY ($8::text[]))
					AND NOT EXISTS (SELECT 1 FROM incoming i WHERE (i.release, i.package, i.cve_id) = (o.release, o.package, o.cve_id))
				RETURNING o.cve_id
			),
			written AS (
				INSERT INTO vuln_distro_fixes AS o (distro, release, package, cve_id, status, fixed_version)
				SELECT $1, release, package, cve_id, status, fixed_version FROM incoming
				ON CONFLICT (distro, release, package, cve_id) DO UPDATE SET status = EXCLUDED.status, fixed_version = EXCLUDED.fixed_version
				WHERE o.status IS DISTINCT FROM EXCLUDED.status OR o.fixed_version IS DISTINCT FROM EXCLUDED.fixed_version
				RETURNING o.cve_id
			)
			SELECT DISTINCT cve_id FROM (SELECT cve_id FROM gone UNION ALL SELECT cve_id FROM written) u`,
			f.Distro, releases, pkgs, cves, statuses, fixed, scope, append([]string{}, f.Releases...))
		changed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if err := c.applied(ctx, tx, f.Distro, f.Version, f.AsOf, total); err != nil {
			return err
		}
		if len(changed) == 0 || len(products) == 0 {
			return nil
		}
		vendors, prodNames := make([]string, 0, len(products)), make([]string, 0, len(products))
		for p := range products {
			vendors, prodNames = append(vendors, p.Vendor), append(prodNames, p.Name)
		}
		var hasProduct bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (
				SELECT 1 FROM vuln_device_products d
				JOIN unnest($1::text[], $2::text[]) AS p (vendor, product) USING (vendor, product)
			)`, vendors, prodNames).Scan(&hasProduct); err != nil {
			return err
		}
		if !hasProduct {
			return nil
		}
		out.Changed = len(changed)
		out.Bulk = first || out.Changed > c.cfg.Bulk
		var devices []device
		if out.Bulk {
			devices, err = devicesOf(ctx, tx, `
				SELECT DISTINCT d.org_id, d.device_id, '{}'::text[]
				FROM vuln_device_products d
				JOIN unnest($1::text[], $2::text[]) AS p (vendor, product) USING (vendor, product)`, vendors, prodNames)
		} else {
			devices, err = devicesOf(ctx, tx, `
				SELECT DISTINCT d.org_id, d.device_id, $3::text[]
				FROM vuln_device_products d
				JOIN unnest($1::text[], $2::text[]) AS p (vendor, product) USING (vendor, product)`, vendors, prodNames, changed)
		}
		if err != nil {
			return err
		}
		out.Devices = len(devices)
		return enqueue(ctx, tx, devices, true, true, out.Bulk)
	})
	if err != nil {
		return nil, fmt.Errorf("catalog: applying %s package fixes: %w", f.Distro, err)
	}
	return out, nil
}
