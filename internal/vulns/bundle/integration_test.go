//go:build integration

package bundle

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
)

func sample(t *testing.T, name string) *bytes.Reader {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "feed", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(b)
}

// filled returns a database with the samples of all three sources, loaded at some time.
func filled(t *testing.T, at time.Time) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.New(t).Vulndata(t)
	c := catalog.New(pool, catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}})
	page, err := feed.ReadPage(sample(t, "nvd.json"))
	if err != nil {
		t.Fatal(err)
	}
	vendors, err := feed.ReadPage(sample(t, "vendors.json"))
	if err != nil {
		t.Fatal(err)
	}
	page.CVEs, page.Total = append(page.CVEs, vendors.CVEs...), page.Total+vendors.Total
	k, err := feed.ReadKEV(sample(t, "kev.json"))
	if err != nil {
		t.Fatal(err)
	}
	e, err := feed.ReadEPSS(sample(t, "epss.csv"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := c.NextLoad(t.Context())
	if err == nil {
		l, err = c.Add(t.Context(), l, page)
	}
	if err == nil {
		_, err = c.Finish(t.Context(), l)
	}
	if err == nil {
		_, err = c.ApplyKEV(t.Context(), k)
	}
	if err == nil {
		_, err = c.ApplyEPSS(t.Context(), e)
	}
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func dump(t *testing.T, pool *pgxpool.Pool) []string {
	t.Helper()
	var all []string
	for _, sql := range []string{
		`SELECT source, version, as_of::text, records, coalesce(kept_as_of = as_of, false) FROM vuln_sources ORDER BY source`,
		`SELECT cve_id, published_at::text, modified_at::text, status, description, cvss_version, cvss::text, cvss_vector, severity, cwes, links, configurations::text, vendor_configurations::text, statements::text, encode(match_hash, 'hex')
			FROM vuln_cves ORDER BY cve_id`,
		`SELECT vendor, product, cve_id FROM vuln_cve_products ORDER BY 1, 2, 3`,
		`SELECT vendor, product, cve_id, says FROM vuln_cve_named ORDER BY 1, 2, 3`,
		`SELECT cve_id, name, added_on::text, due_on::text, action, ransomware FROM vuln_kev ORDER BY cve_id`,
		`SELECT cve_id, score::text, percentile::text FROM vuln_epss ORDER BY cve_id`,
	} {
		rows, _ := pool.Query(t.Context(), sql)
		list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
			values, err := row.Values()
			return fmt.Sprint(values), err
		})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, list...)
	}
	return all
}

func write(t *testing.T, pool *pgxpool.Pool, at time.Time) *bytes.Reader {
	t.Helper()
	path := filepath.Join(t.TempDir(), "bundle.tar")
	if _, err := Write(t.Context(), pool, trusted, path, at); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if left, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".bundle-*")); err != nil || len(left) > 0 {
		t.Errorf("it leaves %q behind (%v)", left, err)
	}
	return bytes.NewReader(b)
}

func TestIntegrationExportAndImport(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	first := write(t, from, at)

	to := dbtest.New(t).Vulndata(t)
	c := catalog.New(to, catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}})
	take := func(b *bytes.Reader, older bool) error {
		_, err := Import(t.Context(), to, c, b, public(trusted), older, at)
		return err
	}
	if err := take(first, false); err != nil {
		t.Fatal(err)
	}
	want := dump(t, from)
	if got := dump(t, to); !slices.Equal(got, want) {
		t.Errorf("the data isn't the same:\n got %.3000q\nwant %.3000q", got, want)
	}
	if err := take(first, false); err != nil {
		t.Errorf("the same bundle once more: %v", err)
	}
	// What's exported from there is the same again.
	if again := write(t, to, at); again.Size() != first.Size() {
		t.Errorf("a bundle of what was imported has %d bytes, and the first one has %d", again.Size(), first.Size())
	}

	// A newer one, with a change in it. Then the first is too old.
	if _, err := from.Exec(t.Context(), `UPDATE vuln_cves SET description = 'changed', modified_at = modified_at + interval '1 day' WHERE cve_id = 'CVE-2021-41773'`); err != nil {
		t.Fatal(err)
	}
	if err := take(write(t, from, at.Add(time.Hour)), false); err != nil {
		t.Fatal(err)
	}
	newer := dump(t, to)
	if slices.Equal(newer, want) {
		t.Error("a newer bundle changes nothing")
	}
	if err := take(first, false); !errors.Is(err, ErrOld) {
		t.Errorf("an older bundle: %v, want ErrOld", err)
	}
	if got := dump(t, to); !slices.Equal(got, newer) {
		t.Error("an older bundle that's refused changes something")
	}
	if err := take(first, true); err != nil {
		t.Fatalf("an older bundle that somebody insists on: %v", err)
	}
	if got := dump(t, to); !slices.Equal(got, want) {
		t.Error("an older bundle that somebody insists on isn't what's there afterwards")
	}
	// Newer data from elsewhere counts too, whatever the sequence says.
	if _, err := to.Exec(t.Context(), `UPDATE vuln_sources SET as_of = $1 WHERE source = 'kev'`, at); err != nil {
		t.Fatal(err)
	}
	if err := take(write(t, from, at.Add(2*time.Hour)), false); !errors.Is(err, ErrOld) {
		t.Errorf("a bundle with an older catalog: %v, want ErrOld", err)
	}

	// Somebody's clock was wrong: what's there is from 2030, or a bundle is.
	if _, err := to.Exec(t.Context(), `UPDATE vuln_sources SET as_of = '2030-01-01' WHERE source = 'kev'`); err != nil {
		t.Fatal(err)
	}
	if _, err := to.Exec(t.Context(), `UPDATE vuln_bundle SET sequence = $1`, at.AddDate(4, 0, 0).Unix()); err != nil {
		t.Fatal(err)
	}
	if err := take(write(t, from, at.Add(3*time.Hour)), false); err != nil {
		t.Errorf("a bundle after one from the future: %v", err)
	}
	if err := take(write(t, from, at.AddDate(0, 0, 2)), false); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Errorf("a bundle from the day after tomorrow: %v, want it refused", err)
	}
}

// The installation that a bundle is from can have older rules for what vendors write, or can be of a version that didn't
// keep it. In the first case, whoever imports it reads it by their own.
func TestIntegrationBundleByOtherRules(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	exec := func(sql string) {
		t.Helper()
		if _, err := from.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	// This one is from before the statements were kept, and the NVD hasn't had it since. What came out of them stays.
	exec(`UPDATE vuln_cves SET statements = '[]' WHERE cve_id = 'CVE-2026-137599'`)
	want := dump(t, from)
	if !slices.ContainsFunc(want, func(s string) bool { return strings.Contains(s, "CVE-2026-137599") && strings.Contains(s, "9.0.124") }) {
		t.Fatal("nothing has come out of the statements about CVE-2026-137599")
	}
	var statements int
	if err := from.QueryRow(t.Context(), `SELECT count(*) FROM vuln_cves WHERE statements <> '[]' AND vendor_configurations <> '[]'`).Scan(&statements); err != nil || statements < 10 {
		t.Fatalf("only %d samples have statements that can be read (%v)", statements, err)
	}
	exec(`UPDATE vuln_cves SET vendor_configurations = '[]' WHERE statements <> '[]'`)
	exec(`UPDATE vuln_sources SET version = 'older' WHERE source = 'nvd'`)
	// Another version may keep them in another form.
	exec(`UPDATE vuln_cves SET statements = jsonb_set(statements, '{0,vendor}', to_jsonb('  ' || (statements -> 0 ->> 'vendor') || ' ')) WHERE cve_id = 'CVE-2024-7347'`)
	take := func() (*pgxpool.Pool, map[string]catalog.Source) {
		t.Helper()
		to := dbtest.New(t).Vulndata(t)
		c := catalog.New(to, catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}})
		if _, err := Import(t.Context(), to, c, write(t, from, at), public(trusted), false, at); err != nil {
			t.Fatal(err)
		}
		have, err := c.Sources(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return to, have
	}
	to, _ := take()
	if got := dump(t, to); !slices.Equal(got, want) {
		t.Errorf("by its own rules, the data is something else:\n got %.3000q\nwant %.3000q", got, want)
	}

	exec(`UPDATE vuln_sources SET kept_as_of = NULL`)
	to, have := take()
	if s := have[catalog.NVD]; s.Kept || s.Version != "older" {
		t.Errorf("without statements, it's %+v", s)
	}
	if err := to.QueryRow(t.Context(), `SELECT count(*) FROM vuln_cves WHERE statements <> '[]'`).Scan(&statements); err != nil || statements != 0 {
		t.Errorf("a bundle that doesn't have all statements brings %d (%v)", statements, err)
	}
}

// Two imports at once take turns, and the older one notices that it's the older one by then.
func TestIntegrationTwoImports(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	if _, err := from.Exec(t.Context(), `UPDATE vuln_sources SET unread = '{CVE-2024-0001}' WHERE source = 'nvd'`); err != nil {
		t.Fatal(err)
	}
	b := write(t, from, at)
	to := dbtest.New(t).Vulndata(t)
	c := catalog.New(to, catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}})

	// A newer one is under way. It has the lock, and isn't done yet.
	newer, err := to.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = newer.Rollback(context.WithoutCancel(t.Context())) }()
	if err := catalog.Lock(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		_, err := Import(t.Context(), to, c, b, public(trusted), false, at)
		result <- err
	}()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		var waiting bool
		if err := to.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a USING (pid) WHERE NOT l.granted AND a.datname = current_database())`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the second import doesn't wait for the first")
		}
	}
	if _, err := newer.Exec(t.Context(), `INSERT INTO vuln_bundle (sequence, signed_by, imported_at) VALUES ($1, 'x', $2)`, at.Unix()+1, at); err != nil {
		t.Fatal(err)
	}
	if err := newer.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrOld) {
		t.Errorf("the older one ends with %v, want ErrOld", err)
	}

	// What couldn't be read where a bundle is from shows here too.
	if _, err := Import(t.Context(), to, c, b, public(trusted), true, at); err != nil {
		t.Fatal(err)
	}
	if s, err := c.Sources(t.Context()); err != nil || !slices.Equal(s[catalog.NVD].Unread, []string{"CVE-2024-0001"}) {
		t.Errorf("after an import, the unread ones are %q (%v)", s[catalog.NVD].Unread, err)
	}
}

// Random damage. Either the bundle is refused, and nothing of it is there afterwards, or it was in
// between the files, and the data is what was exported.
func TestIntegrationRandomDamage(t *testing.T) {
	t.Parallel()
	env := func(name string, def int) int {
		if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
			return n
		}
		return def
	}
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	whole := write(t, from, at)
	raw := make([]byte, whole.Size())
	if _, err := whole.ReadAt(raw, 0); err != nil {
		t.Fatal(err)
	}
	want := dump(t, from)
	to := dbtest.New(t).Vulndata(t)
	c := catalog.New(to, catalog.Config{Least: map[string]int{}})
	now := dump(t, to)
	refused := 0
	first := env("VULNS_SEED", 1)
	for seed := first; seed < first+env("VULNS_ROUNDS", 60); seed++ {
		rnd := rand.New(rand.NewPCG(uint64(seed), 0))
		b := bytes.Clone(raw)
		switch rnd.IntN(4) {
		case 0: // cut short
			b = b[:rnd.IntN(len(b))]
		case 1: // something is missing in the middle
			i := rnd.IntN(len(b))
			b = slices.Delete(b, i, min(len(b), i+1+rnd.IntN(1000)))
		default:
			b[rnd.IntN(len(b))] ^= byte(1 + rnd.IntN(255))
		}
		_, err := Import(t.Context(), to, c, bytes.NewReader(b), public(trusted), false, at)
		if err == nil {
			now = want
		} else {
			refused++
		}
		if got := dump(t, to); !slices.Equal(got, now) {
			t.Fatalf("failing seed: VULNS_SEED=%d VULNS_ROUNDS=1. Importing returns %v, and then there's %.500q", seed, err, got)
		}
	}
	if refused == 0 {
		t.Error("nothing was refused")
	}
}

func TestIntegrationNothingToExport(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "bundle.tar")
	if _, err := Write(t.Context(), dbtest.New(t).App, trusted, path, time.Now()); !errors.Is(err, ErrEmpty) {
		t.Errorf("without any data: %v, want ErrEmpty", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("there's a file all the same (%v)", err)
	}
}

func TestIntegrationOptionalSupport(t *testing.T) {
	at := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	cfg := catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}}
	without := write(t, from, at)
	date := "2024-06-20"
	if _, err := catalog.New(from, cfg).ApplySupport(t.Context(), &feed.Support{Generated: at, License: feed.SupportLicense, Version: "1.2.1", Cycles: []feed.Cycle{{Product: "example", Name: "9", EOL: &date, Extended: &date}}}); err != nil {
		t.Fatal(err)
	}
	to := dbtest.New(t).Vulndata(t)
	for _, b := range []*bytes.Reader{write(t, from, at), without} {
		if _, err := Import(t.Context(), to, catalog.New(to, cfg), b, public(trusted), false, at); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := to.QueryRow(t.Context(), "SELECT data->>'EOL' FROM vuln_support WHERE product='example' AND cycle='9'").Scan(&got); err != nil || got != date {
			t.Fatalf("%q %v", got, err)
		}
	}
}

func TestIntegrationOptionalDistroFixes(t *testing.T) {
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	from := filled(t, at)
	cfg := catalog.Config{Now: func() time.Time { return at }, Least: map[string]int{}}
	without := write(t, from, at)

	cat := catalog.New(from, cfg)
	if _, err := cat.ApplyDistroFixes(t.Context(), &feed.DistroFixes{
		Distro: catalog.Debian, Version: `"deb-v1"`, AsOf: at,
		Entries: []feed.DistroFix{
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.2p1-2+deb12u3"},
			{Release: "bookworm", Package: "openssh", CVE: "CVE-2999-0002", Status: feed.DistroNotAffected},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cat.ApplyDistroFixes(t.Context(), &feed.DistroFixes{
		Distro: catalog.Ubuntu, Version: `"ubu-v1"`, AsOf: at, License: feed.UbuntuLicense,
		Entries: []feed.DistroFix{
			{Release: "noble", Package: "openssh", CVE: "CVE-2999-0001", Status: feed.DistroFixed, FixedVersion: "1:9.6p1-3ubuntu13.3"},
		},
	}); err != nil {
		t.Fatal(err)
	}

	to := dbtest.New(t).Vulndata(t)
	// First import a bundle with distro fixes, then an older-style bundle without them (existing distro rows stay).
	for _, b := range []*bytes.Reader{write(t, from, at), without} {
		if _, err := Import(t.Context(), to, catalog.New(to, cfg), b, public(trusted), false, at); err != nil {
			t.Fatal(err)
		}
		var debVer, ubuVer string
		if err := to.QueryRow(t.Context(), `SELECT fixed_version FROM vuln_distro_fixes WHERE distro='debian' AND release='bookworm' AND package='openssh' AND cve_id='CVE-2999-0001'`).Scan(&debVer); err != nil || debVer != "1:9.2p1-2+deb12u3" {
			t.Fatalf("debian fixed_version = %q (%v)", debVer, err)
		}
		if err := to.QueryRow(t.Context(), `SELECT fixed_version FROM vuln_distro_fixes WHERE distro='ubuntu' AND release='noble' AND package='openssh' AND cve_id='CVE-2999-0001'`).Scan(&ubuVer); err != nil || ubuVer != "1:9.6p1-3ubuntu13.3" {
			t.Fatalf("ubuntu fixed_version = %q (%v)", ubuVer, err)
		}
	}
}
