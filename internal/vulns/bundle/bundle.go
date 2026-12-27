// Package bundle takes vulnerability data to installations without internet access, in a file.
//
// One that has access writes the file and signs it, and the other one only takes files that were
// signed with the key that it knows. A bundle is a tar archive with these files, in this order:
//
//	manifest.json   what's in it: see Manifest
//	manifest.sig    the Ed25519 signature of the manifest
//	nvd.jsonl.gz    every CVE, one JSON object on each line: feed.CVE
//	kev.json.gz     the KEV catalog: feed.KEV
//	epss.csv.gz     the EPSS scores, in FIRST's own format
//	support.json.gz optional system release dates in format 2: feed.Support
//	debian.json.gz  optional Debian package repairs in format 2: feed.DistroFixes
//	ubuntu.json.gz  optional Ubuntu package repairs in format 2: feed.DistroFixes
//
// Nothing in it is believed before the signature and the digests have been checked, and nothing is
// ever unpacked to a disk.
package bundle

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
)

// Manifest says what's in a bundle.
type Manifest struct {
	Format int `json:"format"` // 2
	// Sequence goes up from one bundle to the next.
	Sequence int64               `json:"sequence"`
	MadeAt   time.Time           `json:"made_at"`
	Sources  map[string]Source   `json:"sources"`
	Files    map[string]Contents `json:"files"`
}

// Source says how new the data of one source is.
type Source struct {
	Version string    `json:"version,omitempty"`
	AsOf    time.Time `json:"as_of"`
	Records int       `json:"records"`
	// Unread are the first of the CVEs that couldn't be read where this is from.
	Unread []string `json:"unread,omitempty"`
	// Statements says that every CVE has what vendors have written about it, and not only what came out of that.
	// Whoever imports it can then read it by other rules.
	Statements bool `json:"statements,omitempty"`
}

// Contents is what a file has to be.
type Contents struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

const (
	format       = 2
	manifestName = "manifest.json"
	signature    = "manifest.sig"

	// domain is in front of what's signed, so that the signature is good for nothing else.
	domain = "panoptes vulnerability bundle\n"

	maxManifest = 64 << 10
	maxUnread   = 1000     // CVEs, in the manifest
	maxLine     = 64 << 20 // of the CVEs
	batch       = 2000     // CVEs at a time
)

// part is one of the files with data.
type part struct {
	name, source string
	// maxSize and maxPlain are the most that it can have, compressed and not.
	maxSize, maxPlain int64
}

var parts = []part{
	{"nvd.jsonl.gz", catalog.NVD, 4 << 30, 32 << 30},
	{"kev.json.gz", catalog.Exploited, 64 << 20, 256 << 20},
	{"epss.csv.gz", catalog.Scores, 256 << 20, 1 << 30},
}

var (
	supportPart = part{"support.json.gz", catalog.Support, 8 << 20, 16 << 20}
	debianPart  = part{"debian.json.gz", catalog.Debian, 8 << 20, 64 << 20}
	ubuntuPart  = part{"ubuntu.json.gz", catalog.Ubuntu, 8 << 20, 64 << 20}
)

var optionalParts = []part{supportPart, debianPart, ubuntuPart}

func (m *Manifest) parts() []part {
	out := append([]part{}, parts...)
	for _, p := range optionalParts {
		if _, ok := m.Files[p.name]; ok {
			out = append(out, p)
		}
	}
	return out
}

func isOptionalSource(name string) bool {
	return name == catalog.Support || name == catalog.Debian || name == catalog.Ubuntu
}

// ErrEmpty means that there's no data to export yet.
var ErrEmpty = errors.New("bundle: there's no data from every source yet")

// Write writes everything that the catalog has to a file, signed with the key. The file is only
// there once it's complete. The directory needs room for it twice.
func Write(ctx context.Context, pool *pgxpool.Pool, key ed25519.PrivateKey, path string, now time.Time) (m *Manifest, err error) {
	dir, err := os.MkdirTemp(filepath.Dir(path), ".bundle-*")
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	m = &Manifest{Format: format, Sequence: now.Unix(), MadeAt: now.UTC().Truncate(time.Second), Sources: map[string]Source{}, Files: map[string]Contents{}}
	// Everything as it is at one moment.
	opts := pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}
	err = pgx.BeginTxFunc(ctx, pool, opts, func(tx pgx.Tx) error {
		have, err := catalog.Sources(ctx, tx)
		if err != nil {
			return err
		}
		for _, p := range append(append([]part{}, parts...), optionalParts...) {
			if isOptionalSource(p.source) && have[p.source].AsOf.IsZero() {
				continue
			}
			s := have[p.source]
			if s.AsOf.IsZero() {
				return ErrEmpty
			}
			records := 0
			c, err := pack(filepath.Join(dir, p.name), func(w io.Writer) (err error) {
				records, err = writers[p.source](ctx, tx, w, s)
				return err
			})
			if err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
			m.Files[p.name], m.Sources[p.source] = c, Source{Version: s.Version, AsOf: s.AsOf, Records: records, Unread: s.Unread[:min(len(s.Unread), maxUnread)], Statements: s.Kept && p.source == catalog.NVD}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}

	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	whole := filepath.Join(dir, "bundle.tar")
	if err := assemble(whole, dir, m, raw, ed25519.Sign(key, append([]byte(domain), raw...))); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if err := os.Rename(whole, path); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	return m, nil
}

// pack compresses what write writes into a file.
func pack(path string, write func(io.Writer) error) (c Contents, err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // in a directory of our own
	if err != nil {
		return c, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	digest := sha256.New()
	size := &counter{}
	z := gzip.NewWriter(io.MultiWriter(f, digest, size))
	b := bufio.NewWriterSize(z, 1<<16)
	if err := errors.Join(write(b), b.Flush(), z.Close()); err != nil {
		return c, err
	}
	return Contents{Size: size.n, SHA256: hex.EncodeToString(digest.Sum(nil))}, nil
}

type counter struct{ n int64 }

func (c *counter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

func assemble(path, dir string, m *Manifest, manifest, sig []byte) (err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) //nolint:gosec // everybody may read it
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	t := tar.NewWriter(f)
	add := func(name string, size int64, from io.Reader) error {
		if err := t.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o644, ModTime: m.MadeAt, Format: tar.FormatPAX}); err != nil {
			return err
		}
		_, err := io.Copy(t, from)
		return err
	}
	if err := errors.Join(add(manifestName, int64(len(manifest)), newReader(manifest)), add(signature, int64(len(sig)), newReader(sig))); err != nil {
		return err
	}
	for _, p := range m.parts() {
		from, err := os.Open(filepath.Join(dir, p.name)) //nolint:gosec // in a directory of our own
		if err != nil {
			return err
		}
		if err := errors.Join(add(p.name, m.Files[p.name].Size, from), from.Close()); err != nil {
			return err
		}
	}
	return errors.Join(t.Close(), f.Sync())
}

// writers write the data of each source, and return how many records that is.
var writers = map[string]func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error){
	catalog.Support: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		snapshot := feed.Support{Version: s.Version, Generated: s.AsOf, License: feed.SupportLicense}
		rows, err := tx.Query(ctx, "SELECT data FROM vuln_support ORDER BY product,cycle")
		if err != nil {
			return 0, err
		}
		snapshot.Cycles, err = pgx.CollectRows(rows, pgx.RowTo[feed.Cycle])
		if err != nil {
			return 0, err
		}
		return len(snapshot.Cycles), json.NewEncoder(w).Encode(snapshot)
	},
	catalog.Debian: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		return writeDistroFixes(ctx, tx, w, catalog.Debian, "", s)
	},
	catalog.Ubuntu: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		return writeDistroFixes(ctx, tx, w, catalog.Ubuntu, feed.UbuntuLicense, s)
	},
	catalog.NVD: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		n := 0
		e := json.NewEncoder(w)
		e.SetEscapeHTML(false)
		return n, catalog.CVEs(ctx, tx, nil, func(c *feed.CVE) error {
			if !s.Kept {
				c.Statements = nil // some have them, and some don't
			}
			n++
			return e.Encode(c)
		})
	},
	catalog.Exploited: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		k := &feed.KEV{Version: s.Version, Released: s.AsOf}
		rows, _ := tx.Query(ctx, `SELECT cve_id, name, added_on, due_on, action, ransomware FROM vuln_kev ORDER BY cve_id`)
		var err error
		k.Entries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (e feed.Exploit, err error) {
			var due *time.Time
			err = row.Scan(&e.ID, &e.Name, &e.Added, &due, &e.Action, &e.Ransomware)
			if due != nil {
				e.Due = *due
			}
			return e, err
		})
		if err != nil {
			return 0, err
		}
		return len(k.Entries), json.NewEncoder(w).Encode(k)
	},
	catalog.Scores: func(ctx context.Context, tx pgx.Tx, w io.Writer, s catalog.Source) (int, error) {
		if _, err := fmt.Fprintf(w, "#model_version:%s,score_date:%s\ncve,epss,percentile\n", s.Version, s.AsOf.UTC().Format(time.RFC3339)); err != nil {
			return 0, err
		}
		rows, _ := tx.Query(ctx, `SELECT cve_id, score, percentile FROM vuln_epss ORDER BY cve_id`)
		n := 0
		var id string
		var score, percentile float32
		_, err := pgx.ForEachRow(rows, []any{&id, &score, &percentile}, func() error {
			n++
			_, err := fmt.Fprintf(w, "%s,%g,%g\n", id, score, percentile)
			return err
		})
		return n, err
	},
}

func writeDistroFixes(ctx context.Context, tx pgx.Tx, w io.Writer, distro, license string, s catalog.Source) (int, error) {
	snapshot := feed.DistroFixes{Distro: distro, Version: s.Version, AsOf: s.AsOf, License: license}
	rows, err := tx.Query(ctx, `SELECT release, package, cve_id, status, fixed_version FROM vuln_distro_fixes WHERE distro = $1 ORDER BY release, package, cve_id`, distro)
	if err != nil {
		return 0, err
	}
	snapshot.Entries, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (e feed.DistroFix, err error) {
		err = row.Scan(&e.Release, &e.Package, &e.CVE, &e.Status, &e.FixedVersion)
		return e, err
	})
	if err != nil {
		return 0, err
	}
	return len(snapshot.Entries), json.NewEncoder(w).Encode(snapshot)
}
