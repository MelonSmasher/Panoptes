package bundle

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
	"github.com/melonsmasher/panoptes/internal/vulns/feed"
	"github.com/melonsmasher/panoptes/internal/vulns/vendor"
)

func newReader(b []byte) io.Reader { return bytes.NewReader(b) }

var (
	// ErrSignature means that nobody who's trusted has signed it.
	ErrSignature = errors.New("bundle: it isn't signed with the key that this installation trusts")
	// ErrDamaged means that a file isn't what the manifest says.
	ErrDamaged = errors.New("bundle: a file in it isn't what was signed")
	// ErrOld means that there's newer data already.
	ErrOld = errors.New("bundle: there's newer data here already")
)

// Verify checks a bundle's signature, and that every file in it is what was signed.
func Verify(r io.ReadSeeker, key ed25519.PublicKey) (*Manifest, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	t := tar.NewReader(r)
	raw, err := small(t, manifestName, maxManifest)
	if err != nil {
		return nil, err
	}
	sig, err := small(t, signature, ed25519.SignatureSize)
	if err != nil {
		return nil, err
	}
	// Before anybody looks at what the manifest says.
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, append([]byte(domain), raw...), sig) {
		return nil, ErrSignature
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("bundle: the manifest: %w", err)
	}
	if m.Format != 1 && m.Format != format {
		return nil, fmt.Errorf("bundle: it has the format %d, and this version of Panoptes reads %d", m.Format, format)
	}
	for _, p := range optionalParts {
		_, file := m.Files[p.name]
		_, source := m.Sources[p.source]
		if file != source || file && m.Format == 1 {
			return nil, ErrDamaged
		}
	}
	for _, p := range m.parts() {
		h, err := next(t, p.name, p.maxSize)
		if err != nil {
			return nil, err
		}
		digest := sha256.New()
		if _, err := io.Copy(digest, t); err != nil { //nolint:gosec // its size has been checked
			return nil, fmt.Errorf("bundle: %s: %w", p.name, err)
		}
		if want := m.Files[p.name]; h.Size != want.Size || hex.EncodeToString(digest.Sum(nil)) != want.SHA256 {
			return nil, fmt.Errorf("%w: %s", ErrDamaged, p.name)
		}
	}
	if _, err := t.Next(); !errors.Is(err, io.EOF) {
		return nil, errors.New("bundle: there's more in it than there should be")
	}
	return &m, nil
}

// next goes to the next file, which has to be this one. Anything but a plain file with exactly
// this name is refused, so there are no links and no paths to worry about.
func next(t *tar.Reader, name string, most int64) (*tar.Header, error) {
	h, err := t.Next()
	if err != nil {
		return nil, fmt.Errorf("bundle: looking for %s: %w", name, err)
	}
	if h.Typeflag != tar.TypeReg || h.Name != name {
		return nil, fmt.Errorf("bundle: there's %.100q where %s should be", h.Name, name)
	}
	if h.Size < 0 || h.Size > most {
		return nil, fmt.Errorf("bundle: %s is %d bytes long, and at most %d are all right", name, h.Size, most)
	}
	return h, nil
}

func small(t *tar.Reader, name string, most int64) ([]byte, error) {
	if _, err := next(t, name, most); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(t)
	if err != nil {
		return nil, fmt.Errorf("bundle: %s: %w", name, err)
	}
	return b, nil
}

// Import checks a bundle, and replaces the catalog's data with what's in it, in one transaction. It
// refuses one that's older than what's there, unless older is set.
func Import(ctx context.Context, pool *pgxpool.Pool, c *catalog.Catalog, r io.ReadSeeker, key ed25519.PublicKey, older bool, now time.Time) (*Manifest, error) {
	m, err := Verify(r, key)
	if err != nil {
		return nil, err
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		within := c.Within(tx, older)
		// Before looking at what's there: somebody else may be importing a newer one right now.
		if err := catalog.Lock(ctx, tx); err != nil {
			return err
		}
		if err := isNew(ctx, tx, m, older, now); err != nil {
			return err
		}
		t := tar.NewReader(r)
		for _, name := range []string{manifestName, signature} {
			if _, err := next(t, name, maxManifest); err != nil {
				return err
			}
		}
		for _, p := range m.parts() {
			// It's what was checked, unless somebody is changing the file right now. So check it
			// again on the way, and before anything is committed.
			if _, err := next(t, p.name, p.maxSize); err != nil {
				return err
			}
			digest := sha256.New()
			packed := io.TeeReader(t, digest)
			z, err := gzip.NewReader(packed)
			if err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
			if err := readers[p.source](ctx, within, feed.Limit(z, p.maxPlain), m.Sources[p.source]); err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
			if _, err := io.Copy(io.Discard, packed); err != nil {
				return fmt.Errorf("%s: %w", p.name, err)
			}
			if hex.EncodeToString(digest.Sum(nil)) != m.Files[p.name].SHA256 {
				return fmt.Errorf("%w: %s", ErrDamaged, p.name)
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO vuln_bundle (sequence, signed_by, imported_at) VALUES ($1, $2, $3)
			ON CONFLICT (single) DO UPDATE SET sequence = EXCLUDED.sequence, signed_by = EXCLUDED.signed_by, imported_at = EXCLUDED.imported_at`,
			m.Sequence, base64.StdEncoding.EncodeToString(key), now)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("bundle: importing: %w", err)
	}
	return m, nil
}

// isNew checks that a bundle isn't older than what's there. What's there and is from the future counts for
// nothing, because somebody's clock was wrong then.
func isNew(ctx context.Context, tx pgx.Tx, m *Manifest, older bool, now time.Time) error {
	latest := now.Add(catalog.Ahead)
	if m.MadeAt.After(latest) || time.Unix(m.Sequence, 0).After(latest) {
		return fmt.Errorf("it was made on %s, which is in the future; is this machine's clock right?", m.MadeAt.Format(time.DateOnly))
	}
	have, err := catalog.Sources(ctx, tx)
	if err != nil || older {
		return err
	}
	var last int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(sequence), 0) FROM vuln_bundle`).Scan(&last); err != nil {
		return err
	}
	if m.Sequence < last && !time.Unix(last, 0).After(latest) {
		return fmt.Errorf("%w: it's from %s", ErrOld, m.MadeAt.Format(time.DateOnly))
	}
	for name, s := range have {
		if _, ok := m.Sources[name]; !ok && isOptionalSource(name) {
			continue
		}
		if m.Sources[name].AsOf.Before(s.AsOf) && !s.AsOf.After(latest) {
			return fmt.Errorf("%w: its %s data is from %s, and there's some from %s", ErrOld, name, m.Sources[name].AsOf.Format(time.DateTime), s.AsOf.Format(time.DateTime))
		}
	}
	return nil
}

// readers apply the data of each source. Each has to read it to its end.
var readers = map[string]func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error{
	catalog.Support: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		var k feed.Support
		b, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		if err = json.Unmarshal(b, &k); err != nil {
			return err
		}
		if len(k.Cycles) != s.Records || !k.Generated.Equal(s.AsOf) || k.Version != s.Version {
			return ErrDamaged
		}
		_, err = c.ApplySupport(ctx, &k)
		return err
	},
	catalog.Debian: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		return readDistroFixes(ctx, c, r, catalog.Debian, s)
	},
	catalog.Ubuntu: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		return readDistroFixes(ctx, c, r, catalog.Ubuntu, s)
	},
	catalog.NVD: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		lines := bufio.NewScanner(r)
		lines.Buffer(make([]byte, 0, 1<<20), maxLine)
		n := 0
		of := catalog.Source{Version: s.Version, AsOf: s.AsOf, Records: s.Records, Unread: s.Unread, Kept: s.Statements}
		// Whoever wrote it may have had other rules or names. This installation goes by its own.
		again := s.Statements && s.Version != vendor.Edition
		if again {
			of.Version = vendor.Edition
		}
		_, err := c.ApplyAll(ctx, of, func() ([]feed.CVE, error) {
			var list []feed.CVE
			for len(list) < batch && lines.Scan() {
				var cve feed.CVE
				if err := json.Unmarshal(lines.Bytes(), &cve); err != nil {
					return nil, fmt.Errorf("line %d: %w", n+1, err)
				}
				// Another version can keep them in another form. That's no reason to refuse a bundle.
				cve.Keep()
				if err := cve.Check(); err != nil {
					return nil, fmt.Errorf("line %d: %w", n+1, err)
				}
				// Without any, the NVD doesn't have the CVE any more, or nobody could read it. What came out of them once stays.
				if again && len(cve.Statements) > 0 {
					cve.Read()
				}
				n++
				list = append(list, cve)
			}
			if err := lines.Err(); err != nil {
				return nil, err
			}
			if len(list) == 0 && n != s.Records {
				return nil, fmt.Errorf("%w: there are %d CVEs, and the manifest says %d", ErrDamaged, n, s.Records)
			}
			return list, nil
		})
		return err
	},
	catalog.Exploited: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		var k feed.KEV
		if err := json.NewDecoder(r).Decode(&k); err != nil {
			return err
		}
		if len(k.Entries) != s.Records || !k.Released.Equal(s.AsOf) {
			return fmt.Errorf("%w: it isn't the catalog that the manifest says", ErrDamaged)
		}
		_, err := c.ApplyKEV(ctx, &k)
		return err
	},
	catalog.Scores: func(ctx context.Context, c *catalog.Catalog, r io.Reader, s Source) error {
		e, err := feed.ReadEPSS(r)
		if err != nil {
			return err
		}
		if len(e.Scores) != s.Records || !e.Day.Equal(s.AsOf) {
			return fmt.Errorf("%w: they aren't the scores that the manifest says", ErrDamaged)
		}
		_, err = c.ApplyEPSS(ctx, e)
		return err
	},
}

func readDistroFixes(ctx context.Context, c *catalog.Catalog, r io.Reader, distro string, s Source) error {
	var f feed.DistroFixes
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return err
	}
	if f.Distro != distro || len(f.Entries) != s.Records || !f.AsOf.Equal(s.AsOf) || f.Version != s.Version {
		return ErrDamaged
	}
	_, err := c.ApplyDistroFixes(ctx, &f)
	return err
}
