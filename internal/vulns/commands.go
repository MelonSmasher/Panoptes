package vulns

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/vulns/bundle"
	"github.com/melonsmasher/panoptes/internal/vulns/catalog"
)

// The settings with the keys for bundles, in base64.
const (
	signingKey = "VULNDATA_SIGNING_KEY" // 32 bytes, for the installation that exports
	publicKey  = "VULNDATA_PUBLIC_KEY"  // 32 bytes, for those that import
)

// NewKeys makes the two keys for bundles, and writes them out.
func NewKeys(out io.Writer) error {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	b64 := base64.StdEncoding.EncodeToString
	_, err = fmt.Fprintf(out, "# For the installation that exports. Keep it secret: whoever has it can tell the others\n# what's vulnerable and what isn't.\n%s%s=%s\n\n# For the installations that import.\n%s%s=%s\n",
		roles.EnvPrefix, signingKey, b64(private.Seed()), roles.EnvPrefix, publicKey, b64(public))
	return err
}

// readKey reads one of the keys. Errors never quote it.
func readKey(s *roles.Settings, name string) ([]byte, error) {
	text := s.Required(name)
	if err := s.Err(); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(key) != 32 {
		return nil, errors.New(roles.EnvPrefix + name + " isn't a key: that's 32 bytes in base64")
	}
	return key, nil
}

func openDB(ctx context.Context, s *roles.Settings) (*pgxpool.Pool, error) {
	url := s.Required("DB_URL")
	if err := s.Err(); err != nil {
		return nil, err
	}
	pool, err := db.Open(ctx, db.Config{URL: url, MaxConns: 2, AppName: "panoptes vulndata"})
	if err != nil {
		return nil, err
	}
	if err := db.Check(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	return pool, nil
}

// Export writes a bundle with everything that this installation knows about vulnerabilities.
func Export(ctx context.Context, s *roles.Settings, log *slog.Logger, file string) error {
	if file == "" {
		return errors.New("--file has to say where the bundle goes")
	}
	seed, err := readKey(s, signingKey)
	if err != nil {
		return err
	}
	pool, err := openDB(ctx, s)
	if err != nil {
		return err
	}
	defer pool.Close()
	m, err := bundle.Write(ctx, pool, ed25519.NewKeyFromSeed(seed), file, time.Now())
	if err != nil {
		return err
	}
	log.InfoContext(ctx, "the bundle is ready", "file", file, "sequence", m.Sequence, "cves", m.Sources[catalog.NVD].Records, "as_of", m.Sources[catalog.NVD].AsOf)
	return nil
}

// Import replaces what this installation knows with what's in a bundle. older allows one that's
// older than that.
func Import(ctx context.Context, s *roles.Settings, log *slog.Logger, file string, older bool) error {
	if file == "" {
		return errors.New("--file has to say where the bundle is")
	}
	key, err := readKey(s, publicKey)
	if err != nil {
		return err
	}
	alarm, err := alarmOf(s)
	if err != nil {
		return err
	}
	f, err := os.Open(file) //nolint:gosec // the administrator chose it
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	pool, err := openDB(ctx, s)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := mayWrite(ctx, pool); err != nil {
		return err
	}
	m, err := bundle.Import(ctx, pool, catalog.New(pool, catalog.Config{Alarm: alarm}), f, key, older, time.Now())
	if err != nil {
		return err
	}
	log.InfoContext(ctx, "the bundle has been imported; the role vulndata compares the devices with it", "sequence", m.Sequence,
		"cves", m.Sources[catalog.NVD].Records, "as_of", m.Sources[catalog.NVD].AsOf)
	return nil
}
