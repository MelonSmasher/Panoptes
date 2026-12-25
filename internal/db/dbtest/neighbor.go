package dbtest

import (
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Neighbor is how the neighbor of a test's organization differs from it.
type Neighbor string

// The kinds of neighbors. All but SameIDs have IDs of their own, as real ones do.
const (
	// OwnIDs is one with the same devices, addresses, names and times.
	OwnIDs Neighbor = "own"
	// SameIDs has even the same IDs.
	SameIDs Neighbor = "same"
	// OtherValues has the same addresses and MAC addresses, but whatever is known about them is different,
	// and everything was 7 minutes later.
	OtherValues Neighbor = "other"
	// Double has the same IDs, and nothing else is the same.
	Double Neighbor = "double"
	// OnlyFirst never changes a row and never loses one, so it has what's long gone here.
	OnlyFirst Neighbor = "first"

	// Usual is for a test that would pass with any of them, or without one: OwnIDs, unless
	// PANOPTES_TEST_NEIGHBOR says another kind, or "none".
	Usual Neighbor = ""
	// IfAsked is the same, but if PANOPTES_TEST_NEIGHBOR says nothing, there's none. A neighbor
	// makes a test take two or three times as long, and some packages have many.
	IfAsked Neighbor = "?"
)

const (
	envNeighbor = "PANOPTES_TEST_NEIGHBOR"

	none Neighbor = "none"
)

//go:embed neighbor.sql
var neighborSQL string

// NewBeside is New for a database with two organizations: whatever is written for the test's own is written for a
// neighbor too, by triggers, at the same time and in the same transaction. If anything writes, changes or deletes a
// row of the neighbor's, it fails. So a query that forgets to say which organization it's about finds
// everything twice, or fails.
//
// The code that's tested uses d.App, and the test itself d.Seen, which only shows its own organization. The
// neighbor isn't in the table organizations, so whoever goes through all of them doesn't come by there.
//
// Some work is done for all organizations at once, in one statement, and then the neighbor's rows change
// along with ours. Such tables are common, and nothing fails when somebody writes to them.
// With a "-" before its name, the neighbor has nothing in that table.
func NewBeside(t testing.TB, kind Neighbor, common ...string) *DB {
	t.Helper()
	if kind == Usual || kind == IfAsked {
		def := OwnIDs
		if kind == IfAsked {
			def = none
		}
		if kind = cmp.Or(Neighbor(os.Getenv(envNeighbor)), def); kind == none {
			return New(t)
		}
	}
	d := create(t, beside)
	s, err := shared()
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	for name, value := range map[string]string{"kind": string(kind), "common": strings.Join(common, ",")} {
		if _, err := s.admin.Exec(t.Context(), "ALTER DATABASE "+d.Name+" SET neighbor."+name+" = '"+value+"'"); err != nil {
			t.Fatalf("dbtest: %v", err)
		}
	}
	u, err := url.Parse(d.AppURL)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	q := u.Query()
	q.Set("search_path", "seen,public")
	u.RawQuery = q.Encode()
	d.App, d.Seen = open(t, d.AppURL), open(t, u.String())
	apps.Store(d.Seen, d.App)
	t.Cleanup(func() { apps.Delete(d.Seen) })
	return d
}

// withNeighbor is the name of the template with a neighbor.
func (s *server) withNeighbor() string {
	h := sha256.Sum256([]byte(neighborSQL))
	return s.template + "_" + hex.EncodeToString(h[:4])
}

// makeBeside makes that template if it's missing. Only some tests need it.
var makeBeside = sync.OnceValue(func() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	s, err := shared()
	if err != nil {
		return err
	}
	return s.exclusive(ctx, func(conn lockedConn) error {
		return s.ensureTemplate(ctx, conn, s.withNeighbor(), s.template, func(name string) error {
			// Only the superuser can make triggers that write as a replica does.
			super, err := pgx.Connect(ctx, s.url(name, ""))
			if err != nil {
				return fmt.Errorf("connecting to the template: %w", err)
			}
			_, err = super.Exec(ctx, neighborSQL)
			// A database with connections can't be a template.
			if err := errors.Join(err, super.Close(ctx)); err != nil {
				return fmt.Errorf("moving a neighbor in: %w", err)
			}
			return nil
		})
	})
})

var apps sync.Map

// AppOf returns App for a database's Seen, for tests that hand one pool around.
func AppOf(seen *pgxpool.Pool) *pgxpool.Pool {
	if app, ok := apps.Load(seen); ok {
		return app.(*pgxpool.Pool)
	}
	return seen
}

// MoveOut makes the neighbor an organization like any other, for a test in which both have something to do. From
// then on, nothing is written for it any more by itself, and it's in the table organizations. What
// it has got by then stays. With OwnIDs, that's all with an "n" before each ID. Nobody may be using
// the pools meanwhile.
func (d *DB) MoveOut(t testing.TB) {
	t.Helper()
	s, err := shared()
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	if _, err := s.admin.Exec(t.Context(), "ALTER DATABASE "+d.Name+" SET neighbor.kind = ''"); err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	d.App.Reset()
	d.Seen.Reset()
	if _, err := d.App.Exec(t.Context(), `INSERT INTO organizations (org_id, name) VALUES ('neighbor', 'Neighbor')`); err != nil {
		t.Fatalf("dbtest: %v", err)
	}
}
