//go:build integration

package results

import (
	"io/fs"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Going back to a version that doesn't know of filtered ports works, even if there have been some.
func TestIntegrationDownWithFilteredPorts(t *testing.T) {
	t.Parallel()
	w := newWorldOn(t, dbtest.New(t), Config{})
	w.newcomer("d1", home)
	w.look("d1", complete, map[string]ports{home: {22: ssh("9.6"), 23: telnet}})
	for range silentLooks {
		w.step(day)
		w.apply(w.found(w.ask("d1", "lan"), 0, complete, ports{22: ssh("9.6")}, nil, []uint16{23}))
	}
	w.want("a port that's filtered", history, "23  filtered")

	list, err := fs.Glob(db.Migrations(), "*_results_filtered.sql")
	if err != nil || len(list) != 1 {
		t.Fatalf("looking for the migration: %v, %v", list, err)
	}
	version, err := goose.NumericComponent(list[0])
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pgxpool.New(t.Context(), w.ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	conn := stdlib.OpenDBFromPool(owner)
	defer func() { _ = conn.Close() }()
	p, err := goose.NewProvider(goose.DialectPostgres, conn, db.Migrations(), goose.WithDisableGlobalRegistry(true))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.DownTo(t.Context(), version-1); err != nil {
		t.Fatal(strings.ReplaceAll(err.Error(), "\n", " "))
	}
	w.want("after going down", history, "23  closed")
}
