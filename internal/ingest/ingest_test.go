package ingest

import (
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// Mistakes in the settings stop the process right away. None of this connects to anything.
func TestNewChecksItsSettings(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what  string
		conns int32
		cfg   Config
		ok    bool
	}{
		{"the defaults", 4, Config{}, true},
		{"history for a week", 4, Config{HistoryKept: 7 * 24 * time.Hour}, true},
		{"history for a day", 4, Config{HistoryKept: 24 * time.Hour}, false},
		{"stale in half a minute", 4, Config{Freshness: 30 * time.Second}, true},
		{"stale right away", 4, Config{Freshness: time.Second}, false},
	} {
		pool, err := db.Open(t.Context(), db.Config{URL: "postgres://nobody@127.0.0.1:1/none", MaxConns: c.conns})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		i, err := New(pool, &nats.Conn{}, c.cfg, slog.New(slog.DiscardHandler))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.what, err)
		}
		if err == nil && i.Ready(t.Context()) == nil {
			t.Errorf("%s: it's ready before it runs", c.what)
		}
	}
}

// Whether a failure is the database's or the message's decides if the message is ever given up.
func TestPassingFailures(t *testing.T) {
	t.Parallel()
	pg := func(code string) error { return fmt.Errorf("writing: %w", &pgconn.PgError{Code: code}) }
	for what, c := range map[string]struct {
		err  error
		want bool
	}{
		"the server is shutting down":   {pg("57P01"), true},
		"too many connections":          {pg("53300"), true},
		"a deadlock":                    {pg("40P01"), true},
		"a disk that's full":            {pg("53100"), true},
		"a table that isn't there":      {pg("42P01"), true},
		"a column that isn't there":     {pg("42703"), true},
		"a missing privilege":           {pg("42501"), true},
		"a database that's damaged":     {pg("XX001"), true},
		"an index that's damaged":       {pg("XX002"), true},
		"any other internal error":      {pg("XX000"), false},
		"bindings changed":              {fmt.Errorf("x: %w", identity.ErrBindingsChanged), true},
		"others kept getting in":        {fmt.Errorf("x: %w", inventory.ErrConflict), true},
		"text the database won't take":  {pg("22021"), false},
		"a constraint":                  {pg("23514"), false},
		"a mistake in a statement":      {pg("42601"), false},
		"an engine that can't go on":    {errors.New("identity: row not loaded"), false},
		"a message that isn't for here": {malformed("x"), false},
	} {
		if got := passing(c.err); got != c.want {
			t.Errorf("%s: passing = %v, want %v", what, got, c.want)
		}
	}
}
