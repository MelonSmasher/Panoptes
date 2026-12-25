package roles

import (
	"errors"
	"log/slog"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestOnceClosesWhatItOpened(t *testing.T) {
	t.Parallel()
	env := map[string]string{"PANOPTES_DB_URL": "postgres://nobody@127.0.0.1:1/none"}
	settings := NewSettings(func(name string) (string, bool) { v, ok := env[name]; return v, ok })
	var pool *pgxpool.Pool
	want := errors.New("whatever fn returns")
	err := Once(settings, slog.New(slog.DiscardHandler), func(e *Env) error {
		var err error
		if pool, err = e.DB(); err != nil {
			t.Fatal(err)
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Errorf("it returns %v", err)
	}
	if _, err := pool.Acquire(t.Context()); err == nil || err.Error() != "closed pool" {
		t.Errorf("the pool is still open: %v", err)
	}
}
