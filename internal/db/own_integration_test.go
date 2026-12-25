//go:build integration

package db_test

import (
	"context"
	"testing"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

func TestIntegrationLocks(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	pool, err := db.Open(t.Context(), db.Config{URL: d.AppURL, MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	try := func() *db.Lock {
		t.Helper()
		lock, err := db.TryLock(t.Context(), pool, "$1, hashtext($2)", 7, "a name")
		if err != nil {
			t.Fatal(err)
		}
		return lock
	}
	first := try()
	if first == nil {
		t.Fatal("nobody gets the lock, although it's free")
	}
	// The pool's only connection is free for others, and asking again and again takes no more than that one.
	opened := pool.Stat().NewConnsCount()
	for range 20 {
		if try() != nil {
			t.Fatal("two have the lock")
		}
	}
	if n := pool.Stat().NewConnsCount() - opened; n > 1 {
		t.Errorf("asking took %d connections", n)
	}
	if err := first.Held(t.Context()); err != nil {
		t.Errorf("the lock that's there: %v", err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	first.Release(ended)
	if err := first.Held(t.Context()); err == nil {
		t.Error("it's still held after it was given back")
	}
	next := try() // right away
	if next == nil {
		t.Fatal("the lock isn't free after it was given back")
	}
	next.Release(t.Context())

	ran := 0
	count := func(context.Context) error { ran++; return nil }
	if err := db.Alone(t.Context(), pool, 5, func(ctx context.Context) error {
		if err := db.Check(ctx, pool); err != nil {
			t.Errorf("nothing else can use the pool meanwhile: %v", err)
		}
		return db.Alone(ctx, pool, 5, count)
	}); err != nil || ran != 0 {
		t.Errorf("two ran at once: %d, %v", ran, err)
	}
	if err := db.Alone(t.Context(), pool, 5, count); err != nil || ran != 1 {
		t.Errorf("after the first one: %d, %v", ran, err)
	}
}
