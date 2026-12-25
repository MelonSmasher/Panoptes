//go:build integration

package roles

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// The migrations may still be running when the process starts, as they do in Compose.
func TestIntegrationServeWaitsForTheSchema(t *testing.T) {
	t.Parallel()
	d := dbtest.Empty(t)
	ran := make(chan error, 1)
	p := start(t, map[string]string{"PANOPTES_DB_URL": d.AppURL, "PANOPTES_DB_MAX_CONNS": "2"},
		Role{Name: "reader", Setup: func(env *Env) (RunFunc, error) {
			pool, err := env.DB()
			return func(ctx context.Context) error {
				_, err := pool.Exec(ctx, "SELECT count(*) FROM organizations")
				ran <- err
				return untilCancelled(ctx)
			}, err
		}})

	eventually(t, "it says what it's waiting for", func() bool { return p.log.line("waiting for the database") != nil })
	code, r := p.get(t, "/readyz")
	if code != http.StatusServiceUnavailable || r.Status != "starting" || !strings.Contains(r.Checks["database"], "run the migrations") {
		t.Errorf("before the migrations, /readyz answers %d with %+v", code, r)
	}
	select {
	case err := <-ran:
		t.Fatalf("the role ran before the schema was there, and got: %v", err)
	default:
	}

	if err := db.Migrate(t.Context(), d.OwnerURL, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.waitReady(t)
	if err := <-ran; err != nil {
		t.Errorf("the role's first query: %v", err)
	}
	p.stop()
	if err := p.wait(t); err != nil {
		t.Errorf("Serve: %v", err)
	}
}

func TestIntegrationServeCanBeStoppedWhileWaiting(t *testing.T) {
	t.Parallel()
	p := start(t, map[string]string{"PANOPTES_DB_URL": dbtest.Empty(t).AppURL},
		Role{Name: "never", Setup: func(env *Env) (RunFunc, error) {
			_, err := env.DB()
			return func(context.Context) error { t.Error("the role ran without a schema"); return nil }, err
		}})
	eventually(t, "it's waiting", func() bool { return p.log.line("waiting for the database") != nil })
	p.stop()
	if err := p.wait(t); err != nil {
		t.Errorf("Serve: %v, want nil", err)
	}
}

func TestIntegrationServeRefusesTheTableOwner(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	settings := settingsFrom(map[string]string{"PANOPTES_DB_URL": d.OwnerURL, "PANOPTES_HEALTH_ADDR": "127.0.0.1:0"})
	err := Serve(t.Context(), []Role{{Name: "any", Setup: func(env *Env) (RunFunc, error) {
		_, err := env.DB()
		return untilCancelled, err
	}}}, settings, slog.New(slog.DiscardHandler))
	if !errors.Is(err, db.ErrPrivileged) {
		t.Errorf("Serve as the table owner: %v, want ErrPrivileged", err)
	}
}

// A role that fails may leave something behind that holds a connection. The process has to end all the
// same, or else nobody would start it again.
func TestIntegrationServeEndsWithAConnectionInUse(t *testing.T) {
	t.Parallel()
	failed := errors.New("it failed")
	p := start(t, map[string]string{"PANOPTES_DB_URL": dbtest.New(t).AppURL}, Role{Name: "careless", Setup: func(env *Env) (RunFunc, error) {
		pool, err := env.DB()
		return func(ctx context.Context) error {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				return err
			}
			t.Cleanup(conn.Release)
			return failed
		}, err
	}})
	if err := p.wait(t); !errors.Is(err, failed) {
		t.Errorf("Serve: %v", err)
	}
	if p.log.line("something still uses the connections; leaving without closing them") == nil {
		t.Error("it doesn't say why it didn't close them")
	}
}

func TestIntegrationRolesShareOnePool(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	var pools []*pgxpool.Pool
	asks := func(name string) Role {
		return Role{Name: name, Setup: func(env *Env) (RunFunc, error) {
			pool, err := env.DB()
			pools = append(pools, pool) // roles are set up one after another
			return untilCancelled, err
		}}
	}
	p := start(t, map[string]string{"PANOPTES_DB_URL": d.AppURL}, asks("a"), asks("b"))
	p.waitReady(t)
	p.stop()
	if err := p.wait(t); err != nil {
		t.Errorf("Serve: %v", err)
	}
	if len(pools) != 2 || pools[0] != pools[1] {
		t.Errorf("the roles got pools %p, want one pool for both", pools)
	}
	if err := pools[0].Ping(t.Context()); err == nil {
		t.Error("the pool still works after Serve returned, want it closed")
	}
}
