//go:build integration

package ingest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/multitracer"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

// Keep the regular lock checker. The first contact must give way to
// the concurrent enrollment. Only its retry may wait on the parent.
type contactOrder struct {
	attempts, waits, contacts int
	release                   func()
}

func (o *contactOrder) TraceQueryStart(ctx context.Context, _ *pgx.Conn, q pgx.TraceQueryStartData) context.Context {
	switch {
	case strings.Contains(q.SQL, "hashtextextended('pictures "):
		o.attempts++
	case strings.Contains(q.SQL, "SELECT 1 FROM infrastructure_devices\n"):
		o.waits++
		o.release()
	case strings.Contains(q.SQL, "FROM infrastructure_devices WHERE org_id") && strings.Contains(q.SQL, "FOR NO KEY UPDATE"):
		o.contacts++
		if !strings.Contains(q.SQL, "NOWAIT") {
			// Without the fix, let the test fail on the order rather than hang.
			o.release()
		}
	}
	return ctx
}

func (*contactOrder) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestIntegrationBusyContactAfterRetry(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	w := newWorldOn(t, d)
	w.deliver(t, w.ingest(t, Config{}), w.sweep(w.at(0), macA+" 192.0.2.10", macB+" 192.0.2.11"))
	w.deletes(t, d, macA)
	g := &gear{world: w, t: t, now: w.at(45)}
	g.add("core", "192.0.2.11", "east", 1)
	// An earlier, unrelated serialization failure must not disable the
	// first contact's guard. The sequence survives transaction rollback.
	if _, err := d.Owner(t).Exec(t.Context(), `CREATE SEQUENCE public.contact_try;
 CREATE FUNCTION public.contact_retry() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN
 IF nextval('public.contact_try') = 1 THEN RAISE EXCEPTION 'another change' USING ERRCODE='40001'; END IF;
 RETURN NEW; END $$;
 CREATE TRIGGER contact_retry BEFORE INSERT ON public.collection_runs FOR EACH ROW EXECUTE FUNCTION public.contact_retry()`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	holder, err := g.seen.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(t.Context()) }()
	if _, err = holder.Exec(ctx, `SELECT 1 FROM infrastructure_devices WHERE infrastructure_device_id='core' FOR NO KEY UPDATE`); err != nil {
		t.Fatal(err)
	}
	released := false
	order := &contactOrder{release: func() {
		if !released {
			if err := holder.Rollback(ctx); err != nil {
				t.Errorf("release parent: %v", err)
			}
			released = true
		}
	}}
	cfg := w.pool.Config()
	cfg.ConnConfig.Tracer = multitracer.New(cfg.ConnConfig.Tracer, order)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	w.pool = pool
	i := w.ingest(t, Config{Now: func() time.Time { return g.now }})
	env := g.sweep(g.at(15), macA+" 192.0.2.10", macB+" 192.0.2.11")
	m, err := open(subjectOf(env), env.GetCreatedAt().AsTime(), encode(t, env))
	if err != nil {
		t.Fatal(err)
	}
	del := &delivery{message: m}
	if err := i.apply(ctx, "acme", []*delivery{del}); err != nil {
		t.Fatal(err)
	}
	if del.refused != nil {
		t.Fatal(del.refused)
	}
	if order.attempts != 3 || order.waits != 1 || order.contacts != 2 {
		t.Errorf("got %d attempts, %d parent waits and %d contact reads, want 3, 1, 2", order.attempts, order.waits, order.contacts)
	}
	if n := i.Counts()["deleted_device"]; n != 1 {
		t.Errorf("ignored deletion counted %d times", n)
	}
	w.want(t, "deleted device stayed deleted", `SELECT count(*) FROM device_macs WHERE mac='`+macA+`'`, "0")
	w.want(t, "contact", `SELECT count(*) FROM infrastructure_contact WHERE infrastructure_device_id='core'`, "1")
	w.want(t, "one accepted run", `SELECT count(*) FROM collection_runs WHERE started_at = (SELECT max(started_at) FROM collection_runs)`, "1")
}
