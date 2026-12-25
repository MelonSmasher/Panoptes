//go:build integration

package outbox

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/melonsmasher/panoptes/internal/db/dbtest"
)

type stored struct {
	ID, OrgID, Subject string
	Type               string
	LatestOnly         bool
	Shard              int16
	Payload            []byte
	Attempts           int
	Ready              bool
}

func contents(t *testing.T, d *dbtest.DB) []stored {
	t.Helper()
	rows, err := d.App.Query(t.Context(), `
		SELECT id, org_id, subject, message_type, latest_only, shard, payload, attempts, available_at <= now()
		FROM outbox ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stored])
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestIntegrationWrite(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	var b Batch
	// Enough that the order they come back in isn't luck, and two payloads of one length.
	for range 50 {
		b.Event(newDevice("acme", "dev1"))
	}
	b.EnrichJob("acme", "lan", "dev1", wrapperspb.String("job"))
	b.EnrichJob("acme", "lan", "dev2", wrapperspb.String("")) // encodes to nothing at all
	b.IndexDevice("acme", "dev1")
	if err := pgx.BeginFunc(t.Context(), d.App, func(tx pgx.Tx) error { return b.Write(t.Context(), tx) }); err != nil {
		t.Fatal(err)
	}
	want := make([]stored, 0, b.Len())
	for _, r := range b.rows {
		want = append(want, stored{r.id, r.orgID, r.subject, r.typ, r.latestOnly, shard(r.subject), r.payload, 0, true})
	}
	if diff := cmp.Diff(want, contents(t, d), cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("the outbox differs from the batch (-want +got):\n%s", diff)
	}
}

func TestIntegrationRollbackLeavesNothing(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	boom := errors.New("boom")
	err := pgx.BeginFunc(t.Context(), d.App, func(tx pgx.Tx) error {
		var b Batch
		b.Event(newDevice("acme", "dev1"))
		b.IndexDevice("acme", "dev1")
		if err := b.Write(t.Context(), tx); err != nil {
			return err
		}
		return boom // what came after the messages failed
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if left := contents(t, d); len(left) > 0 {
		t.Errorf("the transaction rolled back, and left %d messages", len(left))
	}
}

func TestIntegrationABadMessageStopsItsTransaction(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	err := pgx.BeginFunc(t.Context(), d.App, func(tx pgx.Tx) error {
		if _, err := tx.Exec(t.Context(), "INSERT INTO organizations (org_id, name) VALUES ('acme', 'Acme')"); err != nil {
			t.Fatal(err)
		}
		var b Batch
		b.IndexDevice("acme", "dev1")
		b.IndexDevice("acme", "not.a.token")
		return b.Write(t.Context(), tx)
	})
	if err == nil {
		t.Fatal("Write accepted a bad message")
	}
	var orgs int
	if err := d.App.QueryRow(t.Context(), "SELECT count(*) FROM organizations").Scan(&orgs); err != nil {
		t.Fatal(err)
	}
	if left := contents(t, d); orgs != 0 || len(left) > 0 {
		t.Errorf("%d state changes and %d messages survived, want neither", orgs, len(left))
	}
}

// Writers never wait for each other or for the relay: there's no unique index on the
// subject that would make them.
func TestIntegrationWritersDoNotBlock(t *testing.T) {
	t.Parallel()
	d := dbtest.New(t)
	write := func(tx pgx.Tx) {
		t.Helper()
		if _, err := tx.Exec(t.Context(), "SET LOCAL lock_timeout = '5s'"); err != nil {
			t.Fatal(err)
		}
		var b Batch
		b.IndexDevice("acme", "dev1")
		b.EnrichJob("acme", "lan", "dev1", wrapperspb.String(time.Now().String()))
		if err := b.Write(t.Context(), tx); err != nil {
			t.Fatal(err)
		}
	}
	first, err := d.App.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = first.Rollback(t.Context()) }()
	write(first)
	if err := pgx.BeginFunc(t.Context(), d.App, func(tx pgx.Tx) error { write(tx); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := first.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := len(contents(t, d)); got != 4 {
		t.Errorf("the outbox has %d messages, want all 4", got)
	}
}
