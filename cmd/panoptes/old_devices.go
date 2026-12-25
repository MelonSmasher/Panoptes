package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity/called"
	"github.com/melonsmasher/panoptes/internal/ingest/deletion"
)

// countingTakes is how long it may take to go through the tables.
const countingTakes = 5 * time.Minute

func init() {
	addCommand(command{
		name:    "old-devices",
		summary: "Say which devices nobody has seen for so long that they could be deleted, and what would go with them. It deletes nothing.",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			ahead := flags.Duration("in", 0, "what it would be after this time, if nobody saw any device again until then, such as 4380h for half a year")
			randomized := flags.Duration("randomized", 0, "how long devices stay that make up their MAC address, if it isn't to be as it's set")
			return func(ctx context.Context, c console) error {
				url := c.settings.Required("DB_URL")
				if err := c.settings.Err(); err != nil {
					return err
				}
				pool, err := db.Open(ctx, db.Config{URL: url, MaxConns: 1, AppName: "panoptes old-devices"})
				if err != nil {
					return err
				}
				defer pool.Close()
				now := time.Now()
				return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
					if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", countingTakes.Milliseconds())); err != nil {
						return err
					}
					return oldDevices(ctx, tx, c.out, now.Add(*ahead), now, *randomized)
				})
			}
		},
	})
}

// oldDevices goes by the days that each organization has set for deleting, as the deletion itself does. If randomized isn't zero, it
// goes by that for devices that make up their MAC address.
func oldDevices(ctx context.Context, tx pgx.Tx, out io.Writer, at, now time.Time, randomized time.Duration) error {
	rows, _ := tx.Query(ctx, "SELECT org_id FROM organizations ORDER BY org_id")
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, org := range orgs {
		rules, on, err := deletion.RulesOf(ctx, tx, org)
		if err != nil {
			return err
		}
		if randomized != 0 {
			rules.Randomized = randomized
		}
		r, err := deletion.Look(ctx, tx, org, at, now, rules)
		if err != nil {
			return err
		}
		names, err := namesOf(ctx, tx, org, r.Devices)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(w, "%s, on %s: %d devices could go.\n", org, at.UTC().Format(time.DateOnly), len(r.Devices))
		state := "It's off, so none go by themselves."
		if on {
			state = "It's on, so they go by themselves."
		}
		_, _ = fmt.Fprintf(w, "That's after %d days, or %d if they make up their MAC address. %s\n", int(rules.Kept.Hours()/24), int(min(rules.Kept, rules.Randomized).Hours()/24), state)
		_, _ = fmt.Fprintf(w, "%d more are as old, and stay because people have done something with them. %d stay because of an alert.\n", r.Meant, r.Alerted)
		for _, d := range r.Devices {
			_, _ = fmt.Fprintf(w, "  %q\tlast seen %s\t%s\n", names[d.ID], d.LastSeen.UTC().Format(time.DateOnly), d.ID)
		}
		for _, fate := range []struct {
			fate deletion.Fate
			says string
		}{{deletion.Goes, "These rows would go with them:"}, {deletion.Changes, "These rows would stay, and lose what they say about them:"}} {
			said := false
			for _, s := range r.Stores {
				if s.Fate != fate.fate {
					continue
				}
				if !said {
					_, _ = fmt.Fprintln(w, fate.says)
					said = true
				}
				_, _ = fmt.Fprintf(w, "  %d\t%s\t%s\n", s.Rows, s.Table, s.What)
			}
		}
	}
	_, _ = fmt.Fprintln(w, "Nothing was deleted.")
	return w.Flush()
}

func namesOf(ctx context.Context, tx pgx.Tx, org string, devices []deletion.Device) (map[string]string, error) {
	ids := make([]string, len(devices))
	for i, d := range devices {
		ids[i] = d.ID
	}
	rows, _ := tx.Query(ctx, `SELECT d.device_id, coalesce(`+called.Name+`, '') FROM devices d WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, org, ids)
	names := map[string]string{}
	var id, name string
	_, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error {
		names[id] = name
		return nil
	})
	return names, err
}
