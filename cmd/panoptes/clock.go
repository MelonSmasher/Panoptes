package main

import (
	"context"
	"flag"
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

func init() {
	addCommand(command{
		name: "clock",
		summary: "Say what date the database has, and by what date it's judged whether history is too old. With --today, confirm the\n" +
			"date, if there's doubt about it. With a wrong one, history that's still wanted would be deleted, and that can't be undone.",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			today := flags.String("today", "", "today's date, such as 2026-12-24. Look it up on something else than this host")
			return func(ctx context.Context, c console) error {
				url := c.settings.Required("DB_URL")
				if err := c.settings.Err(); err != nil {
					return err
				}
				pool, err := db.Open(ctx, db.Config{URL: url, MaxConns: 1, AppName: "panoptes clock"})
				if err != nil {
					return err
				}
				defer pool.Close()
				if *today != "" {
					day, err := time.Parse(time.DateOnly, *today)
					if err != nil {
						return fmt.Errorf("%q isn't a date such as 2026-12-24", *today)
					}
					var same bool
					if err := pool.QueryRow(ctx, "SELECT confirm_clock($1)", day).Scan(&same); err != nil {
						return err
					}
					if !same {
						_, _ = fmt.Fprintln(c.out, "The database has another date. If yours is right, this host's clock is wrong and has to be put right first. Nothing was confirmed.")
					}
				}
				state, err := inventory.LookAtClock(ctx, pool)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(c.out, state)
				return err
			}
		},
	})
}
