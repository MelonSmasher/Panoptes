package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/indexer"
)

func init() {
	addCommand(command{
		name: "compare-search",
		summary: "Have the search index compared with the database now, and not only at night. What differs is put\n" +
			"right, and the doctor says how many devices that were.",
		setup: func(*flag.FlagSet) func(context.Context, console) error {
			return func(ctx context.Context, c console) error {
				url := c.settings.Required("DB_URL")
				if err := c.settings.Err(); err != nil {
					return err
				}
				pool, err := db.Open(ctx, db.Config{URL: url, MaxConns: 1, AppName: "panoptes compare-search"})
				if err != nil {
					return err
				}
				defer pool.Close()
				if err := indexer.AskToCompare(ctx, pool); err != nil {
					return err
				}
				_, err = fmt.Fprintln(c.out, "The role indexer begins within a minute, or once it has caught up with what's waiting. It takes a few minutes.\n"+
					"Then the line \"search\" of the doctor says what came of it.")
				return err
			}
		},
	})
}
