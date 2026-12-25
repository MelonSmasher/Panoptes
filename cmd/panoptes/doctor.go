package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"

	"github.com/melonsmasher/panoptes/internal/roles"
	"github.com/melonsmasher/panoptes/internal/roles/doctor"
)

func init() {
	addCommand(command{
		name: "doctor",
		summary: "Look at the whole installation, and say what needs attention and where to look. Run\n" +
			"it in the container of the central services. It exits with 1 if anything does.",
		setup: func(*flag.FlagSet) func(context.Context, console) error {
			return func(ctx context.Context, c console) error {
				// What the connections have to say is in the findings.
				return roles.Once(c.settings, slog.New(slog.DiscardHandler), func(env *roles.Env) error {
					n, err := doctor.Examine(ctx, env, c.out)
					switch {
					case err != nil:
						return err
					case n > 0:
						_, _ = fmt.Fprintf(c.out, "\n%d need attention. docs/operations.md has more on each.\n", n)
						return errSaid
					}
					_, err = fmt.Fprintln(c.out, "\nAll is well.")
					return err
				})
			}
		},
	})
}
