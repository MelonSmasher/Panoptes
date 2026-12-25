package main

import (
	"context"
	"flag"

	"github.com/melonsmasher/panoptes/internal/notifier"
	"github.com/melonsmasher/panoptes/internal/notifier/matrix"
)

func init() {
	registry.Register(notifier.Role())
	addCommand(command{
		name: matrix.SetUpCommand,
		summary: "Give the Matrix bot an identity that people can verify, or sign its device\n" +
			"with the one it has. Run it once for each access token, with the notifier's\n" +
			"settings, after the notifier has connected. It asks for the recovery key.\n" +
			"  --new   make an identity, and show its recovery key",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			create := flags.Bool("new", false, "make an identity, and show its recovery key")
			return func(ctx context.Context, c console) error {
				return notifier.SetUpMatrix(ctx, c.settings, c.log, *create, c.in, c.out)
			}
		},
	})
}
