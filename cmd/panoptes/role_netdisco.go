package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/netdisco"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func init() {
	addCommand(command{
		name: "netdisco-import",
		summary: "Take switches and their SNMP credentials over from NetDisco: from its\n" +
			"configuration and a list of its devices, in a tar archive on the standard input.\n" +
			"It shows what it would do, and does it once you agree. See docs/netdisco.md.",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			var o netdisco.Options
			flags.StringVar(&o.Apply, "apply", "", "add the devices of the preview with this `code`")
			flags.StringVar(&o.Eye, "eye", "", "the `name` of the eye that reads devices that no eye is known to reach")
			return func(ctx context.Context, c console) error {
				// Nobody else can change the settings meanwhile, so it mustn't hang.
				ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
				defer cancel()
				return roles.Once(c.settings, slog.New(slog.DiscardHandler), func(env *roles.Env) error {
					to, err := api.NewSwitchImport(env)
					if err != nil {
						return err
					}
					done, err := netdisco.Import(ctx, c.in, c.out, o, to)
					if err != nil {
						_, _ = fmt.Fprintf(c.out, "Nothing has changed: %v\n", err)
					}
					if err != nil || !done {
						return errSaid
					}
					return nil
				})
			}
		},
	})
}
