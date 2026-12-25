package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"time"

	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// What this version is called, and its commit. The linker sets both when an image is built.
var version, revision string

func init() {
	registry.Register(api.Role(version, revision))
	addCommand(command{
		name: "owner-password",
		summary: "Give the owner another password, or make somebody else the owner: the one\n" +
			"administrator whom nobody can shut out. For when they can't get in any more.",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			user := flags.String("user", "", "make the user with this `name` the owner")
			return func(ctx context.Context, c console) error {
				ctx, cancel := context.WithTimeout(ctx, 10*time.Minute) // somebody has to type
				defer cancel()
				return roles.Once(c.settings, slog.New(slog.DiscardHandler), func(env *roles.Env) error {
					if err := api.OwnerPassword(ctx, env, *user, c.in, c.out); err != nil {
						_, _ = fmt.Fprintf(c.out, "Nothing has changed: %v\n", err)
						return errSaid
					}
					return nil
				})
			}
		},
	})
}
