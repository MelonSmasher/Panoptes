package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/melonsmasher/panoptes/internal/api"
	"github.com/melonsmasher/panoptes/internal/roles"
)

func init() {
	addCommand(command{
		name: "port-health",
		summary: "Turn off, or on again, that switches are asked once an hour how many errors each port has, and how much power it\n" +
			"gives. It's on for new ones. A DEVICE is a name, an address or an ID. It says which eyes go by it. Run it where the role\n" +
			"api runs.",
		args: "on|off DEVICE...|all",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			wait := flags.Duration("wait", 90*time.Second, "how long to wait until the eyes go by it")
			return func(ctx context.Context, c console) error {
				if len(c.args) < 2 || c.args[0] != "on" && c.args[0] != "off" || slices.Contains(c.args[1:], "") {
					flags.Usage()
					return errUsage
				}
				return roles.Once(c.settings, c.log, func(env *roles.Env) error {
					p, err := api.NewPortHealth(env)
					if err != nil {
						return err
					}
					done, err := portHealth(ctx, p, c.out, c.args[0] == "on", c.args[1:], *wait)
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

// portHealth returns whether all eyes go by it in the end.
func portHealth(ctx context.Context, p *api.PortHealth, out io.Writer, on bool, which []string, wait time.Duration) (bool, error) {
	switches, eyes, err := p.Set(ctx, on, which)
	if err != nil {
		return false, err
	}
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(out, format+"\n", args...) }
	is := map[bool]string{true: "on", false: "off"}[on]
	for _, s := range switches {
		text := "is " + is + " now"
		if s.Same {
			text = "was " + is + " before"
		}
		if !s.Read {
			text += ", and no eye reads it"
		}
		say("%q %s", s.Name, text)
	}
	if len(switches) == 0 {
		say("There are no switches.")
	}
	until, all := time.Now().Add(wait), true
	for _, eye := range eyes {
		if eye.Version == 0 {
			say("The eye %q is shut out. It gets this once it enrolls again.", eye.Name)
			continue
		}
		took, err := false, error(nil)
		for {
			if took, err = p.Took(ctx, eye); err != nil || took || time.Now().After(until) {
				break
			}
			select {
			case <-ctx.Done():
				err = context.Cause(ctx)
			case <-time.After(time.Second):
				continue
			}
			break
		}
		switch {
		case err != nil:
			say("The eye %q has a new config, version %d. Whether it goes by it isn't known: %v", eye.Name, eye.Version, err)
		case !took:
			say("The eye %q has a new config, version %d, and hasn't said yet that it goes by it.", eye.Name, eye.Version)
		default:
			say("The eye %q goes by it now, version %d.", eye.Name, eye.Version)
		}
		all = all && took
	}
	return all, nil
}
