package main

import (
	"context"
	"flag"

	"github.com/melonsmasher/panoptes/internal/vulns"
)

func init() {
	registry.Register(vulns.Role())
	addCommand(command{
		name: "vulndata-export",
		summary: "Write everything that's known about vulnerabilities to a file, for installations\n" +
			"without internet access. It's signed with PANOPTES_VULNDATA_SIGNING_KEY.\n" +
			"  --file <file>   where it goes; the directory needs room for it twice",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			file := flags.String("file", "", "where the bundle goes")
			return func(ctx context.Context, c console) error { return vulns.Export(ctx, c.settings, c.log, *file) }
		},
	})
	addCommand(command{
		name: "vulndata-import",
		summary: "Read such a file. It has to be signed with the key that belongs to\n" +
			"PANOPTES_VULNDATA_PUBLIC_KEY.\n" +
			"  --file <file>   the file\n" +
			"  --older         take it even if there's newer data already",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			file := flags.String("file", "", "the bundle")
			older := flags.Bool("older", false, "take it even if there's newer data already")
			return func(ctx context.Context, c console) error {
				return vulns.Import(ctx, c.settings, c.log, *file, *older)
			}
		},
	})
	addCommand(command{
		name:    "vulndata-keys",
		summary: "Make the two keys for those files, and show them.",
		setup: func(*flag.FlagSet) func(context.Context, console) error {
			return func(_ context.Context, c console) error { return vulns.NewKeys(c.out) }
		},
	})
}
