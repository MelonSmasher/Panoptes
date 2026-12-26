package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// The nightly backup runs next to Postgres's own tools, in an image that isn't ours, and needs this program there to encrypt it.
func init() {
	addCommand(command{
		name:    "copy-program",
		summary: "Copy this program to a file, for a container that has tools which this one hasn't.",
		args:    "FILE",
		setup: func(flags *flag.FlagSet) func(context.Context, console) error {
			return func(context.Context, console) error {
				if flags.NArg() != 1 {
					return errors.New("name one file to copy it to")
				}
				return copyProgram(flags.Arg(0))
			}
		},
	})
}

func init() {
	addCommand(command{
		name:    "version",
		summary: "Print the commit that this program was made from.",
		setup: func(*flag.FlagSet) func(context.Context, console) error {
			return func(_ context.Context, c console) error {
				_, err := fmt.Fprintln(c.out, revision)
				return err
			}
		},
	})
}

func copyProgram(to string) (err error) {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	in, err := os.Open(self) //nolint:gosec // this program
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, in.Close()) }()
	// The one from before can be at work right now, and a program that runs can't be written to. It can be replaced.
	out, err := os.OpenFile(to+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // whoever runs this says where, and others have to run it
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		return errors.Join(err, out.Close())
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(to+".new", to); err != nil { //nolint:gosec // whoever runs this says where
		return err
	}
	return os.Chmod(filepath.Dir(to), 0o755) //nolint:gosec // others have to get to it
}
