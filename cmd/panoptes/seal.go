package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"filippo.io/age"
)

// Backups are encrypted by the same program that they're of, so a host needs nothing else to
// make one or to open it. The format is age's (https://age-encryption.org/v1), and its own tool
// opens them too. deploy/compose/backup.sh and restore.sh use these commands.
func init() {
	addCommand(command{
		name:    "backup-key",
		summary: "Make a key for backups, and print it.",
		setup: func(*flag.FlagSet) func(context.Context, console) error {
			return func(_ context.Context, c console) error {
				key, err := age.GenerateHybridIdentity()
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(c.out, key)
				return err
			}
		},
	})
	for _, about := range []struct {
		name, summary string
		do            func(out io.Writer, in io.Reader, key *age.HybridIdentity) error
	}{
		{"seal", "Encrypt what comes in with the key PANOPTES_BACKUP_KEY, and write it out.", seal},
		{"unseal", "Decrypt what was sealed with the key PANOPTES_BACKUP_KEY, and write it out.", unseal},
	} {
		addCommand(command{
			name: about.name, summary: about.summary,
			setup: func(*flag.FlagSet) func(context.Context, console) error {
				return func(_ context.Context, c console) error {
					text := c.settings.Required("BACKUP_KEY")
					if err := c.settings.Err(); err != nil {
						return err
					}
					key, err := age.ParseHybridIdentity(strings.TrimSpace(text))
					if err != nil {
						// The library's error can quote the key.
						return errors.New("PANOPTES_BACKUP_KEY isn't a backup key, which starts with AGE-SECRET-KEY-PQ-1")
					}
					return about.do(c.out, c.in, key)
				}
			},
		})
	}
}

func seal(out io.Writer, in io.Reader, key *age.HybridIdentity) error {
	w, err := age.Encrypt(out, key.Recipient())
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, in); err != nil {
		return err
	}
	// Without this last piece, opening it fails. So a backup that was cut short can't pass for
	// a whole one.
	return w.Close()
}

func unseal(out io.Writer, in io.Reader, key *age.HybridIdentity) error {
	r, err := age.Decrypt(in, key)
	var wrong *age.NoIdentityMatchError
	if errors.As(err, &wrong) {
		return errors.New("this was sealed with another key")
	}
	if err != nil {
		return fmt.Errorf("this isn't a sealed backup: %w", err)
	}
	if _, err := io.Copy(out, r); err != nil {
		return fmt.Errorf("the backup is damaged, or it was cut short: %w", err)
	}
	return nil
}
