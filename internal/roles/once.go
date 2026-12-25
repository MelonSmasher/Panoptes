package roles

import "log/slog"

// Once gives fn what a role is set up with, and closes the connections again when it's done. It's
// for commands that look at an installation from inside of it. Nothing runs, so nothing waits
// for the database or for NATS either.
func Once(settings *Settings, log *slog.Logger, fn func(*Env) error) error {
	h := newHealth()
	sh := &shared{settings: settings, log: log, health: h}
	defer sh.close()
	err := fn(&Env{Settings: settings, Log: log, shared: sh, health: h})
	if missing := settings.Err(); missing != nil {
		return missing // it names the settings, and what fn made of the gap is no news
	}
	return err
}
