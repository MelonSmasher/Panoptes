// Package eye is the eye's process: it takes part in an installation, runs what its config
// says, and delivers what it finds.
//
// The collecting itself is in internal/collect. This package decides when each part of it
// runs, and keeps it to the interfaces that the host's guard covers. What it finds goes
// through an outbox on disk, so the central services can be away for as long as they like.
package eye

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/eye/outbox"
)

// Options are the eye's settings. Everything about the network comes from its config instead.
type Options struct {
	// StateDir is where it keeps its identity, its last config and its outbox. Only one eye
	// can use it at a time.
	StateDir string
	// GuardDir is where the host's guard writes its status.
	GuardDir string
	// Management are the interfaces that the host is managed through. If it's empty, it's what
	// the guard says.
	Management []string
	// OutboxBytes is how much the outbox holds, and OutboxAge for how long. Zero means the
	// default.
	OutboxBytes int64
	OutboxAge   time.Duration
	ageNotice   string
	// AllowContainerInterfaces lets it collect on interfaces that lead to containers on its own
	// host, which is only good for trying it out.
	AllowContainerInterfaces bool
	// RoutersEveryMinute has it read the neighbor caches of routers every minute, where that's quick, and not every
	// five.
	RoutersEveryMinute bool
	// SwitchRows is how many rows it asks a switch for at once, SwitchTimeout how long it waits for an answer the first
	// time, and SwitchesAtOnce how many it reads at the same time. Zero means the default.
	SwitchRows     int
	SwitchTimeout  time.Duration
	SwitchesAtOnce int
	Version        string
	Log            *slog.Logger

	// askAgain is askAgainEvery, except in tests.
	askAgain time.Duration
}

const (
	lockFile    = "lock"
	revokedFile = "revoked"
	outboxFile  = "outbox.db"
	// switchesFile is what reading switches has to remember.
	switchesFile = "switches.json"
	// singleFile durably stores per-generation sequence counters for single-device SNMP polling.
	singleFile = "single.json"
	// loginsFile is how far the changes of their logins are. There's no login in it.
	loginsFile = "logins.json"
	// askedFile is when each network was last asked for SNMPv3.
	askedFile = "asked.json"
	// latelyFile is who was asked in the last hour.
	latelyFile = "asked-lately.jsonl"

	// identityPoll is how often an eye without a usable identity looks for a new one.
	identityPoll = 2 * time.Second
	// askAgainEvery is how often a revoked eye asks whether it's still shut out, and askAgainFor how long
	// it waits for the answer. Nobody else can use its directory meanwhile.
	askAgainEvery = time.Hour
	askAgainFor   = 10 * time.Second
)

// ErrRunning means that an eye is using the directory.
var ErrRunning = errors.New("an eye is running with this state directory; stop it first")

// Lock takes the state directory, until the function it returns is called.
func Lock(dir string) (unlock func(), err error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the eye's own directory
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // descriptors are small
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrRunning
		}
		return nil, fmt.Errorf("locking %s: %w", dir, err)
	}
	return func() { _ = f.Close() }, nil // which unlocks it
}

func (o *Options) limitAge() {
	if o.OutboxAge > outbox.DefaultMaxAge {
		o.ageNotice = "PANOPTES_OUTBOX_MAX_AGE exceeds seven days. The eye keeps at most seven days."
		o.Log.Warn(o.ageNotice, "requested", o.OutboxAge)
		o.OutboxAge = outbox.DefaultMaxAge
	}
}

// Run runs the eye until ctx ends.
//
// It doesn't return because of anything that can get better by itself or with an admin's help.
// An eye that hasn't enrolled, or that has been revoked, collects nothing and waits until it
// has been enrolled again. One that has been revoked also asks now and then whether it still is.
func Run(ctx context.Context, o Options) error {
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return err
	}
	o.limitAge()
	if o.askAgain <= 0 {
		o.askAgain = askAgainEvery
	}
	told := ""
	var asked time.Time
	idle := func(message string) {
		if message != told {
			o.Log.Error(message)
			told = message
		}
		if err := writeHealth(o.StateDir, false, strings.TrimSpace(message+" "+o.ageNotice)); err != nil {
			o.Log.Error("couldn't write the health file", "error", err)
		}
	}
	for ctx.Err() == nil {
		unlock, err := Lock(o.StateDir)
		if err != nil && !errors.Is(err, ErrRunning) {
			return err
		}
		if err != nil {
			idle("waiting for another process that uses " + o.StateDir)
		} else {
			ask := asked.IsZero() || time.Since(asked) >= o.askAgain
			if ask {
				asked = time.Now()
			}
			err = runEnrolled(ctx, o, ask, func() { told, asked = "", time.Time{} })
			unlock()
			switch {
			case errors.Is(err, errMoved):
				o.Log.Info("connecting again", "reason", err)
				continue
			case errors.Is(err, client.ErrNotEnrolled):
				idle("this eye hasn't enrolled yet; run panoptes-eye enroll")
			case errors.Is(err, client.ErrRevoked):
				idle("this eye has been revoked, so it collects nothing; to use it again, make a token for it and run panoptes-eye enroll --replace")
			case err != nil:
				return err
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(identityPoll):
		}
	}
	return nil
}

// runEnrolled runs the eye with the identity that it has. It returns ErrNotEnrolled if there's
// none, and ErrRevoked if it's no good any more. If it was no good before, `ask` has it ask whether that's
// still so.
func runEnrolled(ctx context.Context, o Options, ask bool, starting func()) error {
	eye, err := client.Open(o.StateDir, o.Log)
	if err != nil {
		return err
	}
	key, err := publicKey(eye.Identity())
	if err != nil {
		return err
	}
	// It remembers that across restarts. Otherwise it would collect for a moment after each of
	// them, until the bus has turned it away again.
	mark := filepath.Join(o.StateDir, revokedFile)
	switch revoked, err := os.ReadFile(mark); { //nolint:gosec // the eye's own directory
	case err == nil && strings.TrimSpace(string(revoked)) == key:
		// Somebody may have restored the wrong backup, and then the right one. All eyes that had enrolled
		// in between would have to be enrolled again, wherever they are.
		if !ask || !readmitted(ctx, eye) {
			return client.ErrRevoked
		}
		if err := os.Remove(mark); err != nil {
			return err
		}
		o.Log.InfoContext(ctx, "the installation knows this eye again, so it goes on")
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return err
	}
	starting()
	err = newService(o, eye).run(ctx)
	if errors.Is(err, client.ErrRevoked) {
		if err := os.WriteFile(mark, []byte(key+"\n"), 0o600); err != nil {
			o.Log.ErrorContext(ctx, "couldn't note that the eye has been revoked", "error", err)
		}
	}
	return err
}

func readmitted(ctx context.Context, eye *client.Eye) bool {
	ctx, cancel := context.WithTimeout(ctx, askAgainFor)
	defer cancel()
	return eye.Readmitted(ctx) == nil
}

// publicKey returns the nkey that an identity logs in with.
func publicKey(id client.Identity) (string, error) {
	claims, err := jwt.DecodeUserClaims(id.JWT)
	if err != nil {
		return "", fmt.Errorf("the eye's JWT: %w", err)
	}
	return claims.Subject, nil
}
