// Package doctor looks at an installation from inside of it, and says what an operator should
// look into and where.
//
// It only reads. Every check stands on its own: whatever is broken, the others still say what
// they can.
package doctor

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/melonsmasher/panoptes/internal/indexer/opensearch"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// Level is how bad a finding is.
type Level int

const (
	// Good needs no attention.
	Good Level = iota
	// Warning isn't a problem yet, or only for part of what Panoptes does.
	Warning
	// Problem keeps something from working.
	Problem
)

func (l Level) String() string { return [...]string{"ok", "WARNING", "PROBLEM"}[l] }

// Finding is what one check has to say about one thing.
type Finding struct {
	Level Level
	// About is what it's about, in a word or two.
	About string
	// Says is what's the matter, and Do what to do about it, which is empty for a good one.
	Says, Do string
}

func good(about, format string, args ...any) Finding {
	return Finding{Good, about, fmt.Sprintf(format, args...), ""}
}

// what every check works with. A connection is nil if there's none, and then a check that needs it
// has nothing to say: what's wrong with the connection is in the findings already.
type patient struct {
	settings *roles.Settings
	pool     *pgxpool.Pool
	nc       *nats.Conn
	search   *opensearch.Client
	now      time.Time
}

const (
	// checkFor is how long one check may take.
	checkFor = 20 * time.Second
	// connectFor is how long NATS has to answer.
	connectFor = 5 * time.Second
	// reachFor is how long the endpoint for eyes has to answer. It's asked twice if a firewall is in the way.
	reachFor = 5 * time.Second
)

// Examine runs every check and writes down what they find. It returns how many of the findings
// need attention.
func Examine(ctx context.Context, env *roles.Env, out io.Writer) (int, error) {
	p := patient{settings: env.Settings, now: time.Now()}
	var err error
	if p.pool, err = env.DB(); err != nil {
		return 0, err
	}
	if p.nc, err = env.NATS(); err != nil {
		return 0, err
	}
	if p.search, err = opensearch.FromSettings(env.Settings); err != nil {
		return 0, err
	}
	for start := time.Now(); !p.nc.IsConnected() && time.Since(start) < connectFor && ctx.Err() == nil; {
		time.Sleep(50 * time.Millisecond)
	}

	worst := 0
	for _, check := range []func(context.Context, *patient) []Finding{
		processes, database, clock, disks, bus, aimed, guard, queues, search, certificates, eyes, directories, alerts, vulnerabilityData, backups, kept,
	} {
		ctx, cancel := context.WithTimeout(ctx, checkFor)
		found := check(ctx, &p)
		cancel()
		for _, f := range found {
			if f.Level != Good {
				worst++
			}
			if err := write(out, f); err != nil {
				return worst, err
			}
		}
	}
	return worst, env.Settings.Err()
}

func write(out io.Writer, f Finding) error {
	_, err := fmt.Fprintf(out, "%-8s %-13s %s\n", f.Level, f.About, f.Says)
	if err == nil && f.Do != "" {
		_, err = fmt.Fprintf(out, "%-22s %s\n", "", strings.ReplaceAll(f.Do, "\n", "\n"+strings.Repeat(" ", 23)))
	}
	return err
}

// ago says how long something has been, the way people do.
func ago(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%d seconds", int(d.Seconds()))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d.Hours()/24))
}

// size writes a number of bytes the way people do.
func size(n int64) string {
	const units = "KMGTP"
	if n < 1<<10 {
		return fmt.Sprintf("%d bytes", n)
	}
	v, i := float64(n)/(1<<10), 0
	for v >= 1<<10 && i < len(units)-1 {
		v /= 1 << 10
		i++
	}
	if v < 10 {
		return fmt.Sprintf("%.1f %cB", v, units[i])
	}
	return fmt.Sprintf("%.0f %cB", v, units[i])
}
