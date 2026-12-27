// Command panoptes is the central services of Panoptes, in one binary.
//
// Each area registers its role in a file of its own, role_<area>.go, and this file needn't
// change for a new one.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest"
	"github.com/melonsmasher/panoptes/internal/ingest/keepaway"
	"github.com/melonsmasher/panoptes/internal/query/stored"
	"github.com/melonsmasher/panoptes/internal/roles"
)

// registry holds the roles of this binary. The role_*.go files fill it from init.
var registry roles.Registry

// A command is something to run once, by hand, apart from the ones that main.go has itself.
// An area adds its own next to its role.
type command struct {
	name string
	// summary says what it does, for the help text.
	summary string
	// args says what comes after its flags, for the help text. Without that, it takes nothing.
	args string
	// setup adds the command's flags, and returns what runs it once they're parsed.
	setup func(flags *flag.FlagSet) func(ctx context.Context, c console) error
}

// console is what a command works with.
type console struct {
	settings *roles.Settings
	log      *slog.Logger
	in       io.Reader
	out      io.Writer
	args     []string
}

// commands are the ones that areas have added.
var commands []command

// addCommand is for init functions, so it panics on a mistake.
func addCommand(c command) {
	taken := slices.Contains([]string{"serve", "migrate", "healthcheck", "help"}, c.name) ||
		slices.ContainsFunc(commands, func(o command) bool { return o.name == c.name })
	if c.name == "" || strings.HasPrefix(c.name, "-") || c.summary == "" || c.setup == nil || taken {
		panic(fmt.Sprintf("the command %q is incomplete, or there are two", c.name))
	}
	commands = append(commands, c)
}

func main() {
	// The first signal starts a clean shutdown. After that, stop restores the default, so a
	// second one ends the process right away.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.LookupEnv, os.Stdin, os.Stdout, os.Stderr))
}

var (
	// errUsage means the command line was wrong, and that the user has been told.
	errUsage = errors.New("usage")
	// errSaid means that a command didn't succeed, and has said why.
	errSaid = errors.New("said")
)

// run does what the command line asks and returns the exit code.
func run(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout, stderr io.Writer) int {
	settings := roles.NewSettings(lookup)
	log, err := newLogger(settings, stderr)
	if err == nil {
		err = dispatch(ctx, args, settings, log, stdin, stdout, stderr)
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errUsage):
		return 2
	case errors.Is(err, errSaid):
		return 1
	}
	log.Error("panoptes failed", "error", err)
	return 1
}

func dispatch(ctx context.Context, args []string, settings *roles.Settings, log *slog.Logger, stdin io.Reader, stdout, stderr io.Writer) error {
	command := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command, args = args[0], args[1:]
	}
	flags := flag.NewFlagSet("panoptes "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { usage(stderr) }
	var only string
	var staging bool
	var added func(context.Context, console) error
	takes := false
	if command == "serve" {
		flags.StringVar(&only, "roles", "", "the roles to run, separated by commas")
	}
	if command == "migrate" {
		flags.BoolVar(&staging, "restore-staging", false, "print the supported format for staged restore files and exit")
	}
	for _, c := range commands {
		if c.name == command {
			added, takes = c.setup(flags), c.args != ""
			flags.Usage = func() {
				_, _ = fmt.Fprintf(stderr, "usage: panoptes %s\n\n%s\n", strings.TrimSpace(c.name+" [flags] "+c.args), c.summary)
				flags.PrintDefaults()
			}
		}
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil {
		return errUsage // Parse has explained it
	}
	if flags.NArg() > 0 && !takes {
		_, _ = fmt.Fprintf(stderr, "unexpected argument %q\n", flags.Arg(0))
		usage(stderr)
		return errUsage
	}

	if added != nil {
		return added(ctx, console{settings: settings, log: log, in: stdin, out: stdout, args: flags.Args()})
	}
	switch command {
	case "serve":
		if settings.String("RESTORE_PENDING", "") != "" {
			return errors.New("restore pending: finish restore.sh before starting services")
		}
		names := roles.SplitList(only)
		if len(names) == 0 {
			names = settings.List("ROLES")
		}
		if err := settings.Err(); err != nil {
			return err // an unreadable ROLES must not mean all of them
		}
		selected, err := registry.Select(names)
		if err != nil {
			return err
		}
		return roles.Serve(ctx, selected, settings, log)
	case "migrate":
		if staging {
			_, err := fmt.Fprintln(stdout, keepaway.RestoreStaging)
			return err
		}
		return migrate(ctx, settings, log)
	case "healthcheck":
		return healthcheck(ctx, settings)
	case "help":
		usage(stdout)
		return nil
	}
	_, _ = fmt.Fprintf(stderr, "unknown command %q\n", command)
	usage(stderr)
	return errUsage
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage: panoptes [command] [flags]

Commands:
  serve        Run the central services (the default).
                 --roles a,b   run only these; also PANOPTES_ROLES
  migrate      Bring the database schema up to date, as the table owner, and set up the
               application's login. Run it before a new version serves.
                 --restore-staging   print the format for staged restore files and exit
  healthcheck  Ask the local process whether it's ready, and exit with 0 if it is.
  help         Show this.
`)
	for _, c := range commands {
		_, _ = fmt.Fprintf(w, "  %-11s  %s\n", c.name, strings.ReplaceAll(c.summary, "\n", "\n               "))
	}
	_, _ = fmt.Fprint(w, "\nRoles:\n")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, role := range registry.All() {
		note := ""
		if role.OptIn {
			note = " (only runs when it's named)"
		}
		_, _ = fmt.Fprintf(tw, "  %s\t%s%s\n", role.Name, role.Summary, note)
	}
	_ = tw.Flush()
	_, _ = fmt.Fprint(w, `
Settings are environment variables. To read one from a file instead, such as a Docker
secret, add _FILE to its name and set it to the path.
  PANOPTES_DB_URL            the database, as the application's login
  PANOPTES_DB_MAX_CONNS      most database connections to hold
  PANOPTES_VULNDATA_DB_URL   the database, as a login for the role vulndata alone (migrate only,
                             to set that login up; the role itself has it in PANOPTES_DB_URL)
  PANOPTES_ENROLLMENT_DB_URL the same for the role enrollment, whose login may only enroll
                             eyes and workers and renew their access
  PANOPTES_NATS_AUTH_DB_URL  the same for the role nats-auth, whose login may only read which
                             keys have been revoked
  PANOPTES_DB_OWNER_URL      the database, as the table owner (migrate only)
  PANOPTES_NATS_URL          the NATS server
  PANOPTES_NATS_CREDS        NATS credentials: a user JWT and its nkey seed
  PANOPTES_NATS_CA           the PEM certificate that signed the NATS server's
  PANOPTES_NATS_REPLICAS     copies of each stream, on a NATS cluster (default 1)
  PANOPTES_SECRETS_KEY       what encrypts the secrets in the database, such as passwords of
                             notification channels: 64 hexadecimal digits
  PANOPTES_HEALTH_ADDR       where /healthz and /readyz listen (default `+roles.DefaultHealthAddr+`)
  PANOPTES_SHUTDOWN_TIMEOUT  how long a shutdown may take (default 8s)
  PANOPTES_LOG_LEVEL         debug, info, warn or error (default info)
`)
}

func newLogger(settings *roles.Settings, w io.Writer) (*slog.Logger, error) {
	var level slog.Level
	name := settings.String("LOG_LEVEL", "info")
	bad := level.UnmarshalText([]byte(name))
	log := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
	if err := settings.Err(); err != nil {
		return log, err
	}
	if bad != nil {
		return log, errors.New(roles.EnvPrefix + "LOG_LEVEL must be debug, info, warn or error")
	}
	return log, nil
}

// migrate runs the migrations as the table owner. If DB_URL is set, it also makes sure the
// login in it exists, so that a new installation needs nothing but two secrets. Leave
// DB_URL out where someone else manages the logins. The same goes for the logins of the roles that
// have one of their own: vulndata, enrollment and nats-auth.
func migrate(ctx context.Context, settings *roles.Settings, log *slog.Logger) error {
	owner := settings.Required("DB_OWNER_URL")
	replay := settings.String("REPLAY_ID", "")
	restore, dir := settings.String("RESTORE_FROM", ""), settings.String("DELETIONS_DIR", "")
	stopped, _ := time.Parse(time.RFC3339, settings.String("RESTORE_STOPPED", "")) // otherwise nobody knows
	type login struct {
		setting, url string
		ensure       func(ctx context.Context, ownerURL, user, password string) error
	}
	logins := []login{
		{"DB_URL", "", db.EnsureLogin}, {"VULNDATA_DB_URL", "", db.EnsureVulndataLogin},
		{"ENROLLMENT_DB_URL", "", db.EnsureEnrollmentLogin}, {"NATS_AUTH_DB_URL", "", db.EnsureNATSAuthLogin},
	}
	for i := range logins {
		logins[i].url = settings.String(logins[i].setting, "")
	}
	pending := settings.String("RESTORE_PENDING", "")
	if err := settings.Err(); err != nil {
		return err
	}
	// The previous script also supplied a replay ID, but staged files without that ID.
	// Check both directions before changing the database, including a missing pending token.
	if pending != "" || restore != "" || replay != "" {
		if restore == "" || replay == "" || pending != keepaway.RestoreStaging+"-"+replay {
			return errors.New("restore pending: use matching versions of restore.sh and the migrator, then repeat restore.sh with --replace before starting services")
		}
	}
	if err := db.Migrate(ctx, owner, log); err != nil {
		return err
	}
	// Nothing that knows what queries mean now has started yet.
	conn, err := pgx.Connect(ctx, owner)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()
	if n, err := stored.Update(ctx, conn); err != nil {
		return err
	} else if n > 0 {
		log.Info("wrote the stored queries in today's words", "queries", n)
	}
	users := map[string]string{}
	for _, l := range logins {
		if l.url == "" {
			continue
		}
		login, err := pgx.ParseConfig(l.url)
		if err != nil {
			return fmt.Errorf("%s%s: %w", roles.EnvPrefix, l.setting, err)
		}
		if other, taken := users[login.User]; taken {
			return fmt.Errorf("%s%s has the same login as %s%s, and they mustn't have the same privileges", roles.EnvPrefix, l.setting, roles.EnvPrefix, other)
		}
		users[login.User] = l.setting
		if err := l.ensure(ctx, owner, login.User, login.Password); err != nil {
			return err
		}
		log.Info("a login is ready", "user", login.User)
	}
	pool, err := pgxpool.New(ctx, owner)
	if err != nil {
		return err
	}
	defer pool.Close()
	if restore == "" {
		if err := (keepaway.File{Dir: dir}).AcknowledgeRestore(ctx, pool); err != nil {
			return fmt.Errorf("acknowledging restored limits: %w", err)
		}
		if err := ingest.KeepAway(ctx, pool, dir, log); err != nil {
			log.Error("couldn't bring back what has kept eyes and workers away before a restore", "error", err)
		}
	} else {
		made, err := time.Parse("20060102T150405Z", restore)
		if err != nil {
			return err
		}
		if err := ingest.Restore(ctx, pool, dir, made, replay, stopped, log); err != nil {
			return fmt.Errorf("replaying deletions: %w", err)
		}
	}
	log.Info("the database schema is up to date", "version", db.LatestVersion())
	return nil
}

// healthcheck is for container images, which have no curl.
func healthcheck(ctx context.Context, settings *roles.Settings) error {
	addr := settings.String("HEALTH_ADDR", roles.DefaultHealthAddr)
	if err := settings.Err(); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%sHEALTH_ADDR: %w", roles.EnvPrefix, err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "localhost" // it listens on every address
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req) //nolint:gosec // our own address
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("not ready: %s", strings.TrimSpace(string(body)))
	}
	return nil
}
