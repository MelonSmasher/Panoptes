// Command panoptes-eye is the sensor of Panoptes. It runs on a host that has an address on the
// networks it's to look at, as a user without privileges, with the capability NET_RAW.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/eye"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// version is set by the linker for a release.
var version string

const (
	envPrefix       = "PANOPTES_"
	defaultStateDir = "/var/lib/panoptes"
)

func main() {
	// The first signal starts a clean shutdown, and a second one ends the process right away.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.LookupEnv, os.Stdin, os.Stdout, os.Stderr))
}

const usage = `usage: panoptes-eye <command> [flags]

Commands:
  enroll       Join an installation. An admin makes the token for it, and the command to run.
                 --server <url>   the enrollment endpoint, such as https://192.0.2.10:8443
                 --token <token>  the token, or - to read it from standard input; also
                                  PANOPTES_ENROLL_TOKEN
                 --name <name>    what to call a new eye (default: the host's name)
                 --replace        give up the identity that this eye has now
  run          Collect, until it's told to stop.
  healthcheck  Say what the running eye is doing, and exit with 0 if that's its work.
  help         Show this.

Settings are environment variables:
  PANOPTES_STATE_DIR              the eye's identity, its last config and its outbox
                                  (default ` + defaultStateDir + `)
  PANOPTES_HOSTGUARD_STATUS_DIR   where panoptes-hostguard writes its status
                                  (default ` + status.DefaultDir + `)
  PANOPTES_MANAGEMENT_INTERFACES  the interfaces that this host is managed through, separated
                                  by commas (default: what hostguard's configuration says).
                                  The eye collects on these and on hostguard's VLAN interfaces.
  PANOPTES_OUTBOX_MAX_MB          how much to keep while the central services can't be
                                  reached (default 512)
  PANOPTES_OUTBOX_MAX_AGE         and for how long, such as 48h (default and maximum 168h)
  PANOPTES_LOG_LEVEL              debug, info, warn or error (default info)
  PANOPTES_ROUTERS_EVERY_MINUTE   whether it reads the ARP caches of routers every minute, so that new
                                  devices behind them are found sooner (default 1). With 0, it's
                                  every five. Large and slow ones are read every five in any case.
  PANOPTES_SWITCH_ROWS            how many rows of a table it asks a switch for at once, from 1 to 100
                                  (default 25). Fewer are easier on a switch, and take more requests.
  PANOPTES_SWITCH_TIMEOUT         how long it waits for a switch's answer before it asks again, from 1s
                                  to 30s (default 2s). After the first time, it waits twice as long.
  PANOPTES_SWITCHES_AT_ONCE       how many switches it reads at the same time, from 1 to 64 (default 16)
  PANOPTES_ALLOW_CONTAINER_INTERFACES
                                  1 lets it collect on container networks of this host. That's
                                  for trying it out, never for a real eye.
`

// run does what the command line asks and returns the exit code.
func run(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	o, err := options(lookup, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-eye: %v\n", err)
		return 2
	}
	command, args := args[0], args[1:]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprint(stderr, usage) }
	r := client.EnrollRequest{Dir: o.StateDir}
	if command == "enroll" {
		r.Token, _ = lookup(envPrefix + "ENROLL_TOKEN")
		r.Name, _ = os.Hostname()
		flags.StringVar(&r.Server, "server", "", "")
		flags.StringVar(&r.Token, "token", r.Token, "")
		flags.StringVar(&r.Name, "name", r.Name, "")
		flags.BoolVar(&r.Replace, "replace", false, "")
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2 // Parse has explained it
	}
	if flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected argument %q\n%s", flags.Arg(0), usage)
		return 2
	}

	switch command {
	case "enroll":
		err = enroll(ctx, r, stdin, stdout)
	case "run":
		err = eye.Run(ctx, o)
	case "healthcheck":
		var h eye.Health
		if h, err = eye.ReadHealth(o.StateDir); err == nil {
			_, _ = fmt.Fprintln(stdout, h.Message)
			if !h.OK {
				return 1
			}
		}
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", command, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-eye: %v\n", err)
		return 1
	}
	return 0
}

func enroll(ctx context.Context, r client.EnrollRequest, stdin io.Reader, stdout io.Writer) error {
	if r.Server == "" || r.Token == "" {
		return errors.New("enrolling takes --server and --token")
	}
	if r.Token == "-" {
		line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("reading the token: %w", err)
		}
		r.Token = strings.TrimSpace(line)
	}
	// A running eye would write its old identity over the new one.
	unlock, err := eye.Lock(r.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	id, err := client.Enroll(ctx, r)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "enrolled as eye %s, at site %s\n", id.EyeID, id.SiteID)
	return err
}

// options reads the settings.
func options(lookup func(string) (string, bool), stderr io.Writer) (eye.Options, error) {
	var errs []error
	get := func(name, otherwise string) string {
		if v, ok := lookup(envPrefix + name); ok && v != "" {
			return v
		}
		return otherwise
	}
	o := eye.Options{
		StateDir: get("STATE_DIR", defaultStateDir),
		GuardDir: get("HOSTGUARD_STATUS_DIR", status.DefaultDir),
		Version:  programVersion(),

		RoutersEveryMinute: true,
	}
	for name := range strings.SplitSeq(get("MANAGEMENT_INTERFACES", ""), ",") {
		if name = strings.TrimSpace(name); name != "" {
			o.Management = append(o.Management, name)
		}
	}
	if s := get("OUTBOX_MAX_MB", ""); s != "" {
		mb, err := strconv.ParseInt(s, 10, 32)
		if err != nil || mb < 1 {
			errs = append(errs, errors.New(envPrefix+"OUTBOX_MAX_MB has to be a number of megabytes"))
		}
		o.OutboxBytes = mb << 20
	}
	if s := get("OUTBOX_MAX_AGE", ""); s != "" {
		age, err := time.ParseDuration(s)
		if err != nil || age <= 0 {
			errs = append(errs, errors.New(envPrefix+"OUTBOX_MAX_AGE has to be a time such as 48h"))
		}
		o.OutboxAge = age
	}
	for name, n := range map[string]struct {
		to   *int
		most int
	}{"SWITCH_ROWS": {&o.SwitchRows, 100}, "SWITCHES_AT_ONCE": {&o.SwitchesAtOnce, 64}} {
		if s := get(name, ""); s != "" {
			var err error
			if *n.to, err = strconv.Atoi(s); err != nil || *n.to < 1 || *n.to > n.most {
				errs = append(errs, fmt.Errorf("%s%s has to be a number from 1 to %d", envPrefix, name, n.most))
			}
		}
	}
	if s := get("SWITCH_TIMEOUT", ""); s != "" {
		var err error
		if o.SwitchTimeout, err = time.ParseDuration(s); err != nil || o.SwitchTimeout < time.Second || o.SwitchTimeout > 30*time.Second {
			errs = append(errs, errors.New(envPrefix+"SWITCH_TIMEOUT has to be a time from 1s to 30s"))
		}
	}
	for name, on := range map[string]*bool{"ALLOW_CONTAINER_INTERFACES": &o.AllowContainerInterfaces, "ROUTERS_EVERY_MINUTE": &o.RoutersEveryMinute} {
		if s := get(name, ""); s != "" {
			var err error
			if *on, err = strconv.ParseBool(s); err != nil {
				errs = append(errs, errors.New(envPrefix+name+" has to be 1 or 0"))
			}
		}
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, errors.New(envPrefix+"LOG_LEVEL has to be debug, info, warn or error"))
	}
	o.Log = slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))
	return o, errors.Join(errs...)
}

// programVersion is what the linker was told, or else the commit that it was built from.
func programVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				return s.Value
			}
		}
	}
	return "dev"
}
