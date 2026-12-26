// Command panoptes-worker finds out what runs on the devices in the inventory. It connects to
// them, so it runs in a container of its own that has no privileges, on a network where the
// host's firewall guard says what it may reach.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"

	"github.com/melonsmasher/panoptes/internal/enrich/worker"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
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

const usage = `usage: panoptes-worker <command> [flags]

Commands:
  enroll       Join an installation. An admin creates the worker, says which address spaces
               it's for, and makes the token.
                 --server <url>   the enrollment endpoint, such as https://192.0.2.10:8444
                 --token <token>  the token, or - to read it from standard input; also
                                  PANOPTES_ENROLL_TOKEN
                 --replace        give up the identity that this worker has now
  run          Do enrichment jobs, until it's told to stop.
  healthcheck  Say what the running worker is doing, and exit with 0 if that's its work.
  help         Show this.

Settings are environment variables:
  PANOPTES_STATE_DIR           the worker's identity (default ` + defaultStateDir + `)
  PANOPTES_WORKER_JOBS         how many devices it looks at, at a time (default 4)
  PANOPTES_WORKER_RATE         how many connections and probes it starts in a second, over all
                               jobs (default 500). Each job has limits of its own as well.
  PANOPTES_WORKER_CONNECTIONS  how many connections it has at a time (default 500)
  PANOPTES_WORKER_NEVER        addresses and ranges that it leaves alone whatever a job says,
                               separated by commas. Its own and those of the services it uses
                               always count.
  PANOPTES_WORKER_NEEDS_GUARD  true: it scans nothing unless hostguard's rules are in place on its host
                               and say where it may go (default false)
  PANOPTES_WORKER_BROWSER_DIR  the directory that it shares with panoptes-browser's container.
                               Without it, there are no screenshots.
  PANOPTES_WORKER_OCR_DIR      the same for panoptes-ocr, which reads the text in them
  PANOPTES_WORKER_DECODER_DIR  the same for panoptes-decoder, for cameras with H.264 or H.265
  PANOPTES_HOSTGUARD_STATUS_DIR
                               where panoptes-hostguard writes its status, if the host has it
                               (default ` + status.DefaultDir + `). The worker
                               says so if its rules aren't in place.
  PANOPTES_LOG_LEVEL           debug, info, warn or error (default info)
`

// run does what the command line asks and returns the exit code.
func run(ctx context.Context, args []string, lookup func(string) (string, bool), stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	o, err := options(lookup, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-worker: %v\n", err)
		return 2
	}
	command, args := args[0], args[1:]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprint(stderr, usage) }
	r := client.WorkerRequest{Dir: o.StateDir}
	if command == "enroll" {
		r.Token, _ = lookup(envPrefix + "ENROLL_TOKEN")
		flags.StringVar(&r.Server, "server", "", "")
		flags.StringVar(&r.Token, "token", r.Token, "")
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
		if err = worker.Run(ctx, o); errors.Is(err, client.ErrRevoked) {
			err = errors.New("an admin has shut this worker out. It needs a new token, and enroll --replace")
		}
	case "healthcheck":
		var h worker.Health
		if h, err = worker.ReadHealth(o.StateDir); err == nil {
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
		_, _ = fmt.Fprintf(stderr, "panoptes-worker: %v\n", err)
		return 1
	}
	return 0
}

func enroll(ctx context.Context, r client.WorkerRequest, stdin io.Reader, stdout io.Writer) error {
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
	// A running worker would write its old identity over the new one.
	unlock, err := worker.Lock(r.Dir)
	if err != nil {
		return err
	}
	defer unlock()
	id, err := client.EnrollWorker(ctx, r)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, enrolled(id.WorkerID, len(id.AddressSpaceIDs)))
	return err
}

func enrolled(id string, spaces int) string {
	return "enrolled as worker " + id + ", for " + worker.Counted(spaces, "address space", "address spaces")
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

// options reads the settings.
func options(lookup func(string) (string, bool), stderr io.Writer) (worker.Options, error) {
	var errs []error
	get := func(name, otherwise string) string {
		if v, ok := lookup(envPrefix + name); ok && v != "" {
			return v
		}
		return otherwise
	}
	number := func(name string) int {
		s := get(name, "")
		if s == "" {
			return 0 // the default
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 100_000 {
			errs = append(errs, errors.New(envPrefix+name+" has to be a number from 1 to 100000"))
		}
		return n
	}
	o := worker.Options{
		StateDir: get("STATE_DIR", defaultStateDir), Version: programVersion(),
		BrowserDir: get("WORKER_BROWSER_DIR", ""), OCRDir: get("WORKER_OCR_DIR", ""), DecoderDir: get("WORKER_DECODER_DIR", ""), GuardDir: get("HOSTGUARD_STATUS_DIR", status.DefaultDir),
		Jobs: number("WORKER_JOBS"), Rate: number("WORKER_RATE"), Concurrency: number("WORKER_CONNECTIONS"), NearHops: number("WORKER_NEAR_HOPS"),
	}
	if s := get("WORKER_NEEDS_GUARD", "false"); s == "true" || s == "false" {
		o.NeedsGuard = s == "true"
	} else { // whoever set it wanted a limit, so it doesn't start without
		errs = append(errs, errors.New(envPrefix+"WORKER_NEEDS_GUARD has to be true or false"))
	}
	for item := range strings.SplitSeq(get("WORKER_NEVER", ""), ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if ip, ipErr := netip.ParseAddr(item); ipErr == nil {
			p, err = netip.PrefixFrom(ip, ip.BitLen()), nil
		}
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			errs = append(errs, errors.New(envPrefix+"WORKER_NEVER has something in it that's no address or range"))
			break
		}
		o.Never = append(o.Never, p.Masked())
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(get("LOG_LEVEL", "info"))); err != nil {
		errs = append(errs, errors.New(envPrefix+"LOG_LEVEL has to be debug, info, warn or error"))
	}
	o.Log = slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))
	return o, errors.Join(errs...)
}
