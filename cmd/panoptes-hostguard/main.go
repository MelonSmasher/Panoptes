// Command panoptes-hostguard keeps the host firewall guard's nftables table in place on an
// eye host. It runs as root, as a systemd service that deploy/install/install.sh sets up.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/hostguard"
	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop) // a second signal ends the process right away
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage: panoptes-hostguard <command> [flags]

Commands:
  run     Put the table in place and keep it there. The systemd service runs this, as root.
  check   Check the configuration, and whether it suits this host. Needs root, and changes
          nothing.
  rules   Print the nftables table for the configuration. Changes nothing.
  status  Print the last check's result, and exit with 0 only if the guard is in place now.
  restore-limits
          Put back the kernel's limits for neighbors that run has raised, unless somebody else has
          changed them since. The service does this when it's stopped.

Flags:
  --config <file>     the configuration (default ` + config.DefaultPath + `)
  --status-dir <dir>  where the status goes (default ` + status.DefaultDir + `)
  --if-stopping       with restore-limits: do nothing unless systemd is stopping the service,
                      and isn't about to start it again
`

// service is what install.sh calls it.
const service = "panoptes-hostguard.service"

// run does what the command line asks and returns the exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprint(stderr, usage)
		return 2
	}
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() { _, _ = fmt.Fprint(stderr, usage) }
	path := flags.String("config", config.DefaultPath, "")
	dir := flags.String("status-dir", status.DefaultDir, "")
	ifStopping := flags.Bool("if-stopping", false, "")
	if err := flags.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2 // Parse has explained it
	}
	if flags.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected argument %q\n%s", flags.Arg(0), usage)
		return 2
	}

	var err error
	switch command {
	case "run":
		err = guard(ctx, *path, *dir, slog.New(slog.NewTextHandler(stderr, nil)))
	case "check":
		err = check(ctx, *path)
	case "restore-limits":
		err = restoreLimits(ctx, *dir, *ifStopping, stdout)
	case "rules":
		var t hostguard.Table
		if _, t, err = load(*path); err == nil {
			_, err = fmt.Fprint(stdout, t.Text)
		}
	case "status":
		err = printStatus(*dir, stdout)
	case "help", "-h", "--help":
		_, _ = fmt.Fprint(stdout, usage)
	default:
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n%s", command, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "panoptes-hostguard: %v\n", err)
		return 1
	}
	return 0
}

func load(path string) (config.Config, hostguard.Table, error) {
	c, err := config.Load(path)
	if err != nil {
		return c, hostguard.Table{}, err
	}
	text, err := rules.Table(c.Host)
	return c, hostguard.Table{Name: rules.TableName, Text: text}, err
}

func guard(ctx context.Context, path, dir string, log *slog.Logger) error {
	c, table, err := load(path)
	if err != nil {
		// A table from before is still in the kernel, but it isn't what's configured now.
		s := status.Status{State: status.Failed, Problem: err.Error()}
		return errors.Join(err, status.Write(dir, s))
	}
	return newGuard(c, table, dir, log).Run(ctx)
}

func newGuard(c config.Config, table hostguard.Table, dir string, log *slog.Logger) *hostguard.Guard {
	bridge := ""
	if c.Worker != nil {
		bridge = c.Worker.Bridge
	}
	return &hostguard.Guard{
		Table: table, VLANs: c.VLANs, Management: c.Management, WorkerBridge: bridge, Worker: c.Worker, StatusDir: dir, Log: log,
		LeaveLimits: c.LeaveLimits, Configuration: c.SHA256,
		Ready: func() {
			if err := notifySystemd("READY=1"); err != nil {
				log.Error("can't tell systemd that the guard is ready", "error", err)
			}
		},
	}
}

func check(ctx context.Context, path string) error {
	c, table, err := load(path)
	if err != nil {
		return err
	}
	return errors.Join(hostguard.Inspect(c.Host), table.Check(ctx))
}

func printStatus(dir string, w io.Writer) error {
	s, err := status.Read(dir)
	if err != nil {
		return err
	}
	say := func(format string, args ...any) {
		_, wErr := fmt.Fprintf(w, format+"\n", args...)
		err = errors.Join(err, wErr)
	}
	say("in place, checked %s", s.Checked.Time.Local().Format(time.DateTime))
	say("rule set %s", s.RuleSet)
	say("configuration %s", s.Configuration)
	say("guarded VLAN interfaces: %v", s.VLANs)
	if s.WorkerBridge != "" {
		if _, missing := os.Stat(filepath.Join("/sys/class/net", s.WorkerBridge)); missing != nil {
			say("worker's bridge: %s, which isn't there. If the worker has started, its network has another name, and nothing limits it", s.WorkerBridge)
		} else {
			say("worker's bridge: %s", s.WorkerBridge)
		}
	}
	if r := s.Reach; r != nil {
		where := func(list []status.Network) string {
			if len(list) == 0 {
				return "none"
			}
			var out []string
			for _, n := range list {
				out = append(out, fmt.Sprintf("%s (%s)", n.Network, n.Interface))
			}
			return strings.Join(out, ", ")
		}
		if r.Only {
			say("networks that the worker gets into: %s", where(r.Open))
		}
		say("VLANs that no worker gets into: %s", where(r.Closed))
	}
	if len(s.NeighborLimits) > 0 {
		say("the kernel's limits for neighbors, for the whole host and its containers:")
	}
	for _, l := range s.NeighborLimits {
		if l.Before == 0 {
			say("  %s = %d", l.Name, l.Value)
		} else {
			say("  %s = %d, and it was %d before hostguard raised it", l.Name, l.Value, l.Before)
		}
	}
	if s.LimitsTooLow != "" {
		say("Those limits are too low: %s. A device on a VLAN can use them up with addresses that it makes up. "+
			"Then this host and its containers can't reach anybody new, on any network. Everything stays blocked that should be.", s.LimitsTooLow)
	}
	return err
}

func restoreLimits(ctx context.Context, dir string, ifStopping bool, w io.Writer) error {
	if ifStopping {
		if stopping, err := isStopping(ctx); err != nil || !stopping {
			return err
		}
	}
	back, err := hostguard.PutLimitsBack(dir)
	for _, l := range back {
		_, wErr := fmt.Fprintf(w, "put back %s = %d\n", l.Name, l.Value)
		err = errors.Join(err, wErr)
	}
	return err
}

// isStopping asks systemd whether it's stopping the service. During a restart it isn't, and neither
// is it after a crash.
func isStopping(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	jobs, err := exec.CommandContext(ctx, "systemctl", "list-jobs", "--no-legend", "--no-pager", "--plain", service).Output()
	if err != nil {
		return false, fmt.Errorf("asking systemd whether the service is stopping: %w", err)
	}
	return stopJob(string(jobs)), nil
}

// stopJob finds the service in a list of jobs: a number, the unit, and what the job is.
func stopJob(jobs string) bool {
	for job := range strings.Lines(jobs) {
		if f := strings.Fields(job); len(f) >= 3 && f[1] == service && f[2] == "stop" {
			return true
		}
	}
	return false
}

// notifySystemd sends a message to the service manager, if there is one.
func notifySystemd(message string) error {
	name := os.Getenv("NOTIFY_SOCKET")
	if name == "" {
		return nil
	}
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: name, Net: "unixgram"})
	if err != nil {
		return err
	}
	_, err = conn.Write([]byte(message))
	return errors.Join(err, conn.Close())
}
