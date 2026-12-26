package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/melonsmasher/panoptes/internal/hostguard"
	"github.com/melonsmasher/panoptes/internal/hostguard/config"
	"github.com/melonsmasher/panoptes/internal/hostguard/rules"
	"github.com/melonsmasher/panoptes/internal/hostguard/status"
)

// wish is what somebody wants to let in.
type wish struct {
	interfaces, networks []string
	agent, nats          []string
	only                 bool
	// vlans and management are for install.sh, which was told which is which. It checks the file itself, and puts it in place.
	vlans, management []string
	fileOnly          bool
}

func (w *wish) flags(f *flag.FlagSet) {
	for name, list := range map[string]*[]string{
		"interface": &w.interfaces, "network": &w.networks, "agent": &w.agent, "nats": &w.nats, "vlan": &w.vlans, "management": &w.management,
	} {
		f.Func(name, "", func(s string) error { *list = append(*list, s); return nil })
	}
	f.BoolVar(&w.only, "only", false, "")
	f.BoolVar(&w.fileOnly, "file-only", false, "")
}

// allow adds something to the configuration, and puts that in place. If anything is wrong with it, the file stays as it is.
func allow(ctx context.Context, path, dir string, w wish, out io.Writer) error {
	if len(w.interfaces)+len(w.networks)+len(w.vlans)+len(w.management) == 0 {
		return errors.New("say what to allow, with --interface or --network")
	}
	open, err := lock(path)
	if err != nil {
		return err
	}
	defer open()
	was, err := config.Load(path)
	if err != nil {
		return err
	}
	a, done, err := w.on(ctx, was.Host)
	if err != nil {
		return unchanged(err)
	}
	text, err := config.With(was.Text, a)
	if errors.Is(err, config.ErrNoWorker) {
		err = errors.New("the first network for a worker takes --agent and --nats as well, such as --agent 192.0.2.10:8444 --nats 192.0.2.10:4222")
	}
	if err != nil {
		return unchanged(err)
	}
	if w.fileOnly {
		if text == was.Text {
			return nil
		}
		if _, err := hostguard.Replace(path, was.Text, text); err != nil {
			return unchanged(err)
		}
		return nil
	}
	now, err := config.Parse(text)
	if err != nil {
		return unchanged(err)
	}
	if s, err := status.Read(dir); err == nil && text == was.Text && s.Configuration == now.SHA256 {
		_, err = fmt.Fprintf(out, "Nothing to change: %s already.\n", done)
		return err
	}
	if err := apply(ctx, path, dir, was, now); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "%s now.\n", strings.ToUpper(done[:1])+done[1:])
	return err
}

func unchanged(err error) error { return fmt.Errorf("%w\nNothing has changed", err) }

// apply checks a configuration, puts it into the file, and has the guard go by it. If the guard can't, everything goes back.
func apply(ctx context.Context, path, dir string, was, now config.Config) error {
	text, err := rules.Table(now.Host)
	if err != nil {
		return unchanged(err)
	}
	table := hostguard.Table{Name: rules.TableName, Text: text}
	if err := errors.Join(hostguard.Inspect(now.Host), table.Check(ctx)); err != nil {
		return unchanged(err)
	}
	if err := hostguard.Passed(dir, now.SHA256); err != nil {
		return unchanged(err)
	}
	back := func() error { return nil }
	if now.Text != was.Text {
		if back, err = hostguard.Replace(path, was.Text, now.Text); err != nil {
			return unchanged(err)
		}
	}
	if err = restart(ctx); err == nil {
		err = goesBy(ctx, dir, now.SHA256)
	}
	if err == nil || now.Text == was.Text {
		return err
	}
	return errors.Join(fmt.Errorf("the guard didn't start with it, so it goes by the configuration from before again: %w", err), back(), restart(ctx))
}

// restart and patience can be others in a test.
var (
	restart = func(ctx context.Context) error {
		if said, err := exec.CommandContext(ctx, "systemctl", "restart", service).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl restart %s: %w: %s", service, err, strings.TrimSpace(string(said)))
		}
		return nil
	}
	patience = 10 * time.Second
)

// goesBy waits until the guard has a configuration in place.
func goesBy(ctx context.Context, dir, sum string) error {
	for end := time.Now().Add(patience); ; {
		s, err := status.Read(dir)
		if err == nil && s.Configuration == sum {
			return nil
		}
		if time.Now().After(end) {
			return cmpErr(err, "it goes by another configuration")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func cmpErr(err error, otherwise string) error {
	if err != nil {
		return err
	}
	return errors.New(otherwise)
}

// lock keeps two of these from changing the file at once.
func lock(path string) (unlock func(), err error) {
	dir, err := os.Open(filepath.Dir(path)) //nolint:gosec // the administrator chose the path
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("there's no guard on this host yet: install.sh in the directory eye-host puts it up")
	} else if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(dir.Fd()), unix.LOCK_EX); err != nil { //nolint:gosec // a file descriptor
		return nil, errors.Join(err, dir.Close())
	}
	return func() { _ = dir.Close() }, nil
}

// on works out what the wish means on this host, and says what's true once it's in place.
func (w wish) on(ctx context.Context, h rules.Host) (a config.Addition, done string, err error) {
	a = config.Addition{VLANs: w.vlans, Management: w.management, Only: w.only}
	var said []string
	for _, name := range w.interfaces {
		vlan, err := hostguard.OnVLAN(name)
		if err != nil {
			return a, "", err
		}
		if vlan {
			a.VLANs = append(a.VLANs, name)
		} else {
			a.Management = append(a.Management, name)
		}
	}
	if len(w.interfaces) > 0 {
		said = append(said, "an eye on this host collects on "+strings.Join(w.interfaces, ", "))
	}
	for _, network := range w.networks {
		n, err := netip.ParsePrefix(network)
		if err != nil || n != n.Masked() {
			return a, "", fmt.Errorf("%q isn't a network, such as 203.0.113.0/25", network)
		}
		through, err := hostguard.Toward(n)
		if err != nil {
			return a, "", err
		}
		if slices.Contains(h.VLANs, through) || slices.Contains(a.VLANs, through) {
			if !slices.Contains(a.WorkerVLANs, through) {
				a.WorkerVLANs = append(a.WorkerVLANs, through)
			}
		} else {
			a.Routed = append(a.Routed, rules.Route{To: n, Interface: through})
		}
		said = append(said, fmt.Sprintf("a worker on this host gets into %s through %s", n, through))
	}
	if h.Worker == nil && len(w.networks) > 0 && len(w.agent)*len(w.nats) > 0 {
		if a.Worker, err = w.begin(ctx, h); err != nil {
			return a, "", err
		}
	}
	return a, strings.Join(said, ", and "), nil
}

// begin is the section about a worker, if there's none yet. Without it, a worker gets into everything but the VLANs. With it, that's only
// what it says. So it keeps what a worker gets into now, unless it's to be nothing else.
func (w wish) begin(ctx context.Context, h rules.Host) (*rules.Worker, error) {
	s := &rules.Worker{Bridge: hostguard.WorkerBridge, Resolvers: hostguard.Resolvers()}
	for _, x := range []struct {
		from []string
		to   *[]netip.AddrPort
	}{{w.agent, &s.Agent}, {w.nats, &s.NATS}} {
		for _, address := range x.from {
			found, err := resolve(ctx, address)
			if err != nil {
				return nil, err
			}
			for _, f := range found {
				if !slices.Contains(*x.to, f) {
					*x.to = append(*x.to, f)
				}
			}
		}
	}
	if w.only {
		return s, nil
	}
	var err error
	s.Routed, err = hostguard.WhatAWorkerReaches(h)
	return s, err
}

// resolve returns the addresses behind an address and a port, or behind a URL with both.
func resolve(ctx context.Context, address string) (out []netip.AddrPort, err error) {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		address = u.Host
	}
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("%q isn't an address with a port, such as 192.0.2.10:8444", address)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	number, err := net.DefaultResolver.LookupPort(ctx, "tcp", port)
	if err != nil {
		return nil, fmt.Errorf("%q has no port", address)
	}
	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("%s has no address: %w", host, err)
	}
	for _, a := range found {
		out = append(out, netip.AddrPortFrom(a.Unmap(), uint16(number))) //nolint:gosec // LookupPort's are ports
	}
	return out, nil
}
