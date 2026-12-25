// Package browser runs in the container that web pages are opened in. It asks the worker for work
// over a Unix socket, has Chromium take a picture, and sends that back.
//
// The container has no network, no privileges, and nothing in it that's worth taking. What keeps a
// page in are, from the inside out: Chromium's sandbox, the container, and the worker, which is
// the only one to connect to anything. Each picture gets a new Chromium, and nothing that a page
// has written outlives it.
package browser

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/first"
	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// Options say where everything is.
type Options struct {
	// Sockets is the directory that it shares with the worker.
	Sockets string
	// Program is Chromium.
	Program string
	// Scratch is where Chromium can write.
	Scratch string
	Log     *slog.Logger

	confined func() error // for tests, which have no sandbox
}

const (
	// again is how long to wait before asking for work again after something has failed.
	again = 2 * time.Second
	// checkAgain is how long to wait if Chromium itself doesn't work.
	checkAgain = 5 * time.Minute
	// maxForwards is how many connections there can be to the proxy at a time.
	maxForwards = 128
)

// Run takes pictures until ctx is cancelled. It has to be the first process in its container: only
// that one can be sure that nothing of a page is left.
func Run(ctx context.Context, o Options) error {
	if err := first.Alone(); err != nil {
		return err
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", proxyAddr)
	if err != nil {
		return err
	}
	defer func() { _ = ln.Close() }()
	go forward(ctx, ln, filepath.Join(o.Sockets, link.ProxySocket))
	o.serve(ctx)
	return nil
}

// serve asks the worker for work until ctx is cancelled.
func (o Options) serve(ctx context.Context) {
	last := ""
	for ctx.Err() == nil {
		problem := ""
		if err := o.check(ctx); err != nil && ctx.Err() == nil {
			problem = err.Error()
			o.Log.ErrorContext(ctx, "can't take pictures", "error", err)
		}
		until := ctx
		cancel := func() {}
		if problem != "" {
			until, cancel = context.WithTimeout(ctx, checkAgain)
		}
		for until.Err() == nil {
			err := o.work(until, problem)
			if until.Err() != nil || errors.Is(err, errBroken) {
				break // to find out what's wrong, and tell the worker
			}
			if s := fmt.Sprint(err); s != last {
				o.Log.WarnContext(ctx, "no connection to the worker; still trying", "error", err)
				last = s
			}
			select {
			case <-until.Done():
			case <-time.After(again):
			}
		}
		cancel()
	}
}

// check takes a picture of a blank page.
func (o Options) check(ctx context.Context) error {
	_, err := o.take(ctx, "", startTime+shoot)
	return err
}

func (o Options) take(ctx context.Context, url string, within time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	c, err := start(o.Program, o.Scratch)
	if err != nil {
		return nil, err
	}
	defer c.stop()
	c.log = o.Log
	if o.confined != nil {
		c.confined = o.confined
	}
	// When the time is up, Chromium goes, whatever anybody is waiting for right then.
	defer context.AfterFunc(ctx, c.stop)()
	b, err := c.picture(ctx, url)
	if err != nil {
		c.stop() // so that nobody writes to stderr any more
		o.Log.DebugContext(ctx, "Chromium's last words", "stderr", string(c.stderr.b))
	}
	return b, err
}

// work does what the worker asks for, until the connection ends.
func (o Options) work(ctx context.Context, problem string) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", filepath.Join(o.Sockets, link.WorkSocket))
	if err != nil {
		return err
	}
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	defer func() { _ = conn.Close() }()
	if err := link.Send(conn, link.Hello{Version: link.Version, Problem: cut(problem)}); err != nil {
		return err
	}
	r := link.Reader(conn)
	for {
		var q link.Request
		if err := link.Receive(r, &q); err != nil {
			return err
		}
		var b []byte
		err := CheckURL(q.URL)
		if err == nil {
			watching, stop := watch(ctx, conn, r)
			b, err = o.take(watching, q.URL, min(time.Duration(q.Millis)*time.Millisecond, link.MaxTime))
			stop()
		}
		reply := link.Reply{Size: len(b)}
		if err != nil {
			reply, b = link.Reply{Problem: cut(err.Error())}, nil
		}
		if err := link.Send(conn, reply); err != nil {
			return err
		}
		if _, err := conn.Write(b); err != nil {
			return err
		}
		if errors.Is(err, errBroken) {
			return err
		}
	}
}

// watch returns a context that ends when the worker is gone: then nobody wants the picture, and the page
// has to go. The worker says nothing until it has its answer, so whatever comes before that is the end.
// Call stop before reading again.
func watch(ctx context.Context, conn net.Conn, r *bufio.Reader) (watching context.Context, stop func()) {
	watching, cancel := context.WithCancel(ctx)
	over := make(chan struct{})
	go func() {
		defer close(over)
		if _, err := r.Peek(1); err != nil {
			cancel()
		}
	}()
	return watching, func() {
		_ = conn.SetReadDeadline(time.Now())
		<-over
		_ = conn.SetReadDeadline(time.Time{})
		cancel()
	}
}

func cut(s string) string { return s[:min(len(s), 300)] }

// forward passes connections on to the worker's proxy, because Chromium can't use a Unix socket
// for one.
func forward(ctx context.Context, ln net.Listener, socket string) {
	slots := make(chan struct{}, maxForwards)
	for {
		in, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = in.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer func() { _ = in.Close() }()
			var d net.Dialer
			out, err := d.DialContext(ctx, "unix", socket)
			if err != nil {
				return
			}
			defer func() { _ = out.Close() }()
			var wg sync.WaitGroup
			wg.Go(func() { pass(out, in); _ = out.Close() })
			pass(in, out)
			_ = in.Close()
			wg.Wait()
		}()
	}
}

// pass copies until there's nothing more. It hides what the connections are, or else Go would use the
// system call splice, which the container's filter leaves out.
func pass(to io.Writer, from io.Reader) {
	_, _ = io.Copy(struct{ io.Writer }{to}, struct{ io.Reader }{from})
}

// Healthy reports whether a browser runs in this container: somebody listens for Chromium.
func Healthy(ctx context.Context) error {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return errors.New("the browser isn't running")
	}
	return conn.Close()
}

// Defaults are the image's own places.
func Defaults(log *slog.Logger) Options {
	return Options{Sockets: "/run/panoptes-browser", Program: "/usr/lib/chromium/chromium-headless-shell", Scratch: os.TempDir(), Log: log}
}
