// Package screenshot is the worker's part in taking pictures of web pages, and in reading the text
// in them.
//
// Neither happens in the worker itself. A browser in one container opens the pages, and a text
// recognizer in another looks at the pictures. Both have no network, and both could be taken over
// by a hostile page. So the worker connects to web pages for the browser, with the same rules as
// for everything else that it does, and takes nothing that either of them says for granted.
package screenshot

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// Browser has the pages opened by the browser that connects to its socket. It takes one picture at
// a time.
type Browser struct {
	dir string
	log *slog.Logger

	turn chan struct{} // held while a picture is taken

	mu      sync.Mutex
	conn    net.Conn
	r       *bufio.Reader
	problem string
	// ln is nil while a page can be alive. If one breaks out, whatever is in the browser's container by
	// then could connect too, take the browser's place, and be sent to the next device. The browser has
	// killed all of that by the time it answers. If it doesn't, its time has to be up.
	ln     net.Listener
	taking bool
	done   chan struct{} // gets something once the page is gone

	spare, least time.Duration
}

const (
	// busyFile says until when a page can be alive, for a worker that starts while that's so.
	busyFile = "busy"
	// spare is how long after a page's time the browser can still be there to end it.
	spare = 10 * time.Second
	// answerTime is how long after a page's time there can still be an answer: a busy machine takes a
	// while to end the page, and the picture has to come over.
	answerTime = 30 * time.Second
	// leastTime is what a page needs at least. With less, Chromium isn't even up when it's over, and that
	// looks as if it didn't work at all.
	leastTime = 7 * time.Second
)

const noBrowser = "the browser's container isn't running"

// ErrNoBrowser means that there's no browser that can take pictures.
var ErrNoBrowser = errors.New("no browser")

// NewBrowser returns one that has its sockets in a directory.
func NewBrowser(dir string, log *slog.Logger) *Browser {
	return &Browser{dir: dir, log: log, turn: make(chan struct{}, 1), done: make(chan struct{}, 1), problem: noBrowser, spare: spare, least: leastTime}
}

// Problem says why there are no pictures, or "".
func (b *Browser) Problem() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.problem
}

func listen(ctx context.Context, path string) (net.Listener, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) { //nolint:gosec // the worker's own directory
		return nil, err
	}
	var lc net.ListenConfig
	return lc.Listen(ctx, "unix", path)
}

// Run waits for the browser to connect, until ctx is cancelled.
func (b *Browser) Run(ctx context.Context) error {
	defer b.drop(nil, noBrowser)
	defer context.AfterFunc(ctx, b.close)()
	b.settle(ctx)
	for {
		ln, err := b.open(ctx)
		if ctx.Err() != nil {
			b.close()
			return nil
		}
		if err != nil {
			return fmt.Errorf("screenshot: %w", err)
		}
		if err := b.accept(ln); !errors.Is(err, net.ErrClosed) {
			return fmt.Errorf("screenshot: %w", err)
		}
	}
}

// settle waits if an earlier worker was stopped while it had a picture taken: that page can still be
// alive.
func (b *Browser) settle(ctx context.Context) {
	at := filepath.Join(b.dir, busyFile)
	raw, err := os.ReadFile(at) //nolint:gosec // the worker's own directory
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	most := link.MaxTime + b.spare
	wait := most
	if until, e := strconv.ParseInt(string(raw), 10, 64); err == nil && e == nil {
		wait = min(time.Until(time.UnixMilli(until)), most) // the clock may have been set back
	}
	if wait > 0 {
		b.log.InfoContext(ctx, "a page of an earlier worker may still be open; waiting for its end", "for", wait.Round(time.Second))
	}
	select {
	case <-time.After(wait):
		_ = os.Remove(at) //nolint:gosec // the worker's own directory
	case <-ctx.Done():
	}
}

// open returns a new socket for the browser, once no page can be alive.
func (b *Browser) open(ctx context.Context) (net.Listener, error) {
	for {
		b.mu.Lock()
		if !b.taking {
			defer b.mu.Unlock()
			ln, err := listen(ctx, filepath.Join(b.dir, link.WorkSocket))
			b.ln = ln
			return ln, err
		}
		b.mu.Unlock()
		select {
		case <-b.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// close takes the socket away. Whoever was about to connect is turned away too.
func (b *Browser) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ln != nil {
		_ = b.ln.Close()
		b.ln = nil
	}
}

// start has a picture taken by the browser that's connected, for a page that can be alive until some
// time. Until end, nobody else can connect.
func (b *Browser) start(until time.Time) (net.Conn, *bufio.Reader, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.problem != "" || b.conn == nil {
		return nil, nil, fmt.Errorf("%w: %s", ErrNoBrowser, b.problem)
	}
	at := filepath.Join(b.dir, busyFile)
	err := os.WriteFile(at+".new", strconv.AppendInt(nil, until.UnixMilli(), 10), 0o600) //nolint:gosec // the worker's own directory
	if err == nil {
		err = os.Rename(at+".new", at) //nolint:gosec // the worker's own directory
	}
	if err != nil {
		return nil, nil, fmt.Errorf("screenshot: %w", err)
	}
	b.taking = true
	if b.ln != nil {
		_ = b.ln.Close()
		b.ln = nil
	}
	return b.conn, b.r, nil
}

// end says that the page is gone.
func (b *Browser) end() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.taking = false
	_ = os.Remove(filepath.Join(b.dir, busyFile)) //nolint:gosec // the worker's own directory
	select {
	case b.done <- struct{}{}:
	default:
	}
}

// accept takes connections until the socket is closed.
func (b *Browser) accept(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		r := link.Reader(conn)
		var hello link.Hello
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		err = link.Receive(r, &hello)
		_ = conn.SetDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			continue
		}
		b.take(conn, r, hello)
	}
}

// take makes a connection the one to use, in place of any other.
func (b *Browser) take(conn net.Conn, r *bufio.Reader, hello link.Hello) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.taking { // since it connected
		_ = conn.Close()
		return
	}
	if b.conn != nil {
		_ = b.conn.Close()
	}
	b.conn, b.r, b.problem = conn, r, ""
	switch {
	case hello.Version != link.Version:
		b.problem = "the browser's container is of another version than the worker"
	case hello.Problem != "":
		b.problem = fmt.Sprintf("the browser can't start: %.200q", hello.Problem)
	}
	if b.problem != "" {
		b.log.Warn("no screenshots", "reason", b.problem)
		return
	}
	b.log.Info("the browser is ready")
}

// drop gives up a connection, or whichever there is for nil.
func (b *Browser) drop(conn net.Conn, problem string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn == nil || conn != nil && conn != b.conn {
		return
	}
	_ = b.conn.Close()
	b.conn, b.r, b.problem = nil, nil, problem
}

// Picture returns what a page looks like, as a PNG that nobody has checked yet. Everything that the
// page needs is fetched through the dialer, and only from within reach. The error is ErrNoBrowser if there's none.
//
// If ctx ends, it returns at once, and the page has no connections any more. But it can still be there,
// until the browser says that it isn't or its time is up. The next picture and the next browser wait for
// that.
func (b *Browser) Picture(ctx context.Context, d Dialer, reach Reach, url string, within time.Duration) ([]byte, error) {
	select {
	case b.turn <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	free := func() { <-b.turn }
	enough := true
	if at, ok := ctx.Deadline(); ok { // a page that nobody waits for has no business there
		left := time.Until(at)
		within, enough = min(within, left), left >= b.least
	}
	if within = min(within, link.MaxTime).Truncate(time.Millisecond); !enough || ctx.Err() != nil {
		free()
		return nil, cmp.Or(ctx.Err(), context.DeadlineExceeded)
	}
	gone := time.Now().Add(within + b.spare)
	conn, r, err := b.start(gone)
	if err != nil {
		free()
		return nil, err
	}
	// The proxy is only there while it's needed, so that whatever is left in the browser's container
	// from one device has no way to the next one's.
	ln, err := listen(ctx, filepath.Join(b.dir, link.ProxySocket))
	if err != nil {
		b.end()
		free()
		return nil, fmt.Errorf("screenshot: %w", err)
	}
	proxying, stop := context.WithCancel(ctx)
	served := make(chan struct{})
	go func() { defer close(served); newProxy(d, reach).serve(proxying, ln) }()

	var picture []byte
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		defer free()
		// The browser keeps to the time by itself.
		_ = conn.SetDeadline(time.Now().Add(within + answerTime))
		if err = link.Send(conn, link.Request{URL: url, Millis: within.Milliseconds()}); err == nil {
			picture, err = link.ReceivePicture(r)
		}
		stop()
		<-served
		var none *link.NoPictureError
		if err == nil || errors.As(err, &none) {
			_ = conn.SetDeadline(time.Time{})
			b.end()
			return
		}
		err = fmt.Errorf("screenshot: the browser: %w", err)
		b.drop(conn, noBrowser) // there's no telling what it would say next. It connects again.
		time.AfterFunc(time.Until(gone), b.end)
	}()
	select {
	case <-answered:
		return picture, err
	case <-ctx.Done():
		stop()
		<-served
		return nil, ctx.Err()
	}
}
