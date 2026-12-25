package screenshot

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

var nowhere = dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) { return nil, errors.New("nowhere") })

// pretend is a browser that answers each request the way f does.
func pretend(t *testing.T, dir string, hello link.Hello, f func(link.Request) string) {
	t.Helper()
	var d net.Dialer
	conn, err := d.DialContext(t.Context(), "unix", filepath.Join(dir, link.WorkSocket))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := link.Send(conn, hello); err != nil {
		t.Fatal(err)
	}
	go func() {
		r := link.Reader(conn)
		var q link.Request
		for link.Receive(r, &q) == nil {
			_, _ = io.WriteString(conn, f(q))
		}
	}()
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not in time: " + what)
		}
	}
}

func TestBrowser(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	b := NewBrowser(dir, slog.New(slog.DiscardHandler))
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- b.Run(ctx) }()
	shoot := func() (string, error) {
		p, err := b.Picture(t.Context(), nowhere, reach, "http://192.0.2.7/", 5*time.Second)
		return string(p), err
	}
	if _, err := shoot(); !errors.Is(err, ErrNoBrowser) || b.Problem() == "" {
		t.Errorf("without a browser: %v, %q", err, b.Problem())
	}
	eventually(t, "it listens", func() bool {
		c, err := (&net.Dialer{}).DialContext(t.Context(), "unix", filepath.Join(dir, link.WorkSocket))
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	})

	pretend(t, dir, link.Hello{Version: link.Version, Problem: "no usable sandbox"}, nil)
	eventually(t, "the sandbox is a problem", func() bool { return strings.Contains(b.Problem(), "sandbox") })
	if _, err := shoot(); !errors.Is(err, ErrNoBrowser) {
		t.Errorf("without a sandbox: %v", err)
	}
	pretend(t, dir, link.Hello{Version: link.Version + 1}, nil)
	eventually(t, "the version is a problem", func() bool { return strings.Contains(b.Problem(), "version") })

	answers := []string{`{"size":3}` + "\nPNG", `{"problem":"no answer"}` + "\n", `{"size":3}` + "\nABC", `{"size":-7}` + "\n"}
	pretend(t, dir, link.Hello{Version: link.Version}, func(q link.Request) string {
		if q.URL != "http://192.0.2.7/" || q.Millis != 5000 {
			t.Errorf("it's asked for %+v", q)
		}
		a := answers[0]
		answers = answers[1:]
		return a
	})
	eventually(t, "it's ready", func() bool { return b.Problem() == "" })
	if p, err := shoot(); err != nil || p != "PNG" {
		t.Errorf("the picture is %q, %v", p, err)
	}
	var none *link.NoPictureError
	if _, err := shoot(); !errors.As(err, &none) {
		t.Errorf("a page that doesn't open: %v", err)
	}
	if p, err := shoot(); err != nil || p != "ABC" {
		t.Errorf("the one after that is %q, %v", p, err)
	}
	if _, err := shoot(); err == nil || b.Problem() == "" {
		t.Errorf("after nonsense, it's still used: %v, %q", err, b.Problem())
	}
	stop()
	if err := <-done; err != nil {
		t.Error(err)
	}
}

// A page that breaks out of the browser can't take its place: while a picture is taken, there's
// nothing to connect to.
func TestTakingTheBrowsersPlace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	b := NewBrowser(dir, slog.New(slog.DiscardHandler))
	go func() { _ = b.Run(t.Context()) }()
	at := filepath.Join(dir, link.WorkSocket)
	connect := func() (net.Conn, error) { return (&net.Dialer{}).DialContext(t.Context(), "unix", at) }
	there := func() bool {
		c, err := connect()
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}
	eventually(t, "it listens", there)

	asked := make(chan string, 10) // whoever else gets a request
	intrude := func() {
		c, err := connect()
		if err != nil {
			return
		}
		_ = link.Send(c, link.Hello{Version: link.Version})
		go func() {
			var q link.Request
			if link.Receive(link.Reader(c), &q) == nil {
				asked <- q.URL
			}
		}()
	}
	pretend(t, dir, link.Hello{Version: link.Version}, func(link.Request) string {
		for range 20 {
			if there() {
				t.Error("somebody else can connect while a picture is taken")
			}
			intrude()
			time.Sleep(time.Millisecond)
		}
		return `{"size":3}` + "\nPNG"
	})
	eventually(t, "it's ready", func() bool { return b.Problem() == "" })
	for range 5 {
		if p, err := b.Picture(t.Context(), nowhere, reach, "http://192.0.2.7/", 5*time.Second); err != nil || string(p) != "PNG" {
			t.Fatalf("the picture is %q, %v", p, err)
		}
	}
	select {
	case url := <-asked:
		t.Errorf("an intruder was asked for %s", url)
	default:
	}
	// Afterwards, the browser can come back, such as after its container was started again.
	eventually(t, "it listens again", there)
	connected := func() net.Conn {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.conn
	}
	before := connected()
	pretend(t, dir, link.Hello{Version: link.Version}, func(link.Request) string { return `{"size":3}` + "\nNEW" })
	eventually(t, "the new one takes over", func() bool { return connected() != before })
	if p, err := b.Picture(t.Context(), nowhere, reach, "http://192.0.2.7/", 5*time.Second); err != nil || string(p) != "NEW" {
		t.Errorf("from the new one, the picture is %q, %v", p, err)
	}
}

// workshop is a worker's side with a socket that somebody may be listening on.
type workshop struct {
	*Browser
	t   *testing.T
	dir string
}

func newWorkshop(t *testing.T, dir string) (w workshop, stop func()) {
	t.Helper()
	w = workshop{NewBrowser(dir, slog.New(slog.DiscardHandler)), t, dir}
	w.spare = 500 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	stop = func() { cancel(); <-done }
	t.Cleanup(stop)
	return w, stop
}

// open reports whether anybody can connect.
func (w workshop) open() bool {
	c, err := (&net.Dialer{}).DialContext(w.t.Context(), "unix", filepath.Join(w.dir, link.WorkSocket))
	if err == nil {
		_ = c.Close()
	}
	return err == nil
}

// closed makes sure that nobody can connect for as long as f says.
func (w workshop) closed(what string, f func() bool) {
	w.t.Helper()
	for f() {
		if w.open() {
			w.t.Fatal("somebody else can connect " + what)
		}
		time.Sleep(time.Millisecond)
	}
}

// If nobody waits for a picture any more, its page can still be alive. Until the browser says that it
// isn't, nobody takes its place, and there's no other picture.
func TestAPictureThatNobodyWaitsFor(t *testing.T) {
	t.Parallel()
	w, _ := newWorkshop(t, t.TempDir())
	eventually(t, "it listens", w.open)
	asked, answer := make(chan link.Request, 5), make(chan struct{})
	pretend(t, w.dir, link.Hello{Version: link.Version}, func(q link.Request) string {
		asked <- q
		<-answer
		return `{"size":3}` + "\nPNG"
	})
	eventually(t, "it's ready", func() bool { return w.Problem() == "" })

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if p, err := w.Picture(ctx, nowhere, reach, "http://192.0.2.7/", 20*time.Second); !errors.Is(err, context.Canceled) || p != nil {
		t.Errorf("the picture is %q, %v", p, err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %s to give up", took)
	}
	<-asked
	next := make(chan error, 1)
	go func() {
		_, err := w.Picture(t.Context(), nowhere, reach, "http://192.0.2.8/", 5*time.Second)
		next <- err
	}()
	until := time.Now().Add(300 * time.Millisecond)
	w.closed("while the page is still there", func() bool { return time.Now().Before(until) })
	if _, err := net.Dial("unix", filepath.Join(w.dir, link.ProxySocket)); err == nil { //nolint:noctx // it's a file
		t.Error("the page can still connect to something")
	}
	select {
	case q := <-asked:
		t.Errorf("the browser is asked for %s meanwhile", q.URL)
	default:
	}
	close(answer)
	if err := <-next; err != nil {
		t.Errorf("the next picture: %v", err)
	}
	if q := <-asked; q.URL != "http://192.0.2.8/" {
		t.Errorf("then it's asked for %s", q.URL)
	}
	eventually(t, "it listens again", w.open)
}

// A browser that's gone without an answer can have left its page behind, for as long as that had.
func TestABrowserWithoutAnAnswer(t *testing.T) {
	t.Parallel()
	w, _ := newWorkshop(t, t.TempDir())
	eventually(t, "it listens", w.open)
	pretend(t, w.dir, link.Hello{Version: link.Version}, func(link.Request) string { return "nonsense\n" })
	eventually(t, "it's ready", func() bool { return w.Problem() == "" })
	start := time.Now()
	if _, err := w.Picture(t.Context(), nowhere, reach, "http://192.0.2.7/", time.Second); err == nil {
		t.Error("that's a picture")
	}
	if took := time.Since(start); took > 900*time.Millisecond {
		t.Errorf("it took %s to find out", took)
	}
	w.closed("before the page's time is up", func() bool { return time.Since(start) < 1400*time.Millisecond })
	eventually(t, "it listens again", w.open)
}

// The same if the worker is started again meanwhile. If there was no page, there's nothing to wait for.
func TestAWorkerThatStartsAnew(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	w, stop := newWorkshop(t, dir)
	eventually(t, "it listens", w.open)
	asked := make(chan struct{})
	pretend(t, dir, link.Hello{Version: link.Version}, func(link.Request) string {
		close(asked)
		<-t.Context().Done()
		return ""
	})
	eventually(t, "it's ready", func() bool { return w.Problem() == "" })
	start := time.Now()
	go func() { _, _ = w.Picture(t.Context(), nowhere, reach, "http://192.0.2.7/", time.Second) }()
	<-asked
	stop()
	again, _ := newWorkshop(t, dir)
	again.closed("before the page's time is up", func() bool { return time.Since(start) < 1400*time.Millisecond })
	eventually(t, "it listens again", again.open)
	if _, err := os.Stat(filepath.Join(dir, busyFile)); err == nil {
		t.Error("the next one waits again")
	}

	// Whatever is in the file, it's never longer than a page can have.
	for what, content := range map[string]string{"nonsense": "soon", "nothing": "", "a year": strconv.FormatInt(time.Now().Add(365*24*time.Hour).UnixMilli(), 10)} {
		b := NewBrowser(t.TempDir(), slog.New(slog.DiscardHandler))
		if err := os.WriteFile(filepath.Join(b.dir, busyFile), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		b.settle(ctx)
		if ctx.Err() == nil {
			t.Errorf("with %s in the file, it doesn't wait", what)
		}
		cancel()
		b.spare = 50*time.Millisecond - link.MaxTime
		start := time.Now()
		b.settle(t.Context())
		if took := time.Since(start); took < 40*time.Millisecond || took > 10*time.Second {
			t.Errorf("with %s in the file, it waits for %s", what, took)
		}
	}
}

// A page gets no more time than its job has.
func TestTheRestOfAJobsTime(t *testing.T) {
	t.Parallel()
	w, _ := newWorkshop(t, t.TempDir())
	eventually(t, "it listens", w.open)
	asked := make(chan time.Duration, 5)
	pretend(t, w.dir, link.Hello{Version: link.Version}, func(q link.Request) string {
		asked <- time.Duration(q.Millis) * time.Millisecond
		return `{"size":3}` + "\nPNG"
	})
	eventually(t, "it's ready", func() bool { return w.Problem() == "" })
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	// That's not enough for Chromium to start.
	if _, err := w.Picture(ctx, nowhere, reach, "http://192.0.2.7/", 20*time.Second); !errors.Is(err, context.DeadlineExceeded) || len(asked) != 0 {
		t.Errorf("with 4 seconds left: %v, and the browser was asked %d times", err, len(asked))
	}
	w.least = time.Second
	if _, err := w.Picture(ctx, nowhere, reach, "http://192.0.2.7/", 20*time.Second); err != nil {
		t.Error(err)
	}
	if got := <-asked; got > 4*time.Second || got < time.Second {
		t.Errorf("the page gets %s", got)
	}
	over, cancel := context.WithTimeout(t.Context(), 0)
	defer cancel()
	if _, err := w.Picture(over, nowhere, reach, "http://192.0.2.7/", time.Second); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("without any time: %v", err)
	}
	if len(asked) != 0 {
		t.Error("the browser was asked all the same")
	}
}
