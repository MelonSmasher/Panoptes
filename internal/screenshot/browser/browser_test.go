package browser

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// The test binary also plays Chromium, when it's started like one.
func TestMain(m *testing.M) {
	if slices.Contains(os.Args, "--remote-debugging-pipe") {
		deafBrowser()
	}
	os.Exit(m.Run())
}

// deafBrowser does as it's told until it should open a page. Then it asks about one request after
// the other, and never listens to an answer again.
func deafBrowser() {
	pipe, out := os.NewFile(3, "in"), os.NewFile(4, "out")
	defer runtime.KeepAlive(pipe) // or else it's closed once nobody reads it, and that's an answer too
	in := bufio.NewReader(pipe)
	for {
		b, err := in.ReadBytes(0)
		if err != nil {
			os.Exit(0)
		}
		var m struct {
			ID     int
			Method string
		}
		if json.Unmarshal(b[:len(b)-1], &m) != nil {
			os.Exit(1)
		}
		if m.Method == "Page.navigate" {
			break
		}
		_, _ = fmt.Fprintf(out, `{"id":%d,"result":{"targetId":"t","sessionId":"s"}}`+"\x00", m.ID)
	}
	long := strings.Repeat("x", 4<<10) // so that the answers fill the pipe
	for {
		if _, err := fmt.Fprintf(out, `{"method":"Fetch.requestPaused","sessionId":"s","params":{"requestId":"%s","request":{"method":"GET"}}}`+"\x00", long); err != nil {
			os.Exit(0)
		}
	}
}

// A browser that stops listening gets no more time than any other, and nothing of it stays.
func TestABrowserThatStopsListening(t *testing.T) { //nolint:paralleltest // it counts goroutines
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	scratch := t.TempDir()
	o := Options{Program: program, Scratch: scratch, Log: slog.New(slog.DiscardHandler), confined: func() error { return nil }}
	done := make(chan error, 1)
	start, before := time.Now(), runtime.NumGoroutine()
	most := make(chan int)
	stop := make(chan struct{})
	go func() {
		n := 0
		for {
			select {
			case <-stop:
				most <- n
				return
			case <-time.After(10 * time.Millisecond):
				n = max(n, runtime.NumGoroutine())
			}
		}
	}()
	go func() {
		_, err := o.take(t.Context(), "http://192.0.2.7/", shoot+time.Second)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("there's a picture")
		}
		t.Logf("after %s: %v", time.Since(start).Round(time.Millisecond), err)
	case <-time.After(shoot + 15*time.Second):
		t.Fatal("it still waits for the browser")
	}
	close(stop)
	// However many events there are, it only looks at so many at a time.
	if n := <-most - before; n > maxHandlers+50 {
		t.Errorf("there were %d goroutines more than before", n)
	}
	if left, err := os.ReadDir(scratch); err != nil || len(left) != 0 {
		t.Errorf("%d files are left, %v", len(left), err)
	}
}

// If the worker goes away, so does the page: nobody wants its picture, and the next worker may have
// started already.
func TestAWorkerThatGoesAway(t *testing.T) {
	t.Parallel()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, scratch := t.TempDir(), t.TempDir()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, link.WorkSocket))
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Sockets: dir, Program: program, Scratch: scratch, Log: slog.New(slog.DiscardHandler), confined: func() error { return nil }}
	worked := make(chan error, 1)
	go func() { worked <- o.work(t.Context(), "") }()
	conn, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	var h link.Hello
	if err := errors.Join(link.Receive(link.Reader(conn), &h), link.Send(conn, link.Request{URL: "http://192.0.2.7/", Millis: link.MaxTime.Milliseconds()})); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if there, _ := os.ReadDir(scratch); len(there) > 0 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("it never starts Chromium")
		}
	}
	_ = conn.Close()
	select {
	case err := <-worked:
		if err == nil {
			t.Error("it's done, and nobody was there")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("it goes on with the page")
	}
	if left, err := os.ReadDir(scratch); err != nil || len(left) != 0 {
		t.Errorf("%d files are left, %v", len(left), err)
	}
}

// A frame or a worker only goes on with the same rules as its page.
func TestAdopt(t *testing.T) {
	t.Parallel()
	for what, tt := range map[string]struct {
		kind, fails string
		want        []string
	}{
		"a frame":                      {"iframe", "", []string{"Fetch.enable", "Target.setAutoAttach", "Security.setIgnoreCertificateErrors", "Runtime.runIfWaitingForDebugger"}},
		"a worker":                     {"worker", "", []string{"Target.setAutoAttach", "Runtime.runIfWaitingForDebugger"}},
		"a frame that could write":     {"iframe", "Fetch.enable", []string{"Fetch.enable", "Target.closeTarget"}},
		"one whose workers could":      {"iframe", "Target.setAutoAttach", []string{"Fetch.enable", "Target.setAutoAttach", "Target.closeTarget"}},
		"a worker whose workers could": {"worker", "Target.setAutoAttach", []string{"Target.setAutoAttach", "Target.closeTarget"}},
		"a service worker":             {"service_worker", "", []string{"Target.closeTarget"}},
		"a page":                       {"page", "", []string{"Target.closeTarget"}},
		"something new":                {"", "", []string{"Target.closeTarget"}},
	} {
		theirIn, ourOut := io.Pipe()
		ourIn, theirOut := io.Pipe()
		c := &chromium{dev: newDevtools(ourIn, ourOut), log: slog.New(slog.DiscardHandler)}
		var asked []string
		done := make(chan struct{})
		go func() {
			defer close(done)
			r := bufio.NewReader(theirIn)
			for {
				b, err := r.ReadBytes(0)
				if err != nil {
					return
				}
				var m struct {
					ID     int
					Method string
				}
				_ = json.Unmarshal(b[:len(b)-1], &m)
				asked = append(asked, m.Method)
				answer := `"result":{}`
				if m.Method == tt.fails {
					answer = `"error":{"message":"it wasn't found"}`
				}
				_, _ = fmt.Fprintf(theirOut, `{"id":%d,%s}`+"\x00", m.ID, answer)
			}
		}()
		c.adopt(t.Context(), event{Params: []byte(`{"sessionId":"s","targetInfo":{"targetId":"t","type":"` + tt.kind + `"},"waitingForDebugger":true}`)})
		_ = ourOut.Close()
		<-done
		if !slices.Equal(asked, tt.want) {
			t.Errorf("%s: it's told %q, want %q", what, asked, tt.want)
		}
	}
}

func TestStoppingTwice(t *testing.T) {
	t.Parallel()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c, err := start(program, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			c.stop()
			if err := syscall.Kill(c.cmd.Process.Pid, 0); !errors.Is(err, syscall.ESRCH) {
				t.Errorf("it came back while the browser was still there: %v", err)
			}
		})
	}
	wg.Wait()
	c.stop()
}

// If Chromium itself stops working, the worker gets to know, and not only that there's no picture.
func TestAChromiumThatBreaks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", filepath.Join(dir, link.WorkSocket))
	if err != nil {
		t.Fatal(err)
	}
	hello := func() (net.Conn, *bufio.Reader, link.Hello) {
		t.Helper()
		_ = ln.(*net.UnixListener).SetDeadline(time.Now().Add(30 * time.Second))
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		r := link.Reader(conn)
		var h link.Hello
		if err := link.Receive(r, &h); err != nil {
			t.Fatal(err)
		}
		return conn, r, h
	}
	// It worked when it was checked, and then it doesn't start any more.
	broken := Options{Sockets: dir, Program: "/bin/false", Scratch: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	worked := make(chan error, 1)
	go func() { worked <- broken.work(t.Context(), "") }()
	conn, r, h := hello()
	if h.Problem != "" {
		t.Errorf("it says %q before anything has happened", h.Problem)
	}
	if err := link.Send(conn, link.Request{URL: "http://192.0.2.7/", Millis: 5000}); err != nil {
		t.Fatal(err)
	}
	var none *link.NoPictureError
	if _, err := link.ReceivePicture(r); !errors.As(err, &none) {
		t.Errorf("it answers %v", err)
	}
	if err := <-worked; !errors.Is(err, errBroken) {
		t.Errorf("it goes on after %v", err)
	}
	// And then it checks itself again, and says so.
	go broken.serve(t.Context())
	if _, _, h := hello(); !strings.Contains(h.Problem, "Chromium doesn't start") {
		t.Errorf("it says %q", h.Problem)
	}
}

func TestEmpty(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "a/b"), 0o700), os.WriteFile(filepath.Join(dir, "a/b/c"), nil, 0o600), os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o600), os.Symlink("/etc", filepath.Join(dir, "link"))); err != nil {
		t.Fatal(err)
	}
	empty(dir)
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("%v is left, %v", left, err)
	}
	if _, err := os.Stat("/etc/passwd"); err != nil {
		t.Errorf("it followed a link: %v", err)
	}
	empty(filepath.Join(dir, "nothing"))
}

// Only the first process of a container can be sure that nothing of a page is left.
func TestItHasToBeTheFirst(t *testing.T) {
	t.Parallel()
	if err := Run(t.Context(), Defaults(slog.New(slog.DiscardHandler))); err == nil || !strings.Contains(err.Error(), "init: false") {
		t.Errorf("as any other process: %v", err)
	}
}

func TestCheckURL(t *testing.T) {
	t.Parallel()
	for url, ok := range map[string]bool{
		"http://192.0.2.1/": true, "https://[2001:db8::1]:8443/x": true, "": false, "about:blank": false, "file:///etc/passwd": false, "javascript:alert(1)": false,
		"http://": false, "http://a:b@192.0.2.1/": false, "chrome://version": false, "--no-sandbox": false, "data:text/html,x": false,
	} {
		if err := CheckURL(url); (err == nil) != ok {
			t.Errorf("%q: %v", url, err)
		}
	}
}

// What the design rests on. deploy/images/chromium/test.sh shows that it works.
func TestFlags(t *testing.T) {
	t.Parallel()
	all := strings.Join(flags("/tmp/x"), "\n")
	for _, never := range []string{"no-sandbox", "disable-seccomp", "disable-namespace", "single-process", "remote-debugging-port", "in-process-gpu"} {
		if strings.Contains(all, never) {
			t.Errorf("the flags have %s", never)
		}
	}
	for _, always := range []string{"--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND", "--disable-quic", "--remote-debugging-pipe", "disable_non_proxied_udp", "Prerender2"} {
		if !strings.Contains(all, always) {
			t.Errorf("the flags don't have %s", always)
		}
	}
}

func TestDevtools(t *testing.T) {
	t.Parallel()
	theirIn, ourOut := io.Pipe()
	ourIn, theirOut := io.Pipe()
	d := newDevtools(ourIn, ourOut)
	go func() {
		r := bufio.NewReader(theirIn)
		for {
			b, err := r.ReadBytes(0)
			if err != nil {
				return
			}
			var m struct {
				ID     int
				Method string
			}
			_ = json.Unmarshal(b[:len(b)-1], &m)
			id, _ := json.Marshal(m.ID)
			switch m.Method {
			case "good":
				_, _ = theirOut.Write([]byte("nonsense\x00{\"method\":\"happened\",\"sessionId\":\"s\"}\x00{\"id\":999}\x00{\"id\":" + string(id) + ",\"result\":{\"a\":7}}\x00"))
			case "bad":
				_, _ = theirOut.Write([]byte("{\"id\":" + string(id) + ",\"error\":{\"message\":\"no\"}}\x00"))
			case "stop":
				_ = theirOut.Close()
			}
		}
	}()
	var got struct{ A int }
	if err := d.call(t.Context(), "", "good", nil, &got); err != nil || got.A != 7 {
		t.Errorf("a call: %+v, %v", got, err)
	}
	if e := <-d.events; e.Method != "happened" || e.SessionID != "s" {
		t.Errorf("the event is %+v", e)
	}
	if err := d.call(t.Context(), "", "bad", nil, nil); err == nil || !strings.Contains(err.Error(), "no") {
		t.Errorf("a call that fails: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := d.call(ctx, "", "silence", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a call without an answer: %v", err)
	}
	// Nobody reads any more, so the first of these is still being written when the others come.
	silent, _ := io.Pipe()
	deaf := newDevtools(silent, writerFunc(func([]byte) (int, error) { select {} }))
	for range 3 {
		short, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		if err := deaf.call(short, "", "anything", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a call to somebody who doesn't listen: %v", err)
		}
		cancel()
	}
	for range 2 {
		if err := d.call(t.Context(), "", "stop", nil, nil); err == nil || !strings.Contains(err.Error(), "stopped") {
			t.Errorf("when it stops: %v", err)
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
