package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/first"
	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

const (
	// proxyAddr is where Chromium finds the proxy, inside this container.
	proxyAddr = "127.0.0.1:1080"
	// settle is how long a page gets after it has loaded, for what its scripts draw.
	settle = 1500 * time.Millisecond
	// shoot is how much of the time is kept for the picture itself. A page that never finishes
	// loading is taken as it is by then.
	shoot = 5 * time.Second
	// startTime is how long Chromium has to start.
	startTime = 15 * time.Second
	// maxHandlers is how many of a page's events are dealt with at a time. Those that have to wait too
	// long are dropped, and then whatever they're about never goes on.
	maxHandlers = 64
)

// flags are what Chromium is started with. It never gets --no-sandbox: without a sandbox, it
// doesn't start, and there are no pictures.
func flags(profile string) []string {
	return []string{
		"--remote-debugging-pipe",
		"--user-data-dir=" + profile,
		// Everything goes through the proxy, and names are up to that. Chromium would leave out
		// loopback and link-local addresses, if it weren't told not to. What's neither HTTP nor HTTPS
		// goes by the last entry, where nobody listens. Those are WebSockets, which a page could send
		// anything through.
		"--proxy-server=http=socks5://" + proxyAddr + ";https=socks5://" + proxyAddr + ";socks=socks5://127.0.0.1:9",
		"--proxy-bypass-list=<-loopback>",
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		// Each site has a process of its own, and the one for drawing has a sandbox too.
		"--site-per-process",
		"--disable-gpu", "--disable-software-rasterizer", "--gpu-sandbox-start-early", "--gpu-sandbox-failures-fatal=yes",
		// What a picture doesn't need.
		"--block-new-web-contents", "--disable-3d-apis", "--disable-background-networking", "--disable-breakpad", "--disable-component-update",
		"--disable-default-apps", "--disable-domain-reliability", "--disable-extensions", "--disable-file-system", "--disable-notifications",
		"--disable-shared-workers", "--disable-speech-api", "--disable-sync", "--no-first-run", "--no-pings", "--metrics-recording-only",
		"--disable-blink-features=WebBluetooth,WebUSB,Serial,WebHID",
		// What a page can have the browser itself report about it, and pages that it can have opened
		// before anybody goes there. Those would be targets that nothing here knows about.
		"--disable-features=Reporting,NetworkErrorLogging,Prerender2",
		"--hide-scrollbars", "--mute-audio", "--force-color-profile=srgb",
		fmt.Sprintf("--window-size=%d,%d", link.Width, link.Height),
	}
}

// chromium is a running one. Each picture gets its own.
type chromium struct {
	cmd     *exec.Cmd
	dev     *devtools
	pipes   []*os.File
	profile string
	stderr  *tail
	// confined makes sure that the page's process is in a sandbox. It's sandboxed, outside of tests.
	confined func() error
	log      *slog.Logger
	stopping sync.Once
}

func start(program, scratch string) (c *chromium, err error) {
	c = &chromium{stderr: &tail{}, confined: sandboxed, log: slog.New(slog.DiscardHandler)}
	defer func() {
		if err != nil {
			c.stop()
		}
	}()
	if c.profile, err = os.MkdirTemp(scratch, "profile-"); err != nil {
		return c, err
	}
	theirIn, ourOut, err := os.Pipe()
	if err != nil {
		return c, err
	}
	defer func() { _ = theirIn.Close() }()
	c.pipes = append(c.pipes, ourOut)
	ourIn, theirOut, err := os.Pipe()
	if err != nil {
		return c, err
	}
	defer func() { _ = theirOut.Close() }()
	c.pipes = append(c.pipes, ourIn)

	c.cmd = exec.Command(program, flags(c.profile)...) //nolint:gosec,noctx // the image's own program, and stop ends it
	// Nothing of this process's environment, and only what it needs.
	c.cmd.Env = []string{"HOME=" + c.profile, "TMPDIR=" + c.profile, "PATH=/usr/bin:/bin", "LANG=C.UTF-8", "DBUS_SESSION_BUS_ADDRESS=disabled:"}
	c.cmd.Dir = c.profile
	c.cmd.ExtraFiles = []*os.File{theirIn, theirOut} // 3 and 4, where Chromium expects them
	c.cmd.Stderr = c.stderr
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	// Whatever a process leaves behind can hold on to its output.
	c.cmd.WaitDelay = time.Second
	if err := c.cmd.Start(); err != nil {
		cmd := c.cmd
		c.cmd = nil
		return c, fmt.Errorf("starting %s: %w", cmd.Path, err)
	}
	c.dev = newDevtools(ourIn, ourOut)
	return c, nil
}

// stop ends Chromium and everything that it has started, and removes what it wrote. Whoever calls it
// again, or at the same time, waits until that's done.
func (c *chromium) stop() { c.stopping.Do(c.end) }

func (c *chromium) end() {
	if c.cmd != nil {
		_ = syscall.Kill(-c.cmd.Process.Pid, syscall.SIGKILL)
		first.KillOthers() // all that's left in this container is from the page
	}
	// Before waiting for anything: whoever is in the middle of writing to Chromium is free after this,
	// even if some process of it is still around with the other end.
	for _, p := range c.pipes {
		_ = p.Close()
	}
	if c.cmd != nil {
		_ = c.cmd.Wait()
		first.CollectOthers()
	}
	if c.profile != "" {
		_ = os.RemoveAll(c.profile)
	}
	if os.Getpid() == 1 {
		// Nobody else uses these. What's in there by now is from the page.
		empty(os.TempDir())
		empty("/dev/shm")
	}
}

// empty removes everything in a directory.
func empty(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
}

// tail keeps the end of what's written to it.
type tail struct{ b []byte }

func (t *tail) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if n := len(t.b) - 2000; n > 0 {
		t.b = append([]byte(nil), t.b[n:]...)
	}
	return len(p), nil
}

// CheckURL makes sure that a request is for a web page.
func CheckURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
		return errors.New("that's no web page")
	}
	return nil
}

// errBroken means that it's Chromium that doesn't work, and not the page.
var errBroken = errors.New("the browser doesn't work")

type broken struct{ error }

func (broken) Is(target error) bool { return target == errBroken }

func (b broken) Unwrap() error { return b.error }

// picture opens a page, and returns what it looks like as a PNG. An empty URL stands for a blank
// page, which shows that everything works.
func (c *chromium) picture(ctx context.Context, to string) ([]byte, error) {
	session, err := c.prepare(ctx)
	if err != nil {
		return nil, broken{err}
	}
	if to != "" {
		if err := c.open(ctx, session, to); err != nil {
			return nil, err
		}
	}
	var shot struct{ Data []byte }
	if err := c.dev.call(ctx, session, "Page.captureScreenshot", map[string]any{
		"format": "png", "captureBeyondViewport": false, "clip": map[string]any{"x": 0, "y": 0, "width": link.Width, "height": link.Height, "scale": 1},
	}, &shot); err != nil {
		return nil, err
	}
	if len(shot.Data) == 0 || len(shot.Data) > link.MaxPicture {
		return nil, fmt.Errorf("the picture has %d bytes", len(shot.Data))
	}
	return shot.Data, nil
}

// prepare makes a blank page in a sandbox, with the rules that it has to keep to, and returns the
// session that it's reached by.
func (c *chromium) prepare(ctx context.Context) (string, error) {
	starting, cancel := context.WithTimeout(ctx, startTime)
	defer cancel()
	var target struct{ TargetID string }
	if err := c.dev.call(starting, "", "Target.createTarget", map[string]any{"url": "about:blank", "width": link.Width, "height": link.Height}, &target); err != nil {
		return "", fmt.Errorf("Chromium doesn't start, most likely because its sandbox can't: %w", err) //nolint:staticcheck // a name
	}
	var session struct{ SessionID string }
	if err := c.dev.call(starting, "", "Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &session); err != nil {
		return "", err
	}
	// The process turns on its filter while it starts. No page is opened before that.
	for {
		err := c.confined()
		if err == nil {
			break
		}
		select {
		case <-starting.Done():
			return "", err
		case <-time.After(20 * time.Millisecond):
		}
	}
	for _, step := range []struct {
		session, method string
		params          map[string]any
	}{
		{"", "Browser.setDownloadBehavior", map[string]any{"behavior": "deny"}},
		// Frames and workers of other sites are targets of their own. They wait until they have the
		// same rules.
		{session.SessionID, "Target.setAutoAttach", autoAttach},
		{session.SessionID, "Fetch.enable", nil},
		{session.SessionID, "Page.enable", nil},
		{session.SessionID, "Network.enable", nil},
		{session.SessionID, "Network.setBypassServiceWorker", map[string]any{"bypass": true}},
		// Devices sign their own certificates. Nothing secret is ever sent to them.
		{session.SessionID, "Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}},
		{session.SessionID, "Emulation.setDeviceMetricsOverride", map[string]any{"width": link.Width, "height": link.Height, "deviceScaleFactor": 1, "mobile": false}},
	} {
		if err := c.dev.call(starting, step.session, step.method, step.params, nil); err != nil {
			return "", err
		}
	}
	return session.SessionID, nil
}

// open goes to a page, and waits until it's there. A page that's still loading when most of the
// time is up counts too.
func (c *chromium) open(ctx context.Context, session, to string) error {
	loading := ctx
	if end, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		loading, cancel = context.WithDeadline(ctx, end.Add(-shoot))
		defer cancel()
	}
	loaded := make(chan struct{})
	watching, stopWatching := context.WithCancel(loading)
	defer stopWatching()
	slots := make(chan struct{}, maxHandlers)
	handle := func(f func()) {
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); f() }()
		case <-watching.Done():
		}
	}
	go func() {
		done := false
		for {
			select {
			case <-watching.Done():
				return
			case e, ok := <-c.dev.events:
				if !ok {
					return
				}
				switch {
				case e.Method == "Fetch.requestPaused":
					handle(func() { c.allow(watching, e) })
				case e.Method == "Target.attachedToTarget" && e.SessionID == "":
					// That's the page itself, which picture has attached to. It has its rules.
				case e.Method == "Target.attachedToTarget":
					handle(func() { c.adopt(watching, e) })
				case e.SessionID != session:
				case e.Method == "Page.javascriptDialogOpening":
					// It would wait forever for somebody to click.
					handle(func() {
						_ = c.dev.call(watching, session, "Page.handleJavaScriptDialog", map[string]any{"accept": false}, nil)
					})
				case e.Method == "Page.loadEventFired" && !done:
					done = true
					close(loaded)
				}
			}
		}
	}()
	var nav struct {
		ErrorText string
	}
	if err := c.dev.call(loading, session, "Page.navigate", map[string]any{"url": to}, &nav); err != nil {
		return err // it never answered
	}
	if nav.ErrorText != "" {
		return fmt.Errorf("the page doesn't open: %s", nav.ErrorText)
	}
	select {
	case <-loaded:
		select {
		case <-time.After(settle):
		case <-loading.Done():
		}
	case <-loading.Done():
	}
	return ctx.Err()
}

var autoAttach = map[string]any{"autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true}

// allow lets a page read, and nothing else: looking at a device mustn't change it.
func (c *chromium) allow(ctx context.Context, e event) {
	var p struct {
		RequestID string `json:"requestId"`
		Request   struct{ Method string }
	}
	if json.Unmarshal(e.Params, &p) != nil {
		return
	}
	if p.Request.Method == "GET" || p.Request.Method == "HEAD" {
		_ = c.dev.call(ctx, e.SessionID, "Fetch.continueRequest", map[string]any{"requestId": p.RequestID}, nil)
		return
	}
	_ = c.dev.call(ctx, e.SessionID, "Fetch.failRequest", map[string]any{"requestId": p.RequestID, "errorReason": "BlockedByClient"}, nil)
}

// needs is what each kind of target has to be told before it may go on. A page's rules also hold for
// its frames of the same site, and for the requests of its workers: those go through the frame that
// started them, and a worker can't have Fetch.enable. TestHostilePages shows that. Any other kind,
// such as a service worker, never goes on.
var needs = map[string][]string{
	"iframe": {"Fetch.enable", "Target.setAutoAttach"},
	"worker": {"Target.setAutoAttach"},
}

// adopt gives a frame or worker the rules of its page, and only lets it go on once it has them. Until
// then, Chromium keeps it from doing anything at all.
func (c *chromium) adopt(ctx context.Context, e event) {
	var p struct {
		SessionID  string
		TargetInfo struct{ TargetID, Type string }
	}
	if json.Unmarshal(e.Params, &p) != nil {
		return
	}
	methods, ok := needs[p.TargetInfo.Type]
	for _, method := range methods {
		var params map[string]any
		if method == "Target.setAutoAttach" {
			params = autoAttach
		}
		ok = ok && c.dev.call(ctx, p.SessionID, method, params, nil) == nil
	}
	if !ok {
		c.log.DebugContext(ctx, "a part of the page may not go on", "kind", p.TargetInfo.Type)
		// Not every kind can be closed. Then it waits for as long as the page is there. Letting go of
		// it would have it go on.
		_ = c.dev.call(ctx, "", "Target.closeTarget", map[string]any{"targetId": p.TargetInfo.TargetID}, nil)
		return
	}
	if p.TargetInfo.Type == "iframe" {
		// It's nothing to worry about if this fails: then the frame stays empty.
		_ = c.dev.call(ctx, p.SessionID, "Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}, nil)
	}
	_ = c.dev.call(ctx, p.SessionID, "Runtime.runIfWaitingForDebugger", nil, nil)
}

// sandboxed makes sure that the process that a page runs in is cut off from this one: it has user
// and network namespaces of its own, and a system call filter on top of the container's.
func sandboxed() error {
	self, err := confinement("self")
	if err != nil {
		return err
	}
	dirs, err := filepath.Glob("/proc/[0-9]*")
	if err != nil {
		return err
	}
	found := false
	for _, dir := range dirs {
		cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline")) //nolint:gosec // from /proc
		if err != nil || !strings.Contains(string(cmdline), "--type=renderer") {
			continue
		}
		p, err := confinement(filepath.Base(dir))
		if err != nil {
			return fmt.Errorf("finding out whether the page is in a sandbox: %w", err)
		}
		if p.user == self.user || p.net == self.net || p.filters <= self.filters {
			return errors.New("the page isn't in a sandbox")
		}
		found = true
	}
	if !found {
		return errors.New("there's no process for the page, so nobody knows whether it's in a sandbox")
	}
	return nil
}

type confined struct {
	user, net string
	filters   int
}

func confinement(pid string) (c confined, err error) {
	dir := filepath.Join("/proc", pid)
	if c.user, err = os.Readlink(filepath.Join(dir, "ns/user")); err != nil {
		return c, err
	}
	if c.net, err = os.Readlink(filepath.Join(dir, "ns/net")); err != nil {
		return c, err
	}
	status, err := os.ReadFile(filepath.Join(dir, "status")) //nolint:gosec // from /proc
	if err != nil {
		return c, err
	}
	for line := range strings.Lines(string(status)) {
		if v, ok := strings.CutPrefix(line, "Seccomp_filters:"); ok {
			c.filters, err = strconv.Atoi(strings.TrimSpace(v))
			return c, err
		}
	}
	return c, errors.New("the kernel doesn't say how many filters there are")
}
