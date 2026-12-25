// Package handoff has a container without a network do one thing for a worker, one piece of work at a time. They share a
// directory in memory: the worker puts a file into it, and finds the answer there.
//
// Whatever does the work reads something that a device had a hand in, and that may take it over. Nothing of that may see
// the next piece of work. Once there's an answer, all of it is gone. If it isn't known whether it is, the container gets
// something harmless first.
package handoff

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/first"
)

const (
	// failed comes behind a piece's number if it didn't work.
	failed    = " failed\n"
	aliveFile = "alive"
	// aliveEvery is how often the container says that it's there, and aliveFor how long that counts.
	aliveEvery = 5 * time.Second
	aliveFor   = 30 * time.Second
	look       = 50 * time.Millisecond
	// tries is how often a piece is done if something goes wrong. That needn't have anything to do with the piece. If it
	// does, it goes wrong again.
	tries = 2
)

// Desk is what both sides know of the directory.
type Desk struct {
	Dir string
	// In and Out are the files for a piece of work and for its answer.
	In, Out string
	// MaxIn and MaxOut are how big they can be.
	MaxIn, MaxOut int64
	// MaxTime is how long one piece may take.
	MaxTime time.Duration
	// Who is what does the work, for errors and logs, such as "the text recognizer".
	Who string
}

// Put writes a file, so that it's there completely or not at all.
func Put(dir, name string, b []byte) error {
	temporary := filepath.Join(dir, "."+name)
	if err := os.Remove(temporary); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the names are constants
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(dir, name))
}

// Get reads a file that the other side has written. It takes only a plain one that isn't too long.
func Get(dir, name string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // likewise
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s isn't a file of at most %d bytes", name, limit)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

// Problem says why nothing gets done, or "".
func (d *Desk) Problem() string {
	info, err := os.Lstat(filepath.Join(d.Dir, aliveFile))
	if err != nil || time.Since(info.ModTime()).Abs() > aliveFor {
		return d.Who + "'s container isn't running"
	}
	return ""
}

// Clean removes everything in the directory that an earlier container has left.
func (d *Desk) Clean() {
	entries, err := os.ReadDir(d.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		_ = os.RemoveAll(filepath.Join(d.Dir, e.Name()))
	}
}

// ErrFailed means that the container is there, and couldn't do a piece of work.
var ErrFailed = errors.New("it couldn't be done, and the container's log says why")

// Client is the worker's side.
type Client struct {
	desk Desk
	// encode writes a piece of work with its number, and harmless is one that no device had a hand in.
	encode   func(work any, number int64) ([]byte, error)
	harmless any

	mu     sync.Mutex
	number int64
	// idle says that the container is done with everything it got. It isn't known at first, because there
	// may have been another worker, and not after a piece whose answer nobody waited for.
	idle bool
}

// NewClient returns one that shares this desk with a container.
func NewClient(desk Desk, encode func(work any, number int64) ([]byte, error), harmless any) *Client {
	return &Client{desk: desk, encode: encode, harmless: harmless, number: time.Now().UnixNano()}
}

// Problem says why nothing gets done, or "".
func (c *Client) Problem() string { return c.desk.Problem() }

// Do hands over a piece of work, and returns the answer. It can say anything, and nobody has looked at it yet.
func (c *Client) Do(ctx context.Context, work any) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.Problem(); p != "" {
		return nil, errors.New(p)
	}
	if !c.idle {
		if _, err := c.one(ctx, c.harmless); err != nil && !c.idle {
			return nil, err
		}
	}
	return c.one(ctx, work)
}

func (c *Client) one(ctx context.Context, work any) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, c.desk.MaxTime+10*time.Second)
	defer cancel()
	c.number++
	b, err := c.encode(work, c.number)
	if err != nil {
		return nil, err
	}
	c.idle = false
	_ = os.Remove(filepath.Join(c.desk.Dir, c.desk.Out))
	if err := Put(c.desk.Dir, c.desk.In, b); err != nil {
		return nil, fmt.Errorf("handing something over to %s: %w", c.desk.Who, err)
	}
	defer func() {
		_ = os.Remove(filepath.Join(c.desk.Dir, c.desk.In))
		_ = os.Remove(filepath.Join(c.desk.Dir, c.desk.Out))
	}()
	// The answer comes with the number of its piece, so that one that's late isn't taken for another's.
	want := strconv.FormatInt(c.number, 10)
	for {
		b, err := Get(c.desk.Dir, c.desk.Out, c.desk.MaxOut+100)
		if answer, ok := bytes.CutPrefix(b, []byte(want+"\n")); err == nil && ok {
			c.idle = true
			return answer, nil
		}
		if err == nil && string(b) == want+failed {
			c.idle = true
			return nil, fmt.Errorf("%s: %w", c.desk.Who, ErrFailed)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("no answer from %s in time: %w", c.desk.Who, ctx.Err())
		case <-time.After(look):
		}
	}
}

// Task is what has to be done for a piece of work: the command to run, and what it reads.
type Task struct {
	Number  int64
	Command []string
	Input   []byte
}

// Serve does the work that the worker puts on the desk, until ctx is cancelled. open makes sure that a file is what the
// client writes. The command gets its input, and writes the answer.
func Serve(ctx context.Context, desk Desk, log *slog.Logger, open func(b []byte) (*Task, error)) error {
	alive := time.Time{}
	var last int64
	for ctx.Err() == nil {
		if time.Since(alive) > aliveEvery {
			if err := Put(desk.Dir, aliveFile, nil); err != nil {
				return fmt.Errorf("the directory that it shares with the worker: %w", err)
			}
			alive = time.Now()
		}
		if b, err := Get(desk.Dir, desk.In, desk.MaxIn); err == nil {
			if task, err := open(b); err == nil && task.Number != last {
				last = task.Number
				alive = time.Time{}
				if err := desk.one(ctx, task, log); err != nil {
					return err
				}
				continue
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(look):
		}
	}
	return nil
}

// one does one piece. If that doesn't work, it says so: that's something else than an empty answer.
func (d *Desk) one(ctx context.Context, task *Task, log *slog.Logger) error {
	start := time.Now()
	working, cancel := context.WithTimeout(ctx, d.MaxTime)
	defer cancel()
	done := make(chan struct{})
	var out []byte
	var err error
	go func() {
		defer close(done)
		for n := 1; ; n++ {
			if out, err = d.run(working, task); err == nil || n == tries || working.Err() != nil {
				return
			}
			log.WarnContext(ctx, "a picture didn't work; trying again", "error", err)
		}
	}()
	t := time.NewTicker(aliveEvery)
	defer t.Stop()
	for waiting := true; waiting; {
		select {
		case <-done:
			waiting = false
		case <-t.C:
			_ = Put(d.Dir, aliveFile, nil)
		}
	}
	answer := append([]byte(strconv.FormatInt(task.Number, 10)+"\n"), out...)
	if err != nil {
		log.WarnContext(ctx, "a picture didn't work", "error", err)
		answer = []byte(strconv.FormatInt(task.Number, 10) + failed)
	}
	log.DebugContext(ctx, "did a picture", "bytes", len(out), "took", time.Since(start).Round(time.Millisecond))
	if err := Put(d.Dir, d.Out, answer); err != nil {
		return fmt.Errorf("handing over an answer: %w", err)
	}
	return nil
}

func (d *Desk) run(ctx context.Context, task *Task) ([]byte, error) {
	cmd := exec.CommandContext(ctx, task.Command[0], task.Command[1:]...) //nolint:gosec // the image's own program, and nothing of the work is in its arguments
	// Nothing of this process's environment.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8", "OMP_THREAD_LIMIT=1", "HOME=/"}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(task.Input)
	out, complaints := &limited{left: int(d.MaxOut)}, &limited{left: 1000}
	cmd.Stdout, cmd.Stderr = out, complaints
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error {
		first.KillOthers()
		return cmd.Process.Kill()
	}
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	// A picture can have taken over what read it. Nothing of that may see the next one, so it's gone
	// before anybody hears that this one is done.
	first.KillOthers()
	first.CollectOthers()
	if err != nil {
		return nil, fmt.Errorf("%w: %.300q", errors.Join(err, ctx.Err()), complaints.b.String())
	}
	return out.b.Bytes(), nil
}

// limited keeps the start of what's written to it, and lets the rest go.
type limited struct {
	b    bytes.Buffer
	left int
}

func (l *limited) Write(p []byte) (int, error) {
	n := min(len(p), l.left)
	l.b.Write(p[:n])
	l.left -= n
	return len(p), nil
}

// Confined gives up most of what a process may do, and then turns into a command. It can't write to
// files. It could start others, which have the same limits, and Serve ends them all. addresses is how many KiB of them it
// can have, which has to be a few times what it needs.
//
// This is a shell because it needs only 3 MiB itself. A Go program can't do it safely: its runtime has
// more addresses than that from the start, and dies if it needs any more before it's the command.
func Confined(addresses int, command ...string) []string {
	return append([]string{"/bin/sh", "-c", `set -e
ulimit -c 0
ulimit -f 0
ulimit -n 32
ulimit -s 16384
ulimit -t 60
ulimit -v ` + strconv.Itoa(addresses) + `
exec "$@"`, "sh"}, command...)
}
