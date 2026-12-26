// Package startuptest tests that whoever waits for something else says so quietly at first, and warns about it if it lasts.
package startuptest

import (
	"context"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/nats-io/nats.go"
)

// NoBus is a connection to a bus that isn't there. Whatever is asked of it fails at once.
func NoBus(t *testing.T) *nats.Conn {
	t.Helper()
	nc, err := nats.Connect("nats://127.0.0.1:1", nats.RetryOnFailedConnect(true))
	if err != nil {
		t.Fatal(err)
	}
	nc.Close()
	return nc
}

// QuietAtFirst has something run for a minute and a half that never gets what it waits for, on a clock that nobody has to wait for. It has to say msg
// as information at first, and as a warning later. QuietAtFirst returns how often it has said it.
//
// build makes it, on that clock too: if it waited on a channel that's from outside, the clock would stand still for ever. A connection has to come from
// outside, such as NoBus.
func QuietAtFirst(t *testing.T, msg string, build func(t *testing.T, log *slog.Logger) (run func(ctx context.Context))) int {
	t.Helper()
	heard := &lines{msg: msg}
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		defer cancel()
		heard.began = time.Now()
		build(t, slog.New(heard))(ctx)
	})
	heard.mu.Lock()
	defer heard.mu.Unlock()
	if n := len(heard.all); n < 2 || heard.all[0].after >= 30*time.Second || heard.all[n-1].after < 30*time.Second {
		t.Fatalf("it says %q at %v, want that at first and later on", msg, heard.all)
	}
	for _, l := range heard.all {
		if want := map[bool]slog.Level{true: slog.LevelInfo, false: slog.LevelWarn}[l.after < 30*time.Second]; l.level != want {
			t.Errorf("after %v, it says %q as %v, want %v", l.after, msg, l.level, want)
		}
	}
	return len(heard.all)
}

type line struct {
	after time.Duration
	level slog.Level
}

// lines is a log that keeps when a message came, and how loud.
type lines struct {
	msg   string
	began time.Time
	mu    sync.Mutex
	all   []line
}

func (l *lines) Enabled(context.Context, slog.Level) bool { return true }
func (l *lines) WithAttrs([]slog.Attr) slog.Handler       { return l }
func (l *lines) WithGroup(string) slog.Handler            { return l }
func (l *lines) Handle(_ context.Context, r slog.Record) error {
	if r.Message == l.msg {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.all = append(l.all, line{time.Since(l.began), r.Level})
	}
	return nil
}
