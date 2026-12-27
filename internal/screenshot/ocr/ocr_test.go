package ocr

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/handoff"
)

func gray(w, h int) *image.Gray { return image.NewGray(image.Rect(0, 0, w, h)) }

func TestPictures(t *testing.T) {
	t.Parallel()
	// Part of a bigger one, whose rows aren't next to each other.
	b, err := encode(gray(20, 20).SubImage(image.Rect(5, 5, 8, 9)).(*image.Gray), 7)
	if n, bad := check(b); err != nil || bad != nil || n != 7 {
		t.Fatalf("a picture: %d, %v, %v", n, err, bad)
	}
	for what, s := range map[string]string{
		"nothing": "", "a PNG": "\x89PNG\r\n\x1a\n", "too short": string(b[:len(b)-1]), "too long": string(b) + "x", "no number": "P5\n3 4\n255\n123456789012",
		"a colorful one": strings.Replace(string(b), "P5", "P6", 1), "huge": "P5\n# 1\n100000 100000\n255\n", "negative": "P5\n# 1\n-3 -4\n255\n123456789012",
		"more bits": strings.Replace(string(b), "255", "65535", 1), "odd numbers": strings.Replace(string(b), "3 4", "+3 4", 1),
	} {
		if _, err := check([]byte(s)); err == nil {
			t.Errorf("%s is a picture", what)
		}
	}
	for _, g := range []*image.Gray{gray(0, 5), gray(MaxSide+1, 5)} {
		if _, err := encode(g, 1); err == nil {
			t.Errorf("a picture of %v is fine", g.Rect)
		}
	}
}

// serve runs a reader whose program is some shell. $DIR in it is the directory that it shares.
func serve(t *testing.T, script string) *Client {
	t.Helper()
	dir := t.TempDir()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, dir, slog.New(slog.DiscardHandler), []string{"/bin/sh", "-c", strings.ReplaceAll(script, "$DIR", dir)})
	}()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	c := NewClient(dir)
	for end := time.Now().Add(10 * time.Second); c.Problem() != ""; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(c.Problem())
		}
	}
	return c
}

func TestReading(t *testing.T) {
	t.Parallel()
	c := serve(t, `head -c 2; echo; env | sort | tr '\n' ' '; cat >/dev/null`)
	var wg sync.WaitGroup
	for range 5 { // they take turns
		wg.Go(func() {
			s, err := c.Read(t.Context(), gray(30, 20))
			if err != nil || !strings.HasPrefix(s, "P5\n") || !strings.Contains(s, "OMP_THREAD_LIMIT=1") || strings.Contains(s, "GOPATH") || strings.Contains(s, "HOME=/r") {
				t.Errorf("the text is %q, %v", s, err)
			}
		})
	}
	wg.Wait()
	if left, _ := os.ReadDir(c.dir); len(left) != 1 {
		t.Errorf("%d files are left, want the one that says it's alive", len(left))
	}
}

func TestWhenItGoesWrong(t *testing.T) {
	t.Parallel()
	// That's something else than a picture without any text, and the next one can be fine.
	c := serve(t, `p=$(tail -c 1); echo "$p"; [ "$p" != A ] || exit 1`)
	for range 2 {
		if s, err := c.Read(t.Context(), plain('A')); !errors.Is(err, handoff.ErrFailed) || s != "" {
			t.Errorf("when it crashes: %q, %v", s, err)
		}
		if s, err := c.Read(t.Context(), plain('B')); err != nil || s != "B\n" {
			t.Errorf("after it has crashed: %q, %v", s, err)
		}
	}
	if s, err := serve(t, `exit 1`).Read(t.Context(), gray(3, 3)); !errors.Is(err, handoff.ErrFailed) || s != "" {
		t.Errorf("when it always crashes: %q, %v", s, err)
	}
	if s, err := serve(t, `cat >/dev/null; yes`).Read(shortly(t, 3*time.Second), gray(3, 3)); err == nil {
		t.Errorf("when it never ends: %d bytes", len(s))
	}
	if s, err := serve(t, `cat >/dev/null; yes | head -c 1000000`).Read(t.Context(), gray(3, 3)); err != nil || len(s) != MaxText {
		t.Errorf("when it says a lot: %d bytes, %v", len(s), err)
	}
	if _, err := NewClient(t.TempDir()).Read(t.Context(), gray(3, 3)); err == nil {
		t.Error("without a reader, there's a text")
	}
}

// What went wrong needn't have anything to do with the picture, so that one gets another chance.
func TestTryingAgain(t *testing.T) {
	t.Parallel()
	c := serve(t, fmt.Sprintf(`p=$(tail -c 1)
		if [ "$p" = A ] && mkdir %s/failed; then echo half; exit 1; fi
		echo "$p"`, t.TempDir()))
	if s, err := c.Read(t.Context(), plain('A')); err != nil || s != "A\n" {
		t.Errorf("the text is %q, %v", s, err)
	}
}

func TestConfined(t *testing.T) {
	t.Parallel()
	c := handoff.Confined(768<<10, "/bin/sh", "-c", `for l in c f n s t v; do echo $l $(ulimit -S -$l) $(ulimit -H -$l); done; echo "$@"; cat`, "sh", "an argument", "$HOME")
	cmd := exec.CommandContext(t.Context(), c[0], c[1:]...) //nolint:gosec // it's this test's
	cmd.Stdin = strings.NewReader("a picture")
	got, err := cmd.Output()
	if want := "c 0 0\nf 0 0\nn 32 32\ns 16384 16384\nt 60 60\nv 786432 786432\nan argument $HOME\na picture"; err != nil || string(got) != want {
		t.Errorf("it runs with %q, %v, want %q", got, err, want)
	}
}

func shortly(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	t.Cleanup(cancel)
	return ctx
}

// Whatever has taken over the reader can put anything into the directory.
func TestWhatAReaderCouldLeave(t *testing.T) {
	t.Parallel()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	for what, leave := range map[string]func(path string) error{
		"a link":        func(p string) error { return os.Symlink(secret, p) },
		"a directory":   func(p string) error { return os.Mkdir(p, 0o700) },
		"a big file":    func(p string) error { return os.WriteFile(p, bytes.Repeat([]byte("x"), 1000), 0o600) },
		"nothing there": func(string) error { return nil },
	} {
		dir := t.TempDir()
		if err := leave(filepath.Join(dir, textFile)); err != nil {
			t.Fatal(err)
		}
		if b, err := handoff.Get(dir, textFile, 100); err == nil {
			t.Errorf("%s: it reads %q", what, b)
		}
	}
	dir := t.TempDir()
	if err := os.Symlink(secret, filepath.Join(dir, "."+pictureFile)); err != nil {
		t.Fatal(err)
	}
	if err := handoff.Put(dir, pictureFile, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(secret); string(b) != "hunter2" { //nolint:gosec // it's this test's
		t.Errorf("a link had the worker write to %q", b)
	}
}

// If nobody waits for a text any more, what reads the picture can still be there, and may belong to
// whoever made it. It sees no other picture, also if the worker is started again meanwhile.
func TestAReadingThatNobodyWaitsFor(t *testing.T) {
	t.Parallel()
	for what, next := range map[string]func(*Client) *Client{
		"the same worker": func(c *Client) *Client { return c },
		"a new worker":    func(c *Client) *Client { return NewClient(c.dir) },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			notes := t.TempDir()
			// A picture of As spies for a while, and notes the others that it finds in the directory.
			c := serve(t, fmt.Sprintf(`p=$(tail -c 1); echo "$p"
				if [ "$p" = A ]; then
					touch %[1]s/started
					for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
						if [ "$(tail -c 1 $DIR/picture.pgm 2>/dev/null)" = B ]; then touch %[1]s/seen; fi
						sleep 0.05
					done
				fi`, notes))
			ctx, cancel := context.WithCancel(t.Context())
			go func() {
				for {
					if _, err := os.Stat(filepath.Join(notes, "started")); err == nil {
						cancel()
						return
					}
					time.Sleep(5 * time.Millisecond)
				}
			}()
			if s, err := c.Read(ctx, plain('A')); !errors.Is(err, context.Canceled) {
				t.Errorf("the first text is %q, %v", s, err)
			}
			if s, err := next(c).Read(t.Context(), plain('B')); err != nil || s != "B\n" {
				t.Errorf("the second text is %q, %v", s, err)
			}
			if _, err := os.Stat(filepath.Join(notes, "seen")); err == nil {
				t.Error("the first picture has seen the second one")
			}
		})
	}
}

func plain(b byte) *image.Gray {
	return &image.Gray{Pix: bytes.Repeat([]byte{b}, 100), Stride: 10, Rect: image.Rect(0, 0, 10, 10)}
}

func FuzzCheck(f *testing.F) {
	if b, err := encode(plain('A'), 7); err == nil {
		f.Add(b)
	}
	f.Add([]byte("P5\n# 1\n1 1\n255\nx"))
	f.Add([]byte("P5\n# 1\n0 0\n255\n"))
	f.Add([]byte("P5\n# 1\n2601 1\n255\n"))
	f.Add([]byte("P5\n# 1\n-1 -1\n255\n"))
	f.Add([]byte("P6\n# 1\n1 1\n255\nxxx"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxFile+1024 {
			return
		}
		n1, err1 := check(b)
		n2, err2 := check(b)
		if (err1 == nil) != (err2 == nil) || n1 != n2 {
			t.Fatalf("nondeterministic check: (%d, %v) vs (%d, %v)", n1, err1, n2, err2)
		}
		if err1 != nil {
			return
		}
		// Round-trip via encode using parsed dimensions.
		var num int64
		var w, h int
		head := string(b[:min(len(b), 64)])
		if _, err := fmt.Sscanf(head, "P5\n# %d\n%d %d\n255\n", &num, &w, &h); err != nil || w < 1 || h < 1 || w > MaxSide || h > MaxSide {
			t.Fatalf("accepted invalid header: %q", head)
		}
		prefix := fmt.Sprintf("P5\n# %d\n%d %d\n255\n", num, w, h)
		g := &image.Gray{Pix: b[len(prefix):], Stride: w, Rect: image.Rect(0, 0, w, h)}
		re, err := encode(g, num)
		if err != nil || !bytes.Equal(re, b) {
			t.Fatalf("round-trip failed: err=%v, equal=%v", err, bytes.Equal(re, b))
		}
	})
}
