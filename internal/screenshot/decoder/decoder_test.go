package decoder

import (
	"bytes"
	"context"
	"errors"
	"image/color"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/handoff"
	"github.com/melonsmasher/panoptes/internal/screenshot/rtsp"
)

// serve has a shell script stand for ffmpeg. It gets the picture as its input, and the format as $1.
func serve(t *testing.T, script string) *Client {
	t.Helper()
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, dir, slog.New(slog.DiscardHandler), func(name string) []string { return []string{"/bin/sh", "-c", script, "sh", name} })
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	for Healthy(dir) != nil {
		time.Sleep(5 * time.Millisecond)
	}
	return NewClient(dir)
}

func TestDecode(t *testing.T) {
	t.Parallel()
	c := serve(t, `d=$(cat | tr -d '\0\1'); case "$1 $d" in "h264 key") printf 'P6\n2 1\n255\nabcdef' ;; "hevc key") printf 'P6\n1 1\n255\nxyz' ;; "h264 bad") printf 'P6\n9 9\n255\nabc' ;; *) exit 1 ;; esac`)
	p, err := c.Decode(t.Context(), &rtsp.Picture{Codec: rtsp.H264, Data: []byte("key")})
	if err != nil || p.Rect.Dx() != 2 || p.Rect.Dy() != 1 || p.RGBAAt(1, 0) != (color.RGBA{'d', 'e', 'f', 255}) {
		t.Errorf("got %v, %v", p, err)
	}
	if p, err := c.Decode(t.Context(), &rtsp.Picture{Codec: rtsp.H265, Data: []byte("key")}); err != nil || p.RGBAAt(0, 0) != (color.RGBA{'x', 'y', 'z', 255}) {
		t.Errorf("got %v, %v", p, err)
	}
	if _, err := c.Decode(t.Context(), &rtsp.Picture{Codec: rtsp.H264, Data: []byte("bad")}); err == nil {
		t.Error("a picture that's too short is taken")
	}
	if _, err := c.Decode(t.Context(), &rtsp.Picture{Codec: rtsp.H264, Data: []byte("noise")}); !errors.Is(err, handoff.ErrFailed) {
		t.Errorf("one that can't be read: %v", err)
	}
	if _, err := c.Decode(t.Context(), &rtsp.Picture{Codec: rtsp.JPEG, Data: []byte("key")}); err == nil {
		t.Error("it takes a JPEG")
	}
	if _, err := NewClient(t.TempDir()).Decode(t.Context(), &rtsp.Picture{Codec: rtsp.H264}); !errors.Is(err, ErrNone) {
		t.Errorf("without a decoder: %v", err)
	}
}

// These are made by ffmpeg: the left half is red, and the right one is blue.
func TestRealPictures(t *testing.T) {
	dir := os.Getenv("PANOPTES_TEST_DECODER")
	if dir == "" {
		t.Skip("deploy/images/decoder/test.sh runs this")
	}
	for deadline := time.Now().Add(20 * time.Second); Healthy(dir) != nil; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(Healthy(dir))
		}
	}
	c := NewClient(dir)
	noise := make([]byte, 200_000)
	for i := range noise {
		noise[i] = byte(i * i >> 3)
	}
	for _, x := range []struct {
		file   string
		codec  rtsp.Codec
		width  int
		height int
	}{{"big.h264", rtsp.H264, 1280, 720}, {"noise", rtsp.H264, 0, 0}, {"big.h265", rtsp.H265, 1280, 720}, {"noise", rtsp.H265, 0, 0}, {"small.h264", rtsp.H264, 320, 240}, {"tall.h265", rtsp.H265, 450, 800}} {
		data := noise
		if x.width > 0 {
			var err error
			if data, err = os.ReadFile("testdata/" + x.file); err != nil {
				t.Fatal(err)
			}
		}
		start := time.Now()
		p, err := c.Decode(t.Context(), &rtsp.Picture{Codec: x.codec, Data: data})
		if x.width == 0 {
			if !errors.Is(err, handoff.ErrFailed) {
				t.Errorf("noise: %v", err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", x.file, err)
			continue
		}
		t.Logf("%s took %v", x.file, time.Since(start).Round(time.Millisecond))
		left, right := p.RGBAAt(x.width/4, x.height/2), p.RGBAAt(3*x.width/4, x.height/2)
		if p.Rect.Dx() != x.width || p.Rect.Dy() != x.height || left.R < 200 || left.B > 50 || right.B < 200 || right.R > 50 {
			t.Errorf("%s: %v, with %v on the left and %v on the right", x.file, p.Rect, left, right)
		}
	}
}

func TestWhatIsAPicture(t *testing.T) {
	t.Parallel()
	b, err := encode(&rtsp.Picture{Codec: rtsp.H265, Data: []byte("a\nb")}, 7)
	task, bad := open(b, func(name string) []string { return []string{name} })
	if err != nil || bad != nil || task.Number != 7 || task.Command[0] != "hevc" || string(task.Input) != "a\nb" {
		t.Errorf("got %+v, %v, %v", task, err, bad)
	}
	for _, s := range []string{"", "7 h264", "7 mov\nx", "x h264\nx", "7  h264\nx", "7 h264 -y\nx", "07 h264\nx"} {
		if _, err := open([]byte(s), FFmpeg); err == nil {
			t.Errorf("%q is taken", s)
		}
	}
	if _, err := encode(&rtsp.Picture{Codec: rtsp.H264, Data: make([]byte, maxPicture)}, 1); err == nil {
		t.Error("a huge one is taken")
	}
	for _, s := range []string{"", "P6\n0 0\n255\n", "P6\n1 1\n255\nab", "P6\n1 1\n255\nabcd", "P5\n1 1\n255\nabc", "P6\n9999 9999\n255\n", "P6\n1 1\n255 \nabc" + strings.Repeat("x", 50)} {
		if _, err := pixels([]byte(s)); err == nil {
			t.Errorf("%.20q is a picture", s)
		}
	}
	if !bytes.Contains([]byte(strings.Join(FFmpeg("h264"), " ")), []byte("-frames:v 1")) {
		t.Error("ffmpeg reads more than one picture")
	}
}

// Clean empties the shared directory, including stray files and subdirectories left behind by a picture, without following
// symlinks outside it.
func TestCleanEmptiesDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"stream", ".stream", "picture.ppm", "alive", "stray", ".hidden"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "nested"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	Clean(dir)
	left, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("Clean left %d entries in %s", len(left), dir)
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "ok" {
		t.Errorf("Clean touched symlink target: %q, %v", b, err)
	}
}

func FuzzPixels(f *testing.F) {
	f.Add([]byte("P6\n1 1\n255\nabc"))
	f.Add([]byte("P6\n2 1\n255\nabcdef"))
	f.Add([]byte("P6\n0 0\n255\n"))
	f.Add([]byte("P6\n1281 800\n255\n"))
	f.Add([]byte("P6\n999999 999999\n255\n"))
	f.Add([]byte("P6\n+1 1\n255\nabc"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > maxOut+1024 {
			return
		}
		img, err := pixels(b)
		if (err == nil) != (img != nil) {
			t.Fatalf("got %v and %v", img, err)
		}
		img2, err2 := pixels(b)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic error: %v vs %v", err, err2)
		}
		if err != nil {
			return
		}
		w, h := img.Rect.Dx(), img.Rect.Dy()
		if w < 1 || h < 1 || w > 1280 || h > 800 {
			t.Fatalf("dimensions out of bounds: %dx%d", w, h)
		}
		if !bytes.Equal(img.Pix, img2.Pix) {
			t.Fatal("nondeterministic pixels")
		}
	})
}

func FuzzOpen(f *testing.F) {
	if b, err := encode(&rtsp.Picture{Codec: rtsp.H264, Data: harmless}, 42); err == nil {
		f.Add(b)
	}
	f.Add([]byte("7 hevc\nabc"))
	f.Add([]byte("7 mov\nabc"))
	f.Add([]byte("07 h264\nabc"))
	f.Add([]byte("-1 h264\n"))
	f.Add([]byte("99999999999999999999999 h264\nx"))
	f.Fuzz(func(t *testing.T, b []byte) {
		cmd := func(name string) []string { return []string{name} }
		task, err := open(b, cmd)
		if (err == nil) != (task != nil) {
			t.Fatalf("got %v and %v", task, err)
		}
		task2, err2 := open(b, cmd)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("nondeterministic error: %v vs %v", err, err2)
		}
		if err != nil {
			return
		}
		if task.Number != task2.Number || !bytes.Equal(task.Input, task2.Input) {
			t.Fatal("nondeterministic open")
		}
		codec := rtsp.H264
		if task.Command[0] == "hevc" {
			codec = rtsp.H265
		} else if task.Command[0] != "h264" {
			t.Fatalf("unexpected codec %q", task.Command[0])
		}
		if len(b) <= maxPicture {
			re, err := encode(&rtsp.Picture{Codec: codec, Data: task.Input}, task.Number)
			if err != nil || !bytes.Equal(re, b) {
				t.Fatalf("round-trip failed: err=%v, equal=%v", err, bytes.Equal(re, b))
			}
		}
	})
}
