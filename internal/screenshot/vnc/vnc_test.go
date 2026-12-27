package vnc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image/color"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// server is a made-up one, and what it does with each viewer.
type server struct {
	version string
	kinds   []byte // the ways in; none: it turns everybody away
	result  uint32
	reason  string
	hangsUp bool // once it has heard that the viewer shares
	late    bool // or only when the viewer wants the picture, as x11vnc does
	w, h    int
	pieces  int    // in how many answers the picture comes
	before  []byte // what it says before the picture
	raw     []byte // instead of the picture
}

func (s *server) serve(t *testing.T, conn net.Conn) (heard []byte) {
	t.Helper()
	defer func() { _ = conn.Close() }()
	log := &bytes.Buffer{}
	r := io.TeeReader(conn, log)
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil
		}
		return b
	}
	say := func(b ...byte) {
		if len(b) > 0 { // a pipe waits for somebody to read nothing
			_, _ = conn.Write(b)
		}
	}
	text := func(s string) []byte { return append(binary.BigEndian.AppendUint32(nil, uint32(len(s))), s...) } //nolint:gosec // short
	defer func() { heard = log.Bytes() }()
	say([]byte(s.version)...)
	if read(12) == nil {
		return
	}
	minor := string(log.Bytes()[8:11])
	if minor == "003" {
		kind := uint32(0)
		if len(s.kinds) > 0 {
			kind = uint32(s.kinds[0])
		}
		say(binary.BigEndian.AppendUint32(nil, kind)...)
	} else {
		say(append([]byte{byte(len(s.kinds))}, s.kinds...)...) //nolint:gosec // short
	}
	if len(s.kinds) == 0 {
		say(text(s.reason)...)
		return
	}
	if minor != "003" {
		if read(1) == nil {
			return
		}
	}
	if minor == "008" {
		say(binary.BigEndian.AppendUint32(nil, s.result)...)
		if s.result != 0 {
			say(text(s.reason)...)
			return
		}
	}
	if b := read(1); b == nil || s.hangsUp {
		return
	}
	b := binary.BigEndian.AppendUint16(nil, uint16(s.w)) //nolint:gosec // a size
	b = binary.BigEndian.AppendUint16(b, uint16(s.h))    //nolint:gosec // likewise
	say(append(append(b, make([]byte, 16)...), text("somebody's desktop")...)...)
	if read(28) == nil {
		return
	}
	pieces := max(1, s.pieces)
	for i := range pieces {
		ask := read(10)
		if ask == nil {
			return
		}
		if s.late {
			return
		}
		if i == 0 {
			say(s.before...)
		}
		if s.raw != nil {
			say(s.raw...)
			return
		}
		w, h := int(binary.BigEndian.Uint16(ask[6:])), int(binary.BigEndian.Uint16(ask[8:]))
		from, to := i*h/pieces, (i+1)*h/pieces
		say(rectangle(0, from, w, to-from)...)
	}
	_, _ = io.Copy(io.Discard, r)
	return
}

// rectangle is an update with one, where each pixel is red on the left and blue on the right.
func rectangle(x, y, w, h int) []byte {
	b := []byte{0, 0, 0, 1}
	for _, n := range []int{x, y, w, h} {
		b = binary.BigEndian.AppendUint16(b, uint16(n)) //nolint:gosec // a size
	}
	b = append(b, 0, 0, 0, 0)
	for range h {
		for i := range w {
			v := uint16(31 << 11)
			if i >= w/2 {
				v = 31
			}
			b = binary.LittleEndian.AppendUint16(b, v)
		}
	}
	return b
}

func look(t *testing.T, s *server) (screen *Screen, asked bool, heard []byte, err error) {
	t.Helper()
	a, b := net.Pipe()
	said := make(chan []byte, 1)
	go func() { said <- s.serve(t, b) }()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	screen, asked, err = Look(a)
	_ = a.Close()
	return screen, asked, <-said, err
}

func TestLook(t *testing.T) {
	t.Parallel()
	for name, s := range map[string]*server{
		"3.8":                      {version: "RFB 003.008\n", kinds: []byte{2, 1}, w: 64, h: 48},
		"3.7":                      {version: "RFB 003.007\n", kinds: []byte{1}, w: 64, h: 48},
		"3.3":                      {version: "RFB 003.003\n", kinds: []byte{1}, w: 64, h: 48},
		"3.5, which never was one": {version: "RFB 003.005\n", kinds: []byte{1}, w: 64, h: 48},
		"macOS":                    {version: "RFB 003.889\n", kinds: []byte{30, 1}, w: 64, h: 48},
		"RealVNC 5":                {version: "RFB 005.000\n", kinds: []byte{1}, w: 64, h: 48},
		"in pieces":                {version: "RFB 003.008\n", kinds: []byte{1}, w: 64, h: 48, pieces: maxAsked},
		"it says a lot first": {version: "RFB 003.008\n", kinds: []byte{1}, w: 64, h: 48,
			before: append([]byte{2, 1, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 3, 0, 0, 0, 0, 0, 0, 6}, "secret"...)},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			screen, asked, heard, err := look(t, s)
			if err != nil || !asked {
				t.Fatalf("asked %v, %v", asked, err)
			}
			if screen.Width != 64 || screen.Height != 48 || screen.Picture.Rect.Dx() != 64 || screen.Picture.Rect.Dy() != 48 {
				t.Errorf("a screen of %d x %d, and a picture of %v", screen.Width, screen.Height, screen.Picture.Rect)
			}
			if a, b := screen.Picture.RGBAAt(0, 47), screen.Picture.RGBAAt(63, 0); a != (color.RGBA{255, 0, 0, 255}) || b != (color.RGBA{0, 0, 255, 255}) {
				t.Errorf("the corners are %v and %v", a, b)
			}
			// Everything that it said, to the byte: no password, key, pointer or clipboard.
			minor, chosen := s.version[8:11], "\x01"
			switch minor {
			case "889", "000":
				minor = "008"
			case "003", "005":
				minor, chosen = "003", ""
			}
			want := "RFB 003." + minor + "\n" + chosen + "\x01" + "\x00\x00\x00\x00\x10\x10\x00\x01\x00\x1f\x00\x3f\x00\x1f\x0b\x05\x00\x00\x00\x00" + "\x02\x00\x00\x01\x00\x00\x00\x00" +
				strings.Repeat("\x03\x00\x00\x00\x00\x00\x00\x40\x00\x30", max(1, s.pieces))
			if string(heard) != want {
				t.Errorf("it said\n%q\nwant\n%q", heard, want)
			}
		})
	}
}

// Of a big screen, only the upper left part is asked for.
func TestABigScreen(t *testing.T) {
	t.Parallel()
	screen, _, _, err := look(t, &server{version: "RFB 003.008\n", kinds: []byte{1}, w: 5120, h: 2880})
	if err != nil {
		t.Fatal(err)
	}
	if screen.Width != 5120 || screen.Height != 2880 || screen.Picture.Rect.Dx() != MaxWidth || screen.Picture.Rect.Dy() != MaxHeight {
		t.Errorf("a screen of %d x %d, and a picture of %v", screen.Width, screen.Height, screen.Picture.Rect)
	}
}

func TestNoPicture(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		server  server
		asked   bool
		away    bool
		reason  string
		wantsIt bool // a password
	}{
		"a password":                     {server: server{version: "RFB 003.008\n", kinds: []byte{2, 16}}, wantsIt: true},
		"a password, 3.3":                {server: server{version: "RFB 003.003\n", kinds: []byte{2}}, wantsIt: true},
		"too many tries of somebody":     {server: server{version: "RFB 003.008\n", reason: "Too many\x1b[31m security failures"}, away: true, reason: "Too many [31m security failures"},
		"turned away after all":          {server: server{version: "RFB 003.008\n", kinds: []byte{1}, result: 1, reason: "busy"}, away: true, reason: "busy"},
		"somebody is there, not sharing": {server: server{version: "RFB 003.008\n", kinds: []byte{1}, hangsUp: true}, asked: true, away: true},
		"the same with x11vnc":           {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, late: true}, asked: true, away: true},
		"no VNC":                         {server: server{version: "SSH-2.0-Exam"}},
		"a screen of nothing":            {server: server{version: "RFB 003.008\n", kinds: []byte{1}}, asked: true},
		"pixels beside the screen":       {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, raw: rectangle(4, 0, 8, 1)}, asked: true},
		"another coding":                 {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, raw: []byte{0, 0, 0, 1, 0, 0, 0, 0, 0, 8, 0, 8, 0, 0, 0, 7}}, asked: true},
		"it ends early":                  {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, raw: rectangle(0, 0, 8, 8)[:40]}, asked: true},
		"a text without an end":          {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, raw: []byte{3, 0, 0, 0, 255, 255, 255, 255}}, asked: true},
		"an unknown message":             {server: server{version: "RFB 003.008\n", kinds: []byte{1}, w: 8, h: 8, raw: []byte{99}}, asked: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			screen, asked, _, err := look(t, &c.server)
			if err == nil || screen != nil || asked != c.asked {
				t.Fatalf("got %v, asked %v, %v", screen, asked, err)
			}
			var away *TurnedAwayError
			if errors.As(err, &away) != c.away || away != nil && away.Reason != c.reason || errors.Is(err, ErrPassword) != c.wantsIt {
				t.Errorf("got %q (%T)", err, err)
			}
		})
	}
}

// A hostile server must not make Look read gigabytes of clipboard text or redundant rectangles.
func TestLookLimitsTotalBytes(t *testing.T) {
	t.Parallel()
	start := []byte("RFB 003.008\n\x01\x01\x00\x00\x00\x00" + "\x00\x08\x00\x08" + strings.Repeat("\x00", 16) + "\x00\x00\x00\x01x")
	// Each ServerCutText message carries 1 MiB of discarded payload. 50 of them = 50 MiB, well over maxRead.
	cut := append([]byte{3, 0, 0, 0, 0, 0x10, 0, 0}, make([]byte, 1<<20)...)
	r := &repeatStream{head: start, repeat: cut, count: 50, tail: rectangle(0, 0, 8, 8)}
	screen, _, err := Look(r)
	if err == nil || screen != nil {
		t.Fatalf("accepted %d bytes of clipboard spam without error", r.read)
	}
	if r.read > 40<<20 {
		t.Errorf("read %d bytes before stopping", r.read)
	}
}

type repeatStream struct {
	net.Conn
	head, repeat, tail []byte
	count              int
	phase, off         int
	read               int64
}

func (r *repeatStream) Read(p []byte) (int, error) {
	var cur []byte
	for {
		switch r.phase {
		case 0:
			cur = r.head
		case 1:
			if r.count == 0 {
				r.phase, r.off = 2, 0
				continue
			}
			cur = r.repeat
		case 2:
			cur = r.tail
		default:
			return 0, io.EOF
		}
		if r.off < len(cur) {
			n := copy(p, cur[r.off:])
			r.off += n
			r.read += int64(n)
			if r.off == len(cur) {
				r.off = 0
				if r.phase == 1 {
					r.count--
				} else {
					r.phase++
				}
			}
			return n, nil
		}
		r.off = 0
		r.phase++
	}
}
func (*repeatStream) Write(b []byte) (int, error) { return len(b), nil }

// Whatever a server says, it's no more than an error.
func FuzzLook(f *testing.F) {
	start := "RFB 003.008\n\x01\x01\x00\x00\x00\x00" + "\x00\x08\x00\x08" + strings.Repeat("\x00", 16) + "\x00\x00\x00\x01x"
	f.Add([]byte(start + string(rectangle(0, 0, 8, 8))))
	f.Add([]byte(start + "\x01\x00\x00\x00\x00\x01abcdef\x02\x03\x00\x00\x00\x00\x00\x00\x01x"))
	f.Add([]byte("RFB 003.003\n\x00\x00\x00\x00\x00\x00\x00\x02no"))
	f.Add([]byte("RFB 003.008\n\x01\x01\x00\x00\x00\x01\x00\x00\x00\x09bad\x00\x1b\xffend"))
	f.Fuzz(func(t *testing.T, said []byte) {
		screen, asked, err := Look(&tape{Reader: bytes.NewReader(said)})
		if (err == nil) != (screen != nil) {
			t.Fatalf("%v and %v", screen, err)
		}
		screen2, asked2, err2 := Look(&tape{Reader: bytes.NewReader(said)})
		if (err == nil) != (err2 == nil) || asked != asked2 {
			t.Fatalf("nondeterministic Look: (%v,%v) vs (%v,%v)", asked, err, asked2, err2)
		}
		if err != nil {
			var away *TurnedAwayError
			if errors.As(err, &away) {
				if len(away.Reason) > maxReason || strings.ContainsAny(away.Reason, "\x00\r\n\x1b") {
					t.Fatalf("unclean TurnedAwayError.Reason: %q", away.Reason)
				}
			}
			return
		}
		if screen.Width < 1 || screen.Height < 1 || screen.Width > maxSide || screen.Height > maxSide {
			t.Fatalf("screen size out of bounds: %dx%d", screen.Width, screen.Height)
		}
		w, h := screen.Picture.Rect.Dx(), screen.Picture.Rect.Dy()
		if w < 1 || h < 1 || w > MaxWidth || h > MaxHeight {
			t.Fatalf("picture bounds out of range: %dx%d", w, h)
		}
		if !bytes.Equal(screen.Picture.Pix, screen2.Picture.Pix) {
			t.Fatal("nondeterministic picture pixels")
		}
	})
}

// tape is a connection to somebody who doesn't listen.
type tape struct {
	net.Conn
	*bytes.Reader
}

func (c *tape) Read(b []byte) (int, error)  { return c.Reader.Read(b) }
func (c *tape) Write(b []byte) (int, error) { return len(b), nil }
