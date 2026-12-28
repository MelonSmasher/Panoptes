package rtsp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// camera is a made-up one. It writes down what it's asked.
type camera struct {
	describe   string            // instead of a yes
	setup      string            // likewise
	head       string            // more lines for the answer to DESCRIBE
	sdp        string            // what it shows
	packets    func() [][]byte   // what it sends, again and again
	onTeardown func()            // runs before the answer to TEARDOWN
	heard      []string          // method and address of each request
	auth       bool              // somebody has sent a login
	more       map[string]string // the Transport and Session lines
}

func (c *camera) serve(conn net.Conn, done chan<- struct{}) {
	defer close(done)
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	playing := make(chan struct{})
	stopped := make(chan struct{})
	var out chan []byte
	defer func() {
		select {
		case <-stopped:
		default:
			close(stopped)
		}
	}()
	out = make(chan []byte)
	over := make(chan struct{})
	defer close(over)
	go func() {
		for {
			select {
			case b := <-out:
				if _, err := conn.Write(b); err != nil {
					return
				}
			case <-over:
				return
			}
		}
	}()
	say := func(s string) { out <- []byte(s) }
	if c.packets != nil {
		go func() {
			select {
			case <-playing:
			case <-stopped:
				return
			}
			for {
				for _, p := range c.packets() {
					select {
					case out <- append(binary.BigEndian.AppendUint16([]byte{'$', 2}, uint16(len(p))), p...): //nolint:gosec // short
					case <-stopped:
						return
					}
				}
			}
		}()
	}
	for {
		first, err := r.ReadString('\n')
		if err != nil {
			return
		}
		method, rest, _ := strings.Cut(strings.TrimSpace(first), " ")
		address, _, _ := strings.Cut(rest, " ")
		number := ""
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			if line == "" {
				break
			}
			if v, ok := strings.CutPrefix(line, "CSeq: "); ok {
				number = v
			}
			c.auth = c.auth || strings.HasPrefix(line, "Authorization")
		}
		c.heard = append(c.heard, method+" "+address)
		yes := "RTSP/1.0 200 OK\r\nCSeq: " + number + "\r\n"
		switch {
		case method == "DESCRIBE" && c.describe != "":
			say("RTSP/1.0 " + c.describe + "\r\nCSeq: " + number + "\r\n\r\n")
		case method == "DESCRIBE":
			say(fmt.Sprintf("%s%sContent-Length: %d\r\n\r\n%s", yes, c.head, len(c.sdp), c.sdp))
		case method == "SETUP" && c.setup != "":
			say("RTSP/1.0 " + c.setup + "\r\nCSeq: " + number + "\r\n\r\n")
		case method == "SETUP":
			transport := "RTP/AVP/TCP;unicast;interleaved=2-3"
			if v := c.more["transport"]; v != "" {
				transport = v
			}
			say(yes + "Session: 12ab;timeout=60\r\nTransport: " + transport + "\r\n\r\n")
		case method == "PLAY":
			close(playing) // some of it can come before the answer
			say(yes + "\r\n")
		case method == "TEARDOWN":
			close(stopped)
			if c.onTeardown != nil {
				c.onTeardown()
			}
			say(yes + "\r\n")
			return
		}
	}
}

func first(t *testing.T, c *camera) (*Picture, bool, error) {
	t.Helper()
	a, b := net.Pipe()
	done := make(chan struct{})
	go c.serve(b, done)
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	p, taken, err := First(t.Context(), a, "rtsp://192.0.2.7:554/", nil)
	_ = a.Close()
	<-done
	return p, taken, err
}

// rtp packs the parts of pictures. Each picture has a time of its own, and the last part of each a mark.
func rtp(kind byte, from uint16, pictures ...[][]byte) (out [][]byte) {
	for i, parts := range pictures {
		for n, part := range parts {
			head := []byte{0x80, kind, 0, 0, 0, 0, 0, byte(i + 1), 1, 2, 3, 4} //nolint:gosec // a few
			if n == len(parts)-1 {
				head[1] |= 0x80
			}
			binary.BigEndian.PutUint16(head[2:], from)
			from++
			out = append(out, append(head, part...))
		}
	}
	return out
}

const h264 = "v=0\r\ns=x\r\na=control:*\r\nm=audio 0 RTP/AVP 0\r\na=control:track1\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z0IAHw==,aM48gA==\r\na=control:track2\r\n"

var (
	sps, pps = []byte{0x67, 0x42, 0x00, 0x1f}, []byte{0x68, 0xce, 0x3c, 0x80}
	whole    = []byte{0x65, 0x88, 1, 2, 3, 4, 5, 6}
	want264  = bytes.Join([][]byte{{}, sps, pps, whole}, []byte{0, 0, 0, 1})
	// between is a picture that needs the ones before it.
	between = [][]byte{{0x41, 0x9a, 9, 9}}
)

func TestFirstPicture(t *testing.T) {
	t.Parallel()
	second := []byte{0x65, 0x08, 7, 7} // a slice from further down
	set := bytes.Join([][]byte{{0x78, 0, 4}, sps, {0, 4}, pps, {0, 8}, whole}, nil)
	parts := [][]byte{{0x7c, 0x85, 0x88, 1, 2}, {0x7c, 0x05, 3, 4}, {0x7c, 0x45, 5, 6}}
	for name, c := range map[string]struct {
		sdp      string
		pictures [][][]byte
		want     []byte
	}{
		"in one packet":                   {h264, [][][]byte{between, {whole}}, want264},
		"in parts":                        {h264, [][][]byte{between, parts}, want264},
		"we come in the middle":           {h264, [][][]byte{parts[1:], between, parts}, want264},
		"we come in the middle of slices": {h264, [][][]byte{{second}, between, {whole, second}}, append(append([]byte{}, want264...), append([]byte{0, 0, 0, 1}, second...)...)},
		"everything together":             {strings.Replace(h264, ";sprop-parameter-sets=Z0IAHw==,aM48gA==", "", 1), [][][]byte{between, {set}}, want264},
		"newer sets come along":           {strings.Replace(h264, "Z0IAHw==", "Z0IAAA==", 1), [][][]byte{between, {sps, pps, whole}}, want264},
		"a three-byte PPS":                {strings.Replace(h264, "aM48gA==", "aM48", 1), [][][]byte{between, {whole}}, bytes.Join([][]byte{{}, sps, pps[:3], whole}, []byte{0, 0, 0, 1})},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cam := &camera{sdp: c.sdp, packets: func() [][]byte { return rtp(96, 65534, c.pictures...) }}
			p, taken, err := first(t, cam)
			if err != nil || !taken || p.Codec != H264 || !bytes.Equal(p.Data, c.want) {
				t.Fatalf("got %+v, taken %v, %v; want %x", p, taken, err, c.want)
			}
			if got, want := strings.Join(cam.heard, ", "), "DESCRIBE rtsp://192.0.2.7:554/, SETUP rtsp://192.0.2.7:554/track2, PLAY rtsp://192.0.2.7:554/, TEARDOWN rtsp://192.0.2.7:554/"; got != want {
				t.Errorf("it asked %q, want %q", got, want)
			}
		})
	}
}

// Whatever goes wrong after SETUP, the camera gets its stream back. And nobody ever logs in.
func TestNoPictureFromACamera(t *testing.T) {
	t.Parallel()
	good := func() [][]byte { return rtp(96, 1, [][]byte{whole}) }
	for name, c := range map[string]struct {
		cam   camera
		taken bool
		is    error
	}{
		"a login":                           {cam: camera{describe: "401 Unauthorized"}, is: ErrLogin},
		"a login for the stream":            {cam: camera{sdp: h264, setup: "401 Unauthorized"}, is: ErrLogin},
		"forbidden":                         {cam: camera{describe: "403 Forbidden"}, is: ErrLogin},
		"nothing there":                     {cam: camera{describe: "404 Not Found"}},
		"it sends us somewhere else":        {cam: camera{describe: "302 Moved"}},
		"only sound":                        {cam: camera{sdp: "v=0\r\nm=audio 0 RTP/AVP 0\r\n"}, is: ErrNoVideo},
		"a format of its own":               {cam: camera{sdp: "v=0\r\nm=video 0 RTP/AVP 97\r\na=rtpmap:97 VP8/90000\r\n"}, is: ErrNoVideo},
		"no room":                           {cam: camera{sdp: h264, setup: "453 Not Enough Bandwidth"}},
		"only over UDP":                     {cam: camera{sdp: h264, packets: good, more: map[string]string{"transport": "RTP/AVP;unicast;client_port=0-1"}}, taken: true},
		"no picture that stands for itself": {cam: camera{sdp: h264, packets: func() [][]byte { return rtp(96, 1, between) }}, taken: true},
		"a picture that's too big": {cam: camera{sdp: h264, packets: func() [][]byte {
			return rtp(96, 1, append([][]byte{{0x7c, 0x85, 0x88}}, slicesOf(200, append([]byte{0x7c, 0x05}, make([]byte, 60000)...))...))
		}}, taken: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cam := c.cam
			// The no-keyframe case exchanges 100,000 packets on a pipe.
			// Advance the deadline when the pipe stalls, not while a busy
			// test runner is still processing packets.
			var p *Picture
			var taken bool
			var err error
			synctest.Test(t, func(t *testing.T) {
				p, taken, err = first(t, &cam)
			})
			if p != nil || err == nil || taken != c.taken || c.is != nil && !errors.Is(err, c.is) {
				t.Fatalf("got %v, taken %v, %v", p, taken, err)
			}
			var late net.Error
			if errors.As(err, &late) && late.Timeout() {
				t.Errorf("it waited until there was no time left: %v", err)
			}
			if last := cam.heard[len(cam.heard)-1]; strings.HasPrefix(last, "TEARDOWN") != c.taken {
				t.Errorf("the last that it said is %q", last)
			}
			if cam.auth {
				t.Error("it has tried to log in")
			}
		})
	}
}

func slicesOf(n int, b []byte) (out [][]byte) {
	for range n {
		out = append(out, b)
	}
	return out
}

// Only the camera that we're talking to is ever asked, whatever it names.
func TestAddresses(t *testing.T) {
	t.Parallel()
	const own = "rtsp://192.0.2.7:554/"
	for _, c := range []struct{ base, named, want string }{
		{own, "*", own}, {own, "", own}, {own, "track1", own + "track1"}, {"rtsp://192.0.2.7:554/live", "track1", own + "live/track1"},
		{"rtsp://10.0.0.1/live/", "track1", own + "live/track1"}, {own, "rtsp://evil.example:80/x?y=1", own + "x?y=1"},
		{own, "http://user:pw@evil.example/x", own + "x"}, {own, "/a", own + "/a"},
	} {
		if got, err := inside(own, c.base, c.named); err != nil || got != c.want {
			t.Errorf("%q at %q: %q, %v; want %q", c.named, c.base, got, err, c.want)
		}
	}
	for _, bad := range []string{"rtsp://%zz/", "a\x00b", strings.Repeat("x", 2000)} {
		if got, err := inside(own, own, bad); err == nil && strings.ContainsAny(got, "\x00\r\n ") || len(got) > 1024 {
			t.Errorf("%.20q becomes %.40q", bad, got)
		}
	}
}

func TestH265(t *testing.T) {
	t.Parallel()
	vps, sps, pps := []byte{0x40, 1, 1, 1}, []byte{0x42, 1, 2, 2}, []byte{0x44, 1, 3, 3}
	want := bytes.Join([][]byte{{}, vps, sps, pps, {0x26, 1, 0x80, 1, 2, 3, 4}}, []byte{0, 0, 0, 1})
	together := bytes.Join([][]byte{{0x60, 1, 0, 4}, vps, {0, 4}, sps, {0, 4}, pps}, nil)
	sdp := "v=0\r\nm=video 0 RTP/AVP 98\r\na=rtpmap:98 H265/90000\r\na=control:rtsp://192.0.2.7:554/v\r\n"
	p, _, err := first(t, &camera{sdp: sdp, packets: func() [][]byte {
		return rtp(98, 1, [][]byte{{0x02, 1, 0x80, 9}}, [][]byte{together, {0x62, 1, 0x93, 0x80, 1, 2}, {0x62, 1, 0x53, 3, 4}})
	}})
	if err != nil || p.Codec != H265 || !bytes.Equal(p.Data, want) {
		t.Errorf("got %+v, %v; want %x", p, err, want)
	}
}

// A JPEG loses its head on the way, and gets it back.
func TestJPEG(t *testing.T) {
	t.Parallel()
	img := image.NewRGBA(image.Rect(0, 0, 160, 96))
	for y := range 96 {
		for x := range 160 {
			img.Set(x, y, color.RGBA{byte(x), byte(2 * y), byte(x + y), 255}) //nolint:gosec // a pattern
		}
	}
	for _, q := range []int{30, 50, 75, 99, 0} { // 0: the tables come along
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: max(q, 20)}); err != nil {
			t.Fatal(err)
		}
		file := b.Bytes()
		scan := bytes.Index(file, []byte{0xff, 0xda})
		data := file[scan+2+int(binary.BigEndian.Uint16(file[scan+2:])) : len(file)-2]
		var parts [][]byte
		for at := 0; at < len(data); at += 1000 {
			quality := byte(q) //nolint:gosec // below 100
			if q == 0 {
				quality = 255
			}
			head := []byte{0, byte(at >> 16), byte(at >> 8), byte(at), 1, quality, 160 / 8, 96 / 8} //nolint:gosec // its parts
			if q == 0 && at == 0 {
				i := bytes.Index(file, []byte{0xff, 0xdb})
				head = append(append(append(head, 0, 0, 0, 128), file[i+5:i+69]...), file[i+70:i+134]...)
			}
			parts = append(parts, append(head, data[at:min(at+1000, len(data))]...))
		}
		p, _, err := first(t, &camera{sdp: "v=0\r\nm=video 0 RTP/AVP 26\r\n", packets: func() [][]byte { return rtp(26, 1, parts[1:], parts) }})
		if err != nil || p.Codec != JPEG {
			t.Fatalf("quality %d: %v", q, err)
		}
		got, err := jpeg.Decode(bytes.NewReader(p.Data))
		if err != nil {
			t.Fatalf("quality %d: %v", q, err)
		}
		want, _ := jpeg.Decode(bytes.NewReader(file))
		for _, at := range []image.Point{{}, {X: 159, Y: 95}, {X: 80, Y: 40}} {
			if got.At(at.X, at.Y) != want.At(at.X, at.Y) {
				t.Errorf("quality %d: the pixel at %v is %v, want %v", q, at, got.At(at.X, at.Y), want.At(at.X, at.Y))
			}
		}
	}
}

// Whatever a camera says, it's no more than an error, and a picture is never bigger than it may be.
func FuzzFirst(f *testing.F) {
	yes := "RTSP/1.0 200 OK\r\nCSeq: 1\r\n"
	start := fmt.Sprintf("%sContent-Length: %d\r\n\r\n%s%sSession: 1\r\nTransport: RTP/AVP/TCP;interleaved=2-3\r\n\r\n%s\r\n", yes, len(h264), h264, yes, yes)
	stream := func(packets [][]byte) (out []byte) {
		for _, p := range packets {
			out = append(append(out, '$', 2, 0, byte(len(p))), p...) //nolint:gosec // short
		}
		return out
	}
	f.Add(append([]byte(start), stream(rtp(96, 1, between, [][]byte{whole}))...))
	f.Add(append([]byte(start), stream(rtp(96, 1, [][]byte{{0x7c, 0x85, 0x88, 1}, {0x7c, 0x45, 2}}, [][]byte{{0x78, 0, 4, 1, 2, 3, 4}}))...))
	f.Add(append([]byte(strings.ReplaceAll(strings.ReplaceAll(start, "H264", "JPEG"), " 96", " 26")), stream(rtp(26, 1, [][]byte{{0, 0, 0, 0, 1, 50, 2, 2, 9, 9}}))...))
	f.Add(append([]byte(strings.ReplaceAll(start, "H264", "H265")), stream(rtp(96, 1, [][]byte{{0x40, 1, 2, 3}, {0x42, 1, 2, 3}, {0x44, 1, 2, 3}, {0x26, 1, 0x80, 1}}))...))
	f.Fuzz(func(t *testing.T, said []byte) {
		p, taken, err := First(t.Context(), &tape{Reader: bytes.NewReader(said)}, "rtsp://192.0.2.7:554/", nil)
		if (err == nil) != (p != nil) || p != nil && (len(p.Data) == 0 || len(p.Data) > maxPicture+maxUnits*8 || p.Codec == 0) {
			t.Fatalf("%v and %v", p, err)
		}
		p2, taken2, err2 := First(t.Context(), &tape{Reader: bytes.NewReader(said)}, "rtsp://192.0.2.7:554/", nil)
		if (err == nil) != (err2 == nil) || taken != taken2 {
			t.Fatalf("nondeterministic First: (%v,%v) vs (%v,%v)", taken, err, taken2, err2)
		}
		if p != nil && (p.Codec != p2.Codec || !bytes.Equal(p.Data, p2.Data)) {
			t.Fatal("nondeterministic picture")
		}
	})
}

// Without a decoder for the camera's video format, no stream is set up or played.
func TestNoDecoderStopsAfterDescribe(t *testing.T) {
	t.Parallel()
	cam := &camera{sdp: h264, packets: func() [][]byte { return rtp(96, 1, [][]byte{whole}) }}
	a, b := net.Pipe()
	done := make(chan struct{})
	go cam.serve(b, done)
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	p, taken, err := First(t.Context(), a, "rtsp://192.0.2.7:554/", func(c Codec) bool { return c == JPEG })
	_ = a.Close()
	<-done
	var noDecoder *NoDecoderError
	if p != nil || taken || !errors.As(err, &noDecoder) || noDecoder.Codec != H264 {
		t.Fatalf("got %v, taken %v, %v; want NoDecoderError for H.264", p, taken, err)
	}
	if got := strings.Join(cam.heard, ", "); got != "DESCRIBE rtsp://192.0.2.7:554/" {
		t.Errorf("it asked %q, want only DESCRIBE", got)
	}
}

// Even after a timeout, or if the caller stops waiting while TEARDOWN is under way, the camera still gets its stream back.
func TestTeardownAfterTimeoutAndCancel(t *testing.T) {
	t.Parallel()
	t.Run("timeout", func(t *testing.T) {
		t.Parallel()
		// A made-up clock: it only goes on once the camera has been asked for everything.
		synctest.Test(t, func(t *testing.T) {
			cam := &camera{sdp: h264}
			a, b := net.Pipe()
			done := make(chan struct{})
			go cam.serve(b, done)
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			_ = a.SetDeadline(time.Now().Add(50 * time.Millisecond))
			p, taken, err := First(ctx, a, "rtsp://192.0.2.7:554/", nil)
			_ = a.Close()
			<-done
			if p != nil || !taken || err == nil {
				t.Fatalf("got %v, taken %v, %v", p, taken, err)
			}
			if last := cam.heard[len(cam.heard)-1]; last != "TEARDOWN rtsp://192.0.2.7:554/" {
				t.Errorf("the last request is %q, want TEARDOWN", last)
			}
		})
	})
	t.Run("cancel during goodbye", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var mu sync.Mutex
		sawTeardown, cutOff := false, false
		cam := &camera{
			sdp:     h264,
			packets: func() [][]byte { return rtp(96, 1, [][]byte{whole}) },
			onTeardown: func() {
				cancel()
				time.Sleep(40 * time.Millisecond)
			},
		}
		a, b := net.Pipe()
		w := &teardownWatchConn{Conn: a, onWrite: func(p []byte) {
			if bytes.Contains(p, []byte("TEARDOWN")) {
				mu.Lock()
				sawTeardown = true
				mu.Unlock()
			}
		}, onDeadline: func(at time.Time) {
			mu.Lock()
			if sawTeardown && !at.IsZero() && time.Until(at) < time.Second {
				cutOff = true
			}
			mu.Unlock()
		}}
		done := make(chan struct{})
		go cam.serve(b, done)
		_ = w.SetDeadline(time.Now().Add(5 * time.Second))
		p, taken, err := First(ctx, w, "rtsp://192.0.2.7:554/", nil)
		_ = a.Close()
		<-done
		if err != nil || !taken || p == nil {
			t.Fatalf("got %v, taken %v, %v", p, taken, err)
		}
		if cutOff {
			t.Error("cancelling the context cut off TEARDOWN's deadline")
		}
	})
}

type teardownWatchConn struct {
	net.Conn
	onWrite    func([]byte)
	onDeadline func(time.Time)
}

func (c *teardownWatchConn) Write(p []byte) (int, error) {
	c.onWrite(p)
	return c.Conn.Write(p)
}

func (c *teardownWatchConn) SetDeadline(t time.Time) error {
	c.onDeadline(t)
	return c.Conn.SetDeadline(t)
}

func (c *teardownWatchConn) SetReadDeadline(t time.Time) error {
	c.onDeadline(t)
	return c.Conn.SetReadDeadline(t)
}

// tape is a connection to somebody who doesn't listen.
type tape struct {
	net.Conn
	io.Reader
}

func (c *tape) Read(b []byte) (int, error)    { return c.Reader.Read(b) }
func (c *tape) Write(b []byte) (int, error)   { return len(b), nil }
func (c *tape) SetDeadline(_ time.Time) error { return nil }
