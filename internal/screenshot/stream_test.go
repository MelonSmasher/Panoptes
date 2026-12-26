package screenshot

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/screenshot/decoder"
	"github.com/melonsmasher/panoptes/internal/screenshot/rtsp"
)

// cameraServer shows one picture, in one packet, to whoever asks for this path.
func cameraServer(conn net.Conn, path, refusal, format string, packet []byte, heard *[]string) {
	defer func() { _ = conn.Close() }()
	r := bufio.NewReader(conn)
	for {
		var lines []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if line = strings.TrimSpace(line); line == "" {
				break
			}
			lines = append(lines, line)
		}
		method, rest, _ := strings.Cut(lines[0], " ")
		address, _, _ := strings.Cut(rest, " ")
		*heard = append(*heard, method)
		say := func(format string, args ...any) { _, _ = fmt.Fprintf(conn, format, args...) }
		switch {
		case method == "DESCRIBE" && refusal != "":
			say("RTSP/1.0 %s\r\n\r\n", refusal)
		case method == "DESCRIBE" && !strings.HasSuffix(address, path):
			say("RTSP/1.0 404 Not Found\r\n\r\n")
		case method == "DESCRIBE":
			sdp := "v=0\r\nm=video 0 RTP/AVP " + format + "\r\n"
			say("RTSP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(sdp), sdp)
		case method == "SETUP":
			say("RTSP/1.0 200 OK\r\nSession: 1\r\nTransport: RTP/AVP/TCP;interleaved=0-1\r\n\r\n")
		case method == "PLAY":
			say("RTSP/1.0 200 OK\r\n\r\n")
			_, _ = conn.Write(append(binary.BigEndian.AppendUint16([]byte{'$', 0}, uint16(len(packet))), packet...)) //nolint:gosec // short
		case method == "TEARDOWN":
			say("RTSP/1.0 200 OK\r\n\r\n")
			return
		}
	}
}

func TestWatchCameras(t *testing.T) {
	t.Parallel()
	const seen, login, noStream, noDecoder, unknown, failed = enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN, enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN, enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_STREAM,
		enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_DECODER, enrichv1.CameraOutcome_CAMERA_OUTCOME_UNKNOWN_FORMAT, enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED
	var b bytes.Buffer
	if err := jpeg.Encode(&b, image.NewYCbCr(image.Rect(0, 0, 1600, 1200), image.YCbCrSubsampleRatio420), &jpeg.Options{Quality: 50}); err != nil {
		t.Fatal(err)
	}
	scan := bytes.Index(b.Bytes(), []byte{0xff, 0xda})
	head := []byte{0x80, 0x80 | 26, 0, 1, 0, 0, 0, 1, 1, 2, 3, 4}
	photo := append(append(bytes.Clone(head), 0, 0, 0, 0, 1, 50, 200, 150), b.Bytes()[scan+14:b.Len()-2]...)
	const h264 = "96\r\na=rtpmap:96 H264/90000\r\na=fmtp:96 sprop-parameter-sets=Z0IAHw==,aM48gA=="
	key := append(bytes.Clone(head), 0x65, 0x88, 1, 2, 3)
	key[1] = 0x80 | 96
	decoded := func(_ context.Context, p *rtsp.Picture) (*image.RGBA, error) {
		if !bytes.HasSuffix(p.Data, []byte{0x65, 0x88, 1, 2, 3}) {
			return nil, fmt.Errorf("it gets %x", p.Data)
		}
		return image.NewRGBA(image.Rect(0, 0, 2560, 1440)), nil
	}
	for name, c := range map[string]struct {
		path, serves, refusal, format string
		packet                        []byte
		decode                        func(context.Context, *rtsp.Picture) (*image.RGBA, error)
		decoder                       *decoder.Client
		secret                        string
		outcome                       enrichv1.CameraOutcome
		codec                         string
		size                          image.Point
		wantHeard                     []string
	}{
		"JPEG":                        {serves: "/", format: "26", packet: photo, outcome: seen, codec: "JPEG", size: image.Pt(1067, 800), wantHeard: []string{"DESCRIBE", "SETUP", "PLAY", "TEARDOWN"}},
		"at the address that it says": {path: "/live", serves: "/live", format: "26", packet: photo, outcome: seen, codec: "JPEG", size: image.Pt(1067, 800)},
		"somewhere else":              {serves: "/live", format: "26", packet: photo, outcome: noStream},
		"H.264":                       {serves: "/", format: h264, packet: key, decode: decoded, outcome: seen, codec: "H.264", size: image.Pt(1280, 720), wantHeard: []string{"DESCRIBE", "SETUP", "PLAY", "TEARDOWN"}},
		"H.264, and no decoder":       {serves: "/", format: h264, packet: key, outcome: noDecoder, codec: "H.264", wantHeard: []string{"DESCRIBE"}},
		"H.264, and it isn't running": {serves: "/", format: h264, packet: key, decoder: decoder.NewClient(t.TempDir()), outcome: noDecoder, codec: "H.264", wantHeard: []string{"DESCRIBE"}},
		"a login":                     {refusal: "401 Unauthorized", outcome: login},
		"another format":              {serves: "/", format: "97\r\na=rtpmap:97 VP8/90000", outcome: unknown},
		"it's broken":                 {refusal: "500 Internal Server Error", outcome: failed},
		"it can't be stored":          {serves: "/", format: "26", packet: photo, secret: "bad", outcome: failed, codec: "JPEG"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var stored []byte
			var heard []string
			var served chan struct{}
			dials := 0
			d := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) {
				dials++
				a, b := net.Pipe()
				served = make(chan struct{})
				go func() {
					defer close(served)
					cameraServer(b, c.serves, c.refusal, c.format, c.packet, &heard)
				}()
				return a, nil
			})
			decode := c.decode
			if c.decoder != nil {
				decode = c.decoder.Decode
			}
			s := &Studio{log: slog.New(slog.DiscardHandler), decode: decode, decoder: c.decoder, read: func(context.Context, *image.Gray) (string, error) {
				t.Error("somebody reads the text of a camera's picture")
				return "", nil
			}}
			camera := s.For(&enrichv1.Job{JobId: "j", Cameras: []*enrichv1.Camera{{Port: 554, Path: c.path, Upload: &enrichv1.Upload{UploadId: "u1", Secret: c.secret, MaxBytes: 1 << 20}}}}, d,
				func(_ context.Context, secret string, file []byte) error {
					if secret == "bad" {
						return errors.New("refused")
					}
					stored = file
					return nil
				})
			ip := netip.MustParseAddr("192.0.2.7")
			service := func(port uint32) *enrichv1.Service {
				return &enrichv1.Service{Port: port, Transport: enrichv1.Transport_TRANSPORT_TCP, Protocol: "rtsp"}
			}
			partial := service(554)
			partial.Unfinished = true
			if looks := camera.Watch(t.Context(), ip, []*enrichv1.Service{partial}); len(looks) != 0 || dials != 0 {
				t.Fatal("unfinished service used its permission")
			}
			allowed := service(554)
			looks := camera.Watch(t.Context(), ip, []*enrichv1.Service{allowed, service(8554)}) // the second isn't allowed
			if served != nil {
				<-served
			}
			if c.wantHeard != nil && !slices.Equal(heard, c.wantHeard) {
				t.Errorf("heard %v, want %v", heard, c.wantHeard)
			}
			if len(looks) != 1 || looks[0].GetPort() != 554 || looks[0].GetOutcome() != c.outcome || looks[0].GetCodec() != c.codec || looks[0].GetLookedAt() == nil {
				t.Fatalf("got %v", looks)
			}
			if again := camera.Watch(t.Context(), ip, []*enrichv1.Service{service(554)}); len(again) != 0 || dials != 1 {
				t.Errorf("at another address, it asks again: %v, with %d connections", again, dials)
			}
			if (allowed.GetScreenshot() != nil) != (c.outcome == seen) {
				t.Fatalf("the screenshot is %v", allowed.GetScreenshot())
			}
			if c.outcome != seen {
				return
			}
			p, err := jpeg.DecodeConfig(bytes.NewReader(stored))
			if err != nil || p.Width != c.size.X || p.Height != c.size.Y {
				t.Errorf("a picture of %d x %d, %v; want %v", p.Width, p.Height, err, c.size)
			}
		})
	}
}

// Even if a camera never sends a keyframe before the stream times out, the connection lives long enough for TEARDOWN.
func TestStreamTeardownAfterTimeout(t *testing.T) {
	t.Parallel()
	if headroom := MaxLifetime - streamTime; headroom < 2*time.Second {
		t.Fatalf("MaxLifetime leaves only %v after streamTime for TEARDOWN", headroom)
	}
	synctest.Test(t, func(t *testing.T) { // its own clock, so that a busy machine doesn't use up the time
		var mu sync.Mutex
		var heard []string
		done := make(chan struct{})
		d := dialFunc(func(context.Context, netip.AddrPort) (net.Conn, error) {
			a, b := net.Pipe()
			go func() {
				defer close(done)
				defer func() { _ = b.Close() }()
				r := bufio.NewReader(b)
				for {
					var lines []string
					for {
						line, err := r.ReadString('\n')
						if err != nil {
							return
						}
						if line = strings.TrimSpace(line); line == "" {
							break
						}
						lines = append(lines, line)
					}
					method, _, _ := strings.Cut(lines[0], " ")
					mu.Lock()
					heard = append(heard, method)
					mu.Unlock()
					switch method {
					case "DESCRIBE":
						const sdp = "v=0\r\nm=video 0 RTP/AVP 26\r\n"
						_, _ = fmt.Fprintf(b, "RTSP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(sdp), sdp)
					case "SETUP":
						_, _ = fmt.Fprint(b, "RTSP/1.0 200 OK\r\nSession: 1\r\nTransport: RTP/AVP/TCP;interleaved=0-1\r\n\r\n")
					case "PLAY":
						_, _ = fmt.Fprint(b, "RTSP/1.0 200 OK\r\n\r\n")
					case "TEARDOWN":
						_, _ = fmt.Fprint(b, "RTSP/1.0 200 OK\r\n\r\n")
						return
					}
				}
			}()
			// Mirror dial.conn's lifetime cap: MaxLifetime - streamTime beyond the stream deadline.
			return &cappedConn{Conn: a, until: time.Now().Add(50*time.Millisecond + (MaxLifetime - streamTime))}, nil
		})
		s := &Studio{log: slog.New(slog.DiscardHandler)}
		cam := s.For(&enrichv1.Job{JobId: "j"}, d, nil)
		_, err := cam.stream(t.Context(), netip.MustParseAddr("192.0.2.7"), 554, "/", time.Now().Add(50*time.Millisecond))
		<-done
		if err == nil {
			t.Fatal("a silent stream returned a picture")
		}
		mu.Lock()
		defer mu.Unlock()
		if want := []string{"DESCRIBE", "SETUP", "PLAY", "TEARDOWN"}; !slices.Equal(heard, want) {
			t.Errorf("heard %v, want %v", heard, want)
		}
	})
}

type cappedConn struct {
	net.Conn
	until time.Time
}

func (c *cappedConn) cap(t time.Time) time.Time {
	if t.IsZero() || t.After(c.until) {
		return c.until
	}
	return t
}

func (c *cappedConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.cap(t)) }
func (c *cappedConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.cap(t)) }
func (c *cappedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.cap(t)) }
