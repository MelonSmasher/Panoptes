package screenshot

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"net/netip"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/screenshot/decoder"
	"github.com/melonsmasher/panoptes/internal/screenshot/rtsp"
)

const (
	// streamTime is how long a camera has to send a whole picture. Some send one that stands for itself only every ten
	// seconds.
	streamTime = 20 * time.Second
	// MaxLifetime is how long a connection for pictures may stay open: longer than streamTime, so that TEARDOWN still goes
	// out after a timeout.
	MaxLifetime = streamTime + 5*time.Second
	// maxSide is how many pixels a camera's picture can have in each direction.
	maxSide = 8192
)

// Watch asks the cameras at an address that the job allows for a picture, and sets the screenshots of their services. Each is
// asked once in a job, even if the device has the port at another address too: a camera has few streams.
func (c *Camera) Watch(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) (looks []*enrichv1.CameraLook) {
	for _, s := range services {
		if s.GetUnfinished() || s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || s.GetProtocol() != "rtsp" || ctx.Err() != nil {
			continue
		}
		c.mu.Lock()
		camera := c.cameras[s.GetPort()]
		if camera != nil {
			c.begun.Cameras = append(c.begun.Cameras, s.GetPort())
		}
		delete(c.cameras, s.GetPort())
		c.mu.Unlock()
		if camera != nil {
			looks = append(looks, c.watch(ctx, ip.Unmap(), s, camera))
		}
	}
	return looks
}

func (c *Camera) watch(ctx context.Context, ip netip.Addr, s *enrichv1.Service, camera *enrichv1.Camera) *enrichv1.CameraLook {
	at := time.Now()
	look := &enrichv1.CameraLook{Port: s.GetPort(), Outcome: enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED, LookedAt: timestamppb.New(at)}
	became := func(outcome enrichv1.CameraOutcome, err error) *enrichv1.CameraLook {
		c.studio.log.InfoContext(ctx, "no picture of a camera", "job", c.job, "port", s.GetPort(), "error", err)
		look.Outcome = outcome
		return look
	}
	p, err := c.stream(ctx, ip, s.GetPort(), camera.GetPath(), at.Add(streamTime))
	var status *rtsp.StatusError
	var noDecoder *rtsp.NoDecoderError
	switch {
	case errors.Is(err, rtsp.ErrLogin):
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_LOGIN, err)
	case errors.Is(err, rtsp.ErrNoVideo):
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_UNKNOWN_FORMAT, err)
	case errors.As(err, &noDecoder):
		look.Codec = noDecoder.Codec.String()
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_DECODER, err)
	case errors.As(err, &status) && status.Method == "DESCRIBE" && status.Code < 500:
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_STREAM, err)
	case err != nil:
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED, err)
	}
	look.Codec = p.Codec.String()
	var picture *image.RGBA
	switch {
	case p.Codec == rtsp.JPEG:
		picture, err = plain(p.Data)
	case c.studio.decode == nil:
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_DECODER, errors.New("there's no decoder for "+look.Codec))
	default:
		picture, err = c.studio.decode(ctx, p)
	}
	if errors.Is(err, decoder.ErrNone) {
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_NO_DECODER, err)
	}
	if err != nil {
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED, err)
	}
	file, err := compress(fit(picture))
	if err != nil {
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED, err)
	}
	// Nobody reads its text: that's mostly a clock.
	shot, err := c.keep(ctx, file, nil, at, camera.GetUpload())
	if err != nil {
		return became(enrichv1.CameraOutcome_CAMERA_OUTCOME_FAILED, err)
	}
	s.Screenshot, look.Outcome = shot, enrichv1.CameraOutcome_CAMERA_OUTCOME_SEEN
	return look
}

// stream gets the first whole picture of a camera.
func (c *Camera) stream(ctx context.Context, ip netip.Addr, port uint32, path string, until time.Time) (*rtsp.Picture, error) {
	within, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	to := netip.AddrPortFrom(ip, uint16(port)) //nolint:gosec // the scan set it
	conn, err := c.dialer.TCP(within, to)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(until); err != nil {
		return nil, err
	}
	if path == "" {
		path = "/"
	}
	p, _, err := rtsp.First(within, conn, "rtsp://"+to.String()+path, c.studio.canDecode)
	return p, err
}

// plain reads a JPEG that a camera sent.
func plain(b []byte) (*image.RGBA, error) {
	size, err := jpeg.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("screenshot: a camera's picture: %w", err)
	}
	if size.Width < 1 || size.Height < 1 || size.Width > maxSide || size.Height > maxSide {
		return nil, fmt.Errorf("screenshot: a camera's picture has %d x %d pixels", size.Width, size.Height)
	}
	from, err := jpeg.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("screenshot: a camera's picture: %w", err)
	}
	out := image.NewRGBA(image.Rect(0, 0, size.Width, size.Height))
	draw.Draw(out, out.Rect, from, from.Bounds().Min, draw.Src)
	return out, nil
}
