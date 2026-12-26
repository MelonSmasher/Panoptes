package screenshot

import (
	"cmp"
	"context"
	"errors"
	"image"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/probe"
	"github.com/melonsmasher/panoptes/internal/enroll"
	"github.com/melonsmasher/panoptes/internal/enroll/client"
	"github.com/melonsmasher/panoptes/internal/screenshot/decoder"
	"github.com/melonsmasher/panoptes/internal/screenshot/ocr"
	"github.com/melonsmasher/panoptes/internal/screenshot/rtsp"
)

const (
	// pageTime is how long a page has to load.
	pageTime = 12 * time.Second
	// MaxRead is how much one connection of a page may say. The proxy limits all of them together.
	MaxRead = 16 << 20
	// uploadTime is how long storing a picture may take, besides what its size needs.
	uploadTime = 30 * time.Second
	// triesEach is how many pages a job can open for each picture that it may take. A device can have
	// hundreds that never load, and meanwhile nobody else gets the browser.
	triesEach = 2
)

// Studio is what a worker needs for pictures: the containers of the browser and the text
// recognizer.
type Studio struct {
	shoot func(ctx context.Context, d Dialer, reach Reach, url string, within time.Duration) ([]byte, error)
	read  func(ctx context.Context, g *image.Gray) (string, error)
	// decode reads a picture that came as H.264 or H.265. Nil: there's nobody who could.
	decode  func(ctx context.Context, p *rtsp.Picture) (*image.RGBA, error)
	decoder *decoder.Client
	browse  *Browser
	reader  *ocr.Client
	log     *slog.Logger
}

// NewStudio returns one with these directories, which it shares with the containers. Without ocrDir,
// nobody reads the text in the pictures, and without decoderDir, H.264 and H.265.
func NewStudio(browserDir, ocrDir, decoderDir string, log *slog.Logger) *Studio {
	s := &Studio{browse: NewBrowser(browserDir, log), log: log}
	s.shoot = s.browse.Picture
	if ocrDir != "" {
		s.reader = ocr.NewClient(ocrDir)
		s.read = s.reader.Read
	}
	if decoderDir != "" {
		s.decoder = decoder.NewClient(decoderDir)
		s.decode = s.decoder.Decode
	}
	return s
}

// canDecode reports whether this studio can turn a picture in this format into pixels right now.
func (s *Studio) canDecode(codec rtsp.Codec) bool {
	if codec == rtsp.JPEG {
		return true
	}
	if s.decode == nil {
		return false
	}
	return s.decoder == nil || s.decoder.Problem() == ""
}

// Run waits for the browser to connect, until ctx is cancelled. If that can't work, it says so, and
// there are no pictures. Everything else that the worker does goes on.
func (s *Studio) Run(ctx context.Context) error {
	if err := s.browse.Run(ctx); err != nil {
		s.log.ErrorContext(ctx, "no screenshots", "error", err)
	}
	return nil
}

// Problem says what doesn't work, or "".
func (s *Studio) Problem() string {
	if p := s.browse.Problem(); p != "" {
		return "no screenshots: " + p
	}
	if s.reader != nil {
		if p := s.reader.Problem(); p != "" {
			return "no text from screenshots: " + p
		}
	}
	return ""
}

// Camera takes the pictures of one job.
type Camera struct {
	studio *Studio
	job    string
	dialer Dialer
	upload func(ctx context.Context, secret string, file []byte) error

	mu    sync.Mutex
	left  []*enrichv1.Upload
	tries int // that are left, over all addresses of the job
	// opened are the pages that have had their try.
	opened map[string]bool
	// screens are the ones that somebody has allowed a look at and that haven't had it, by their ports.
	screens map[uint32]*enrichv1.Upload
	// cameras are the same for those with a stream.
	cameras map[uint32]*enrichv1.Camera
	// begun are the ports of both that have had it, or were just about to.
	begun enrichv1.Looks
}

// For returns the camera of a job. upload stores a picture.
func (s *Studio) For(job *enrichv1.Job, d Dialer, upload func(ctx context.Context, secret string, file []byte) error) *Camera {
	c := &Camera{studio: s, job: job.GetJobId(), dialer: d, upload: upload, left: slices.Clone(job.GetUploads()), tries: triesEach * len(job.GetUploads()), opened: map[string]bool{}, screens: map[uint32]*enrichv1.Upload{}, cameras: map[uint32]*enrichv1.Camera{}}
	for _, screen := range job.GetScreens() {
		c.screens[screen.GetPort()] = screen.GetUpload()
	}
	for _, camera := range job.GetCameras() {
		c.cameras[camera.GetPort()] = camera
	}
	return c
}

// next takes one of the uploads that are left, for one try.
func (c *Camera) next() *enrichv1.Upload {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.left) == 0 || c.tries == 0 {
		return nil
	}
	c.tries--
	u := c.left[0]
	c.left = c.left[1:]
	return u
}

func (c *Camera) giveBack(u *enrichv1.Upload) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.left = append(c.left, u)
}

// Take sets the screenshots of the services at an address that have a web page worth looking at,
// until the job has no uploads or no tries left. It can come again for the same address, once some of them have been asked by a name.
// Each page is opened once.
func (c *Camera) Take(ctx context.Context, ip netip.Addr, services []*enrichv1.Service) {
	reach := Reach{IP: ip.Unmap()}
	for _, s := range services {
		if s.GetHttp() == nil || s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP {
			continue
		}
		port := uint16(s.GetPort()) //nolint:gosec // the scan set it
		reach.Ports = append(reach.Ports, port)
		if s.GetSsl() != nil {
			reach.TLS = append(reach.TLS, port)
		}
		if as := s.GetAskedAs(); as != "" {
			reach.Names = append(reach.Names, as)
		}
		// The worker has followed these, so their names stand for this address.
		for _, r := range s.GetHttp().GetRedirects() {
			if u, err := url.Parse(r); err == nil && u.Hostname() != "" {
				if _, err := netip.ParseAddr(u.Hostname()); err != nil {
					reach.Names = append(reach.Names, strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")))
				}
			}
		}
	}
	for _, s := range worthwhile(services) {
		page := address(reach.IP, s)
		if !c.first(page) {
			continue
		}
		u := c.next()
		if u == nil || ctx.Err() != nil {
			return
		}
		shot, err := c.one(ctx, reach, page, u)
		if err != nil {
			if !errors.Is(err, client.ErrUploadRefused) { // or else somebody has used it already
				c.giveBack(u)
			}
			c.studio.log.InfoContext(ctx, "no screenshot", "job", c.job, "port", s.GetPort(), "error", err)
			if errors.Is(err, ErrNoBrowser) {
				return
			}
			continue
		}
		s.Screenshot = shot
	}
}

// first reports whether a page hasn't been opened yet.
func (c *Camera) first(page string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	again := c.opened[page]
	c.opened[page] = true
	return !again
}

// address returns where a service's page is. A name in there isn't looked up: it's one of those that stand for the device.
func address(ip netip.Addr, s *enrichv1.Service) string {
	scheme := "http"
	if s.GetSsl() != nil {
		scheme = "https"
	}
	host := netip.AddrPortFrom(ip, uint16(s.GetPort())).String() //nolint:gosec // the scan set it
	if as := s.GetAskedAs(); as != "" {
		host = net.JoinHostPort(as, strconv.Itoa(int(s.GetPort())))
	}
	return (&url.URL{Scheme: scheme, Host: host, Path: "/"}).String()
}

func (c *Camera) one(ctx context.Context, reach Reach, url string, u *enrichv1.Upload) (*enrichv1.Screenshot, error) {
	at := time.Now()
	raw, err := c.studio.shoot(ctx, c.dialer, reach, url, pageTime)
	if err != nil {
		return nil, err
	}
	picture, gray, err := convert(raw)
	if err != nil {
		return nil, err
	}
	return c.keep(ctx, picture, gray, at, u)
}

// keep stores a picture and reads its text, if there's one in gray for that.
func (c *Camera) keep(ctx context.Context, picture []byte, gray *image.Gray, at time.Time, u *enrichv1.Upload) (*enrichv1.Screenshot, error) {
	if len(picture) > int(u.GetMaxBytes()) {
		return nil, errors.New("screenshot: the picture is too big for its upload")
	}
	uploading, cancel := context.WithTimeout(ctx, uploadTime+enroll.TimeFor(len(picture)))
	defer cancel()
	if err := c.upload(uploading, u.GetSecret(), picture); err != nil {
		return nil, err
	}
	shot := &enrichv1.Screenshot{UploadId: u.GetUploadId(), TakenAt: timestamppb.New(at), Hash: probe.Hash(picture)}
	if c.studio.read != nil && gray != nil {
		text, err := c.studio.read(ctx, gray)
		if err != nil {
			// The picture is still good.
			c.studio.log.InfoContext(ctx, "couldn't read the text in a screenshot", "job", c.job, "error", err)
		}
		shot.OcrText = words(text)
	}
	return shot, nil
}

// worthwhile returns the services that have a page of their own, the best ones first. It leaves out
// errors, those that only lead elsewhere, and those that look like one before.
func worthwhile(services []*enrichv1.Service) []*enrichv1.Service {
	var out []*enrichv1.Service
	for _, s := range services {
		h := s.GetHttp()
		if h == nil || s.GetTransport() != enrichv1.Transport_TRANSPORT_TCP || h.GetStatus() < 200 || h.GetStatus() >= 300 || strings.TrimSpace(h.GetHtml()) == "" {
			continue
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b *enrichv1.Service) int {
		titled := func(s *enrichv1.Service) int {
			if strings.TrimSpace(s.GetHttp().GetTitle()) != "" {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(titled(a), titled(b)), cmp.Compare(a.GetPort(), b.GetPort()))
	})
	seen := map[int32]bool{}
	return slices.DeleteFunc(out, func(s *enrichv1.Service) bool {
		if s.GetHttp().HtmlHash == nil {
			return false
		}
		again := seen[s.GetHttp().GetHtmlHash()]
		seen[s.GetHttp().GetHtmlHash()] = true
		return again
	})
}
