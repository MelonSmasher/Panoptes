// Package decoder has pictures of cameras read that come as H.264 or H.265. A container without a network does that, with an
// ffmpeg that has nothing but these two decoders. It isn't a part of what Panoptes ships: whoever wants it builds it.
// deploy/images/decoder has the recipe, and says why.
package decoder

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"image"
	"log/slog"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/handoff"
	"github.com/melonsmasher/panoptes/internal/screenshot/link"
	"github.com/melonsmasher/panoptes/internal/screenshot/rtsp"
)

const (
	// Dir is where both containers have the directory.
	Dir = "/run/panoptes-decoder"
	// MaxTime is how long one picture may take.
	MaxTime = 20 * time.Second

	maxPicture = 9 << 20
	// maxOut is a picture of three bytes for each pixel, with its header.
	maxOut = 3*link.Width*link.Height + 100
)

// harmless is a small picture that no device had a hand in.
//
//go:embed harmless.h264
var harmless []byte

func desk(dir string) handoff.Desk {
	return handoff.Desk{Dir: dir, In: "stream", Out: "picture.ppm", MaxIn: maxPicture, MaxOut: maxOut, MaxTime: MaxTime, Who: "the decoder"}
}

// names are what ffmpeg calls the formats.
var names = map[rtsp.Codec]string{rtsp.H264: "h264", rtsp.H265: "hevc"}

// encode writes a picture. The number names it, and comes back with its pixels.
func encode(work any, number int64) ([]byte, error) {
	p := work.(*rtsp.Picture)
	name := names[p.Codec]
	if name == "" {
		return nil, fmt.Errorf("decoder: nobody has to decode %v", p.Codec)
	}
	head := fmt.Appendf(nil, "%d %s\n", number, name)
	if len(head)+len(p.Data) > maxPicture {
		return nil, fmt.Errorf("decoder: a picture of %d bytes", len(p.Data))
	}
	return append(head, p.Data...), nil
}

// open makes sure that a file is what encode writes.
func open(b []byte, command func(name string) []string) (*handoff.Task, error) {
	head, data, ok := bytes.Cut(b, []byte("\n"))
	t := &handoff.Task{Input: data}
	var name string
	if n, err := fmt.Sscanf(string(head), "%d %s", &t.Number, &name); !ok || err != nil || n != 2 || string(head) != fmt.Sprintf("%d %s", t.Number, name) || name != "h264" && name != "hevc" {
		return nil, errors.New("decoder: that isn't a picture")
	}
	t.Command = command(name)
	return t, nil
}

// FFmpeg is the command that reads one picture. It reads from its input and writes to its output, so it needs no files. What
// it writes is never bigger than a picture of a web page. A picture with 4K takes it less than 64 MiB.
func FFmpeg(name string) []string {
	return handoff.Confined(1<<20, "/ffmpeg", "-nostdin", "-loglevel", "error", "-threads", "1", "-f", name, "-i", "pipe:0", "-frames:v", "1",
		"-vf", fmt.Sprintf("scale=w='min(%d,iw)':h='min(%d,ih)':force_original_aspect_ratio=decrease,format=rgb24", link.Width, link.Height), "-c:v", "ppm", "-f", "image2pipe", "pipe:1")
}

// Serve decodes the pictures that the worker puts into a directory, until ctx is cancelled.
func Serve(ctx context.Context, dir string, log *slog.Logger, command func(name string) []string) error {
	return handoff.Serve(ctx, desk(dir), log, func(b []byte) (*handoff.Task, error) { return open(b, command) })
}

// Healthy reports whether a decoder works on a directory.
func Healthy(dir string) error {
	d := desk(dir)
	if p := d.Problem(); p != "" {
		return errors.New(p)
	}
	return nil
}

// Clean removes what an earlier decoder has left.
func Clean(dir string) {
	d := desk(dir)
	d.Clean()
}

// ErrNone means that nobody has built a decoder, or that it isn't running.
var ErrNone = errors.New("decoder: there is none")

// Client is the worker's side.
type Client struct{ *handoff.Client }

// NewClient returns one that shares this directory with a decoder, if there's one.
func NewClient(dir string) *Client {
	return &Client{handoff.NewClient(desk(dir), encode, &rtsp.Picture{Codec: rtsp.H264, Data: harmless})}
}

// Decode returns the pixels of a picture.
func (c *Client) Decode(ctx context.Context, p *rtsp.Picture) (*image.RGBA, error) {
	if c.Problem() != "" {
		return nil, ErrNone
	}
	b, err := c.Do(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("decoder: %w", err)
	}
	return pixels(b)
}

// pixels reads a PPM file: a few numbers, and then three bytes for each pixel.
func pixels(b []byte) (*image.RGBA, error) {
	var w, h int
	head := string(b[:min(len(b), 40)])
	n, err := fmt.Sscanf(head, "P6\n%d %d\n255\n", &w, &h)
	start := fmt.Sprintf("P6\n%d %d\n255\n", w, h)
	if err != nil || n != 2 || !strings.HasPrefix(head, start) || w < 1 || h < 1 || w > link.Width || h > link.Height || len(b) != len(start)+3*w*h {
		return nil, errors.New("decoder: what came back isn't a picture")
	}
	out := image.NewRGBA(image.Rect(0, 0, w, h))
	for i, from := 0, b[len(start):]; i < w*h; i++ {
		copy(out.Pix[4*i:], from[3*i:3*i+3])
		out.Pix[4*i+3] = 255
	}
	return out, nil
}
