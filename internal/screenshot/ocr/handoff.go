// Package ocr reads the text in pictures. The worker and a container without a network share a
// directory in memory: the worker puts one picture into it at a time, and finds the text there.
//
// A picture is a binary PGM file, which is a few numbers and then a byte for each pixel. The worker
// makes it itself, so that nothing here has to understand a format that a device had a hand in.
package ocr

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"image"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/handoff"
)

const (
	// Dir is where both containers have the directory.
	Dir = "/run/panoptes-ocr"
	// MaxSide is how many pixels a picture can have in each direction.
	MaxSide = 2600
	// MaxText is how much text comes back, in bytes. The rest is cut off.
	MaxText = 64 << 10
	// MaxTime is how long one picture may take.
	MaxTime = 45 * time.Second

	pictureFile = "picture.pgm"
	textFile    = "text"
)

// maxFile is the size of the biggest picture, with its header.
const maxFile = MaxSide*MaxSide + 100

func desk(dir string) handoff.Desk {
	return handoff.Desk{Dir: dir, In: pictureFile, Out: textFile, MaxIn: maxFile, MaxOut: MaxText, MaxTime: MaxTime, Who: "the text recognizer"}
}

// encode writes a picture. The number names it, and comes back with its text.
func encode(g *image.Gray, number int64) ([]byte, error) {
	w, h := g.Rect.Dx(), g.Rect.Dy()
	if w < 1 || h < 1 || w > MaxSide || h > MaxSide {
		return nil, fmt.Errorf("ocr: a picture of %d x %d pixels", w, h)
	}
	b := fmt.Appendf(make([]byte, 0, w*h+100), "P5\n# %d\n%d %d\n255\n", number, w, h)
	for y := range h {
		b = append(b, g.Pix[y*g.Stride:y*g.Stride+w]...)
	}
	return b, nil
}

// check makes sure that a file is what encode writes, and returns the picture's number.
func check(b []byte) (number int64, err error) {
	var w, h int
	r := bufio.NewReader(bytes.NewReader(b))
	head := ""
	for range 4 {
		line, err := r.ReadString('\n')
		if err != nil {
			return 0, errors.New("ocr: the picture has no header")
		}
		head += line
	}
	n, err := fmt.Sscanf(head, "P5\n# %d\n%d %d\n255\n", &number, &w, &h)
	if err != nil || n != 3 || w < 1 || h < 1 || w > MaxSide || h > MaxSide || head != fmt.Sprintf("P5\n# %d\n%d %d\n255\n", number, w, h) || len(b) != len(head)+w*h {
		return 0, errors.New("ocr: that isn't a picture")
	}
	return number, nil
}

// Client is the worker's side.
type Client struct {
	dir string
	*handoff.Client
}

// blank is a picture without any text.
var blank = &image.Gray{Pix: bytes.Repeat([]byte{255}, 64*64), Stride: 64, Rect: image.Rect(0, 0, 64, 64)}

// NewClient returns one that shares this directory with a reader.
func NewClient(dir string) *Client {
	return &Client{dir, handoff.NewClient(desk(dir), func(work any, number int64) ([]byte, error) { return encode(work.(*image.Gray), number) }, blank)}
}

// Read returns the text in a picture. It can say anything, and nobody has looked at it yet.
func (c *Client) Read(ctx context.Context, g *image.Gray) (string, error) {
	b, err := c.Do(ctx, g)
	if err != nil {
		return "", fmt.Errorf("ocr: %w", err)
	}
	return string(b), nil
}
