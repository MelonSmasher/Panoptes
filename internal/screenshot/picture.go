package screenshot

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	"image/png"
	"strings"
	"unicode"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// MaxJPEG is how big a picture is at most, the way it's stored.
const MaxJPEG = 1 << 20

// convert makes pictures of our own from what the browser sent: a JPEG to keep, and one in shades of
// gray for the text recognizer, at twice the size, because letters on a screen are small. Whatever
// else was in the browser's file isn't in either.
func convert(b []byte) (jpg []byte, gray *image.Gray, err error) {
	// The size first, because a few bytes can claim to be a picture that fills the memory.
	c, err := png.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return nil, nil, fmt.Errorf("screenshot: the browser's picture: %w", err)
	}
	if c.Width != link.Width || c.Height != link.Height {
		return nil, nil, fmt.Errorf("screenshot: the browser's picture has %d x %d pixels", c.Width, c.Height)
	}
	img, err := png.Decode(bytes.NewReader(b))
	if err != nil {
		return nil, nil, fmt.Errorf("screenshot: the browser's picture: %w", err)
	}
	flat := image.NewRGBA(image.Rect(0, 0, link.Width, link.Height))
	draw.Draw(flat, flat.Rect, image.White, image.Point{}, draw.Src)
	draw.Draw(flat, flat.Rect, img, img.Bounds().Min, draw.Over)
	if jpg, err = compress(flat); err != nil {
		return nil, nil, err
	}
	return jpg, enlarge(flat), nil
}

// compress returns a picture the way it's stored.
func compress(p *image.RGBA) ([]byte, error) {
	for _, quality := range []int{80, 60, 35} {
		var out bytes.Buffer
		if err := jpeg.Encode(&out, p, &jpeg.Options{Quality: quality}); err != nil {
			return nil, err
		}
		if out.Len() <= MaxJPEG {
			return out.Bytes(), nil
		}
	}
	return nil, errors.New("screenshot: the picture is too big, however little is kept of it")
}

// enlarge returns a picture in gray and at twice the size, with the pixels in between in between.
func enlarge(from *image.RGBA) *image.Gray {
	w, h := from.Rect.Dx(), from.Rect.Dy()
	small := image.NewGray(image.Rect(0, 0, w, h))
	draw.Draw(small, small.Rect, from, from.Rect.Min, draw.Src)
	flatten(small)
	out := image.NewGray(image.Rect(0, 0, 2*w, 2*h))
	at := func(x, y int) int { return int(small.Pix[min(y, h-1)*small.Stride+min(x, w-1)]) }
	for y := range 2 * h {
		for x := range 2 * w {
			x0, y0 := x/2, y/2
			x1, y1 := x0+x%2, y0+y%2
			out.Pix[y*out.Stride+x] = byte((at(x0, y0) + at(x1, y0) + at(x0, y1) + at(x1, y1)) / 4) //nolint:gosec // below 256
		}
	}
	return out
}

// tile is the size of the squares that flatten looks for a background in.
const tile = 8

// flatten makes every background white, and what's on it dark, whichever of them was the darker one.
// The text recognizer is made for paper, and gets lost between a dark page, a light form and a
// button in color. The background of a spot is the shade that most of its surroundings have.
func flatten(g *image.Gray) {
	w, h := g.Rect.Dx(), g.Rect.Dy()
	columns, rows := (w+tile-1)/tile, (h+tile-1)/tile
	const shades = 32 // enough to tell a background
	counts := make([][shades]uint16, columns*rows)
	for y := range h {
		for x := range w {
			counts[y/tile*columns+x/tile][g.Pix[y*g.Stride+x]/(256/shades)]++
		}
	}
	background := make([]int, columns*rows)
	for row := range rows {
		for column := range columns {
			var around [shades]int
			for r := max(row-1, 0); r <= min(row+1, rows-1); r++ {
				for c := max(column-1, 0); c <= min(column+1, columns-1); c++ {
					weight := 1
					if r == row && c == column {
						weight = 2
					}
					for i, n := range counts[r*columns+c] {
						around[i] += weight * int(n)
					}
				}
			}
			most := 0
			for i, n := range around {
				if n > around[most] {
					most = i
				}
			}
			background[row*columns+column] = most*(256/shades) + 256/shades/2
		}
	}
	for y := range h {
		for x := range w {
			p := &g.Pix[y*g.Stride+x]
			away := int(*p) - background[y/tile*columns+x/tile]
			away = max(max(away, -away)-256/shades/2, 0)
			*p = byte(255 - min(2*away, 255)) //nolint:gosec // 0 to 255
		}
	}
}

// words cleans up a text that was read from a picture. Edges and icons come out as lines of a
// stray character or two.
func words(s string) string {
	var out []string
	for line := range strings.Lines(strings.ToValidUTF8(s, "")) {
		letters := 0
		for _, r := range line {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				letters++
			}
		}
		if letters >= 2 {
			out = append(out, strings.Join(strings.Fields(line), " "))
		}
	}
	return strings.Join(out, "\n")
}
