package screenshot

import (
	"image"
	"image/color"
	"testing"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

func TestFit(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ w, h, wantW, wantH int }{
		{800, 600, 800, 600}, {1280, 800, 1280, 800}, {2560, 1600, 1280, 800}, {1920, 1080, 1280, 720}, {1280, 1024, 1000, 800},
		{1600, 2560, 500, 800}, {2560, 1, 1280, 1}, {1, 1600, 1, 800}, {1281, 801, 1280, 800},
	} {
		p := image.NewRGBA(image.Rect(0, 0, c.w, c.h))
		for i := range p.Pix {
			p.Pix[i] = 200
			if i%4 == 3 {
				p.Pix[i] = 255
			}
		}
		out := fit(p)
		if out.Rect.Dx() != c.wantW || out.Rect.Dy() != c.wantH {
			t.Errorf("%d x %d becomes %v, want %d x %d", c.w, c.h, out.Rect, c.wantW, c.wantH)
		}
		if out.Rect.Dx() > link.Width || out.Rect.Dy() > link.Height {
			t.Errorf("%v is too big", out.Rect)
		}
		// One color stays that color, at the edges too.
		for _, at := range []image.Point{{}, {X: out.Rect.Dx() - 1, Y: out.Rect.Dy() - 1}, {X: out.Rect.Dx() / 2, Y: out.Rect.Dy() / 2}} {
			if got := out.RGBAAt(at.X, at.Y); got != (color.RGBA{200, 200, 200, 255}) {
				t.Errorf("%d x %d: the pixel at %v is %v", c.w, c.h, at, got)
			}
		}
	}
	// Two pixels become their average, and nothing moves.
	p := image.NewRGBA(image.Rect(0, 0, 2560, 1600))
	for y := range 1600 {
		for x := range 2560 {
			v := uint8(0)
			if x%2 == 0 && x < 1280 {
				v = 200
			}
			p.SetRGBA(x, y, color.RGBA{v, v, v, 255})
		}
	}
	out := fit(p)
	if a, b := out.RGBAAt(639, 400).R, out.RGBAAt(640, 400).R; a != 100 || b != 0 {
		t.Errorf("the edge is between %d and %d, want 100 and 0", a, b)
	}
}
