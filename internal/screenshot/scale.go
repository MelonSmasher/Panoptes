package screenshot

import (
	"image"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// fit returns a picture that's no bigger than one of a web page, in the same shape. A small one stays as it is. Each
// pixel is the average of all that it stands for, so that letters stay as readable as they can be.
func fit(from *image.RGBA) *image.RGBA {
	w, h := from.Rect.Dx(), from.Rect.Dy()
	if w <= link.Width && h <= link.Height {
		return from
	}
	width, height := link.Width, max(1, (h*link.Width+w/2)/w)
	if height > link.Height {
		width, height = max(1, (w*link.Height+h/2)/h), link.Height
	}
	out := image.NewRGBA(image.Rect(0, 0, width, height))
	// Where a pixel of the big picture lies on the edge of two small ones, each gets its share of it. Shares are
	// counted in parts of a pixel, width across and height down, so that everything stays a whole number.
	sums := make([]uint64, 3*width)
	for y := range height {
		clear(sums)
		top, bottom := y*h, (y+1)*h
		for sy := top / height; sy*height < bottom; sy++ {
			down := min(bottom, (sy+1)*height) - max(top, sy*height)
			line := from.Pix[sy*from.Stride:]
			for x := range width {
				left, right := x*w, (x+1)*w
				for sx := left / width; sx*width < right; sx++ {
					share := uint64(down * (min(right, (sx+1)*width) - max(left, sx*width))) //nolint:gosec // never below zero
					for i := range 3 {
						sums[3*x+i] += share * uint64(line[4*sx+i])
					}
				}
			}
		}
		all := uint64(w) * uint64(h) //nolint:gosec // a size
		for x := range width {
			px := out.Pix[y*out.Stride+4*x:]
			for i := range 3 {
				px[i] = byte((sums[3*x+i] + all/2) / all) //nolint:gosec // an average of bytes
			}
			px[3] = 255
		}
	}
	return out
}
