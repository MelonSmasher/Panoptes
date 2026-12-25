package screenshot

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"math/rand/v2"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/screenshot/link"
	"github.com/melonsmasher/panoptes/internal/screenshot/ocr"
)

func encoded(t *testing.T, img image.Image) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestConvert(t *testing.T) {
	t.Parallel()
	img := image.NewNRGBA(image.Rect(0, 0, link.Width, link.Height)) // transparent, which becomes white
	for y := range 400 {
		for x := range 400 {
			img.SetNRGBA(x, y, color.NRGBA{0, 0, 0, 255})
		}
	}
	b := encoded(t, img)
	// A comment, such as a script, doesn't survive.
	comment := append([]byte("tEXt"), "x\x00<script>alert(1)</script>"...)
	chunk := binary.BigEndian.AppendUint32(nil, uint32(len(comment)-4)) //nolint:gosec // it's short
	chunk = binary.BigEndian.AppendUint32(append(chunk, comment...), crc32.ChecksumIEEE(comment))
	b = append(append(append([]byte{}, b[:33]...), chunk...), b[33:]...)

	jpg, gray, err := convert(append(b, "<script>"...))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(jpg, []byte("script")) {
		t.Error("something of the browser's file is left")
	}
	back, err := jpeg.Decode(bytes.NewReader(jpg))
	if err != nil || back.Bounds().Dx() != link.Width {
		t.Fatalf("the JPEG: %v", err)
	}
	if r, _, _, _ := back.At(1000, 700).RGBA(); r < 0xf000 {
		t.Errorf("what was transparent is %v", back.At(1000, 700))
	}
	if gray.Rect.Dx() != 2*link.Width || gray.Rect.Dy() != 2*link.Height || gray.GrayAt(100, 100).Y != 255 || gray.GrayAt(2000, 1000).Y != 255 {
		t.Errorf("the gray one is %v, with %v and %v", gray.Rect, gray.GrayAt(100, 100), gray.GrayAt(2000, 1000))
	}
	// Light letters on a dark ground come out like dark ones on a light one.
	for _, shades := range [][2]uint8{{20, 220}, {230, 40}, {100, 200}} {
		g := image.NewGray(image.Rect(0, 0, 64, 64))
		for i := range g.Pix {
			g.Pix[i] = shades[0]
		}
		for y := 20; y < 40; y++ {
			g.Pix[y*64+30] = shades[1]
		}
		if flatten(g); g.GrayAt(10, 10).Y != 255 || g.GrayAt(31, 30).Y != 255 || g.GrayAt(30, 30).Y > 80 {
			t.Errorf("%v on %v becomes %v on %v", shades[1], shades[0], g.GrayAt(30, 30).Y, g.GrayAt(31, 30).Y)
		}
	}

	noise := image.NewRGBA(image.Rect(0, 0, link.Width, link.Height))
	for i := range noise.Pix {
		noise.Pix[i] = byte(rand.IntN(256)) //nolint:gosec // it only has to be hard to compress
	}
	if jpg, _, err := convert(encoded(t, noise)); err != nil || len(jpg) > MaxJPEG {
		t.Errorf("noise becomes %d bytes, %v", len(jpg), err)
	}
}

func TestPicturesThatArent(t *testing.T) {
	t.Parallel()
	good := encoded(t, image.NewGray(image.Rect(0, 0, link.Width, link.Height)))
	huge := bytes.Clone(good)
	binary.BigEndian.PutUint32(huge[16:], 1<<30)
	binary.BigEndian.PutUint32(huge[29:], crc32.ChecksumIEEE(huge[12:29]))
	for what, b := range map[string][]byte{
		"nothing": nil, "HTML": []byte("<html>"), "a huge one": huge, "half of one": good[:len(good)/2],
		"another size": encoded(t, image.NewGray(image.Rect(0, 0, 10, 10))),
	} {
		if _, _, err := convert(b); err == nil {
			t.Errorf("%s is a picture", what)
		}
	}
}

func TestWords(t *testing.T) {
	t.Parallel()
	if s := words("Sign  in\n\n|\n=e\nUser\nFirmware\xff 7\n~~~\n"); s != "Sign in\nUser\nFirmware 7" {
		t.Errorf("the words are %q", s)
	}
}

// This is the real text recognizer, in the container that it runs in. deploy/images/ocr/test.sh
// starts it.
// Tesseract has to start each time, also with the limits that the reader gives it. Where this runs,
// something that only ends is in its place.
func TestStartingToRead(t *testing.T) {
	t.Parallel()
	n, _ := strconv.Atoi(os.Getenv("PANOPTES_TEST_OCR_STARTS"))
	if n == 0 {
		t.Skip("PANOPTES_TEST_OCR_STARTS isn't set; deploy/images/ocr/test.sh runs this")
	}
	bad := 0
	for range n {
		if out, err := exec.CommandContext(t.Context(), ocr.Tesseract[0], ocr.Tesseract[1:]...).CombinedOutput(); err != nil { //nolint:gosec // the image's own program
			if bad++; bad < 5 {
				t.Errorf("%v: %.200s", err, out)
			}
		}
	}
	t.Logf("%d of %d starts failed", bad, n)
}

func TestReadingAPage(t *testing.T) {
	t.Parallel()
	dir := os.Getenv("PANOPTES_TEST_OCR")
	if dir == "" {
		t.Skip("PANOPTES_TEST_OCR isn't set; deploy/images/ocr/test.sh runs this")
	}
	c := ocr.NewClient(dir)
	eventually(t, "it's there", func() bool { return c.Problem() == "" })
	b, err := os.ReadFile(os.Getenv("PANOPTES_TEST_PAGE")) //nolint:gosec // the script's own
	if err != nil {
		t.Fatal(err)
	}
	_, gray, err := convert(b)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		start := time.Now()
		raw, err := c.Read(t.Context(), gray)
		s := words(raw)
		t.Logf("after %s, %v:\n%s", time.Since(start).Round(time.Millisecond), err, s)
		for _, word := range []string{"Example Storage", "User name", "Password", "Remember me", "Firmware 7.2.1"} {
			if !strings.Contains(s, word) {
				t.Errorf("it doesn't read %q", word)
			}
		}
	}
	// The hardest there is: nothing but noise.
	for i := range gray.Pix {
		gray.Pix[i] = byte(rand.IntN(256)) //nolint:gosec // any will do
	}
	ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
	defer cancel()
	start := time.Now()
	s, err := c.Read(ctx, gray)
	t.Logf("noise took %s, and has %d bytes of text, %v", time.Since(start).Round(time.Millisecond), len(s), err)
	if err != nil {
		t.Error(err)
	}
}
