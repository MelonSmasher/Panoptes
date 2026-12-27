// Package vnc takes a picture of a screen that a VNC server shows to anyone. It speaks as little of the protocol
// (RFC 6143) as that takes: it never tries a password, always asks to share, and sends no key, pointer or clipboard.
//
// Even so, some servers end when a viewer leaves, or disconnect whoever is watching. Up to the moment when a server
// hears whether the viewer shares, nothing tells them apart from others. So nobody may be asked for a picture unless
// a person has allowed that for the device.
package vnc

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"net"
	"slices"
	"strings"
	"unicode"
)

const (
	// MaxWidth and MaxHeight are how much of a screen is asked for. Of a bigger one, that's the upper left part.
	MaxWidth  = 2560
	MaxHeight = 1600
	// maxSide is how big a screen can say that it is.
	maxSide = 32768
	// maxAsked is how often the picture is asked for. Some servers send it in pieces.
	maxAsked = 8
	// maxReason is how much of a server's reason is kept, and maxText how long a text can be that isn't.
	maxReason = 200
	maxText   = 1 << 20
	// maxSaid is how many messages a server can send before the picture is there.
	maxSaid = 10000
	// maxRead is the most bytes read from one server in total, across clipboard text, palettes and rectangles.
	maxRead = 32 << 20
)

// ErrPassword means that the server wants to know who's there. That's as it should be.
var ErrPassword = errors.New("vnc: it asks for a password")

// TurnedAwayError means that the server lets nobody in right now, such as when somebody is watching who doesn't share.
type TurnedAwayError struct {
	// Reason is what the server says about it, or "".
	Reason string
}

func (e *TurnedAwayError) Error() string {
	if e.Reason == "" {
		return "vnc: it has turned us away"
	}
	return "vnc: it has turned us away: " + e.Reason
}

// Screen is what a server shows.
type Screen struct {
	Picture *image.RGBA
	// Width and Height are the size of the whole screen, which can be more than the picture has.
	Width, Height int
}

// Look takes a picture. The connection needs a deadline, and has to be good for 9 MiB. The caller closes it.
//
// asked says that the server has heard whether the viewer shares. From then on, it may have thrown somebody out, or
// end once the connection is closed, whether there's a picture or not.
func Look(conn net.Conn) (screen *Screen, asked bool, err error) {
	c := &client{Reader: bufio.NewReaderSize(&boundedReader{r: conn, left: maxRead}, 64<<10), w: conn}
	if err := c.enter(); err != nil {
		return nil, false, err
	}
	asked = true
	if err := c.send(1); err != nil { // the others stay
		return nil, asked, c.turnedAway(err)
	}
	width, height, err := c.size()
	if err != nil {
		return nil, asked, c.turnedAway(err)
	}
	p, err := c.picture(min(width, MaxWidth), min(height, MaxHeight))
	if err != nil {
		return nil, asked, err
	}
	return &Screen{Picture: p, Width: width, Height: height}, asked, nil
}

type client struct {
	*bufio.Reader
	w io.Writer
}

type boundedReader struct {
	r    io.Reader
	left int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, broken("it sends more than %d bytes", maxRead)
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	return n, err
}

func (c *client) send(b ...byte) error {
	_, err := c.w.Write(b)
	return err
}

func (c *client) number16() (int, error) {
	var b [2]byte
	_, err := io.ReadFull(c, b[:])
	return int(binary.BigEndian.Uint16(b[:])), err
}

func (c *client) number32() (uint32, error) {
	var b [4]byte
	_, err := io.ReadFull(c, b[:])
	return binary.BigEndian.Uint32(b[:]), err
}

// turnedAway says what it means that a server hangs up on a viewer that it had let in, before it has shown anything.
func (c *client) turnedAway(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("vnc: it shows nothing: %w", err)
	}
	var bad *protocolError
	if errors.As(err, &bad) {
		return err
	}
	return &TurnedAwayError{}
}

type protocolError struct{ what string }

func (e *protocolError) Error() string { return "vnc: " + e.what }

func broken(format string, args ...any) error { return &protocolError{fmt.Sprintf(format, args...)} }

// enter gets to where the server lets anyone in, without a password.
func (c *client) enter() error {
	const none = 1
	var b [12]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return fmt.Errorf("vnc: it doesn't greet: %w", err)
	}
	var major, minor int
	if n, err := fmt.Sscanf(string(b[:]), "RFB %03d.%03d\n", &major, &minor); err != nil || n != 2 || major < 3 {
		return broken("it isn't a VNC server")
	}
	// Some have versions of their own, such as 3.889 or 5.0. They know 3.8 as well.
	version := 8
	if major == 3 && minor < 8 {
		if version = 7; minor < 7 {
			version = 3
		}
	}
	if _, err := fmt.Fprintf(c.w, "RFB 003.%03d\n", version); err != nil {
		return fmt.Errorf("vnc: %w", err)
	}
	if version == 3 { // the server chooses
		kind, err := c.number32()
		switch {
		case err != nil:
			return fmt.Errorf("vnc: it doesn't say who may see it: %w", err)
		case kind == 0:
			return c.reason()
		case kind != none:
			return ErrPassword
		}
		return nil
	}
	n, err := c.ReadByte()
	if err != nil {
		return fmt.Errorf("vnc: it doesn't say who may see it: %w", err)
	}
	if n == 0 {
		return c.reason()
	}
	kinds := make([]byte, n)
	if _, err := io.ReadFull(c, kinds); err != nil {
		return fmt.Errorf("vnc: it doesn't say who may see it: %w", err)
	}
	if !slices.Contains(kinds, none) {
		return ErrPassword
	}
	if err := c.send(none); err != nil {
		return fmt.Errorf("vnc: %w", err)
	}
	if version == 7 {
		return nil
	}
	refused, err := c.number32()
	if err != nil {
		return fmt.Errorf("vnc: it doesn't let us in: %w", err)
	}
	if refused != 0 {
		return c.reason()
	}
	return nil
}

// reason reads why nobody may see the screen.
func (c *client) reason() error {
	n, err := c.number32()
	if err != nil {
		return &TurnedAwayError{}
	}
	b, _ := io.ReadAll(io.LimitReader(c, int64(min(n, maxReason))))
	text := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, strings.ToValidUTF8(string(b), ""))
	return &TurnedAwayError{Reason: strings.Join(strings.Fields(text), " ")}
}

// size reads what the server says about its screen.
func (c *client) size() (width, height int, err error) {
	if width, err = c.number16(); err != nil {
		return 0, 0, err
	}
	if height, err = c.number16(); err != nil {
		return 0, 0, err
	}
	if _, err := c.Discard(16); err != nil { // its own format; ours replaces it
		return 0, 0, err
	}
	name, err := c.number32()
	if err != nil {
		return 0, 0, err
	}
	if width < 1 || height < 1 || width > maxSide || height > maxSide || name > maxText {
		return 0, 0, broken("a screen of %d x %d pixels", width, height)
	}
	_, err = c.Discard(int(name))
	return width, height, err
}

// picture asks for the upper left part of the screen, until all of it is there.
func (c *client) picture(width, height int) (*image.RGBA, error) {
	// 16 bits for each pixel, the low byte first: 5 for red, 6 for green and 5 for blue. Then: only pixels as they are.
	if err := c.send(0, 0, 0, 0, 16, 16, 0, 1, 0, 31, 0, 63, 0, 31, 11, 5, 0, 0, 0, 0, 2, 0, 0, 1, 0, 0, 0, 0); err != nil {
		return nil, c.turnedAway(err)
	}
	ask := []byte{3, 0, 0, 0, 0, 0, byte(width >> 8), byte(width), byte(height >> 8), byte(height)} //nolint:gosec // they fit
	if err := c.send(ask...); err != nil {
		return nil, c.turnedAway(err)
	}
	seen := false // something of the screen
	p := &canvas{image.NewRGBA(image.Rect(0, 0, width, height)), make([]bool, width*height), width * height}
	for said, times := 0, 1; said < maxSaid; said++ {
		kind, err := c.ReadByte()
		if err != nil {
			if !seen { // x11vnc says how big the screen is before it turns somebody away
				return nil, c.turnedAway(err)
			}
			return nil, fmt.Errorf("vnc: the picture doesn't come: %w", err)
		}
		switch kind {
		case 0: // pixels
			seen = true
			if err := c.update(p); err != nil {
				return nil, err
			}
			if p.missing == 0 {
				return p.RGBA, nil
			}
			if times == maxAsked {
				return nil, broken("only a part of the screen comes")
			}
			times++
			if err := c.send(ask...); err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
		case 1: // the colors of a format that we haven't asked for
			if _, err := c.Discard(3); err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
			n, err := c.number16()
			if err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
			if _, err := c.Discard(6 * n); err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
		case 2: // a bell
		case 3: // what somebody has copied, which is nobody's business
			if _, err := c.Discard(3); err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
			n, err := c.number32()
			if err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
			if n > maxText {
				return nil, broken("a text of %d bytes", n)
			}
			if _, err := c.Discard(int(n)); err != nil {
				return nil, fmt.Errorf("vnc: %w", err)
			}
		default:
			return nil, broken("a message of the unknown kind %d", kind)
		}
	}
	return nil, broken("it says a lot, and the picture isn't there")
}

// canvas is a picture, with what's there of it.
type canvas struct {
	*image.RGBA
	there   []bool
	missing int
}

// update reads rectangles of pixels.
func (c *client) update(p *canvas) error {
	if _, err := c.Discard(1); err != nil {
		return fmt.Errorf("vnc: %w", err)
	}
	n, err := c.number16()
	if err != nil {
		return fmt.Errorf("vnc: %w", err)
	}
	width, height := p.Rect.Dx(), p.Rect.Dy()
	line := make([]byte, 2*width)
	for range n {
		var at [4]int
		for i := range at {
			if at[i], err = c.number16(); err != nil {
				return fmt.Errorf("vnc: %w", err)
			}
		}
		coding, err := c.number32()
		if err != nil {
			return fmt.Errorf("vnc: %w", err)
		}
		x, y, w, h := at[0], at[1], at[2], at[3]
		if coding != 0 || x+w > width || y+h > height {
			return broken("pixels that weren't asked for")
		}
		for row := y; row < y+h && w > 0; row++ {
			if _, err := io.ReadFull(c, line[:2*w]); err != nil {
				return fmt.Errorf("vnc: the picture ends early: %w", err)
			}
			for i := range w {
				v := binary.LittleEndian.Uint16(line[2*i:])
				r, g, b := v>>11, v>>5&63, v&31
				px := p.Pix[row*p.Stride+4*(x+i):]
				px[0], px[1], px[2], px[3] = byte(r<<3|r>>2), byte(g<<2|g>>4), byte(b<<3|b>>2), 255 //nolint:gosec // 8 bits each
				if spot := row*width + x + i; !p.there[spot] {
					p.there[spot] = true
					p.missing--
				}
			}
		}
	}
	return nil
}
