// Package rtsp gets one picture from a camera that shows its stream to anyone. It speaks as little of the protocol
// (RFC 2326) as that takes, over the one connection that it's given: it asks what there is, takes one video track over
// that same connection, waits for the first whole picture, and says goodbye. It never logs in, and never follows an
// address that a camera names somewhere else.
//
// Cheap cameras have room for very few viewers, and a recorder may need it. So whatever happens, a stream that was
// asked for is given back.
package rtsp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// maxLine, maxLines and maxBody are how long an answer can be: a line, the lines of its head, and what comes after.
	maxLine  = 4 << 10
	maxLines = 64
	maxBody  = 64 << 10
	// maxPackets is how many packets a camera can send before there's a whole picture.
	maxPackets = 100_000
	// goodbye is how long the camera has to take the end of a stream.
	goodbye = 2 * time.Second
)

// ErrLogin means that the camera wants to know who's there. That's as it should be.
var ErrLogin = errors.New("rtsp: it asks for a login")

// ErrNoVideo means that there's a stream, and nothing in it that's a picture that anybody here can read.
var ErrNoVideo = errors.New("rtsp: it has no video in a known format")

// StatusError is an answer that isn't a yes, such as 404 if the camera has its stream at another address.
type StatusError struct {
	Method string
	Code   int
}

func (e *StatusError) Error() string { return fmt.Sprintf("rtsp: %s: %d", e.Method, e.Code) }

// NoDecoderError means that the camera sends video in a format that the caller can't decode right now.
type NoDecoderError struct {
	Codec Codec
}

func (e *NoDecoderError) Error() string { return fmt.Sprintf("rtsp: no decoder for %s", e.Codec) }

// Codec is how a picture is packed.
type Codec int

// The codecs.
const (
	JPEG Codec = iota + 1
	H264
	H265
)

func (c Codec) String() string { return [...]string{"", "JPEG", "H.264", "H.265"}[c] }

// Picture is one whole picture. For JPEG, Data is a file. For the others, it's a stream of NAL units, each after a start
// code, with all that a decoder needs and nothing else (Annex B).
type Picture struct {
	Codec Codec
	Data  []byte
}

// First gets the first whole picture at an address, such as rtsp://192.0.2.7:554/. The connection needs a deadline, and
// the caller closes it. Cancelling ctx stops waiting for the picture, without cutting off the goodbye that gives the stream
// back. If canDecode is non-nil and returns false for the camera's video format, First stops after DESCRIBE with a
// NoDecoderError, without setting up a stream. taken says that the camera has given us one of its streams.
func First(ctx context.Context, conn net.Conn, address string, canDecode func(Codec) bool) (p *Picture, taken bool, err error) {
	c := &client{conn: conn, r: bufio.NewReaderSize(conn, 32<<10)}
	var mu sync.Mutex
	ending := false
	stop := context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if !ending {
			_ = conn.SetDeadline(time.Now())
		}
	})
	defer stop()
	c.beforeEnd = func() {
		mu.Lock()
		ending = true
		mu.Unlock()
		stop()
	}
	described, err := c.ask("DESCRIBE", address, "Accept: application/sdp")
	if err != nil {
		return nil, false, err
	}
	base := address
	for _, name := range []string{"content-base", "content-location"} {
		if b := described.head[name]; b != "" {
			base = b
			break
		}
	}
	t, err := findVideo(described.body, address, base)
	if err != nil {
		return nil, false, err
	}
	if canDecode != nil && !canDecode(t.codec) {
		return nil, false, &NoDecoderError{Codec: t.codec}
	}
	set, err := c.ask("SETUP", t.address, "Transport: RTP/AVP/TCP;unicast;interleaved=0-1")
	if err != nil {
		return nil, false, err
	}
	c.session, _, _ = strings.Cut(set.head["session"], ";")
	c.session = strings.TrimSpace(c.session)
	defer c.end(t.aggregate)
	channel, err := channelOf(set.head["transport"])
	if err != nil {
		return nil, true, err
	}
	if _, err := c.ask("PLAY", t.aggregate, "Range: npt=0.000-"); err != nil {
		return nil, true, err
	}
	data, err := c.picture(channel, t)
	if err != nil {
		return nil, true, err
	}
	return &Picture{t.codec, data}, true, nil
}

type client struct {
	conn      net.Conn
	r         *bufio.Reader
	number    int
	session   string
	beforeEnd func()
	// early are the packets that came before the answer to PLAY.
	early [][]byte
}

type answer struct {
	head map[string]string // the names in lower case
	body []byte
}

// send sends a request. No value has a line break in it: they're ours, or a line of an answer.
func (c *client) send(method, address string, more ...string) error {
	c.number++
	lines := append([]string{method + " " + address + " RTSP/1.0", "CSeq: " + strconv.Itoa(c.number), "User-Agent: Panoptes"}, more...)
	if c.session != "" {
		lines = append(lines, "Session: "+c.session)
	}
	if _, err := io.WriteString(c.conn, strings.Join(lines, "\r\n")+"\r\n\r\n"); err != nil {
		return fmt.Errorf("rtsp: %s: %w", method, err)
	}
	return nil
}

// ask sends a request, and returns the answer if it's a yes.
func (c *client) ask(method, address string, more ...string) (*answer, error) {
	if err := c.send(method, address, more...); err != nil {
		return nil, err
	}
	for range maxPackets {
		b, err := c.r.Peek(1)
		if err != nil {
			return nil, fmt.Errorf("rtsp: %s: %w", method, err)
		}
		if b[0] == '$' {
			packet, err := c.packet()
			if err != nil {
				return nil, err
			}
			if len(c.early) < 1000 {
				c.early = append(c.early, packet)
			}
			continue
		}
		first, a, err := c.message()
		if err != nil {
			return nil, fmt.Errorf("rtsp: %s: %w", method, err)
		}
		version, rest, _ := strings.Cut(first, " ")
		if !strings.HasPrefix(version, "RTSP/1.") {
			continue // it asks us something
		}
		word, _, _ := strings.Cut(rest, " ")
		code, err := strconv.Atoi(word)
		switch {
		case err != nil:
			return nil, fmt.Errorf("rtsp: %s: it isn't an answer", method)
		case code == 401 || code == 403 || code == 407:
			return nil, ErrLogin
		case code < 200 || code > 299:
			return nil, &StatusError{method, code}
		}
		return a, nil
	}
	return nil, fmt.Errorf("rtsp: %s: no answer", method)
}

// message reads an answer, or something that the camera asks.
func (c *client) message() (first string, a *answer, err error) {
	a = &answer{head: map[string]string{}}
	for i := range maxLines + 1 {
		line, err := c.line()
		if err != nil {
			return "", nil, err
		}
		if i == 0 {
			first = line
			continue
		}
		if line == "" {
			n, _ := strconv.Atoi(a.head["content-length"])
			if n < 0 || n > maxBody {
				return "", nil, fmt.Errorf("an answer of %d bytes", n)
			}
			a.body = make([]byte, n)
			_, err := io.ReadFull(c.r, a.body)
			return first, a, err
		}
		if name, value, ok := strings.Cut(line, ":"); ok {
			if name = strings.ToLower(strings.TrimSpace(name)); a.head[name] == "" {
				a.head[name] = strings.TrimSpace(value)
			}
		}
	}
	return "", nil, errors.New("an answer without an end")
}

func (c *client) line() (string, error) {
	var b []byte
	for len(b) <= maxLine {
		next, err := c.r.ReadByte()
		if err != nil {
			return "", err
		}
		if next == '\n' {
			return string(bytes.TrimSuffix(b, []byte("\r"))), nil
		}
		b = append(b, next)
	}
	return "", errors.New("a line without an end")
}

// packet reads one that's between the messages: its channel, and then what's in it.
func (c *client) packet() ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(c.r, head[:]); err != nil {
		return nil, fmt.Errorf("rtsp: %w", err)
	}
	b := make([]byte, 1+int(binary.BigEndian.Uint16(head[2:])))
	b[0] = head[1]
	if _, err := io.ReadFull(c.r, b[1:]); err != nil {
		return nil, fmt.Errorf("rtsp: %w", err)
	}
	return b, nil
}

// picture waits for the first whole picture on a channel.
func (c *client) picture(channel byte, t *track) ([]byte, error) {
	u := newUnpacker(t)
	for range maxPackets {
		var packet []byte
		if len(c.early) > 0 {
			packet, c.early = c.early[0], c.early[1:]
		} else {
			b, err := c.r.Peek(1)
			if err != nil {
				return nil, fmt.Errorf("rtsp: the picture doesn't come: %w", err)
			}
			if b[0] != '$' {
				if _, _, err := c.message(); err != nil {
					return nil, fmt.Errorf("rtsp: the picture doesn't come: %w", err)
				}
				continue
			}
			if packet, err = c.packet(); err != nil {
				return nil, err
			}
		}
		if packet[0] != channel {
			continue
		}
		if whole, err := u.add(packet[1:]); err != nil || whole != nil {
			return whole, err
		}
	}
	return nil, errors.New("rtsp: it sends a lot, and no whole picture")
}

// end gives the stream back. The camera doesn't have to answer.
func (c *client) end(address string) {
	if c.beforeEnd != nil {
		c.beforeEnd()
	}
	_ = c.conn.SetDeadline(time.Now().Add(goodbye))
	if c.send("TEARDOWN", address) != nil {
		return
	}
	// Closing at once could throw away what we've sent, because there's more of the stream to read.
	for range maxPackets {
		b, err := c.r.Peek(1)
		if err != nil {
			return
		}
		if b[0] == '$' {
			if _, err := c.packet(); err != nil {
				return
			}
			continue
		}
		if _, _, err := c.message(); err != nil {
			return
		}
		return
	}
}

// channelOf returns the channel that the pictures come on.
func channelOf(transport string) (byte, error) {
	if !strings.Contains(strings.ToUpper(transport), "TCP") {
		return 0, errors.New("rtsp: it wants to send the stream some other way")
	}
	for part := range strings.SplitSeq(transport, ";") {
		if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(part)), "interleaved="); ok {
			first, _, _ := strings.Cut(v, "-")
			n, err := strconv.ParseUint(first, 10, 8)
			if err != nil {
				return 0, errors.New("rtsp: it names no channel")
			}
			return byte(n), nil
		}
	}
	return 0, nil // as asked
}

// inside returns an address that a camera names, as one of the camera that we're talking to: only what comes after the
// host counts.
func inside(own, base, named string) (string, error) {
	o, err := url.Parse(own)
	if err != nil {
		return "", fmt.Errorf("rtsp: %w", err)
	}
	if named != "" && named != "*" && !strings.Contains(named, "://") {
		// Cameras put these together as text, whatever the rules for relative addresses say.
		if !strings.HasSuffix(base, "/") && !strings.HasPrefix(named, "/") {
			base += "/"
		}
		named = base + named
	} else if named == "" || named == "*" {
		named = base
	}
	u, err := url.Parse(named)
	if err != nil || len(named) > 1024 {
		return "", errors.New("rtsp: it names an address that can't be one")
	}
	u.Scheme, u.Host, u.User, u.Fragment = o.Scheme, o.Host, nil, ""
	s := u.String()
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return "", errors.New("rtsp: it names an address that can't be one")
		}
	}
	return s, nil
}
