// Package link is what the worker and its browser say to each other.
//
// The browser runs in a container without a network. The worker listens on two Unix sockets in a
// directory that the browser can't write to. On one of them the browser asks for work. The other
// is its only way to a web page: a SOCKS5 proxy that connects to nothing but the devices of the
// job that a picture is for.
//
// Hostile pages run in the browser, so the worker believes nothing that it says, and limits all of
// it.
package link

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// The names of the sockets in their directory.
const (
	WorkSocket  = "work.sock"
	ProxySocket = "proxy.sock"
)

// Version goes up when an older worker or browser wouldn't understand the other any more.
const Version = 1

const (
	// Width and Height are the size of a picture.
	Width, Height = 1280, 800
	// MaxPicture is how big one can be, as a PNG.
	MaxPicture = 8 << 20
	// maxLine is how long a message can be.
	maxLine = 8 << 10
	// MaxTime is the longest that a picture may take.
	MaxTime = 60 * time.Second
)

// Hello is the first thing that a browser says.
type Hello struct {
	Version int `json:"version"`
	// Problem is why it can't take pictures. Empty if it can.
	Problem string `json:"problem,omitempty"`
}

// Request asks for a picture of a page.
type Request struct {
	URL string `json:"url"`
	// Millis is how long it may take.
	Millis int64 `json:"millis"`
}

// Reply says what became of it. If there's a picture, Size bytes of PNG follow.
type Reply struct {
	Size int `json:"size,omitempty"`
	// Problem is why there's no picture.
	Problem string `json:"problem,omitempty"`
}

// Send writes a message.
func Send(w io.Writer, m any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	if len(b) >= maxLine {
		return errors.New("link: the message is too long")
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Reader returns what Receive reads from.
func Reader(r io.Reader) *bufio.Reader { return bufio.NewReaderSize(r, maxLine) }

// Receive reads a message.
func Receive(r *bufio.Reader, m any) error {
	line, err := r.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return errors.New("link: the message is too long")
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(line, m); err != nil {
		return fmt.Errorf("link: %w", err)
	}
	return nil
}

// ReceivePicture reads a reply, and the picture if there's one.
func ReceivePicture(r *bufio.Reader) ([]byte, error) {
	var reply Reply
	if err := Receive(r, &reply); err != nil {
		return nil, err
	}
	switch {
	case reply.Problem != "":
		return nil, &NoPictureError{reply.Problem}
	case reply.Size <= 0 || reply.Size > MaxPicture:
		return nil, fmt.Errorf("link: a picture of %d bytes", reply.Size)
	}
	b := make([]byte, reply.Size)
	_, err := io.ReadFull(r, b)
	return b, err
}

// NoPictureError is the browser's reason for not having a picture. It's only for the log, and can
// say anything.
type NoPictureError struct{ Problem string }

func (e *NoPictureError) Error() string { return fmt.Sprintf("there's no picture: %.300q", e.Problem) }
