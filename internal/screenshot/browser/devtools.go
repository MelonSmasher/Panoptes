package browser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
)

// maxMessage is how long one message from Chromium can be. The longest has a picture in it.
const maxMessage = 16 << 20

// devtools speaks Chromium's DevTools protocol over a pair of pipes. A port would do as well, but
// then every page could try to reach it.
type devtools struct {
	// writes are for the one goroutine that writes. Chromium can stop reading at any time, and then
	// that hangs until the pipe is closed. Nobody else may wait for it longer than they want to.
	writes chan []byte
	// gone is closed once nothing comes back any more.
	gone chan struct{}

	mu      sync.Mutex
	next    int
	waiting map[int]chan answer
	err     error
	events  chan event
}

type answer struct {
	Result json.RawMessage
	Error  *struct{ Message string }
}

type event struct {
	Method    string
	SessionID string `json:"sessionId"`
	Params    json.RawMessage
}

func newDevtools(in io.Reader, out io.Writer) *devtools {
	d := &devtools{writes: make(chan []byte), gone: make(chan struct{}), waiting: map[int]chan answer{}, events: make(chan event, 256)}
	go d.write(out)
	go d.read(in)
	return d
}

// write goes on until nothing comes back any more. After a failure, it only takes what it gets, so
// that nobody waits. Their calls end with the browser.
func (d *devtools) write(out io.Writer) {
	broken := false
	for {
		select {
		case b := <-d.writes:
			if !broken {
				_, err := out.Write(b)
				broken = err != nil
			}
		case <-d.gone:
			return
		}
	}
}

func (d *devtools) read(in io.Reader) {
	s := bufio.NewScanner(in)
	s.Buffer(make([]byte, 64<<10), maxMessage)
	s.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		if i := bytes.IndexByte(data, 0); i >= 0 {
			return i + 1, data[:i], nil
		}
		if atEOF {
			return len(data), nil, io.EOF
		}
		return 0, nil, nil
	})
	for s.Scan() {
		var m struct {
			ID int
			answer
			event
		}
		if json.Unmarshal(s.Bytes(), &m) != nil {
			continue
		}
		if m.ID == 0 {
			select {
			case d.events <- m.event:
			default: // a page that makes this many isn't worth waiting for
			}
			continue
		}
		d.mu.Lock()
		if c := d.waiting[m.ID]; c != nil {
			delete(d.waiting, m.ID)
			c <- m.answer
		}
		d.mu.Unlock()
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.err = errors.New("the browser has stopped")
	if err := s.Err(); err != nil {
		d.err = fmt.Errorf("the browser has stopped: %w", err)
	}
	for id, c := range d.waiting {
		delete(d.waiting, id)
		close(c)
	}
	close(d.events)
	close(d.gone)
}

// call makes a call, and puts the result into result unless that's nil. session is "" for the
// browser itself. It never takes longer than ctx, whatever the browser does.
func (d *devtools) call(ctx context.Context, session, method string, params, result any) error {
	if params == nil {
		params = struct{}{}
	}
	c := make(chan answer, 1)
	d.mu.Lock()
	if d.err != nil {
		d.mu.Unlock()
		return d.err
	}
	d.next++
	id := d.next
	d.waiting[id] = c
	d.mu.Unlock()
	forget := func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		delete(d.waiting, id)
	}
	b, err := json.Marshal(struct {
		ID        int    `json:"id"`
		SessionID string `json:"sessionId,omitempty"`
		Method    string `json:"method"`
		Params    any    `json:"params"`
	}{id, session, method, params})
	if err != nil {
		forget()
		return fmt.Errorf("%s: %w", method, err)
	}
	select {
	case d.writes <- append(b, 0):
	case <-d.gone:
		return fmt.Errorf("%s: the browser has stopped", method)
	case <-ctx.Done():
		forget()
		return fmt.Errorf("%s: %w", method, ctx.Err())
	}
	select {
	case a, ok := <-c:
		switch {
		case !ok:
			return fmt.Errorf("%s: the browser has stopped", method)
		case a.Error != nil:
			return fmt.Errorf("%s: %s", method, a.Error.Message)
		case result != nil:
			return json.Unmarshal(a.Result, result)
		}
		return nil
	case <-ctx.Done():
		forget()
		return fmt.Errorf("%s: %w", method, ctx.Err())
	}
}
