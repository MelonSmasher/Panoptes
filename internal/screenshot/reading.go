package screenshot

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"regexp"
	"strings"
)

// maxHead is how long a request may be, up to the empty line behind its headers.
const maxHead = 64 << 10

var errWriting = errors.New("a page can only read")

// onlyReading passes on what a browser asks a web server for, until it asks for something else than
// reading a page. The browser has that rule for itself. This is for what doesn't go by it, as long
// as it isn't encrypted: secure says that the server speaks TLS, and then nobody here can look into it.
//
// Nothing that comes in goes out as it is. Web servers don't agree on where a request ends if it's
// written in an odd way, and one that's hidden in another would get through. So every request is written
// anew from what was understood. One that could be understood in two ways is refused.
func onlyReading(to io.Writer, from io.Reader, secure bool) error {
	r := bufio.NewReader(from)
	if secure {
		if hello, err := r.Peek(6); err == nil && isHello(hello) {
			_, err := io.Copy(to, r)
			return err
		}
	}
	for {
		q, err := readRequest(r)
		if err != nil {
			return err
		}
		if _, err := to.Write(q); err != nil {
			return err
		}
	}
}

// isHello reports whether a connection starts like one with TLS: a record with a ClientHello.
func isHello(b []byte) bool { return b[0] == 0x16 && b[1] == 3 && b[5] == 1 }

var (
	requestLine = regexp.MustCompile(`^(GET|HEAD) (/[!-~]*) HTTP/1\.1$`)
	hostValue   = regexp.MustCompile(`^[A-Za-z0-9._:\[\]-]{1,255}$`)
	// headerLine has neither control characters nor anything but ASCII. Some servers take those for the
	// end of a line.
	headerLine = regexp.MustCompile("^([A-Za-z0-9!#$%&'*+.^_`|~-]+): *([ -~]*)$")
)

// writes are the headers that no request has that only reads. They say that there's more to come, that
// it isn't about HTTP any more, or that the method is another one.
var writes = map[string]bool{
	"content-length": true, "transfer-encoding": true, "trailer": true, "te": true, "expect": true, "upgrade": true, "http2-settings": true,
	"x-http-method": true, "x-http-method-override": true, "x-method-override": true,
}

// readRequest reads a request that only reads, and returns it written in the plainest way.
func readRequest(r *bufio.Reader) ([]byte, error) {
	left := maxHead
	first, err := readLine(r, &left)
	if err != nil {
		return nil, err
	}
	if !requestLine.Match(first) {
		return nil, errWriting
	}
	host := ""
	var rest strings.Builder
	for {
		line, err := readLine(r, &left)
		if err != nil {
			return nil, err
		}
		if len(line) == 0 {
			break
		}
		ascii := bytes.Map(func(c rune) rune {
			if c > '~' {
				return '?'
			}
			return c
		}, line)
		m := headerLine.FindSubmatch(ascii)
		if m == nil {
			return nil, errWriting
		}
		name, value := string(m[1]), strings.TrimRight(string(m[2]), " ")
		switch lower := strings.ToLower(name); {
		case writes[lower]:
			return nil, errWriting
		case lower == "host":
			if host != "" || !hostValue.MatchString(value) {
				return nil, errWriting
			}
			host = value
			continue
		case !bytes.Equal(ascii, line):
			continue // a cookie with other letters in it, say. The page does without.
		case lower == "connection":
			// Anything else in there names headers that a server leaves out.
			if value = strings.ToLower(value); value != "keep-alive" && value != "close" {
				return nil, errWriting
			}
		case lower == "keep-alive", strings.HasPrefix(lower, "proxy-"), strings.Contains(lower, "_"):
			continue // the last ones are the same as others with a dash, for some servers
		}
		rest.WriteString(name + ": " + value + "\r\n")
	}
	if host == "" {
		return nil, errWriting
	}
	return []byte(string(first) + "\r\nHost: " + host + "\r\n" + rest.String() + "\r\n"), nil
}

// readLine returns the next line without its end, which has to be the one that everybody knows.
func readLine(r *bufio.Reader, left *int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		if *left -= len(part); *left < 0 {
			return nil, errWriting
		}
		if line = append(line, part...); err == nil {
			break
		}
	}
	line, ok := bytes.CutSuffix(line, []byte("\r\n"))
	if !ok || bytes.ContainsAny(line, "\r\x00") {
		return nil, errWriting
	}
	return line, nil
}
