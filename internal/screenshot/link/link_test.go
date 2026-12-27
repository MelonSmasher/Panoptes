package link

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestMessages(t *testing.T) {
	t.Parallel()
	var b bytes.Buffer
	if err := errors.Join(Send(&b, Hello{Version: 1}), Send(&b, Request{URL: "http://192.0.2.1/", Millis: 5}), Send(&b, Reply{Size: 3})); err != nil {
		t.Fatal(err)
	}
	b.WriteString("PNG")
	r := Reader(&b)
	var h Hello
	var q Request
	if err := errors.Join(Receive(r, &h), Receive(r, &q)); err != nil || h.Version != 1 || q.URL != "http://192.0.2.1/" || q.Millis != 5 {
		t.Errorf("got %+v and %+v, %v", h, q, err)
	}
	if p, err := ReceivePicture(r); err != nil || string(p) != "PNG" {
		t.Errorf("the picture is %q, %v", p, err)
	}
}

func TestWhatABrowserCouldSay(t *testing.T) {
	t.Parallel()
	for what, s := range map[string]string{
		"nothing": "", "no JSON": "x\n", "a long line": strings.Repeat("x", 1<<20) + "\n", "no size": "{}\n", "a negative size": `{"size":-1}` + "\n",
		"too much": `{"size":999999999999}` + "\n", "less than it said": `{"size":5}` + "\nPNG", "a problem": `{"problem":"x","size":3}` + "\nPNG",
	} {
		if p, err := ReceivePicture(Reader(strings.NewReader(s))); err == nil {
			t.Errorf("%s: got %q", what, p)
		}
	}
	if err := Send(&bytes.Buffer{}, Request{URL: strings.Repeat("x", maxLine)}); err == nil {
		t.Error("a message was sent that can't be received")
	}
	if e := (&NoPictureError{"a\nb" + strings.Repeat("x", 1000)}).Error(); strings.Contains(e, "\n") || len(e) > 400 {
		t.Errorf("the log would get %q", e)
	}
}

func FuzzReceivePicture(f *testing.F) {
	f.Add([]byte("{\"size\":3}\nPNG"))
	f.Add([]byte("{\"problem\":\"timed out\"}\n"))
	f.Add([]byte("{\"size\":-1}\n"))
	f.Add([]byte("{\"size\":999999999}\n"))
	f.Add([]byte(strings.Repeat("a", maxLine+10) + "\n"))
	f.Add([]byte("{}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p1, err1 := ReceivePicture(Reader(bytes.NewReader(data)))
		p2, err2 := ReceivePicture(Reader(bytes.NewReader(data)))
		if (err1 == nil) != (err2 == nil) || !bytes.Equal(p1, p2) {
			t.Fatalf("nondeterministic ReceivePicture: %v vs %v", err1, err2)
		}
		if err1 != nil {
			var np *NoPictureError
			if errors.As(err1, &np) {
				if msg := np.Error(); strings.ContainsAny(msg, "\r\n") || len(msg) > 1300 {
					t.Errorf("unsafe NoPictureError: %q", msg)
				}
			}
			return
		}
		if len(p1) <= 0 || len(p1) > MaxPicture {
			t.Fatalf("picture size out of bounds: %d", len(p1))
		}
		// Round-trip: Send Reply + payload -> ReceivePicture returns the same bytes.
		var buf bytes.Buffer
		if err := Send(&buf, Reply{Size: len(p1)}); err != nil {
			t.Fatalf("Send failed: %v", err)
		}
		buf.Write(p1)
		back, err := ReceivePicture(Reader(&buf))
		if err != nil || !bytes.Equal(back, p1) {
			t.Fatalf("round-trip failed: err=%v, equal=%v", err, bytes.Equal(back, p1))
		}
	})
}
