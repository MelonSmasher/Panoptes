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
