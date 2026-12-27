package technologies

import (
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// cpu returns how long the processor was busy with something. That's the same on a machine that's full.
func cpu(t *testing.T, f func()) time.Duration {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	now := func() time.Duration {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &u); err != nil {
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	start := now()
	f()
	return now() - start
}

// most is how long the processor may be busy with one page, whatever is on it. The worst one here takes 50 ms, and ten times that with the
// race detector.
const most = 3 * time.Second

// A page can be made to keep a careless reader busy: with much of everything, with what's almost something, and with all the words that the
// patterns wait for.
func TestHostilePages(t *testing.T) {
	t.Parallel()
	var words []string
	for _, one := range Default().list {
		for _, p := range one.files {
			words = append(words, p.words...)
		}
		for _, g := range one.Signs {
			for _, p := range []*pattern{g.Script, g.HTML} {
				if p != nil {
					words = append(words, p.words...)
				}
			}
		}
	}
	var each strings.Builder // as many of the words as an address has room for, and other ones in each
	for i, n := 0, 0; i < 3*maxAddresses; i++ {
		at := fmt.Sprintf("/%d", i)
		for ; len(at) < maxAddress; n++ {
			at += words[n%len(words)] + "/"
		}
		fmt.Fprintf(&each, `<script src="%s"></script><link rel="stylesheet" href="%s">`, at, at+"x")
	}
	long := strings.Repeat("a", 2000)
	numbered := func(n int, format string) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format, i)
		}
		return b.String()
	}
	for name, page := range map[string]string{
		"nothing but tags":         strings.Repeat("<script src=a>", 100_000),
		"a tag that doesn't end":   "<script " + strings.Repeat("a=b ", 100_000),
		"long addresses":           numbered(400, `<script src="/%d`+long+`"></script>`),
		"one long address":         `<script src="/` + strings.Repeat("jquery-1.", 50_000) + `"></script>`,
		"almost a library":         numbered(4000, `<script src="/%d/jquery-3.6.0.min.min.min.min.min.min.min.min.min.min.min.min.x"></script>`),
		"many numbers":             numbered(1000, `<script src="/jquery-%d`+strings.Repeat(".1", 140)+`"></script>`),
		"many folders":             numbered(1000, `<script src="/%d/jquery/3.6.0/`+strings.Repeat("a/", 140)+`"></script>`),
		"every word, in addresses": each.String(),
		"every word, on the page":  strings.Repeat(strings.Join(words, " "), 100),
		"almost an attribute":      strings.Repeat(`<a ng-version="`, 10_000),
		"many generators":          strings.Repeat(`<meta name=generator content="WordPress `+strings.Repeat("6", 1000)+`">`, 500),
	} {
		var got int
		took := cpu(t, func() {
			h := http.Header{"X-Powered-By": {strings.Repeat("PHP/", 15_000)}}
			for range 5000 {
				h.Add("Set-Cookie", strings.Repeat("x", 1000)+"=1")
			}
			got = len(Default().Of(&Page{Title: strings.Repeat("a", 100_000), HTML: page, Header: h}))
		})
		t.Logf("%s: %v, %d found", name, took, got)
		if took > most {
			t.Errorf("%s: it took %v of the processor's time", name, took)
		}
	}
}
