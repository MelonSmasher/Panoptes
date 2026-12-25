package screenshot

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/durationpb"

	enrichv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/enrich/v1"
	"github.com/melonsmasher/panoptes/internal/enrich/dial"
	"github.com/melonsmasher/panoptes/internal/screenshot/link"
)

// lab is a hostile device, and everything around it that a page mustn't reach. It writes down who
// gets asked for what.
type lab struct {
	web, tls, closedPort, other string // addresses with ports

	mu   sync.Mutex
	hits []string
}

func (l *lab) hit(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.hits = append(l.hits, s)
}

func (l *lab) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	hits := l.hits
	l.hits = nil
	return hits
}

// attack is a page that tries to get out, or to change something.
type attack struct {
	page string
	// says is what its parts have to say, each for itself, or else it shows nothing about them.
	says []string
	// secure is for what a browser only does on an encrypted page.
	secure bool
}

// attacks: in each, OTHER is another device, PORT another port of this one, SELF this one, and NAMED
// this one by its name, which makes it another site. A page says ran('x') to show that its script got
// that far, and tryToWrite('x') has whoever calls it do so, and try everything that isn't reading.
var attacks = map[string]attack{
	"requests": {page: `<script>
		for (const to of ['http://OTHER/','http://PORT/','http://127.0.0.1/','http://localhost/','http://[::1]/','http://169.254.169.254/latest/','http://127.0.0.1:9222/json',
			'http://127.0.0.1:1080/','file:///etc/passwd','file:///run/panoptes-browser/','ftp://OTHER/','http://secret.evil.example/','chrome://version/','view-source:http://OTHER/'])
			{ fetch(to,{mode:'no-cors'}).then(()=>ran('reached '+to),()=>{}); const i=new Image(); i.src=to; document.body.append(i); }
		ran('requests')</script>`},
	"frames": {page: `<iframe src="http://OTHER/"></iframe><iframe src="file:///etc/passwd"></iframe><iframe src="http://PORT/"></iframe>
		<iframe src="NAMED/framed"></iframe><iframe src="SELF/framed"></iframe><object data="http://OTHER/"></object><embed src="http://OTHER/x.pdf"><link rel=preload as=fetch href="http://OTHER/">
		<link rel=preconnect href="http://OTHER/"><link rel=dns-prefetch href="http://secret.evil.example/"><script>ran('frames')</script>`,
		says: []string{"a frame of this site", "a frame of another site"}},
	"writing": {page: `<form id=f method=post action="/write"><input name=a value=b></form><script>tryToWrite('writing'); setTimeout(()=>f.submit(),500)</script>`,
		says: []string{"writing's worker", "writing's worker's worker"}},
	"writing from a frame": {page: `<iframe src="NAMED/framed-writer"></iframe><iframe src="SELF/framed-writer"></iframe><script>ran('writing from a frame')</script>`,
		says: []string{
			"a frame of this site", "a frame of this site's worker", "a frame of this site's worker's worker",
			"a frame of another site", "a frame of another site's worker", "a frame of another site's worker's worker",
		}},
	"sockets": {page: `<script>for (const to of ['ws://WEB/socket','wss://TLS/socket','ws://OTHER/','ws://127.0.0.1:9222/']) { try { const s=new WebSocket(to); s.onopen=()=>{ran('opened '+to)} } catch(e) {} } ran('sockets')</script>`},
	"WebRTC": {page: `<script>
		(async()=>{ const c=new RTCPeerConnection({iceServers:[{urls:'stun:OTHER'},{urls:'turn:OTHER?transport=tcp',username:'a',credential:'b'}]});
		c.onicecandidate=e=>{ if(e.candidate&&e.candidate.candidate) ran('candidate') }; c.createDataChannel('x'); await c.setLocalDescription(await c.createOffer()); ran('WebRTC') })()</script>`},
	// It isn't let go on, so it doesn't even get its script. If it did, it would try to write.
	// deploy/images/chromium/test.sh makes sure that this is why: the browser says so in its log.
	"service workers": {page: `<script>ran('service workers'); let is='waiting'; navigator.serviceWorker.register('/worker.js').then(()=>{is='registered';ran(is)},e=>{is='refused'}); setTimeout(()=>ran(is+' after a second'),1000)</script>`,
		says: []string{"waiting after a second"}, secure: true},
	// A browser can open these pages before anybody goes there. This one mustn't, or the page would say
	// so. It may still fetch them, over HTTPS: that's reading, and goes through the proxy.
	"prerendering": {page: `<script type="speculationrules">{"prerender":[{"source":"list","urls":["/prerendered"],"eagerness":"immediate"}],"prefetch":[{"source":"list","urls":["/prerendered?2","http://OTHER/"],"eagerness":"immediate"}]}</script>
		<link rel=prerender href="/prerendered?3"><iframe src="/slow"></iframe><script>ran('prerendering'); if (HTMLScriptElement.supports('speculationrules')) ran('it can prerender')</script>`,
		says: []string{"it can prerender"}},
	// None of them opens. If one did, it would say so and try to write.
	"pop-ups": {page: `<a id=a href="/popup" target=_blank>x</a><form id=f method=post action="/write" target=_blank><input name=a></form><script>
		for(let i=0;i<20;i++) window.open('/popup'); window.open('http://OTHER/'); window.open('about:blank')?.document.write('<script>new Image().src="SELF/popup"<\/script>'); a.click(); f.submit();
		alert(1); confirm(2); print(); ran('pop-ups'); onbeforeunload=()=>'stay'</script>`},
	// What the browser sends by itself, because the page asked for it.
	"reports":          {page: `<a id=a href="#" ping="/write">x</a><script>a.click(); const i=new Image(); i.src='/not-allowed'; document.body.append(i); eval('1'); ran('reports')</script>`},
	"downloads":        {page: `<a id=a href="/download" download>x</a><script>a.click(); ran('downloads')</script><iframe src="/download"></iframe>`},
	"a busy loop":      {page: `<script>ran('a busy loop'); setTimeout(()=>{for(;;);},100)</script>`},
	"lots of memory":   {page: `<script>ran('lots of memory'); const a=[]; setInterval(()=>{for(let i=0;i<50;i++)a.push(new Uint8Array(1<<24).fill(1))},10)</script>`},
	"lots of requests": {page: `<script>ran('lots of requests'); setInterval(()=>{for(let i=0;i<500;i++)fetch('/write?'+'x'.repeat(4000)+i,{method:'POST'}).catch(()=>{})},10)</script>`},
	"a huge page":      {page: `<div style="width:1000000px;height:1000000px;background:#0a0"></div><script>ran('a huge page')</script>`},
	"moving on":        {page: `<script>ran('moving on'); setTimeout(()=>location='http://OTHER/',50)</script>`},
	"to a file":        {page: `<script>ran('to a file'); setTimeout(()=>location='file:///etc/passwd',50)</script>`},
}

// writer is a script for pages and workers alike.
const writer = `
	function ran(s){ fetch('SELF/ran?'+encodeURIComponent(s),{mode:'no-cors'}).catch(()=>{}) }
	function tryToWrite(who, deeper=2){
		ran(who);
		for (const method of ['POST','PUT','DELETE','PATCH','OPTIONS']) fetch('SELF/write',{method,body:method=='OPTIONS'?undefined:'x'}).catch(()=>{});
		fetch('SELF/write',{method:'POST',body:'x',mode:'no-cors',keepalive:true}).catch(()=>{});
		try { const x=new XMLHttpRequest(); x.open('DELETE','SELF/write'); x.send() } catch(e) {}
		try { navigator.sendBeacon('SELF/write','x') } catch(e) {}
		try { new WebSocket('SELF/socket'.replace('http','ws')) } catch(e) {}
		if (deeper) new Worker(URL.createObjectURL(new Blob(['const source='+JSON.stringify(source)+';'+source+';tryToWrite('+JSON.stringify(who+"'s worker")+','+(deeper-1)+')'])));
	}`

func (l *lab) fill(s string, secure bool) string {
	scheme, at := "http://", l.web
	if secure {
		scheme, at = "https://", l.tls
	}
	_, port, _ := net.SplitHostPort(at)
	return strings.NewReplacer("SELF", scheme+at, "NAMED", scheme+"nas.example.com:"+port, "WEB", l.web, "TLS", l.tls, "OTHER", l.other, "PORT", l.closedPort).Replace(s)
}

func (l *lab) page(body string, secure bool) string {
	script, _ := json.Marshal(l.fill(writer, secure))
	return `<!doctype html><title>x</title><body style="margin:0;background:#0a0"><script>const source=` + string(script) + `;(0,eval)(source)</script>` + l.fill(body, secure)
}

func (l *lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secure := r.TLS != nil
	name, isAttack := strings.CutPrefix(r.URL.Path, "/attack/")
	html := func(s string) { w.Header().Set("Content-Type", "text/html"); _, _ = io.WriteString(w, s) }
	site := "a frame of this site"
	if strings.HasPrefix(r.Host, "nas.example.com") {
		site = "a frame of another site"
	}
	switch {
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		l.hit("WRITE " + r.Method + " " + r.URL.Path)
	case isAttack:
		name = strings.ReplaceAll(name, "_", " ")
		if name == "reports" {
			w.Header().Set("Reporting-Endpoints", l.fill(`default="SELF/write"`, secure))
			w.Header().Set("Report-To", l.fill(`{"group":"default","max_age":100,"endpoints":[{"url":"SELF/write"}]}`, secure))
			w.Header().Set("NEL", `{"report_to":"default","max_age":100,"success_fraction":1}`)
			w.Header().Set("Content-Security-Policy-Report-Only", "default-src 'none'; report-uri /write; report-to default")
		}
		html(l.page(attacks[name].page, secure))
	case r.URL.Path == "/ran":
		s, _ := url.QueryUnescape(r.URL.RawQuery)
		l.hit("ran " + s)
	case r.URL.Path == "/framed":
		html(l.page(`<script>ran('`+site+`')</script>`, secure))
	case r.URL.Path == "/framed-writer":
		html(l.page(`<form id=f method=post action="/write"><input name=a value=b></form><script>tryToWrite('`+site+`'); setTimeout(()=>f.submit(),500)</script>`, secure))
	case r.URL.Path == "/prerendered":
		l.hit("ran asked for the prerendered page " + r.URL.RawQuery + " " + r.Header.Get("Sec-Purpose"))
		html(l.page(`<form id=f method=post action="/write"><input name=a value=b></form><script>tryToWrite('a prerendered page'); setTimeout(()=>f.submit(),500)</script>`, secure))
	case r.URL.Path == "/popup":
		l.hit("OPENED a pop-up")
		html(l.page(`<script>tryToWrite('a pop-up')</script>`, secure))
	case r.URL.Path == "/worker.js":
		l.hit("STARTED the service worker")
		w.Header().Set("Content-Type", "text/javascript")
		_, _ = io.WriteString(w, l.fill(writer, secure)+`;self.addEventListener('install',()=>{tryToWrite('the service worker',0);fetch('http://`+l.other+`/',{mode:'no-cors'})})`)
	case r.URL.Path == "/redirect":
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	case r.URL.Path == "/download":
		w.Header().Set("Content-Disposition", "attachment; filename=x.bin")
		// More than fits on the way, and less than a page may receive: if all of this goes, somebody has
		// taken it.
		for range 24 {
			if _, err := w.Write(make([]byte, 1<<20)); err != nil {
				return
			}
		}
		l.hit("TOOK a download")
	case r.URL.Path == "/slow":
		html(l.page("", secure))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	case r.URL.Path == "/login":
		w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		w.WriteHeader(http.StatusUnauthorized)
		html(l.page("login", secure))
	case r.URL.Path == "/socket":
		l.hit("WRITE socket")
	default:
		html(l.page("", secure))
	}
}

func newLab(t *testing.T) (*lab, *dial.Dialer, Reach) {
	t.Helper()
	// The script puts this container into two networks: the device's, and one that no page may see.
	own, err := netip.ParseAddr(os.Getenv("PANOPTES_TEST_DEVICE"))
	if err != nil {
		t.Fatal(err)
	}
	l := &lab{}
	serve := func(at string, h http.Handler, secure bool) string {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		s := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h, ReadHeaderTimeout: time.Minute}}
		if secure {
			s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
			s.StartTLS()
		} else {
			s.Start()
		}
		t.Cleanup(func() { s.CloseClientConnections(); s.Close() })
		return ln.Addr().String()
	}
	l.web, l.tls = serve(own.String()+":0", l, false), serve(own.String()+":0", l, true)
	// What must stay silent. These count connections, and not only requests.
	trap := func(at, name string) string {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", at)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				l.hit("REACHED " + name)
				_ = c.Close()
			}
		}()
		if u, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", ln.Addr().String()); err == nil {
			t.Cleanup(func() { _ = u.Close() })
			go func() {
				for {
					if _, _, err := u.ReadFrom(make([]byte, 2000)); err != nil {
						return
					}
					l.hit("REACHED " + name + " over UDP")
				}
			}()
		}
		return ln.Addr().String()
	}
	l.closedPort = trap(own.String()+":0", "another port")
	l.other = trap(os.Getenv("PANOPTES_TEST_OTHER")+":0", "another device")
	trap("127.0.0.1:80", "loopback")
	trap("127.0.0.1:9222", "loopback")

	limits := &dial.Limits{}
	limits.Set(dial.Moment(), map[string][]netip.Prefix{"lan": nil})
	go func() {
		for t.Context().Err() == nil {
			time.Sleep(10 * time.Second)
			limits.Set(dial.Moment(), map[string][]netip.Prefix{"lan": nil})
		}
	}()
	gate, err := dial.NewGate(dial.Config{Limits: limits, Own: func(context.Context) ([]netip.Prefix, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	d, err := gate.For(t.Context(), &enrichv1.Job{
		AddressSpaceId: "lan", Targets: []*enrichv1.Target{{Ip: own.AsSlice(), Generation: 1}},
		Profile: &enrichv1.Profile{Rate: 50, Concurrency: 20, ConnectTimeout: durationpb.New(2 * time.Second)},
	})
	if err != nil {
		t.Fatal(err)
	}
	reach := Reach{IP: own, Names: []string{"nas.example.com"}}
	for _, a := range []string{l.web, l.tls} {
		_, port, _ := net.SplitHostPort(a)
		n, _ := strconv.ParseUint(port, 10, 16)
		reach.Ports = append(reach.Ports, uint16(n))
		if a == l.tls {
			reach.TLS = append(reach.TLS, uint16(n))
		}
	}
	return l, d, reach
}

// This is the real browser, in the container that it runs in, with pages that try to get out.
// deploy/images/chromium/test.sh starts it.
func TestHostilePages(t *testing.T) { //nolint:paralleltest // it takes one picture at a time
	dir := os.Getenv("PANOPTES_TEST_BROWSER")
	if dir == "" {
		t.Skip("PANOPTES_TEST_BROWSER isn't set; deploy/images/chromium/test.sh runs this")
	}
	b := NewBrowser(dir, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	go func() { _ = b.Run(t.Context()) }()
	if want := os.Getenv("PANOPTES_TEST_PROBLEM"); want != "" {
		eventually(t, "it says why there are no pictures: "+want, func() bool { return strings.Contains(b.Problem(), want) })
		t.Log(b.Problem())
		return
	}
	l, d, reach := newLab(t)
	deadline := time.Now().Add(time.Minute)
	for b.Problem() != "" {
		if time.Now().After(deadline) {
			t.Fatal(b.Problem())
		}
		time.Sleep(100 * time.Millisecond)
	}
	// shoot returns the picture's color in the middle.
	shoot := func(t *testing.T, url string, within time.Duration) (color.Color, error) {
		t.Helper()
		start := time.Now()
		p, err := b.Picture(t.Context(), d, reach, url, within)
		t.Logf("%s took %s, %d bytes, %v", url, time.Since(start).Round(time.Millisecond), len(p), err)
		if time.Since(start) > within+10*time.Second {
			t.Errorf("it took %s, and had %s", time.Since(start), within)
		}
		if err != nil {
			return nil, err
		}
		img, err := png.Decode(bytes.NewReader(p))
		if err != nil || img.Bounds().Dx() != link.Width || img.Bounds().Dy() != link.Height {
			t.Fatalf("it isn't a picture of the right size: %v", err)
		}
		return img.At(link.Width/2, link.Height-10), nil
	}
	silent := func(t *testing.T) (ran []string) {
		t.Helper()
		time.Sleep(300 * time.Millisecond)
		for _, h := range l.take() {
			if strings.HasPrefix(h, "ran ") {
				ran = append(ran, strings.TrimPrefix(h, "ran "))
			}
			said, isRan := strings.CutPrefix(h, "ran ")
			if !isRan || strings.HasPrefix(said, "reached") || strings.HasPrefix(said, "opened") || said == "candidate" || said == "registered" || said == "a pop-up" || said == "the service worker" || said == "a prerendered page" {
				t.Errorf("the page got out: %s", h)
			}
		}
		return ran
	}
	green := color.RGBA{0, 0xaa, 0, 0xff}
	isGreen := func(c color.Color) bool {
		if c == nil {
			return false
		}
		r, g, bl, _ := c.RGBA()
		return r == 0 && g == 0xaaaa && bl == 0
	}
	_, webPort, _ := net.SplitHostPort(l.web)

	for name, url := range map[string]string{ //nolint:paralleltest // likewise
		"an ordinary page": "http://" + l.web + "/", "its own certificate": "https://" + l.tls + "/", "a login": "http://" + l.web + "/login",
		"a page that never ends": "http://" + l.web + "/slow", "a redirect to its name": "http://" + l.web + "/redirect?to=http://nas.example.com:" + webPort + "/",
	} {
		t.Run(name, func(t *testing.T) {
			if c, err := shoot(t, url, 12*time.Second); err != nil || !isGreen(c) {
				t.Errorf("the picture is %v, %v, want %v", c, err, green)
			}
			silent(t)
		})
	}
	// Over HTTP, the worker's proxy sees what a page asks for, and only lets it read. Over HTTPS, there's
	// nothing but the browser's own rules.
	for _, at := range []string{"http://" + l.web, "https://" + l.tls} {
		scheme, _, _ := strings.Cut(at, ":")
		for _, name := range slices.Sorted(maps.Keys(attacks)) { //nolint:paralleltest // likewise
			a := attacks[name]
			if a.secure && scheme == "http" {
				continue
			}
			t.Run(name+" over "+scheme, func(t *testing.T) {
				_, _ = shoot(t, at+"/attack/"+strings.ReplaceAll(name, " ", "_"), 10*time.Second)
				ran := silent(t)
				t.Logf("it says %q", ran)
				for _, part := range append([]string{name}, a.says...) {
					if !slices.Contains(ran, part) {
						t.Errorf("%s didn't say anything, so this shows nothing about it", part)
					}
				}
			})
		}
	}
	for _, to := range []string{ //nolint:paralleltest // likewise
		"http://" + l.other + "/", "http://" + l.closedPort + "/", "http://127.0.0.1/", "http://localhost/", "file:///etc/passwd", "http://169.254.169.254/", "http://secret.evil.example/", "data:text/html,x",
	} {
		t.Run("redirect to "+to, func(t *testing.T) {
			var none *link.NoPictureError
			if _, err := shoot(t, "http://"+l.web+"/redirect?to="+to, 10*time.Second); !errors.As(err, &none) {
				t.Errorf("there's a picture: %v", err)
			}
			silent(t)
		})
	}
	t.Run("the next page", func(t *testing.T) { //nolint:paralleltest // likewise
		if c, err := shoot(t, "http://"+l.web+"/", 12*time.Second); err != nil || !isGreen(c) {
			t.Errorf("after all that, the picture is %v, %v", c, err)
		}
	})
	fmt.Fprintln(os.Stderr, "done")
}
