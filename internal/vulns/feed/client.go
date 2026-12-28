package feed

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Where the data comes from. Nothing else is ever asked.
const (
	nvdURL     = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	kevURL     = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	supportURL = "https://endoflife.date/api/v1/products/full"
	epssURL    = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	debianURL  = "https://security-tracker.debian.org/tracker/data/json"
	ubuntuURL  = "https://security-metadata.canonical.com/oval"
)

const (
	// PageSize is how many records the NVD gives in one answer, at most.
	PageSize = 2000
	// MaxWindow is the longest time between two changes that one question can cover.
	MaxWindow = 120 * 24 * time.Hour

	maxPage            = 512 << 20 // of the NVD; most have about 20 MB
	maxKEV             = 64 << 20
	maxEPSS            = 64 << 20 // compressed
	maxEPSSPlain       = 1 << 30
	maxDebian          = 128 << 20 // compressed (~18 MB real)
	maxDebianPlain     = 512 << 20 // uncompressed (~105 MB real)
	maxUbuntuOVAL      = 64 << 20  // compressed per release (7-15 MB real)
	maxUbuntuOVALPlain = 512 << 20 // uncompressed per release (~100-240 MB real)
	maxRedirects       = 5
	answerTimeout      = 5 * time.Minute
)

// The NVD allows 5 requests in 30 seconds, and 50 with a key. It asks for pauses in between, too.
const (
	pause        = 6500 * time.Millisecond
	pauseWithKey = 700 * time.Millisecond
)

// userAgent says what this is, and not whose.
const userAgent = "vuln-mirror/1.0"

// Client fetches from the public sources. It only speaks HTTPS, doesn't follow a redirect to
// another host, and limits what it reads.
type Client struct {
	http                    *http.Client
	key                     string
	nvd, kev, epss, support string
	debian, ubuntu          string

	mu    sync.Mutex
	next  time.Time // when the NVD can be asked again
	pause time.Duration
}

// NewClient returns a client. key is a key for the NVD's API, which makes it faster, and may be
// empty. A proxy comes from the environment, as usual.
func NewClient(key string) *Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// The NVD answers within seconds, or not at all.
	transport.ResponseHeaderTimeout = time.Minute
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	c := &Client{
		http: &http.Client{Transport: transport}, key: key,
		nvd: nvdURL, kev: kevURL, epss: epssURL, support: supportURL,
		debian: debianURL, ubuntu: ubuntuURL, pause: pause,
	}
	if key != "" {
		c.pause = pauseWithKey
	}
	c.http.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if first := via[0].URL; req.URL.Scheme != "https" || req.URL.Host != first.Host || len(via) >= maxRedirects {
			return fmt.Errorf("it redirects to %s://%s", req.URL.Scheme, req.URL.Host)
		}
		return nil
	}
	return c
}

// Window is the time in which the NVD changed the records that somebody asks for.
type Window struct{ From, To time.Time }

// NVD fetches one page of records, from the position start on. Without a window it's about every
// CVE there is. It takes the time that the NVD wants between two requests.
func (c *Client) NVD(ctx context.Context, w *Window, start int) (*Page, error) {
	q := url.Values{"startIndex": {strconv.Itoa(start)}, "resultsPerPage": {strconv.Itoa(PageSize)}}
	if w != nil {
		if w.To.Sub(w.From) > MaxWindow || !w.From.Before(w.To) {
			return nil, fmt.Errorf("feed: the NVD can't be asked about %s to %s", w.From, w.To)
		}
		const layout = "2006-01-02T15:04:05.000Z"
		q.Set("lastModStartDate", w.From.UTC().Format(layout))
		q.Set("lastModEndDate", w.To.UTC().Format(layout))
	}
	if err := c.turn(ctx); err != nil {
		return nil, err
	}
	var page *Page
	err := c.get(ctx, c.nvd+"?"+q.Encode(), maxPage, func(r io.Reader) (err error) {
		page, err = ReadPage(r)
		return err
	})
	if err != nil {
		return nil, err
	}
	if page.Start != start {
		return nil, fmt.Errorf("feed: the NVD's answer starts at %d, not at %d", page.Start, start)
	}
	return page, nil
}

// turn waits until it's all right to ask the NVD again.
func (c *Client) turn(ctx context.Context) error {
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	at := c.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	c.next = at.Add(c.pause)
	c.mu.Unlock()
	return sleep(ctx, time.Until(at))
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		// Both cases can be ready when a wait expires.
		return ctx.Err()
	}
}

// KEV fetches the catalog.
func (c *Client) KEV(ctx context.Context) (*KEV, error) {
	var kev *KEV
	err := c.get(ctx, c.kev, maxKEV, func(r io.Reader) (err error) {
		kev, err = ReadKEV(r)
		return err
	})
	return kev, err
}

// EPSS fetches the newest scores.
func (c *Client) EPSS(ctx context.Context) (*EPSS, error) {
	var epss *EPSS
	err := c.get(ctx, c.epss, maxEPSS, func(r io.Reader) error {
		plain, err := gzip.NewReader(r)
		if err != nil {
			return fmt.Errorf("feed: the EPSS scores: %w", err)
		}
		epss, err = ReadEPSS(&limited{r: plain, left: maxEPSSPlain})
		return err
	})
	return epss, err
}

// StatusError is an answer that's no success.
type StatusError struct {
	Host   string
	Status int
	// Wait is how long the server wants to be left alone, if it says so.
	Wait time.Duration
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("feed: %s answers %d %s", e.Host, e.Status, http.StatusText(e.Status))
}

// get asks for one URL. read gets the answer, and has to read it to its end.
func (c *Client) get(ctx context.Context, from string, most int64, read func(io.Reader) error) error {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	if req.URL.Scheme != "https" {
		return errors.New("feed: only https will do")
	}
	req.Header.Set("User-Agent", userAgent)
	if c.key != "" && c.nvd != "" && strings.HasPrefix(from, c.nvd+"?") {
		req.Header.Set("apiKey", c.key)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("feed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		e := &StatusError{Host: req.URL.Host, Status: resp.StatusCode}
		if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
			e.Wait = min(time.Duration(seconds)*time.Second, time.Hour)
		}
		return e
	}
	if resp.ContentLength > most {
		return fmt.Errorf("feed: %s sends %d bytes, more than the %d that are all right", req.URL.Host, resp.ContentLength, most)
	}
	body := &limited{r: resp.Body, left: most}
	if err := read(body); err != nil {
		return err
	}
	// Up to the end, or nobody would notice that something is missing.
	rest, err := io.Copy(io.Discard, body)
	if err != nil {
		return fmt.Errorf("feed: %s: %w", req.URL.Host, err)
	}
	if rest > 1024 { // some space at the end is fine
		return fmt.Errorf("feed: %s sends more after the end of the data", req.URL.Host)
	}
	return nil
}

// getConditional asks for one URL with optional If-Modified-Since / If-None-Match headers.
// A 304 Not Modified answer returns notMod=true and err=nil without calling read.
func (c *Client) getConditional(ctx context.Context, from string, most int64, since time.Time, etag string, gzipOK bool, read func(io.Reader, http.Header) error) (lastMod time.Time, gotETag string, notMod bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, answerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return time.Time{}, "", false, fmt.Errorf("feed: %w", err)
	}
	if req.URL.Scheme != "https" {
		return time.Time{}, "", false, errors.New("feed: only https will do")
	}
	req.Header.Set("User-Agent", userAgent)
	if gzipOK {
		req.Header.Set("Accept-Encoding", "gzip")
	}
	if !since.IsZero() {
		req.Header.Set("If-Modified-Since", since.UTC().Format(http.TimeFormat))
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return time.Time{}, "", false, fmt.Errorf("feed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return time.Time{}, etag, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		e := &StatusError{Host: req.URL.Host, Status: resp.StatusCode}
		if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
			e.Wait = min(time.Duration(seconds)*time.Second, time.Hour)
		}
		return time.Time{}, "", false, e
	}
	if resp.ContentLength > most {
		return time.Time{}, "", false, fmt.Errorf("feed: %s sends %d bytes, more than the %d that are all right", req.URL.Host, resp.ContentLength, most)
	}
	body := &limited{r: resp.Body, left: most}
	if err := read(body, resp.Header); err != nil {
		return time.Time{}, "", false, err
	}
	rest, err := io.Copy(io.Discard, body)
	if err != nil {
		return time.Time{}, "", false, fmt.Errorf("feed: %s: %w", req.URL.Host, err)
	}
	if rest > 1024 {
		return time.Time{}, "", false, fmt.Errorf("feed: %s sends more after the end of the data", req.URL.Host)
	}
	if lm := resp.Header.Get("Last-Modified"); lm != "" {
		if t, err := http.ParseTime(lm); err == nil {
			lastMod = t.UTC()
		}
	}
	gotETag = clean(resp.Header.Get("ETag"), 120)
	return lastMod, gotETag, false, nil
}

var errTooLong = errors.New("feed: it's longer than anything that's all right")

// Limit returns a reader that fails when there are more bytes than that, rather than ending early.
func Limit(r io.Reader, most int64) io.Reader { return &limited{r: r, left: most} }

type limited struct {
	r    io.Reader
	left int64
}

func (l *limited) Read(p []byte) (int, error) {
	if l.left <= 0 {
		// Exactly at the limit is fine, if that's the end.
		n, err := l.r.Read(make([]byte, 1))
		if n > 0 {
			return 0, errTooLong
		}
		return 0, err
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}
