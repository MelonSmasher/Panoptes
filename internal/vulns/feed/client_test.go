package feed

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// against returns a client that takes a server for all three sources.
func against(t *testing.T, key string, handler http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	c := NewClient(key)
	c.http.Transport = srv.Client().Transport
	c.nvd, c.kev, c.epss = srv.URL+"/nvd", srv.URL+"/kev", srv.URL+"/epss"
	c.pause = 0
	return c
}

func compress(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestClient(t *testing.T) {
	t.Parallel()
	nvd, kev, epss := sample(t, "nvd.json"), sample(t, "kev.json"), compress(t, sample(t, "epss.csv"))
	var asked []string
	c := against(t, "the-key", func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path+"?"+r.URL.RawQuery+" "+r.Header.Get("apiKey"))
		if r.UserAgent() != userAgent {
			t.Errorf("the client calls itself %q", r.UserAgent())
		}
		switch r.URL.Path {
		case "/nvd":
			_, _ = w.Write([]byte(nvd))
		case "/kev":
			_, _ = w.Write([]byte(kev))
		case "/epss": // the real one redirects like this too
			http.Redirect(w, r, "/epss-today", http.StatusFound)
		case "/epss-today":
			_, _ = w.Write(epss)
		}
	})
	if page, err := c.NVD(t.Context(), nil, 0); err != nil || len(page.CVEs) != 5 {
		t.Errorf("all CVEs: %+v, %v", page, err)
	}
	from := time.Date(2026, 12, 1, 0, 0, 0, 0, time.FixedZone("", 3600))
	if _, err := c.NVD(t.Context(), &Window{from, from.Add(time.Hour)}, 0); err != nil {
		t.Errorf("a window: %v", err)
	}
	if k, err := c.KEV(t.Context()); err != nil || len(k.Entries) != 3 {
		t.Errorf("KEV: %+v, %v", k, err)
	}
	if e, err := c.EPSS(t.Context()); err != nil || len(e.Scores) != 4 {
		t.Errorf("EPSS: %+v, %v", e, err)
	}
	want := []string{
		"/nvd?resultsPerPage=2000&startIndex=0 the-key",
		"/nvd?lastModEndDate=2026-12-01T00%3A00%3A00.000Z&lastModStartDate=2026-11-30T23%3A00%3A00.000Z&resultsPerPage=2000&startIndex=0 the-key",
		"/kev? ", "/epss? ", "/epss-today? ", // nobody else gets to see the key
	}
	if fmt.Sprint(asked) != fmt.Sprint(want) {
		t.Errorf("it asked for\n%q, want\n%q", asked, want)
	}
	for _, w := range []Window{{from, from}, {from.Add(time.Hour), from}, {from, from.Add(121 * 24 * time.Hour)}} {
		if _, err := c.NVD(t.Context(), &w, 0); err == nil {
			t.Errorf("it asks about %v", w)
		}
	}
	if _, err := c.NVD(t.Context(), nil, 2000); err == nil {
		t.Error("it takes the first page for the second")
	}
}

func TestClientRefuses(t *testing.T) {
	t.Parallel()
	kev := sample(t, "kev.json")
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(kev)) }))
	t.Cleanup(other.Close)
	for name, handler := range map[string]http.HandlerFunc{
		"an error":                   func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) },
		"a redirect to another host": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) },
		"a redirect to plain HTTP": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+r.Host+"/kev", http.StatusFound)
		},
		"redirects without an end": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, r.URL.Path, http.StatusFound) },
		"an answer that's cut short": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(len(kev)))
			_, _ = w.Write([]byte(kev[:len(kev)/2]))
		},
		"an answer that's announced as too long": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", fmt.Sprint(maxKEV+1))
			w.WriteHeader(http.StatusOK)
		},
	} {
		if k, err := against(t, "", handler).KEV(t.Context()); err == nil {
			t.Errorf("%s: it returns %d entries, want an error", name, len(k.Entries))
		}
	}
	busy := against(t, "", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "90")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	_, err := busy.NVD(t.Context(), nil, 0)
	if e, ok := errors.AsType[*StatusError](err); !ok || e.Status != http.StatusTooManyRequests || e.Wait != 90*time.Second {
		t.Errorf("a server that's busy: %v", err)
	}
	epss := sample(t, "epss.csv")
	for name, body := range map[string][]byte{
		"plain text":           []byte(epss),
		"a file cut short":     compress(t, epss)[:60],
		"something after that": append(compress(t, epss), []byte(strings.Repeat("x", 5000))...),
	} {
		c := against(t, "", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) })
		if e, err := c.EPSS(t.Context()); err == nil {
			t.Errorf("EPSS as %s: it returns %d scores, want an error", name, len(e.Scores))
		}
	}
	// A certificate that nobody vouches for.
	c := NewClient("")
	c.kev = other.URL
	if _, err := c.KEV(t.Context()); err == nil {
		t.Error("it takes any certificate")
	}
}

func TestCanceledTurnKeepsItsPlaceFree(t *testing.T) {
	t.Parallel()
	c := NewClient("")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// With no earlier request, the timer can fire immediately.
	if err := c.turn(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled before the first turn: %v", err)
	}
	if !c.next.IsZero() {
		t.Error("a canceled request reserved time ahead of the next request")
	}
}

func TestClientTakesItsTime(t *testing.T) {
	t.Parallel()
	c := NewClient("")
	c.pause = 30 * time.Millisecond
	start := time.Now()
	for range 4 {
		if err := c.turn(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took < 90*time.Millisecond {
		t.Errorf("the fourth request can go after %s, want 30 ms between them", took)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := c.turn(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("waiting after a cancellation: %v", err)
	}
	// 5 requests in 30 seconds are allowed, and 50 with a key.
	if 30*time.Second/pause >= 5 || 30*time.Second/pauseWithKey >= 50 {
		t.Error("it asks more often than the NVD allows")
	}
}
