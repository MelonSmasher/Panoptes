package outbound

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRetryAfter(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC)
	for value, want := range map[string]time.Duration{
		"": 0, "120": 2 * time.Minute, " 5 ": 5 * time.Second, "-1": 0, "soon": 0, "99999999999999999999": 0,
		"Fri, 15 Jan 2027 08:35:00 GMT": 5 * time.Minute, "Fri, 15 Jan 2027 08:00:00 GMT": 0,
	} {
		if got := retryAfter(value, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", value, got, want)
		}
	}
}

// The URL of a webhook can be all that it takes to use it. Errors end up in the log.
func TestPostKeepsTheURLSecret(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	g, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for what, url := range map[string]string{
		"an address that's blocked": strings.Replace(srv.URL, "http:", "https:", 1) + "/hunter2",
		"plain HTTP":                srv.URL + "/hunter2",
		"no URL at all":             "https://a b/hunter2",
		"no such name":              "https://nowhere.invalid/hunter2",
	} {
		code, _, err := Post(t.Context(), g.Client(5*time.Second, false), url, []byte("{}"), nil)
		var f *Failure
		if code != 0 || !errors.As(err, &f) || f.Reason == "" || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %d, %v; want a failure that doesn't name the URL", what, code, err)
		}
	}
}
