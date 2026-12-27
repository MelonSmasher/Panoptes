package webhook

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const secret = "a secret for tests"

// The example that a receiver can check its own code with.
func TestSign(t *testing.T) {
	t.Parallel()
	// printf '1800000000.{"id":"1"}' | openssl dgst -sha256 -hmac 'a secret for tests'
	const want = "sha256=22448298fadf704d3e2fb7d4eec30e29aab6f3c0fb8ccdf5858b487bed7caadd"
	if got := Sign(secret, time.Unix(1_800_000_000, 0), []byte(`{"id":"1"}`)); got != want {
		t.Errorf("Sign = %s, want %s", got, want)
	}
}

// receiver is a server that answers with a status, and the way to it.
func receiver(t *testing.T, h http.HandlerFunc) (*Sender, Config) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	to, err := outbound.ParseDestination(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	g, err := outbound.New(outbound.Config{Allow: []outbound.Destination{to}})
	if err != nil {
		t.Fatal(err)
	}
	return NewSender(g), Config{URL: srv.URL + "/hook", PlainHTTP: true}
}

func TestSend(t *testing.T) {
	t.Parallel()
	for _, name := range alerttest.Hostile {
		a := alerttest.NewDevice(1, name)
		var got Body
		s, c := receiver(t, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			at, _ := strconv.ParseInt(r.Header.Get(TimestampHeader), 10, 64)
			if err != nil || r.Header.Get(SignatureHeader) != Sign(secret, time.Unix(at, 0), body) || time.Since(time.Unix(at, 0)).Abs() > time.Minute {
				t.Errorf("the request at %d isn't signed the way it should be: %v", at, err)
			}
			if r.Method != http.MethodPost || r.URL.Path != "/hook" || r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("got a %s of %s to %s", r.Method, r.Header.Get("Content-Type"), r.URL.Path)
			}
			if err := json.Unmarshal(body, &got); err != nil {
				t.Errorf("the body isn't JSON: %v", err)
			}
			w.WriteHeader(http.StatusAccepted)
		})
		code, err := s.Send(t.Context(), c, secret, a)
		if err != nil || code != http.StatusAccepted {
			t.Fatalf("Send = %d, %v", code, err)
		}
		if got.ID != a.ID || got.Version != 1 || got.Type != alert.Single || got.Event == nil || got.Event.Trigger != alert.NewDevice {
			t.Errorf("the body is %+v", got)
		}
		// The text is safe to pass on. The name on its own is what the device said.
		if got.Title != a.Subject() || strings.ContainsAny(got.Title, "\r\n") || strings.Contains(got.Text, "login.example.com") || strings.Contains(got.Text, "@room") {
			t.Errorf("the text isn't safe: %q, %q", got.Title, got.Text)
		}
		if want := strings.ToValidUTF8(name, "\uFFFD"); strings.ToValidUTF8(got.Event.Device.Name, "\uFFFD") != want && name != "\xff\xfe\x00" {
			t.Errorf("the device's name is %q, want it untouched: %q", got.Event.Device.Name, want)
		}
	}
}

// Whoever writes a receiver has nothing but the comments of Event to go by.
func TestTriggersAreDocumented(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("webhook.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, trigger := range append(alert.Triggers(), "rule_") {
		if !regexp.MustCompile(`//.*\b` + string(trigger) + `\b`).Match(source) {
			t.Errorf("nothing says what comes with %s", trigger)
		}
	}
}

func TestDigestBody(t *testing.T) {
	t.Parallel()
	b := NewBody(alerttest.Digest(1, []string{"printer", "nas"}, 30))
	if b.Event != nil || b.Digest == nil || b.Digest.Total != 30 || len(b.Digest.Events) != 2 || b.Digest.Events[1].Device.Name != "nas" ||
		b.Digest.URL != "https://panoptes.example.com/monitor/events" {
		t.Errorf("the digest is %+v", b.Digest)
	}
	raw, err := json.Marshal(NewBody(&alert.Alert{ID: "1", Type: alert.Digest, Summary: &alert.Summary{}}))
	if err != nil || !strings.Contains(string(raw), `"events":[]`) {
		t.Errorf("without events, the list isn't empty but missing: %s, %v", raw, err)
	}
}

// What's only possible comes with a line for each vulnerability: which one, and how many devices may have it.
func TestBodyOfPossibleVulnerabilities(t *testing.T) {
	t.Parallel()
	raw, err := json.Marshal(NewBody(&alert.Alert{ID: "1", Type: alert.Digest, Summary: &alert.Summary{
		Reason: alert.OnlyPossible, Total: 1, Counts: []alert.Count{{Trigger: alert.KEVNamed, Count: 200}},
		Events: []alert.Event{{ID: "e1/CVE-2024-0001", Trigger: alert.KEVNamed, Details: map[string]any{"id": "CVE-2024-0001", "devices": 200}}},
	}}))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"reason":"only_possible"`, `"total":1`, `"counts":[{"trigger":"kev_named","count":200}]`, `"details":{"devices":200,"id":"CVE-2024-0001"}`, `"id":"e1/CVE-2024-0001"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("there's no %s in %s", want, raw)
		}
	}
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	for status, want := range map[int]struct{ ok, permanent bool }{
		200: {ok: true}, 204: {ok: true},
		301: {permanent: true}, 307: {permanent: true}, 400: {permanent: true}, 401: {permanent: true}, 404: {permanent: true}, 410: {permanent: true},
		408: {}, 409: {}, 425: {}, 429: {}, 500: {}, 502: {}, 503: {},
	} {
		var asked atomic.Int32
		s, c := receiver(t, func(w http.ResponseWriter, _ *http.Request) {
			asked.Add(1)
			w.Header().Set("Location", "/elsewhere")
			w.Header().Set("Retry-After", "90")
			w.WriteHeader(status)
			_, _ = w.Write([]byte("internal secret"))
		})
		code, err := s.Send(t.Context(), c, secret, alerttest.NewDevice(1, "printer"))
		if code != status || (err == nil) != want.ok || asked.Load() != 1 {
			t.Errorf("status %d: Send = %d, %v, after %d requests", status, code, err, asked.Load())
		}
		if err == nil {
			continue
		}
		var f *outbound.Failure
		if !errors.As(err, &f) || f.Permanent != want.permanent || f.Code != status {
			t.Errorf("status %d: %+v, want permanent: %v", status, f, want.permanent)
		}
		if !strings.Contains(f.Reason, strconv.Itoa(status)) || strings.Contains(f.Reason, "secret") {
			t.Errorf("status %d: the reason is %q, want the status and nothing that the server said", status, f.Reason)
		}
		if status == 429 && f.RetryAfter != 90*time.Second {
			t.Errorf("Retry-After came out as %v", f.RetryAfter)
		}
	}
}

func TestGuarded(t *testing.T) {
	t.Parallel()
	_, c := receiver(t, func(http.ResponseWriter, *http.Request) { t.Error("the request got through") })
	g, err := outbound.New(outbound.Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = NewSender(g).Send(t.Context(), c, secret, alerttest.NewDevice(1, "printer"))
	var f *outbound.Failure
	if !errors.As(err, &f) || !f.Permanent || !strings.Contains(f.Reason, "blocked") {
		t.Errorf("Send to loopback: %v, want it blocked", err)
	}
}

func TestOnlyTheHostIsShown(t *testing.T) {
	t.Parallel()
	for whole, shown := range map[string]string{
		"https://hooks.example.com":                   "https://hooks.example.com",
		"https://hooks.example.com/":                  "https://hooks.example.com",
		"https://hooks.example.com/hunter2":           "https://hooks.example.com/…",
		"http://[2001:db8::1]:8080/?token=hunter2":    "http://[2001:db8::1]:8080/…",
		"https://hooks.example.com:8443?a=hunter2&b=": "https://hooks.example.com:8443/…",
	} {
		before := Config{URL: whole}
		if got := before.Shown(); got != shown {
			t.Errorf("%s is shown as %s, want %s", whole, got, shown)
		}
		if got := (Config{URL: shown, PlainHTTP: true}).Instead(before); got.URL != whole || !got.PlainHTTP {
			t.Errorf("when %s is left as it was shown, it's %+v", whole, got)
		}
	}
	// Whoever wants to have it sent elsewhere has to know all of it.
	before := Config{URL: "https://hooks.example.com/hunter2"}
	for _, other := range []string{"https://attacker.example.com/…", "http://hooks.example.com/…", "https://hooks.example.com/…/x", "https://hooks.example.com"} {
		got := (Config{URL: other, PlainHTTP: true}).Instead(before)
		if strings.Contains(got.URL, "hunter2") {
			t.Errorf("%s gets the rest of the one before: %s", other, got.URL)
		}
		if err := got.Validate(); (err == nil) == strings.Contains(other, "…") {
			t.Errorf("%s: %v", other, err)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	for _, c := range []Config{
		{URL: "https://hooks.example.com/panoptes?x=1"}, {URL: "http://hooks.example.com:8080", PlainHTTP: true}, {URL: "https://[2001:db8::1]:8443/"},
	} {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	for _, c := range []Config{
		{}, {URL: "hooks.example.com"}, {URL: "http://hooks.example.com"}, {URL: "ftp://hooks.example.com"}, {URL: "file:///etc/passwd"},
		{URL: "https://"}, {URL: "https://user:pass@hooks.example.com"}, {URL: "https://hooks.example.com/#x"}, {URL: "https://a b"},
		{URL: "https://hooks.example.com/" + strings.Repeat("x", maxURL)}, {URL: "https://:443/"},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%+v is valid", c)
		}
	}
	for s, ok := range map[string]bool{"": false, "short": false, secret: true, strings.Repeat("x", 1025): false} {
		if err := ValidateSecret(s); (err == nil) != ok {
			t.Errorf("a secret of %d characters: %v", len(s), err)
		}
	}
}
