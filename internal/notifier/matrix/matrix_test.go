package matrix

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"maunium.net/go/mautrix"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

func TestTransaction(t *testing.T) {
	t.Parallel()
	// It has to stay the same across versions: a message can be sent again by a newer one.
	const id = "01JHKZ00000000000000000001"
	if got, want := transaction(id, "!one:example.com"), id+".303d33d03e4d9b0a"; got != want {
		t.Errorf("transaction = %s, want %s", got, want)
	}
	if transaction(id, "!one:example.com") == transaction(id, "!two:example.com") {
		t.Error("two rooms have the same transaction")
	}
}

func TestMessage(t *testing.T) {
	t.Parallel()
	for _, name := range alerttest.Hostile {
		a := alerttest.NewDevice(1, name)
		m, err := message(a)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Body, MsgType, Format string
			Formatted             string           `json:"formatted_body"`
			Mentions              *json.RawMessage `json:"m.mentions"`
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Mentions == nil || string(*got.Mentions) != "{}" {
			t.Errorf("%q: m.mentions isn't {}: %s", name, raw)
		}
		if got.MsgType != "m.text" || got.Format != "org.matrix.custom.html" || got.Body != a.Plain(0) || got.Formatted != a.HTML(0) {
			t.Errorf("%q: the message is %+v", name, got)
		}
		for _, bad := range []string{"@room", "://evil", "login.example.com", "<img", "<script"} {
			if strings.Contains(got.Body, bad) && bad[0] != '<' || strings.Contains(got.Formatted, bad) {
				t.Errorf("%q: the message has %q in it: %+v", name, bad, got)
			}
		}
	}
}

func TestLongMessage(t *testing.T) {
	t.Parallel()
	// The worst there is: every character turns into many.
	names := slices.Repeat([]string{strings.Repeat("\u202e<&\"", 50)}, 100)
	m, err := message(alerttest.Digest(1, names, 5000))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(m)
	if err != nil || len(raw) > maxMessage {
		t.Errorf("the message has %d bytes, %v, want at most %d", len(raw), err, maxMessage)
	}
	if !strings.Contains(m.Body, "more") || !strings.Contains(m.FormattedBody, "more") {
		t.Error("it doesn't say that something is missing")
	}
	// And one from very many sites, each with a line of its own.
	many := alerttest.Digest(1, names, 5000)
	when := many.Plain(0)[strings.Index(many.Plain(0), "When: "):]
	when, _, _ = strings.Cut(when, "\n")
	for i := range 2000 {
		many.Summary.Counts = append(many.Summary.Counts, alert.Count{Trigger: alert.NewDevice, Site: &alert.Ref{ID: fmt.Sprint(i), Name: names[0]}, Count: 1})
	}
	if m, err = message(many); err != nil {
		t.Fatalf("from very many sites: %v", err)
	}
	if !strings.Contains(m.Body, "more lines") || !strings.Contains(m.FormattedBody, "more lines") || !strings.Contains(m.Body, when) {
		t.Errorf("it doesn't say that lines are missing, or when it was: %s", m.Body)
	}
	if _, err := message(&alert.Alert{Type: alert.Test}); err != nil {
		t.Errorf("an alert with nothing in it: %v", err)
	}
}

func TestCodes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		code           [6]byte
		emoji, numbers string
	}{
		{[6]byte{}, strings.TrimSuffix(strings.Repeat("🐶 Dog, ", 7), ", "), "1000 1000 1000"},
		{[6]byte{255, 255, 255, 255, 255, 255}, strings.TrimSuffix(strings.Repeat("📌 Pin, ", 7), ", "), "9191 9191 9191"},
		{[6]byte{0x04, 0x20, 0xc4, 0x14, 0x61, 0xc8}, "🐱 Cat, 🦁 Lion, 🐎 Horse, 🦄 Unicorn, 🐷 Pig, 🐘 Elephant, 🐰 Rabbit", "1132 1784 3608"},
	} {
		if emoji, numbers := codes(tt.code[:]); emoji != tt.emoji || numbers != tt.numbers {
			t.Errorf("codes(%x) = %s and %s, want %s and %s", tt.code, emoji, numbers, tt.emoji, tt.numbers)
		}
	}
}

func TestFailure(t *testing.T) {
	t.Parallel()
	answer := func(status int, code string, extra map[string]any) error {
		return mautrix.HTTPError{Response: &http.Response{StatusCode: status, Header: http.Header{"Retry-After": {"7"}}}, RespError: &mautrix.RespError{ErrCode: code, Err: "internal secret", ExtraData: extra}}
	}
	for what, tt := range map[string]struct {
		err   error
		says  string
		code  int
		down  bool
		after time.Duration
	}{
		"a bad token":            {answer(401, "M_UNKNOWN_TOKEN", nil), "access token", 401, false, 0},
		"a limit, in the body":   {answer(429, "M_LIMIT_EXCEEDED", map[string]any{"retry_after_ms": 2500.0}), "slow down", 429, false, 2500 * time.Millisecond},
		"a limit, in the header": {answer(429, "M_LIMIT_EXCEEDED", nil), "slow down", 429, false, 7 * time.Second},
		"something forbidden":    {answer(403, "M_FORBIDDEN", nil), "doesn't let the bot", 403, false, 0},
		"a broken server":        {answer(502, "", nil), "502", 502, false, 0},
		"no server":              {mautrix.HTTPError{WrappedError: errors.New("internal secret")}, "connection failed", 0, true, 0},
	} {
		f := failure(tt.err)
		if !strings.Contains(f.Reason, tt.says) || f.Code != tt.code || f.Down != tt.down || f.RetryAfter != tt.after || f.Permanent {
			t.Errorf("%s: %+v", what, f)
		}
		if strings.Contains(f.Reason, "secret") {
			t.Errorf("%s: the reason quotes the server: %s", what, f.Reason)
		}
	}
	// Changing what comes out doesn't change it for others.
	failure(errOldDevice).Permanent = false
	if !errOldDevice.Permanent {
		t.Error("a failure that everybody shares was changed")
	}
	if f := failure(&outbound.Failure{Reason: "x", Code: 5}); f.Reason != "x" || f.Code != 5 {
		t.Errorf("a failure turned into %+v", f)
	}
}

func TestCheckHomeserver(t *testing.T) {
	t.Parallel()
	for url, fine := range map[string]bool{
		"https://matrix.example.com": true, "https://matrix.example.com:8448/": true, "http://synapse:8008": true, "https://example.com/matrix": true,
		"": false, "matrix.example.com": false, "ftp://matrix.example.com": false, "https://": false, "https://bot:secret@matrix.example.com": false, "https://matrix.example.com/?x=1": false,
	} {
		if err := CheckHomeserver(url); (err == nil) != fine {
			t.Errorf("CheckHomeserver(%q) = %v", url, err)
		}
	}
}
