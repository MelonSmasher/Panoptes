// Package chat delivers alerts to Slack and to Microsoft Teams, by way of a webhook that each of
// them has for posting to one channel.
//
// Anybody who knows the URL of such a webhook can post there. So it's the channel's secret, and
// not among its settings.
//
// Names from the network can say anything. In Slack they're in code spans, and in Teams in a
// kind of text that has no markup at all. Neither can mention anybody.
package chat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const (
	// timeout is for the whole request.
	timeout = 20 * time.Second
	maxURL  = 2048
	// maxPart is how long a name can get, in UTF-16 units. That's how both of them count.
	maxPart = 250
	// openLabel is on the link to the web UI.
	openLabel = "Open in Panoptes"
)

// Slack are the settings of a Slack channel. The URL says everything.
type Slack struct{}

// Validate has nothing to complain about.
func (Slack) Validate() error { return nil }

// ValidateURL says what's wrong with the URL of a webhook, for people to read.
func (Slack) ValidateURL(s string) error {
	u, err := parse(s, "https://hooks.slack.com/services/…")
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "slack.com", strings.HasSuffix(host, ".slack.com") && host != "hooks.slack.com":
		return errors.New("that's a page in Slack, and not a webhook. The URL of a webhook starts with https://hooks.slack.com/services/")
	case host == "hooks.slack.com" && (strings.HasPrefix(u.Path, "/workflows/") || strings.HasPrefix(u.Path, "/triggers/")):
		return errors.New("that URL starts a workflow. Add an incoming webhook to an app instead: its URL starts with https://hooks.slack.com/services/")
	}
	return nil
}

// Teams are the settings of a Teams channel. The URL says everything.
type Teams struct{}

// Validate has nothing to complain about.
func (Teams) Validate() error { return nil }

// ValidateURL says what's wrong with the URL of a workflow, for people to read.
func (Teams) ValidateURL(s string) error {
	u, err := parse(s, "the one that a workflow in Teams shows")
	if err != nil {
		return err
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case host == "outlook.office.com", host == "outlook.office365.com", host == "webhook.office.com", strings.HasSuffix(host, ".webhook.office.com"):
		return errors.New(`webhooks of this kind stopped working in May 2026, when Microsoft turned them off. In the channel's menu in Teams, choose Workflows and then "Send webhook alerts to a channel", and enter the URL that it shows`)
	case host == "teams.microsoft.com", host == "teams.cloud.microsoft":
		return errors.New(`that's a page in Teams, and not a webhook. In the channel's menu, choose Workflows and then "Send webhook alerts to a channel", and enter the URL that it shows`)
	}
	return nil
}

func parse(s, example string) (*url.URL, error) {
	u, err := url.Parse(s)
	switch {
	case s == "":
		return nil, errors.New("the URL of the webhook is missing")
	case err != nil || u.Hostname() == "" || len(s) > maxURL || strings.TrimSpace(s) != s:
		return nil, errors.New("that isn't the URL of a webhook, such as " + example)
	case u.Scheme != "https":
		return nil, errors.New("the URL has to start with https://")
	case u.User != nil:
		return nil, errors.New("the URL can't have a user name or a password in it")
	case u.Fragment != "":
		return nil, errors.New("the URL can't have a # in it")
	}
	return u, nil
}

// Sender delivers alerts.
type Sender struct{ client *http.Client }

// NewSender returns a Sender whose requests go through the guard.
func NewSender(g *outbound.Guard) *Sender { return &Sender{g.Client(timeout, false)} }

// post sends a message. If that fails, explain can say more, going by the status and the answer.
func (s *Sender) post(ctx context.Context, to string, body []byte, explain func(code int, answer string) string) (code int, err error) {
	code, answer, err := outbound.Post(ctx, s.client, to, body, nil)
	var f *outbound.Failure
	if errors.As(err, &f) && code != 0 {
		if more := explain(code, strings.TrimSpace(string(answer))); more != "" {
			f.Reason += ": " + more
		}
		// It's the channel that has had too much, and not this one alert.
		f.Down = code == http.StatusTooManyRequests
	}
	return code, err
}

// encode writes JSON without making it longer for the sake of HTML.
func encode(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, &outbound.Failure{Reason: "the alert can't be written as JSON", Permanent: true, Err: err}
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// cut shortens a text to so many UTF-16 units.
func cut(s string, most int) string {
	n := 0
	short := len(s) // where to cut it, if it's too long
	for i, r := range s {
		size := max(utf16.RuneLen(r), 1)
		if n+size > most-1 && short == len(s) {
			short = i
		}
		if n += size; n > most {
			return s[:short] + "…"
		}
	}
	return s
}

// plain returns a text without any formatting, for places that have none.
func plain(t alert.Text, most int) string { return cut(t.Plain(), most) }

// link returns the page to look at, or "". It has no characters that mean something in a link.
func link(a *alert.Alert) string {
	return strings.NewReplacer("|", "%7C", "<", "%3C", ">", "%3E", " ", "%20").Replace(a.URL())
}
