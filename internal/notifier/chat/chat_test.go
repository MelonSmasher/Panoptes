package chat

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/alert/alerttest"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

var update = flag.Bool("update", false, "rewrite the golden files")

// hostile are names that try to break out of the markup here, along with those for everybody.
var hostile = append([]string{
	"`<!channel>`", "``` <@U012AB3CD> ```", "<!subteam^S012AB3CD>", "*bold* _it_ ~s~", "&lt;!here&gt;", " ` ", "`", "nas|<https://evil.example|x>",
	"<at>Everyone</at>", "**bold** [login](https://evil.example)", "{{DATE(2017-02-14T06:08:00Z,SHORT)}}", "{{{{DATE", "{{TIME(2017-02-14T06:08:00Z)}}", "{{Date(2017-02-14T06:08:00Z)}}", "- item\n- item", "${title}", "@{triggerBody()}",
	strings.Repeat("<", 5000), strings.Repeat("`", 5000), strings.Repeat("\U0001F5A8", 5000), strings.Repeat("\u202e", 5000),
	strings.Repeat("{", 5000), strings.Repeat("{{DATE", 1000),
}, alerttest.Hostile...)

func parsed(t *testing.T, raw []byte) (v map[string]any) {
	t.Helper()
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("it isn't JSON: %v\n%s", err, raw)
	}
	return v
}

func slackBody(t *testing.T, a *alert.Alert) []byte {
	t.Helper()
	raw, err := encode(newSlackMessage(a))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func teamsBody(t *testing.T, a *alert.Alert) []byte {
	t.Helper()
	raw, err := newTeamsMessage(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestGoldenMessages(t *testing.T) {
	t.Parallel()
	for name, a := range map[string]*alert.Alert{
		"new_device": alerttest.NewDevice(1, "Front Desk Printer"),
		"digest":     alerttest.Digest(1, []string{"Front Desk Printer", "nas-2"}, 30),
		"hostile":    alerttest.Digest(1, alerttest.Hostile, len(alerttest.Hostile)),
		"test":       {ID: alerttest.ID(1), Type: alert.Test, CreatedAt: alerttest.At, Title: alert.Say("Test message for the channel ", alert.From("On call"))},
	} {
		for kind, raw := range map[string][]byte{"slack": slackBody(t, a), "teams": teamsBody(t, a)} {
			var got bytes.Buffer
			if err := json.Indent(&got, raw, "", "  "); err != nil {
				t.Fatal(err)
			}
			got.WriteByte('\n')
			path := filepath.Join("testdata", kind+"_"+name+".json")
			if *update {
				if err := errors.Join(os.MkdirAll("testdata", 0o755), os.WriteFile(path, got.Bytes(), 0o644)); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Errorf("%s has changed. Got:\n%s", path, got.Bytes())
			}
		}
	}
}

// slackShape checks a message against what Slack documents. It returns the message without what's
// in code spans, and the plain texts, which have no markup.
func slackShape(t *testing.T, what string, raw []byte) (shape string, plain []string) {
	t.Helper()
	m := parsed(t, raw)
	for name, want := range map[string]any{"mrkdwn": false, "parse": "none", "link_names": false, "unfurl_links": false, "unfurl_media": false} {
		if m[name] != want {
			t.Errorf("%s: %s is %v, want %v", what, name, m[name], want)
		}
	}
	text, _ := m["text"].(string)
	if text == "" || strings.ContainsAny(text, "<>\n") {
		t.Errorf("%s: the text for notifications is %q", what, text)
	}
	plain = append(plain, text)
	blocks, _ := m["blocks"].([]any)
	if len(blocks) == 0 || len(blocks) > 50 {
		t.Errorf("%s: it has %d blocks", what, len(blocks))
	}
	var all strings.Builder
	for i, b := range blocks {
		b := b.(map[string]any)
		text := b["text"].(map[string]any)
		s, _ := text["text"].(string)
		size := len(utf16.Encode([]rune(s)))
		switch {
		case i == 0 && b["type"] == "header" && text["type"] == "plain_text" && text["emoji"] == false && size > 0 && size <= 150:
			plain = append(plain, s)
			fmt.Fprintln(&all, "header")
		case i > 0 && b["type"] == "section" && text["type"] == "mrkdwn" && text["verbatim"] == true && size > 0 && size <= 3000:
			fmt.Fprintln(&all, codeSpan.ReplaceAllString(s, "`…`"))
		default:
			t.Errorf("%s: block %d, with %d characters, isn't one that Slack takes here: %v", what, i, size, b)
		}
	}
	return all.String(), plain
}

// codeSpan is what Slack takes for one.
var codeSpan = regexp.MustCompile("`[^`\n\\s<>]([^`\n<>]*[^`\n\\s<>])?`")

// Whatever a device calls itself, a message to Slack has the same structure.
func TestNamesInSlack(t *testing.T) {
	t.Parallel()
	want, _ := slackShape(t, "a printer", slackBody(t, alerttest.NewDevice(1, "printer")))
	if n := strings.Count(want, "<"); n != 1 || !strings.Contains(want, "|Open in Panoptes>") {
		t.Errorf("a harmless message has %d links and mentions, want the one to Panoptes:\n%s", n, want)
	}
	for _, name := range hostile {
		got, plain := slackShape(t, name, slackBody(t, alerttest.NewDevice(1, name)))
		if got != want && strings.Trim(name, " `") != "" {
			t.Errorf("%.100q: the message is\n%s\nwant\n%s", name, got, want)
		}
		for _, s := range plain {
			if strings.Contains(s, "://") || strings.Contains(s, "@") && !strings.Contains(s, "[@]") {
				t.Errorf("%.100q: there's a link or a mention in %q", name, s)
			}
		}
	}
}

// dateFunction is how the functions of Adaptive Cards start. A client may not mind the case.
var dateFunction = regexp.MustCompile(`(?i)\{\{(DATE|TIME)`)

// teamsShape checks a message against what Teams documents. It returns the message without the
// text in a fixed-width font.
func teamsShape(t *testing.T, what string, raw []byte) (shape string, texts []string) {
	t.Helper()
	if len(raw) > 28<<10 {
		t.Errorf("%s: it has %d bytes, and Teams takes 28 KB", what, len(raw))
	}
	m := parsed(t, raw)
	attachments, _ := m["attachments"].([]any)
	if m["type"] != "message" || len(attachments) != 1 {
		t.Fatalf("%s: it isn't a message with one card: %s", what, raw)
	}
	a := attachments[0].(map[string]any)
	to, there := a["contentUrl"]
	c := a["content"].(map[string]any)
	if a["contentType"] != "application/vnd.microsoft.card.adaptive" || !there || to != nil || c["type"] != "AdaptiveCard" || c["version"] != "1.2" {
		t.Errorf("%s: it isn't an Adaptive Card: %v", what, a)
	}
	if own := c["msteams"].(map[string]any); len(own) != 1 || own["width"] != "Full" {
		t.Errorf("%s: the settings for Teams are %v, want nothing but the width", what, own)
	}
	var all strings.Builder
	for _, b := range c["body"].([]any) {
		b := b.(map[string]any)
		if b["type"] != "RichTextBlock" {
			t.Errorf("%s: there's a %v, whose text could be Markdown", what, b["type"])
		}
		before := ""
		for _, r := range b["inlines"].([]any) {
			r := r.(map[string]any)
			s, _ := r["text"].(string)
			if r["type"] != "TextRun" || s == "" || strings.ContainsAny(s, "\r\n") || dateFunction.MatchString(s) {
				t.Errorf("%s: a part is %v", what, r)
			}
			switch {
			case r["fontType"] == nil:
				before = s
			case before == "…":
				continue // the same name goes on
			default:
				before = "…"
				texts = append(texts, s)
			}
			all.WriteString(before)
		}
		all.WriteByte('\n')
	}
	fmt.Fprintln(&all, c["actions"])
	return all.String(), texts
}

func TestNamesInTeams(t *testing.T) {
	t.Parallel()
	want, _ := teamsShape(t, "a printer", teamsBody(t, alerttest.NewDevice(1, "printer")))
	if !strings.Contains(want, "Action.OpenUrl") {
		t.Errorf("a harmless message has no link:\n%s", want)
	}
	for _, name := range hostile {
		got, texts := teamsShape(t, name, teamsBody(t, alerttest.NewDevice(1, name)))
		if got != want {
			t.Errorf("%.100q: the message is\n%s\nwant\n%s", name, got, want)
		}
		for _, s := range texts {
			if strings.Contains(s, "://") || strings.Contains(s, "@") && !strings.Contains(s, "[@]") {
				t.Errorf("%.100q: there's a link or a mention in %q", name, s)
			}
		}
	}
}

// Names are as long as devices like. An alert that's too big would never arrive.
func TestBigDigests(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"printer", strings.Repeat("&", 300), strings.Repeat("\U0001F5A8", 300), strings.Repeat("\u202e", 300), strings.Repeat("\"", 300), strings.Repeat("{", 300), strings.Repeat("{{DATE", 50)} {
		a := alerttest.Digest(1, slices.Repeat([]string{name}, 100), 250)
		for i := range 300 {
			a.Summary.Counts = append(a.Summary.Counts, alert.Count{Trigger: alert.NewDevice, Site: &alert.Ref{ID: "x", Name: name}, Count: i})
		}
		slackShape(t, name, slackBody(t, a))
		raw := teamsBody(t, a)
		teamsShape(t, name, raw)
		if name == "printer" && (!bytes.Contains(raw, []byte(`and 220 more`)) || !bytes.Contains(raw, []byte(`more lines`))) {
			t.Errorf("the card doesn't say what's missing:\n%s", raw)
		}
	}
}

func TestCut(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		s    string
		most int
		want string
	}{{"", 3, ""}, {"abc", 3, "abc"}, {"abcd", 3, "ab…"}, {"äöü", 3, "äöü"}, {"äöüß", 3, "äö…"}, {"\U0001F5A8\U0001F5A8", 4, "\U0001F5A8\U0001F5A8"}, {"\U0001F5A8\U0001F5A8", 3, "\U0001F5A8…"}, {"a\U0001F5A8b", 3, "a…"}} {
		if got := cut(tt.s, tt.most); got != tt.want {
			t.Errorf("cut(%q, %d) = %q, want %q", tt.s, tt.most, got, tt.want)
		}
	}
}

// standIn is a server that takes messages the way that Slack or Teams does.
func standIn(t *testing.T, h http.HandlerFunc) (*Sender, string) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	to, err := outbound.ParseDestination(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	g, err := outbound.New(outbound.Config{Allow: []outbound.Destination{to}, CA: string(ca)})
	if err != nil {
		t.Fatal(err)
	}
	return NewSender(g), srv.URL + "/services/T0/B0/hunter2"
}

func TestSend(t *testing.T) {
	t.Parallel()
	a := alerttest.NewDevice(1, "printer")
	for kind, status := range map[string]int{"slack": http.StatusOK, "teams": http.StatusAccepted} {
		var got []byte
		s, to := standIn(t, func(w http.ResponseWriter, r *http.Request) {
			got, _ = io.ReadAll(r.Body)
			if r.Method != http.MethodPost || r.URL.Path != "/services/T0/B0/hunter2" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
				t.Errorf("%s: got a %s of %q to %s", kind, r.Method, r.Header.Get("Content-Type"), r.URL.Path)
			}
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "ok")
		})
		send, want := s.Slack, slackBody(t, a)
		if kind == "teams" {
			send, want = s.Teams, teamsBody(t, a)
		}
		if code, err := send(t.Context(), to, a); err != nil || code != status || !bytes.Equal(got, want) {
			t.Errorf("%s: %d, %v; the server got\n%s", kind, code, err, got)
		}
	}
}

func TestAnswers(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		kind, answer    string
		status          int
		says            string
		permanent, down bool
	}{
		{"slack", "no_service", 404, "status 404: Slack doesn't know the webhook", true, false},
		{"slack", "channel_is_archived\n", 410, "status 410: the channel is archived", true, false},
		{"slack", "action_prohibited", 403, "status 403: an administrator", true, false},
		{"slack", "the password is hunter3", 400, "the server answered with status 400", true, false},
		{"slack", "", 429, "status 429", false, true},
		{"slack", "rollup_error", 500, "the server answered with status 500", false, false},
		{"teams", `{"error":{"message":"hunter3"}}`, 401, "status 401: the workflow has to let anyone start it", true, false},
		{"teams", "", 404, "status 404: the workflow may be turned off", true, false},
		{"teams", "", 429, "status 429", false, true},
		{"teams", "", 502, "the server answered with status 502", false, false},
		{"teams", "", 302, "a redirect", true, false},
	} {
		s, to := standIn(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			w.WriteHeader(tt.status)
			_, _ = io.WriteString(w, tt.answer)
		})
		send := s.Slack
		if tt.kind == "teams" {
			send = s.Teams
		}
		code, err := send(t.Context(), to, alerttest.NewDevice(1, "printer"))
		var f *outbound.Failure
		if code != tt.status || !errors.As(err, &f) || f.Code != tt.status || !strings.Contains(f.Reason, tt.says) || f.Permanent != tt.permanent || f.Down != tt.down {
			t.Errorf("%s with %d %q: %d, %+v", tt.kind, tt.status, tt.answer, code, f)
			continue
		}
		if strings.Contains(f.Error(), "hunter") {
			t.Errorf("%s with %d: the failure quotes the server or the URL: %v", tt.kind, tt.status, f)
		}
		if tt.status == 429 && f.RetryAfter != 30*time.Second {
			t.Errorf("%s asked to wait for 30 s, and that came out as %v", tt.kind, f.RetryAfter)
		}
	}
}

func TestGuarded(t *testing.T) {
	t.Parallel()
	_, to := standIn(t, func(http.ResponseWriter, *http.Request) { t.Error("the request got through") })
	g, err := outbound.New(outbound.Config{})
	if err != nil {
		t.Fatal(err)
	}
	s := NewSender(g)
	for what, send := range map[string]func() (int, error){
		"Slack on loopback": func() (int, error) { return s.Slack(t.Context(), to, alerttest.NewDevice(1, "printer")) },
		"Teams on loopback": func() (int, error) { return s.Teams(t.Context(), to, alerttest.NewDevice(1, "printer")) },
		"Slack over plain HTTP": func() (int, error) {
			return s.Slack(t.Context(), "http://192.0.2.1/", alerttest.NewDevice(1, "printer"))
		},
	} {
		_, err := send()
		var f *outbound.Failure
		if !errors.As(err, &f) || !f.Permanent || f.Code != 0 {
			t.Errorf("%s: %v, want it refused", what, err)
		}
	}
}

func TestValidateURL(t *testing.T) {
	t.Parallel()
	for url, ok := range map[string][2]bool{ // for Slack, and for Teams
		"https://hooks.slack.com/services/T00000000/B00000000/XXXX":                                                {true, true},
		"https://hooks.slack-gov.com/services/T00000000/B00000000/XXXX":                                            {true, true},
		"https://chat.example.com/hooks/x":                                                                         {true, true},
		"https://hooks.slack.com/triggers/T0/1/x":                                                                  {false, true},
		"https://hooks.slack.com/workflows/T0/A0/1/x":                                                              {false, true},
		"https://example.slack.com/archives/C0":                                                                    {false, true},
		"https://x.12.environment.api.powerplatform.com:443/powerautomate/automations/direct/workflows/x?sig=x_-x": {true, true},
		"https://example.webhook.office.com/webhookb2/x":                                                           {true, false},
		"https://outlook.office.com/webhook/x":                                                                     {true, false},
		"https://teams.microsoft.com/l/channel/x":                                                                  {true, false},
		"":                                    {},
		"hooks.slack.com/services/x":          {},
		"http://hooks.slack.com/services/x":   {},
		"https://a:b@hooks.slack.com/x":       {},
		"https://hooks.slack.com/services/#x": {},
		" https://hooks.slack.com/services/x": {},
		"https://":                            {},
		"https://hooks.slack.com/" + strings.Repeat("x", maxURL): {},
	} {
		for i, err := range []error{Slack{}.ValidateURL(url), Teams{}.ValidateURL(url)} {
			if (err == nil) != ok[i] {
				t.Errorf("%s for %s: %v", url, []string{"Slack", "Teams"}[i], err)
			}
		}
	}
	// The web UI shows this as it is, so it has to say what to do.
	if err := (Teams{}).ValidateURL("https://example.webhook.office.com/x"); err == nil || !strings.Contains(err.Error(), "choose Workflows") {
		t.Errorf("for a webhook that Microsoft turned off: %v", err)
	}
}

// Any name at all, and not only the ones that somebody has thought of.
func FuzzNames(f *testing.F) {
	for _, name := range hostile {
		f.Add(name)
	}
	f.Fuzz(func(t *testing.T, name string) {
		a := alerttest.NewDevice(1, name)
		slack, plain := slackShape(t, name, slackBody(t, a))
		teams, texts := teamsShape(t, name, teamsBody(t, a))
		harmless := alerttest.NewDevice(1, "printer")
		if want, _ := slackShape(t, "a printer", slackBody(t, harmless)); slack != want && strings.TrimSpace(strings.ReplaceAll(alert.From(name).Plain(), "`", " ")) != "" {
			t.Errorf("%q: the message to Slack is\n%s\nwant\n%s", name, slack, want)
		}
		if want, _ := teamsShape(t, "a printer", teamsBody(t, harmless)); teams != want && alert.From(name).Plain() != "" {
			t.Errorf("%q: the message to Teams is\n%s\nwant\n%s", name, teams, want)
		}
		for _, s := range append(plain, texts...) {
			// Where a text is cut off, so can the bracket be, and then there's no name after it.
			if strings.Contains(s, "://") || strings.Contains(strings.NewReplacer("[@]", "", "[@…", "").Replace(s), "@") {
				t.Errorf("%q: there's a link or a mention in %q", name, s)
			}
		}
	})
}
