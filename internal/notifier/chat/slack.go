package chat

import (
	"context"
	"fmt"
	"strings"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// Slack's limits: https://docs.slack.dev/reference/block-kit/blocks
const (
	maxHeader  = 150
	maxSection = 3000
	maxBlocks  = 50

	// slackFacts and slackEvents are how much of a digest is worth reading in a chat.
	slackFacts, slackEvents = 40, 30
)

type slackMessage struct {
	// Text is what notifications and screen readers get.
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`

	// These keep Slack from finding links, names of channels and people, and formatting in Text.
	Mrkdwn      bool   `json:"mrkdwn"`
	Parse       string `json:"parse"`
	LinkNames   bool   `json:"link_names"`
	UnfurlLinks bool   `json:"unfurl_links"`
	UnfurlMedia bool   `json:"unfurl_media"`
}

type slackBlock struct {
	Type string    `json:"type"`
	Text slackText `json:"text"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
	// Emoji is for plain_text: whether to turn codes such as :tada: into pictures.
	Emoji *bool `json:"emoji,omitempty"`
	// Verbatim is for mrkdwn. It does for a block what Parse does for Text.
	Verbatim bool `json:"verbatim,omitempty"`
}

// Slack posts an alert to an incoming webhook. It returns the status of the answer. The error is
// a Failure.
func (s *Sender) Slack(ctx context.Context, webhook string, a *alert.Alert) (code int, err error) {
	body, err := encode(newSlackMessage(a))
	if err != nil {
		return 0, err
	}
	return s.post(ctx, webhook, body, func(_ int, answer string) string { return slackAnswers[answer] })
}

// slackAnswers says what the errors mean that an administrator can do something about.
var slackAnswers = map[string]string{
	"action_prohibited":                 "an administrator of Slack doesn't allow this",
	"posting_to_general_channel_denied": "not everybody may post to that channel, and whoever made the webhook can't",
	"channel_is_archived":               "the channel is archived",
	"channel_not_found":                 "the channel is gone",
	"user_not_found":                    "the person that it's for is gone",
	"invalid_token":                     gone,
	"no_active_hooks":                   gone,
	"no_service":                        gone,
	"no_service_id":                     gone,
	"no_team":                           gone,
	"team_disabled":                     "the workspace isn't active any more",
}

const gone = "Slack doesn't know the webhook, or it was turned off. Make a new one, and enter its URL"

func newSlackMessage(a *alert.Alert) slackMessage {
	no := false
	m := slackMessage{
		Text:   escape(a.Subject()),
		Parse:  "none",
		Blocks: []slackBlock{{Type: "header", Text: slackText{Type: "plain_text", Text: plain(a.Title, maxHeader), Emoji: &no}}},
	}
	facts, events, more := a.Lines(slackFacts, slackEvents)
	var lines []string
	for _, f := range facts {
		lines = append(lines, "*"+escape(f.Label)+":* "+mrkdwn(f.Value))
	}
	m.add(lines)
	lines = nil
	for _, e := range events {
		lines = append(lines, "• "+mrkdwn(e.Title))
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", more))
	}
	m.add(lines)
	m.Blocks = m.Blocks[:min(len(m.Blocks), maxBlocks-1)]
	if to := link(a); to != "" {
		m.add([]string{"<" + escape(to) + "|" + openLabel + ">"})
	}
	return m
}

// add puts lines into as few blocks as they fit in.
func (m *slackMessage) add(lines []string) {
	var b strings.Builder
	flush := func() {
		if b.Len() > 0 {
			m.Blocks = append(m.Blocks, slackBlock{Type: "section", Text: slackText{Type: "mrkdwn", Text: b.String(), Verbatim: true}})
			b.Reset()
		}
	}
	for _, line := range lines {
		// Bytes are never fewer than what Slack counts.
		if b.Len()+1+len(line) > maxSection {
			flush()
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	flush()
}

// mrkdwn writes a text in Slack's markup, with everything that isn't our own words in a code
// span. Nothing in one means anything, except for its end.
func mrkdwn(t alert.Text) string {
	var b strings.Builder
	for _, p := range t {
		if b.Len() > maxSection-6*maxPart-100 {
			b.WriteString("…") // whatever comes next might not fit into a block
			break
		}
		s := cut(p.Plain(), maxPart)
		if p.Kind == alert.Words {
			b.WriteString(escape(s))
			continue
		}
		// A backtick can't be escaped, so another character that looks like it takes its place.
		// A span with a space at its edge isn't one.
		if s = strings.TrimSpace(strings.ReplaceAll(s, "`", "ˋ")); s != "" {
			b.WriteString("`" + escape(s) + "`")
		}
	}
	return b.String()
}

// escape is all that Slack wants escaped. Links and mentions are between angle brackets.
func escape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}
