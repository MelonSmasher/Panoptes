package chat

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// maxCard keeps a message below the 28 KB that Teams takes, with room for what the workflow adds.
const maxCard = 24 << 10

type teamsMessage struct {
	Type        string            `json:"type"`
	Attachments []teamsAttachment `json:"attachments"`
}

type teamsAttachment struct {
	ContentType string  `json:"contentType"`
	ContentURL  *string `json:"contentUrl"` // always null, and it has to be there
	Content     card    `json:"content"`
}

// card is an Adaptive Card: https://adaptivecards.microsoft.com
type card struct {
	Schema  string `json:"$schema"`
	Type    string `json:"type"`
	Version string `json:"version"`
	// Teams has settings of its own in here. Mentions would be too, and there are none.
	Teams   cardWidth    `json:"msteams"`
	Body    []cardBlock  `json:"body"`
	Actions []cardAction `json:"actions,omitempty"`
}

type cardWidth struct {
	Width string `json:"width"`
}

// cardBlock is a RichTextBlock. A TextBlock would be simpler, but takes its text for Markdown.
type cardBlock struct {
	Type    string    `json:"type"`
	Spacing string    `json:"spacing,omitempty"`
	Inlines []textRun `json:"inlines"`
}

type textRun struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Size     string `json:"size,omitempty"`
	Weight   string `json:"weight,omitempty"`
	FontType string `json:"fontType,omitempty"`
}

type cardAction struct {
	Type  string `json:"type"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

// Teams posts an alert to a workflow that starts with "When a Teams webhook request is received".
// It returns the status of the answer, which only says that the workflow has it, and not that it
// was posted. The error is a Failure.
func (s *Sender) Teams(ctx context.Context, webhook string, a *alert.Alert) (code int, err error) {
	body, err := newTeamsMessage(a)
	if err != nil {
		return 0, err
	}
	return s.post(ctx, webhook, body, func(code int, _ string) string {
		switch code {
		case http.StatusUnauthorized, http.StatusForbidden:
			return "the workflow has to let anyone start it, because Panoptes has no account to sign in with"
		case http.StatusBadRequest, http.StatusNotFound, http.StatusGone:
			return "the workflow may be turned off or deleted, or have a new URL. Look at it in the Workflows app"
		}
		return ""
	})
}

// newTeamsMessage returns a message that Teams takes. If the alert is too big for that, it says
// less.
func newTeamsMessage(a *alert.Alert) (body []byte, err error) {
	for _, most := range []struct{ facts, events int }{{40, 30}, {20, 15}, {10, 5}, {5, 1}} {
		body, err = encode(teamsMessage{Type: "message", Attachments: []teamsAttachment{{
			ContentType: "application/vnd.microsoft.card.adaptive", Content: newCard(a, most.facts, most.events),
		}}})
		if err != nil || len(body) <= maxCard {
			break
		}
	}
	return body, err
}

func newCard(a *alert.Alert, maxFacts, maxEvents int) card {
	c := card{
		Schema: "http://adaptivecards.io/schemas/adaptive-card.json", Type: "AdaptiveCard", Version: "1.2", Teams: cardWidth{"Full"},
	}
	add := func(spacing string, runs []textRun) {
		c.Body = append(c.Body, cardBlock{Type: "RichTextBlock", Spacing: spacing, Inlines: runs})
	}
	title := runs(a.Title)
	for i := range title {
		title[i].Size, title[i].Weight = "Medium", "Bolder"
	}
	add("", title)
	facts, events, more := a.Lines(maxFacts, maxEvents)
	first := func(i int) string {
		if i == 0 {
			return "Medium"
		}
		return "None"
	}
	for i, f := range facts {
		add(first(i), append([]textRun{{Type: "TextRun", Text: f.Label + ": ", Weight: "Bolder"}}, runs(f.Value)...))
	}
	for i, e := range events {
		add(first(i), append([]textRun{{Type: "TextRun", Text: "• "}}, runs(e.Title)...))
	}
	if more > 0 {
		add("None", []textRun{{Type: "TextRun", Text: fmt.Sprintf("and %d more", more)}})
	}
	if to := link(a); to != "" {
		c.Actions = []cardAction{{Type: "Action.OpenUrl", Title: openLabel, URL: to}}
	}
	return c
}

// function is the start of what an Adaptive Card doesn't take for text. Its documentation has it in
// capital letters.
var function = regexp.MustCompile(`(?i)\{\{(DATE|TIME)`)

// runs returns the parts of a text, with everything that isn't our own words in a fixed-width
// font.
func runs(t alert.Text) (list []textRun) {
	for _, p := range t {
		s, font := cut(p.Plain(), maxPart), ""
		if p.Kind != alert.Words {
			font = "Monospace"
		}
		// The one thing with a meaning is {{DATE(…)}}, and {{TIME(…)}}. It has none in two pieces. Other
		// braces stay together: a name full of them would make so many pieces that Teams refuses the
		// message, and then nobody hears of that device.
		for s != "" {
			piece := s
			if at := function.FindStringIndex(s); at != nil {
				piece = s[:at[0]+1]
			}
			list, s = append(list, textRun{Type: "TextRun", Text: piece, FontType: font}), s[len(piece):]
		}
	}
	return list
}
