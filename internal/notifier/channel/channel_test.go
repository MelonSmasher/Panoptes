package channel

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/chat"
	"github.com/melonsmasher/panoptes/internal/notifier/email"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

func hook() Settings {
	return Settings{Name: "On call", Enabled: true, Webhook: &webhook.Config{URL: "https://hooks.example.com/panoptes"}}
}

func mail() Settings {
	return Settings{Name: "Operations", Enabled: true, Email: &email.Config{
		Host: "mail.example.com", Port: 465, Security: email.TLS, Username: "panoptes",
		From: "panoptes@example.com", Recipients: []string{"ops@example.com", "lead@example.com"},
	}}
}

func rooms() Settings {
	return Settings{Name: "Chat", Enabled: true, Matrix: &MatrixConfig{
		Rooms: []string{"!one:example.com", "!two:example.com"}, AllowedUsers: []string{"@alice:example.com"},
	}}
}

func slack() Settings { return Settings{Name: "Slack", Enabled: true, Slack: &chat.Slack{}} }

func teams() Settings { return Settings{Name: "Teams", Enabled: true, Teams: &chat.Teams{}} }

func TestSettings(t *testing.T) {
	t.Parallel()
	for want, s := range map[Kind]Settings{Webhook: hook(), Email: mail(), Matrix: rooms(), Slack: slack(), Teams: teams()} {
		if kind, _, err := s.check(); err != nil || kind != want {
			t.Errorf("a good %s: %q, %v", want, kind, err)
		}
	}
	for what, change := range map[string]func(*Settings){
		"no name":             func(s *Settings) { s.Name = "  " },
		"a long name":         func(s *Settings) { s.Name = strings.Repeat("x", 101) },
		"a line break":        func(s *Settings) { s.Name = "a\nb" },
		"no kind":             func(s *Settings) { s.Webhook = nil },
		"two kinds":           func(s *Settings) { s.Matrix = rooms().Matrix },
		"a bad configuration": func(s *Settings) { s.Webhook.URL = "http://hooks.example.com" },
	} {
		s := hook()
		change(&s)
		_, _, err := s.check()
		var bad *InvalidError
		if !errors.As(err, &bad) {
			t.Errorf("%s: %v, want an InvalidError", what, err)
		}
	}
}

func TestMatrixConfig(t *testing.T) {
	t.Parallel()
	for what, change := range map[string]func(*MatrixConfig){
		"no rooms":           func(c *MatrixConfig) { c.Rooms = nil },
		"an alias":           func(c *MatrixConfig) { c.Rooms = []string{"#ops:example.com"} },
		"a space in a room":  func(c *MatrixConfig) { c.Rooms = []string{"!ab c:example.com"} },
		"a long room":        func(c *MatrixConfig) { c.Rooms = []string{"!" + strings.Repeat("x", 255)} },
		"the same room":      func(c *MatrixConfig) { c.Rooms = []string{"!a:b", "!a:b"} },
		"too many rooms":     func(c *MatrixConfig) { c.Rooms = slices.Repeat([]string{"!a:b"}, 51) },
		"no users":           func(c *MatrixConfig) { c.AllowedUsers = nil },
		"a name":             func(c *MatrixConfig) { c.AllowedUsers = []string{"alice"} },
		"everybody":          func(c *MatrixConfig) { c.AllowedUsers = []string{"@*:example.com"} },
		"the same user":      func(c *MatrixConfig) { c.AllowedUsers = []string{"@a:b", "@a:b"} },
		"a user with a line": func(c *MatrixConfig) { c.AllowedUsers = []string{"@a:b\n"} },
	} {
		c := *rooms().Matrix
		change(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: it's valid", what)
		}
	}
	// Rooms of version 12 and later have no homeserver in their IDs.
	c := MatrixConfig{Rooms: []string{"!31hneApxJ_1o-63DmFrpeqnkFfWppnzWso1JvH3ogLM"}, AllowedUsers: []string{"@a.b=c/d+e:[2001:db8::1]:8448"}}
	if err := c.Validate(); err != nil {
		t.Errorf("the newest kind of room: %v", err)
	}
}

func TestSecrets(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		what     string
		settings Settings
		secret   string
		fine     bool
	}{
		{"a webhook with a key", hook(), "0123456789abcdef", true},
		{"a webhook without one", hook(), "", false},
		{"a mail account with a password", mail(), "hunter2", true},
		{"a mail account without one", mail(), "", false},
		{"Matrix", rooms(), "", true},
		{"Matrix with a secret", rooms(), "0123456789abcdef", false},
		{"Slack with a webhook", slack(), "https://hooks.slack.com/services/T0/B0/x", true},
		{"Slack without one", slack(), "", false},
		{"Teams with a workflow", teams(), "https://x.environment.api.powerplatform.com/x?sig=x", true},
		{"Teams with a key", teams(), "0123456789abcdef", false},
	} {
		if err := tt.settings.checkSecret(tt.secret); (err == nil) != tt.fine {
			t.Errorf("%s: %v", tt.what, err)
		}
	}
}

// Changing where a password is sent mustn't be a way to find it out.
func TestAPasswordStaysWithItsServer(t *testing.T) {
	t.Parallel()
	old := mail()
	for what, tt := range map[string]struct {
		change func(*Settings)
		keeps  bool
	}{
		"the recipients": {func(s *Settings) { s.Email.Recipients = []string{"new@example.com"} }, true},
		"the name":       {func(s *Settings) { s.Name = "Ops" }, true},
		"the server":     {func(s *Settings) { s.Email.Host = "mail.evil.example" }, false},
		"the port":       {func(s *Settings) { s.Email.Port = 2525 }, false},
		"the user name":  {func(s *Settings) { s.Email.Username = "root" }, false},
	} {
		s := mail()
		tt.change(&s)
		if s.keepsSecret(&old) != tt.keeps {
			t.Errorf("with a change to %s, the password stays: %v, want %v", what, !tt.keeps, tt.keeps)
		}
	}
}

func TestTargets(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		settings Settings
		want     []string
	}{
		{hook(), []string{""}},
		{mail(), []string{"ops@example.com", "lead@example.com"}},
		{rooms(), []string{"!one:example.com", "!two:example.com"}},
		{slack(), []string{""}},
	} {
		c := &Channel{Settings: tt.settings}
		if got := c.Targets(); !slices.Equal(got, tt.want) {
			t.Errorf("%s delivers to %q, want %q", tt.settings.Name, got, tt.want)
		}
		if c.HasTarget(tt.want[0]) != nil || c.HasTarget("someone@else.example") == nil {
			t.Errorf("%s doesn't know its own targets", tt.settings.Name)
		}
	}
}

func TestChoices(t *testing.T) {
	t.Parallel()
	for _, trigger := range alert.Triggers() {
		if HasPorts(trigger) != (trigger == alert.NewOnPort) || HasRoaming(trigger) != (trigger == alert.MACMoved) {
			t.Errorf("%s has ports: %v, and roaming: %v", trigger, HasPorts(trigger), HasRoaming(trigger))
		}
	}
	if HasRandomized(alert.IPConflict) || HasRandomized(alert.EyeOffline) || !HasRandomized(alert.NewOnPort) {
		t.Error("the wrong triggers have a choice for random MAC addresses")
	}
}
