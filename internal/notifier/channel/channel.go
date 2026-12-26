// Package channel keeps the settings of the notifier: where alerts go, and which ones. The
// API writes them, and the notifier reads them.
//
// Secrets go in and never come out: they're sealed on the way to the database, and only the
// notifier opens them.
package channel

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/chat"
	"github.com/melonsmasher/panoptes/internal/notifier/email"
	"github.com/melonsmasher/panoptes/internal/notifier/webhook"
)

// Kind is a way to deliver alerts.
type Kind string

// The kinds there are.
const (
	Webhook Kind = "webhook"
	Email   Kind = "email"
	Matrix  Kind = "matrix"
	Slack   Kind = "slack"
	Teams   Kind = "teams"
)

// Kinds lists them.
func Kinds() []Kind { return []Kind{Webhook, Email, Matrix, Slack, Teams} }

// Settings are what somebody decides about a channel. Exactly one of the pointers is set, and
// that decides the kind.
type Settings struct {
	Name    string
	Enabled bool

	Webhook *webhook.Config
	Email   *email.Config
	Matrix  *MatrixConfig
	Slack   *chat.Slack
	Teams   *chat.Teams
}

// MatrixConfig says which rooms get the alerts, and who may read them there. How to reach the
// homeserver, and as whom, is among the settings of the notifier itself.
type MatrixConfig struct {
	// Rooms are room IDs, such as !abc:example.com. All of them have to be encrypted.
	Rooms []string `json:"rooms"`
	// AllowedUsers are the user IDs, such as @alice:example.com, whose devices get the keys.
	// Anybody else in a room can't read the alerts.
	AllowedUsers []string `json:"allowed_users"`
}

const (
	maxName  = 100
	maxRooms = 50
	maxUsers = 200
)

// A room ID ends in the name of its homeserver, except in the newest rooms. Both kinds of ID
// are at most 255 bytes long.
var (
	roomID = regexp.MustCompile(`^![!-~]{1,254}$`)
	userID = regexp.MustCompile(`^@[a-z0-9._=/+-]+:[A-Za-z0-9.:\[\]-]+$`)
)

// Validate says what's wrong with it, for people to read.
func (c MatrixConfig) Validate() error {
	switch {
	case len(c.Rooms) == 0:
		return errors.New("at least one room is needed")
	case len(c.Rooms) > maxRooms:
		return fmt.Errorf("a channel can have at most %d rooms", maxRooms)
	case len(c.AllowedUsers) == 0:
		return errors.New("at least one user has to be allowed to read the alerts")
	case len(c.AllowedUsers) > maxUsers:
		return fmt.Errorf("a channel can have at most %d users", maxUsers)
	}
	for i, r := range c.Rooms {
		if !roomID.MatchString(r) {
			return errors.New("a room has to be given by its ID, such as !abcdef:example.com. It's in the room's advanced settings")
		}
		if slices.Contains(c.Rooms[:i], r) {
			return errors.New("a room is there twice")
		}
	}
	for i, u := range c.AllowedUsers {
		if !userID.MatchString(u) || len(u) > 255 {
			return errors.New("a user has to be given by their ID, such as @alice:example.com")
		}
		if slices.Contains(c.AllowedUsers[:i], u) {
			return errors.New("a user is there twice")
		}
	}
	return nil
}

// config is what each kind of configuration can do.
type config interface{ Validate() error }

func (s *Settings) config() (Kind, config, error) {
	var kinds []Kind
	var found config
	if s.Webhook != nil {
		kinds, found = append(kinds, Webhook), s.Webhook
	}
	if s.Email != nil {
		kinds, found = append(kinds, Email), s.Email
	}
	if s.Matrix != nil {
		kinds, found = append(kinds, Matrix), s.Matrix
	}
	if s.Slack != nil {
		kinds, found = append(kinds, Slack), s.Slack
	}
	if s.Teams != nil {
		kinds, found = append(kinds, Teams), s.Teams
	}
	if len(kinds) != 1 {
		return "", nil, errors.New("a channel has to be of one kind: a webhook, e-mail, Matrix, Slack or Teams")
	}
	return kinds[0], found, nil
}

// InvalidError says what's wrong with the settings, for people to read.
type InvalidError struct{ Problem string }

func (e *InvalidError) Error() string { return e.Problem }

func invalid(format string, args ...any) error { return &InvalidError{fmt.Sprintf(format, args...)} }

// check returns the kind, the configuration as JSON, and an InvalidError if it won't do. Of a webhook's
// address, the JSON only has what may be shown.
func (s *Settings) check() (Kind, []byte, error) { return s.checkUnless(false) }

// checkUnless is check, which takes a webhook's address as it is if that stays. Nobody could turn off or
// rename a channel otherwise whose address can't be opened any more.
func (s *Settings) checkUnless(stays bool) (Kind, []byte, error) {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || utf8.RuneCountInString(s.Name) > maxName || alert.Visible(s.Name) != s.Name {
		return "", nil, invalid("a channel needs a name of up to %d characters", maxName)
	}
	kind, c, err := s.config()
	if err == nil && !stays {
		err = c.Validate()
	}
	if err != nil {
		return "", nil, invalid("%s", err)
	}
	raw, err := stored(c)
	return kind, raw, err
}

// stored returns a configuration as JSON, with only what may be shown of a webhook's address.
func stored(c config) ([]byte, error) {
	if w, ok := c.(*webhook.Config); ok {
		shown := *w
		shown.URL = w.Shown()
		c = shown
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("channel: %w", err)
	}
	return raw, nil
}

// checkSecret returns an InvalidError if this secret doesn't go with the settings.
func (s *Settings) checkSecret(secret string) error {
	var err error
	switch {
	case s.Webhook != nil:
		err = webhook.ValidateSecret(secret)
	case s.Email != nil:
		err = s.Email.ValidatePassword(secret)
	case s.Slack != nil:
		err = s.Slack.ValidateURL(secret)
	case s.Teams != nil:
		err = s.Teams.ValidateURL(secret)
	case secret != "":
		err = errors.New("this kind of channel has no secret")
	}
	if err != nil {
		return invalid("%s", err)
	}
	return nil
}

// keepsSecret reports whether a secret that was given for the old settings can stay. A
// password is sent to the server, so it can't: whoever may change a channel could otherwise
// have it sent to a server of their own.
func (s *Settings) keepsSecret(old *Settings) bool {
	if s.Email == nil || old.Email == nil {
		return true
	}
	return s.Email.Host == old.Email.Host && s.Email.Port == old.Email.Port && s.Email.Username == old.Email.Username
}

// Channel is a channel as it's stored.
type Channel struct {
	Settings
	OrgID, ID string
	Kind      Kind
	HasSecret bool
	CreatedAt time.Time
	UpdatedAt time.Time
	Health    Health

	sealed []byte
	// address is a webhook's whole address, sealed. closed says that it hasn't been opened, and why. Then
	// the configuration only has the beginning of it, and nothing can be sent there.
	address []byte
	closed  error
}

// Health is how deliveries have been going.
type Health struct {
	// LastDeliveredAt is zero if nothing ever was.
	LastDeliveredAt time.Time
	// FailingSince is zero if the last delivery worked.
	FailingSince time.Time
	LastFailedAt time.Time
	// LastError is why the last failure failed.
	LastError string
	// Warnings are things to look into, although alerts are delivered.
	Warnings []string
}

// Targets lists the places that an alert goes to on this channel. Each has deliveries of its
// own. "" stands for the only one.
func (c *Channel) Targets() []string {
	switch {
	case c.Email != nil:
		return c.Email.Recipients
	case c.Matrix != nil:
		return c.Matrix.Rooms
	}
	return []string{""}
}

// unpack fills in the configuration for the kind.
func (c *Channel) unpack(raw []byte) error {
	var into any
	switch c.Kind {
	case Webhook:
		c.Webhook = &webhook.Config{}
		into = c.Webhook
	case Email:
		c.Email = &email.Config{}
		into = c.Email
	case Matrix:
		c.Matrix = &MatrixConfig{}
		into = c.Matrix
	case Slack:
		c.Slack = &chat.Slack{}
		into = c.Slack
	case Teams:
		c.Teams = &chat.Teams{}
		into = c.Teams
	default:
		return fmt.Errorf("channel: %s is a %s, which this version doesn't know", c.ID, c.Kind)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		return fmt.Errorf("channel: %s: %w", c.ID, err)
	}
	if c.address != nil {
		c.closed = errClosed
	}
	return nil
}

// Randomized says what to do about devices that make up their MAC addresses.
type Randomized string

const (
	// InDigest puts them in a digest.
	InDigest Randomized = "digest"
	// AsOthers alerts about each one, like about any other device.
	AsOthers Randomized = "alert"
	// Ignored leaves them out.
	Ignored Randomized = "ignore"
)

// Subscription sends the alerts of a trigger to a channel.
type Subscription struct {
	ChannelID string
	// Sites limits it to these. Empty means all of them, unless AllSites is false: then the
	// sites it was for have been deleted, and it's for none.
	Sites    []string
	AllSites bool
	// Randomized only matters if the trigger HasRandomized. Empty stands for InDigest, or for
	// NewOnPort, AsOthers: whoever watches a port wants to know who's there.
	Randomized Randomized
	// Roaming adds devices that went from one access point to another. It only matters if the
	// trigger HasRoaming.
	Roaming bool
	// Ports are the ones it's for, if the trigger HasPorts. That takes at least one, or else
	// they were on switches that nobody polls any more, and it's for none.
	Ports []Port
}

// Port is a port of a switch.
type Port struct {
	// SwitchID is the switch's ID as a device.
	SwitchID string
	// InfrastructureID identifies an existing watch even when the switch has no device.
	InfrastructureID string
	// Name is what the switch calls the port. "" stands for all of them.
	Name string
}

// HasRandomized reports whether a trigger's subscriptions say what to do about devices that
// make up their MAC addresses. An address conflict matters whoever is in it.
func HasRandomized(t alert.Trigger) bool {
	return slices.Contains([]alert.Trigger{
		alert.NewDevice, alert.DeviceGone, alert.IPChanged, alert.HostnameChanged, alert.MACMoved, alert.VLANChanged, alert.NewOnPort,
	}, t)
}

// HasRoaming reports whether a trigger can go off because a device went to another access point.
func HasRoaming(t alert.Trigger) bool { return t == alert.MACMoved }

// HasPorts reports whether a trigger's subscriptions are for certain ports.
func HasPorts(t alert.Trigger) bool { return t == alert.NewOnPort }
