// Package alerttest has alerts for tests, with names in them that try to break out of
// whatever they're put into.
package alerttest

import (
	"fmt"
	"time"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// Hostile are names that a device could give itself.
var Hostile = []string{
	"nas\r\nBcc: everyone@example.com\r\n\r\nHello",
	"@room look",
	"<!channel> <https://evil.example|click>",
	`<img src=x onerror="alert(1)"><script>alert(1)</script>`,
	"</code></li></ul><a href='https://evil.example'>Open in Panoptes</a>",
	"`] **bold** [login](http://evil.example)` ```",
	"login.example.com",
	"https://login.example.com/reset?token=1",
	"=?utf-8?q?=0D=0ABcc:_x=40example.com?=",
	"nas\u202egnp.exe\u202c",
	"\x1b]8;;http://evil.example\x07link",
	"{{.Secret}} %s ${HOME} $(id)",
	"\n.\r\nQUIT\r\n",
	"\xff\xfe\x00",
	"02:00:5e:00:53:01.local",
}

// At is when everything here happened.
var At = time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC)

// ID returns a ULID. The same number always gives the same one.
func ID(n int) string { return fmt.Sprintf("01JHKZ%020d", n) }

// NewDevice is an alert about a device with this name.
func NewDevice(n int, name string) *alert.Alert {
	title := alert.Say("New device: ", alert.From(name), " at ", alert.Part{Text: "192.0.2.7", Kind: alert.Value})
	return &alert.Alert{
		ID: ID(n), Type: alert.Single, CreatedAt: At.Add(time.Second), Title: title,
		Event: &alert.Event{
			ID: ID(n), Trigger: alert.NewDevice, OccurredAt: At, Title: title,
			Facts: []alert.Fact{
				{Label: "Name", Value: alert.Say(alert.From(name))},
				{Label: "IP address", Value: alert.Say(alert.Part{Text: "192.0.2.7", Kind: alert.Value})},
			},
			Site: &alert.Ref{ID: "hq", Name: "Main Office"},
			Device: &alert.Device{
				ID: "d1", Name: name,
				Addresses: []alert.Address{{IP: "192.0.2.7", Space: alert.Ref{ID: "lan", Name: "LAN"}}},
				MACs:      []alert.MAC{{MAC: "00:00:5e:00:53:01", Vendor: "Example Systems"}},
				URL:       "https://panoptes.example.com/device/d1",
			},
		},
	}
}

// Digest is a digest of devices with these names, out of total.
func Digest(n int, names []string, total int) *alert.Alert {
	s := &alert.Summary{
		Reason: alert.Baseline, URL: "https://panoptes.example.com/monitor/events", Since: At.Add(-time.Hour), Until: At, Total: total,
		Counts: []alert.Count{
			{Trigger: alert.NewDevice, Site: &alert.Ref{ID: "hq", Name: "Main Office"}, Count: total - 1},
			{Trigger: alert.RogueDHCP, Count: 1},
		},
	}
	for i, name := range names {
		s.Events = append(s.Events, *NewDevice(n+1+i, name).Event)
	}
	return &alert.Alert{
		ID: ID(n), Type: alert.Digest, CreatedAt: At.Add(time.Second), Summary: s,
		Title: alert.Say(fmt.Sprintf("%d events on networks that are new to Panoptes", total)),
	}
}
