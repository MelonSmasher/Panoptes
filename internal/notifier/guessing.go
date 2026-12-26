package notifier

import (
	"cmp"
	"fmt"
	"net"
	"net/url"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/notifier/alert"
)

// aboutGuessing describes somebody who seems to be guessing names or passwords. device is what it's called where that happens, if it's known.
//
// It says how many names were tried, and not which: this goes to chats and mailboxes. The page that it leads to has those of people.
func (n *Notifier) aboutGuessing(ev *eventsv1.SigninGuessing, device alert.Text, what *alert.Event) {
	fact := func(label string, v ...any) {
		what.Facts = append(what.Facts, alert.Fact{Label: label, Value: alert.Say(v...)})
	}
	page, mac := "", net.HardwareAddr(ev.GetMac()).String()
	if ev.GetAccount() != "" {
		what.Title = alert.Say("Somebody may be guessing the password of ", alert.From(ev.GetAccount()))
		fact("What happened", fmt.Sprintf("within an hour, that name was refused on %d devices where it has never been let in", ev.GetDevices()))
		what.Details["account"], what.Details["devices"] = ev.GetAccount(), ev.GetDevices()
		page = "/person?name=" + url.QueryEscape(ev.GetAccount())
	} else {
		if what.Device == nil {
			device = alert.Say(value(mac))
		}
		what.Title = join("Somebody may be guessing names and passwords on ", device)
		fact("What happened", fmt.Sprintf("within an hour, at least %d different names were refused there", ev.GetNames()))
		fact("MAC address", value(mac))
		what.Details["mac"], what.Details["names"] = mac, ev.GetNames()
		page = "/monitor/refused?mac=" + url.QueryEscape(mac)
	}
	// What an access point calls itself is foreign text. Its address isn't.
	var where []any
	if ev.GetNas() != "" {
		where = append(where, alert.From(ev.GetNas()))
	} else if ev.GetNasAddress() != "" {
		where = append(where, value(ev.GetNasAddress()))
	}
	if ev.GetWifi() != "" {
		if len(where) > 0 {
			where = append(where, ", ")
		}
		where = append(where, "Wi-Fi ", alert.From(ev.GetWifi()))
	}
	if len(where) > 0 {
		fact("Where", where...)
	}
	what.Details["nas"], what.Details["wifi"] = cmp.Or(ev.GetNas(), ev.GetNasAddress()), ev.GetWifi()
	if n.cfg.PublicURL != "" {
		what.URL = n.cfg.PublicURL + page
	}
}
