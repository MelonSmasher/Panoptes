// Package webhook delivers alerts as signed HTTP requests.
//
// An alert is a POST with a JSON body, described by Body. Three headers come with it:
//
//	Content-Type:        application/json
//	Panoptes-Timestamp:  1800000000, when this attempt was made, in seconds since 1970
//	Panoptes-Signature:  sha256=…, in hexadecimal
//
// The signature is the HMAC-SHA256 of the timestamp, a dot and the body, with the channel's
// secret as the key. A receiver should compute it from the bytes it got, compare the two in
// constant time, and refuse a timestamp that's more than a few minutes off.
//
// Any status from 200 to 299 means that the alert has arrived. After other answers it's sent
// again later, except for those that say it's no use. An alert can arrive more than once, and
// then has the same ID.
package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/melonsmasher/panoptes/internal/notifier/alert"
	"github.com/melonsmasher/panoptes/internal/notifier/outbound"
)

const (
	// TimestampHeader and SignatureHeader are described in the package comment.
	TimestampHeader = "Panoptes-Timestamp"
	SignatureHeader = "Panoptes-Signature"

	// timeout is for the whole request.
	timeout = 20 * time.Second

	minSecret, maxSecret = 16, 1024
	maxURL               = 2048
)

// Config says where a channel's alerts go.
type Config struct {
	URL string `json:"url"`
	// PlainHTTP allows a URL that starts with http://. Anybody on the way can read the alerts
	// then, though nobody can forge them.
	PlainHTTP bool `json:"plain_http,omitempty"`
}

// left stands for the part of a URL that isn't shown.
const left = "…"

// Shown is the URL without its path and its query, for people to see. Many services have a secret in
// there: whoever knows it can post to them.
func (c Config) Shown() string {
	u, err := url.Parse(c.URL)
	if err != nil {
		return left
	}
	shown := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" {
		shown += "/" + left
	}
	return shown
}

// Instead returns this configuration with the whole URL of the one before, if somebody has left that as
// it was shown.
func (c Config) Instead(before Config) Config {
	if c.URL == before.Shown() {
		c.URL = before.URL
	}
	return c
}

// Validate says what's wrong with it, for people to read.
func (c Config) Validate() error {
	u, err := url.Parse(c.URL)
	switch {
	case strings.Contains(c.URL, left):
		return errors.New("that's only the beginning of the URL. Leave it exactly as it was shown to keep the one there is, or enter all of another one")
	case err != nil || u.Hostname() == "" || len(c.URL) > maxURL:
		return errors.New("that isn't a URL such as https://hooks.example.com/panoptes")
	case u.User != nil:
		return errors.New("the URL can't have a user name or a password in it")
	case u.Fragment != "":
		return errors.New("the URL can't have a # in it")
	case u.Scheme == "http" && !c.PlainHTTP:
		return errors.New("the URL has to start with https://, unless plain HTTP is allowed for this channel")
	case u.Scheme != "https" && u.Scheme != "http":
		return errors.New("the URL has to start with https://")
	}
	return nil
}

// ValidateSecret says what's wrong with a secret to sign with.
func ValidateSecret(secret string) error {
	if len(secret) < minSecret || len(secret) > maxSecret {
		return fmt.Errorf("the secret has to have between %d and %d characters", minSecret, maxSecret)
	}
	return nil
}

// Body is what's in a request.
//
// Text and Title are made for people. What other devices have said about themselves is
// defanged in them, so that they can be passed on to a chat. Everywhere else, names are just
// as they were collected, and can say anything at all.
type Body struct {
	// Version is 1. It goes up if a field changes its meaning, but not for a new one.
	Version int        `json:"version"`
	ID      string     `json:"id"`
	Type    alert.Type `json:"type"` // alert, digest or test
	// CreatedAt is when Panoptes put this together.
	CreatedAt time.Time `json:"created_at"`
	Title     string    `json:"title"`
	Text      string    `json:"text"`
	// Event is there if the type is alert.
	Event *Event `json:"event,omitempty"`
	// Digest is there if the type is digest.
	Digest *Digest `json:"digest,omitempty"`
}

// Event is something that happened.
type Event struct {
	ID string `json:"id"`
	// Trigger is one of those below, or new_device. That of an alert rule starts with rule_.
	Trigger    alert.Trigger `json:"trigger"`
	OccurredAt time.Time     `json:"occurred_at"`
	Title      string        `json:"title"`
	Site       *alert.Ref    `json:"site,omitempty"`
	Device     *alert.Device `json:"device,omitempty"`
	URL        string        `json:"url,omitempty"` // the page about it, if that isn't the device's
	// Details depend on the trigger. All of them can be missing.
	//
	//	device_gone       last_seen_at
	//	ip_changed        old_ip, new_ip, address_space
	//	ip_conflict       ip, address_space, hosts: a list of device_id, name and mac, and for a virtual
	//	                  gateway, which has no device_id, gateway: protocol and group. polled_device, if
	//	                  it's the address of one: its id and name. also_ips, if the same two devices
	//	                  share other addresses as well, as one with two network cards does
	//	mac_conflict      mac, networks: a list of address_space, and if that's known, the ip that it has
	//	                  there, and seen_by, the eye or the switch that saw it last
	//	hostname_changed  old_hostname, new_hostname
	//	rogue_dhcp        server_ip or server_duid, eye, interface, range_id
	//	new_gateway       ip, address_space, mac, protocol: vrrp, hsrp or glbp; group, eye,
	//	                  interface, said_by: the MAC address of whoever announced it; plugged_in:
	//	                  the switch and the port that it's on, as in mac_moved
	//	eye_offline       state: offline, or online once they're back; eyes: a list of id, name
	//	                  and last_heard_at, from before they went offline; whole_site, if state
	//	                  is offline; still_offline, a list, if it's online; devices_gone, how
	//	                  many devices at the site were found to be gone since then.
	//	                  Or state: unapproved, for one that got new keys without an
	//	                  administrator's token; eyes: a list of its id and name; enrolled_at.
	//	                  Or state: copied, for one whose keys two machines use; eyes: a list of
	//	                  its id and name; started_at: when each of the two started.
	//	                  Or state: overrun, for a place with too many new devices; eyes;
	//	                  interface or infrastructure_device_id; refused, or early if nothing has been
	//	                  left out so far and new devices only keep coming.
	//	                  Or state: too_many_changes, for an eye that says that addresses change
	//	                  hands all the time; eyes; changes, in 24 hours; hosts, about how many
	//	                  have IPv4.
	//	                  Or state: new_addresses, for an interface where known devices have too
	//	                  many new addresses; eyes; interface; refused; mac, the device that has
	//	                  the most, and its percent.
	//	                  Or state: overheard, for an interface where the eye hears too much; eyes;
	//	                  interface; mac, the loudest there, and its percent; early, if it's only
	//	                  a notice so far. Or state: sends_too_much; eyes; early.
	//	                  Or state: bus_filling; stream; percent. Or state: bus_set_aside;
	//	                  stream; subject; attempts. Or state: suspended, for one that flooded
	//	                  the message bus; eyes or workers: a list of its id and name; until;
	//	                  messages_per_second and bytes_per_second, or heartbeats_per_second, if
	//	                  it was too many of those, or other_name, if it logged in there under
	//	                  another name instead. Or state: bus_unguarded, if nobody looks for such
	//	                  floods; last_looked_at, if somebody ever has. Or state: bus_guarded. Or
	//	                  state: worker_unguarded, if the firewall guard on a worker's host doesn't
	//	                  hold it back; workers; problem; since. Or state: worker_guarded; workers. Or
	//	                  state: switch_unread, if nobody reads a switch because its login is kept
	//	                  back; switches; eyes; why; since. Or state: switch_read_again; switches. Or
	//	                  state: disk_filling; holds, a list; urgent;
	//	                  total_bytes; free_bytes; days_left, if that's known; fastest and
	//	                  fastest_bytes_per_day, if something grows; eyes that sent a lot. Or
	//	                  state: disk_freed; holds; total_bytes; free_bytes. Or state:
	//	                  deletion_announced, if old devices will be deleted by themselves; devices, how
	//	                  many; from; kept_days; randomized_days; waiting, how many more there are
	//	                  where nobody is looking now, if any. Or state: deletion_done, once a day while
	//	                  any go; devices; day. Or state: search_unreliable; problem and since, if searches
	//	                  don't work; or devices, missing, old, extra and again, which are how many the
	//	                  search index had wrong. Or state: search_reliable. Or state: restored, after
	//	                  a restore, to show that this channel works; backup_from. Or state:
	//	                  clock_doubted, if somebody has to say whether the server's date is right;
	//	                  day; trusted_day, the last one without doubt; free_bytes. Or state:
	//	                  secret_ends, if the client secret of a provider that people sign in with ends
	//	                  soon; provider; day. Or state:
	//	                  channel_failing, if nothing gets through another channel; channel
	//	network_gear      state: gear_question, if somebody has to know or to say something about the
	//	                  switches, routers and access points of a management network; network;
	//	                  gear, a list of the first few, with address, name and why; total; cause:
	//	                  waits, until somebody says that it may be read; refused, if it turns down
	//	                  the login; unclear, address or merged, if it isn't clear which device it
	//	                  is; claimed, if something else says that it has the address of one; moved,
	//	                  if one is read at another address from now on; displaced, if other
	//	                  hardware answers where one was; changed, if nothing new is read until
	//	                  somebody presses again; or paused, if a login isn't tried on anything new
	//	                  for now. There can be others later. Or state: port_errors, if ports of a
	//	                  switch had next to no errors and now have many, for hours; switches;
	//	                  ports, a list of the first few, with port, errors, damaged, which are those
	//	                  of them that arrived damaged, and since; total. Or state: power_short, if a
	//	                  switch gives nearly all the power over its cables that it can; switches;
	//	                  units, each with unit, used_watts and capacity_watts. Or state:
	//	                  power_refused, if it keeps refusing power to somebody; switches; ports;
	//	                  total
	//	password_guessing  somebody seems to be guessing. mac and names, how many different ones were tried
	//	                  within an hour at least, if it's about one device; or account and devices, on
	//	                  how many it was tried where it had never been let in, if it's about a person. nas
	//	                  and wifi, where it was last. It never has the names that were tried
	//	dhcp_full         state: full or freed; network; address_space; in_use and free, how many addresses
	//	                  of those that DHCP can give out there
	//	every_port        state: worker_shut_out, if everything has been refused to a worker for a
	//	                  day; workers; devices, how many; since. Or state: rounds_stopped, if
	//	                  several devices had trouble; workers; devices; until; address_space;
	//	                  network, if it was only one. Or state: rounds_off, for one device that's
	//	                  left alone; reason: rounds or usual_scans; times; until, if it goes on
	//	                  by itself; or for several in a
	//	                  network; workers; devices; address_space; network
	//	mac_moved         from, to, roamed: whether both are ports with an access point. from and
	//	                  to have a switch, with id and name, a port, and if they're known, a
	//	                  port_label, a vlan and a vlan_name
	//	vlan_changed      from, to
	//	new_on_port       to
	//	switch_on_port    port, like to; by_crowd: whether it's only known by how many devices are
	//	                  there; name, what it calls itself; was_type, what was on the port before;
	//	                  computer: it's a computer that forwards; leads_to, the switch that's read
	//	                  and that it says it is; unasked: that switch couldn't be read since, so
	//	                  it had no chance to confirm it
	//
	// These are all about a service, and have ip, address_space, port and transport too:
	//
	//	new_service          protocol, product, version
	//	uncommon             the same
	//	service_gone
	//	open_database        protocol
	//	cert_changed         old_name, old_sha256, old_expires_at, new_name, new_sha256, new_expires_at
	//	cert_expiring        name, sha256, expires_at
	//	ssh_hostkey_changed  old_fingerprint, new_fingerprint
	//	page_changed         old_title, old_app, old_login, new_title, new_app, new_login. For a site: site, title, and gone if it is
	//
	// new_vuln, kev_match, kev_named and epss_alarm have total, and vulnerabilities: a list of the worst
	// ones, with id, severity, cvss, epss, kev and services. Those have address_space, ip, port,
	// transport, product and version.
	//
	// If alert rules don't work, or do again, that has state: rule_failing or rule_works_again; and rules, a list of id, name and
	// since, for rule_failing also with problem, and last_worked if they ever did. The trigger is the first one's, or
	// eye_offline if nobody gets their alerts.
	//
	// And those of alert rules have rule, total, and matches. That's a list of the first few, with
	// device_id, name, and for a service, port, transport, protocol, and ip if it's known.
	Details map[string]any `json:"details,omitempty"`
}

// Digest is many events at once.
type Digest struct {
	// Reason is why these came together: baseline for what a new network started out with, first_scan for
	// what the first scan of a new device found, new_data for what new data about vulnerabilities brought
	// to light, new_rules for what other rules for comparing versions did, other_site for web servers whose sites aren't what they were,
	// only_possible for exploited vulnerabilities that a device may have, randomized for devices that make up their MAC addresses, or storm for what was too much to
	// send one by one. There can be others later.
	//
	// In only_possible, there's one event for each vulnerability. Its details have id, and devices: how many may have it. Total is how many
	// vulnerabilities there are, and counts are of devices.
	Reason string        `json:"reason"`
	URL    string        `json:"url,omitempty"` // the page with the events
	Since  time.Time     `json:"since"`
	Until  time.Time     `json:"until"`
	Total  int           `json:"total"`
	Counts []alert.Count `json:"counts"`
	// Events has the first ones. There are more if it's shorter than Total.
	Events []Event `json:"events"`
}

// NewBody describes an alert.
func NewBody(a *alert.Alert) Body {
	b := Body{Version: 1, ID: a.ID, Type: a.Type, CreatedAt: a.CreatedAt, Title: a.Subject(), Text: a.Plain(0)}
	if a.Event != nil {
		e := newEvent(a.Event)
		b.Event = &e
	}
	if s := a.Summary; s != nil {
		b.Digest = &Digest{Reason: s.Reason, URL: s.URL, Since: s.Since, Until: s.Until, Total: s.Total, Counts: s.Counts, Events: []Event{}}
		for i := range s.Events {
			b.Digest.Events = append(b.Digest.Events, newEvent(&s.Events[i]))
		}
	}
	return b
}

func newEvent(e *alert.Event) Event {
	return Event{
		ID: e.ID, Trigger: e.Trigger, OccurredAt: e.OccurredAt, Title: e.Title.Plain(),
		Site: e.Site, Device: e.Device, URL: e.URL, Details: e.Details,
	}
}

// Sign returns the signature of a body that's sent at a time.
func Sign(secret string, at time.Time, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(at.Unix(), 10) + "."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// Sender delivers alerts.
type Sender struct {
	secure, plain *http.Client
	now           func() time.Time
}

// NewSender returns a Sender whose requests go through the guard.
func NewSender(g *outbound.Guard) *Sender {
	return &Sender{secure: g.Client(timeout, false), plain: g.Client(timeout, true), now: time.Now}
}

// Send delivers an alert. It returns the status of the answer. The error is a Failure.
func (s *Sender) Send(ctx context.Context, c Config, secret string, a *alert.Alert) (code int, err error) {
	if err := c.Validate(); err != nil {
		return 0, &outbound.Failure{Reason: err.Error(), Permanent: true}
	}
	body, err := json.Marshal(NewBody(a))
	if err != nil {
		return 0, &outbound.Failure{Reason: "the alert can't be written as JSON", Permanent: true, Err: err}
	}
	client := s.secure
	if c.PlainHTTP {
		client = s.plain
	}
	now := s.now()
	code, _, err = outbound.Post(ctx, client, c.URL, body, map[string]string{
		TimestampHeader: strconv.FormatInt(now.Unix(), 10), SignatureHeader: Sign(secret, now, body),
	})
	return code, err
}
