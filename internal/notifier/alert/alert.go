// Package alert says what's in an alert, and writes it down for people.
//
// An alert is put together once, from an event and what the database knew at the time, and is
// then stored. Every attempt to deliver it, on any channel, starts from the same content.
//
// Hostnames and the like come from devices on the network, and can say anything. They stay
// marked as foreign up to the moment that a channel renders them.
package alert

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// Trigger is what causes alerts. Subscriptions go by it.
type Trigger string

// The built-in triggers.
const (
	NewDevice  Trigger = "new_device"
	DeviceGone Trigger = "device_gone"
	IPChanged  Trigger = "ip_changed"
	IPConflict Trigger = "ip_conflict"
	// MACConflict is for one MAC address that's in several address spaces at the same time.
	MACConflict     Trigger = "mac_conflict"
	HostnameChanged Trigger = "hostname_changed"
	RogueDHCP       Trigger = "rogue_dhcp"
	NewGateway      Trigger = "new_gateway"
	// DHCPFull is for a network in which DHCP has nearly run out of addresses, and for when it has room again.
	DHCPFull Trigger = "dhcp_full"
	// EyeOffline is also for when it's back, and for an eye that got new keys without permission.
	EyeOffline Trigger = "eye_offline"
	// NetworkGear is for what somebody has to know or to say about switches, routers and access points in management networks.
	NetworkGear Trigger = "network_gear"
	// Guessing is for somebody who seems to be guessing names or passwords to get into the network.
	Guessing Trigger = "password_guessing"

	// These are about where devices are plugged in.
	MACMoved    Trigger = "mac_moved"
	VLANChanged Trigger = "vlan_changed"
	// NewOnPort is only for the ports that a subscription names.
	NewOnPort Trigger = "new_on_port"
	// SwitchOnPort is for a switch that nobody reads, or something like it, where devices were plugged in. Whoever has
	// NewOnPort for that port gets it too.
	SwitchOnPort Trigger = "switch_on_port"

	// These are about what workers find.
	NewService     Trigger = "new_service"
	ServiceGone    Trigger = "service_gone"
	CertChanged    Trigger = "cert_changed"
	CertExpiring   Trigger = "cert_expiring"
	HostkeyChanged Trigger = "ssh_hostkey_changed"
	OpenDatabase   Trigger = "open_database"
	Uncommon       Trigger = "uncommon"
	PageChanged    Trigger = "page_changed"
	// EveryPort is for when trying every TCP port of the devices has had to stop somewhere.
	EveryPort Trigger = "every_port"

	// These are about known vulnerabilities, as far as versions tell.
	NewVuln   Trigger = "new_vuln"
	KEVMatch  Trigger = "kev_match"
	EPSSAlarm Trigger = "epss_alarm"
	// KEVNamed is for software that attackers know a way into, while it isn't clear whether this version of it is affected.
	KEVNamed Trigger = "kev_named"
)

// Triggers lists them, in the order to show them.
func Triggers() []Trigger {
	return []Trigger{
		NewDevice, DeviceGone, IPChanged, IPConflict, MACConflict, HostnameChanged, RogueDHCP, NewGateway, Guessing, DHCPFull, EyeOffline, NetworkGear,
		MACMoved, VLANChanged, NewOnPort, SwitchOnPort,
		NewService, ServiceGone, Uncommon, OpenDatabase, CertChanged, CertExpiring, HostkeyChanged, PageChanged, EveryPort,
		KEVMatch, KEVNamed, NewVuln, EPSSAlarm,
	}
}

// ForRule returns the trigger that an alert rule is. Alerts about what it finds, and
// subscriptions to them, are the same as for the others.
func ForRule(ruleID string) Trigger { return rulePrefix + Trigger(strings.ToLower(ruleID)) }

const rulePrefix = "rule_"

// IsRule reports whether a trigger is an alert rule, and not one of Triggers.
func (t Trigger) IsRule() bool { return strings.HasPrefix(string(t), rulePrefix) }

// Name is what people call a trigger. Rules have names of their own, which the database knows.
func (t Trigger) Name() string {
	if t.IsRule() {
		return "Alert rule"
	}
	switch t {
	case NewDevice:
		return "New device"
	case DeviceGone:
		return "Device gone"
	case IPChanged:
		return "IP address changed"
	case IPConflict:
		return "IP address conflict"
	case MACConflict:
		return "MAC address in several networks"
	case HostnameChanged:
		return "Hostname changed"
	case RogueDHCP:
		return "Unknown DHCP server"
	case NewGateway:
		return "New virtual gateway"
	case Guessing:
		return "Password guessing"
	case DHCPFull:
		return "DHCP network nearly full"
	case EyeOffline:
		return "Eye offline"
	case NetworkGear:
		return "Network gear"
	case MACMoved:
		return "Device moved"
	case VLANChanged:
		return "VLAN changed"
	case NewOnPort:
		return "New device on a port"
	case SwitchOnPort:
		return "Another switch on a port"
	case NewService:
		return "New service"
	case ServiceGone:
		return "Service gone"
	case CertChanged:
		return "Certificate changed"
	case CertExpiring:
		return "Certificate expires soon"
	case HostkeyChanged:
		return "SSH host key changed"
	case OpenDatabase:
		return "Database open to anyone"
	case Uncommon:
		return "Uncommon port"
	case PageChanged:
		return "Web page changed"
	case EveryPort:
		return "Scanning every port has stopped"
	case NewVuln:
		return "New vulnerability"
	case KEVMatch:
		return "Exploited vulnerability"
	case KEVNamed:
		return "Exploited vulnerability, not confirmed"
	case EPSSAlarm:
		return "Vulnerability likely to be exploited"
	}
	return string(t)
}

// Type is the kind of an alert.
type Type string

const (
	// Single is about one event.
	Single Type = "alert"
	// Digest sums up many.
	Digest Type = "digest"
	// Test is what an administrator sends to see whether a channel works.
	Test Type = "test"
)

// The reasons for events to go into a digest.
const (
	// Baseline is for what a new site, eye or range starts out with.
	Baseline = "baseline"
	// FirstScan is for what the first scan of a new device finds, such as its open ports.
	FirstScan = "first_scan"
	// NewData is for what comes to light because there's new data about vulnerabilities. Nothing has
	// happened to the devices.
	NewData = "new_data"
	// NewRules is for what comes to light because Panoptes compares versions by other rules than before.
	NewRules = "new_rules"
	// OtherSite is for web servers that have nothing any more for the name they were asked by, and answer to another one.
	OtherSite = "other_site"
	// OnlyPossible is for vulnerabilities that attackers use and that a device may have.
	OnlyPossible = "only_possible"
	// Randomized is for devices that make up their MAC addresses, as phones do.
	Randomized = "randomized"
	// Storm is for what would have been too many alerts to send one by one.
	Storm = "storm"
)

// Alert is one message to people.
type Alert struct {
	// ID is a ULID. It's the same on every channel and for every attempt, so that whoever gets
	// an alert twice can tell.
	ID   string `json:"id"`
	Type Type   `json:"type"`
	// CreatedAt is when the alert was put together.
	CreatedAt time.Time `json:"created_at"`
	// Title says what happened.
	Title Text `json:"title"`

	// Event is set for a Single.
	Event *Event `json:"event,omitempty"`
	// Summary is set for a Digest.
	Summary *Summary `json:"summary,omitempty"`
}

// Event is something that happened.
type Event struct {
	ID         string    `json:"id"`
	Trigger    Trigger   `json:"trigger"`
	OccurredAt time.Time `json:"occurred_at"`
	Title      Text      `json:"title"`
	// Facts are for people to read.
	Facts []Fact `json:"facts,omitempty"`
	// Site is where it happened, if that's known.
	Site *Ref `json:"site,omitempty"`
	// Device is what it's about, if that's a known device.
	Device *Device `json:"device,omitempty"`
	// URL is the page about it in the web UI, if that isn't the device's.
	URL string `json:"url,omitempty"`
	// Details are for programs. Which there are depends on the trigger. They hold foreign text
	// just as it was collected.
	Details map[string]any `json:"details,omitempty"`
}

// Fact is a line in an alert.
type Fact struct {
	Label string `json:"label"`
	Value Text   `json:"value"`
}

// Ref names something by its ID.
type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Device is a device as it was when the alert was put together. The texts are just as they
// were collected.
type Device struct {
	ID string `json:"id"`
	// Name is its primary hostname, or "".
	Name       string `json:"name"`
	Randomized bool   `json:"randomized"`
	// Addresses are the ones it has, or for a device that's gone, the last ones.
	Addresses []Address `json:"addresses,omitempty"`
	MACs      []MAC     `json:"macs,omitempty"`
	// URL is its page in the web UI, or "" if nobody said where that is.
	URL string `json:"url,omitempty"`
}

// Address is an IP address in an address space.
type Address struct {
	IP    string `json:"ip"`
	Space Ref    `json:"address_space"`
}

// MAC is a MAC address, and who it's registered to.
type MAC struct {
	MAC    string `json:"mac"`
	Vendor string `json:"vendor,omitempty"`
}

// Summary is what's in a digest.
type Summary struct {
	// Reason is Baseline, FirstScan, NewData, NewRules, OtherSite, OnlyPossible, Randomized or Storm.
	Reason string `json:"reason"`
	// URL is the page with the events in the web UI, or "" if nobody said where that is.
	URL string `json:"url,omitempty"`
	// Since and Until are when the first and the last of the events happened.
	Since time.Time `json:"since"`
	Until time.Time `json:"until"`
	// Total is how many events there are, and for OnlyPossible how many vulnerabilities.
	Total int `json:"total"`
	// Counts are of events, and for OnlyPossible of devices.
	Counts []Count `json:"counts"`
	// Events are the first few.
	Events []Event `json:"events"`
}

// Count is how many events there were of one kind at one site.
type Count struct {
	Trigger Trigger `json:"trigger"`
	// Rule is what the alert rule is called, if the trigger is one, and it's still there.
	Rule string `json:"rule,omitempty"`
	// Site is nil if it wasn't known.
	Site  *Ref `json:"site,omitempty"`
	Count int  `json:"count"`
}

// Name is what people call it.
func (c Count) Name() string {
	if c.Rule != "" {
		return Say(From(c.Rule)).Plain()
	}
	// Recoveries and problems with workers, disks and the message bus share this trigger.
	if c.Trigger == EyeOffline {
		return "Panoptes health"
	}
	return c.Trigger.Name()
}

// timeFormat is how times are written for people. Events come from many places, so it's UTC.
const timeFormat = "2006-01-02 15:04 MST"

// Subject is the title as plain text, on one line.
func (a *Alert) Subject() string { return a.Title.Plain() }

// URL is the page to look at, or "".
func (a *Alert) URL() string {
	switch e := a.Event; {
	case e != nil && e.Device != nil:
		return e.Device.URL
	case e != nil:
		return e.URL
	case a.Summary != nil:
		return a.Summary.URL
	}
	return ""
}

// Lines returns what's under the title: labels and values, and then the events of a digest. It
// returns at most so many of each, or all of them for 0. more is how many events are left out.
func (a *Alert) Lines(maxFacts, maxEvents int) (facts []Fact, events []Event, more int) {
	if e := a.Event; e != nil {
		facts = append(facts, e.Facts...)
		facts = append(facts, Fact{"When", Say(e.OccurredAt.UTC().Format(timeFormat))})
	}
	if s := a.Summary; s != nil {
		for _, c := range s.Counts {
			value := Say(fmt.Sprint(c.Count))
			if c.Site != nil {
				value = Say(fmt.Sprint(c.Count), " at ", From(c.Site.Name))
			}
			label := c.Name()
			if s.Reason == OnlyPossible {
				label = "Devices"
			}
			facts = append(facts, Fact{label, value})
		}
		facts = append(facts, Fact{"When", Say(s.Since.UTC().Format(timeFormat), " to ", s.Until.UTC().Format(timeFormat))})
		if events = s.Events; maxEvents > 0 && len(events) > maxEvents {
			events = events[:maxEvents]
		}
		more = s.Total - len(events)
	}
	if maxFacts > 0 && len(facts) > maxFacts {
		// The last one says when it was.
		left := len(facts) - maxFacts + 1
		facts = append(facts[:maxFacts-2:maxFacts-2], Fact{"Not shown", Say(fmt.Sprintf("%d more lines", left))}, facts[len(facts)-1])
	}
	return facts, events, more
}

// factsIn returns how many facts there can be in so many bytes. A digest has one for each kind of event at
// each site, so there can be thousands.
func factsIn(limit int) int {
	if limit == 0 {
		return 0
	}
	return max(limit/200, 4)
}

// Plain writes the alert as plain text, the title first. It leaves out events from a digest, and
// facts if there are very many, so as not to get much longer than limit bytes. Zero means no limit.
func (a *Alert) Plain(limit int) string {
	var b strings.Builder
	b.WriteString(a.Subject() + "\n")
	facts, events, more := a.Lines(factsIn(limit), 0)
	if len(facts) > 0 {
		b.WriteString("\n")
	}
	for _, f := range facts {
		b.WriteString(f.Label + ": " + f.Value.Plain() + "\n")
	}
	if len(events) > 0 {
		b.WriteString("\n")
	}
	for i, e := range events {
		line := "- " + e.Title.Plain() + "\n"
		if limit > 0 && b.Len()+len(line) > limit {
			more += len(events) - i
			break
		}
		b.WriteString(line)
	}
	if more > 0 {
		fmt.Fprintf(&b, "and %d more\n", more)
	}
	if url := a.URL(); url != "" {
		b.WriteString("\n" + url + "\n")
	}
	return b.String()
}

// HTML writes the alert as HTML, with only the few tags that every program shows.
func (a *Alert) HTML(limit int) string {
	var b strings.Builder
	b.WriteString("<p><strong>" + a.Title.HTML() + "</strong></p>")
	facts, events, more := a.Lines(factsIn(limit), 0)
	if len(facts) > 0 {
		b.WriteString("<ul>")
		for _, f := range facts {
			b.WriteString("<li>" + html.EscapeString(f.Label) + ": " + f.Value.HTML() + "</li>")
		}
		b.WriteString("</ul>")
	}
	if len(events) > 0 {
		b.WriteString("<ul>")
		for i, e := range events {
			line := "<li>" + e.Title.HTML() + "</li>"
			if limit > 0 && b.Len()+len(line) > limit {
				more += len(events) - i
				break
			}
			b.WriteString(line)
		}
		b.WriteString("</ul>")
	}
	if more > 0 {
		fmt.Fprintf(&b, "<p>and %d more</p>", more)
	}
	if url := a.URL(); url != "" {
		b.WriteString(`<p><a href="` + html.EscapeString(url) + `">Open in Panoptes</a></p>`)
	}
	return b.String()
}
