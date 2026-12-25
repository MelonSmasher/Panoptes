package ssdp

import (
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// Key returns the form of a USN to compare and to store as a key. The UUID in it ignores case.
func Key(usn string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, strings.TrimSpace(usn))
}

// Announces reports whether a message says that a service is there: an announcement, or a
// response to a search. An update only says that a device restarts, and a search says nothing
// about its sender.
func Announces(e *envelopev1.SsdpEvent) bool {
	return e.GetType() == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE ||
		e.GetType() == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY &&
			e.GetNotifySubtype() == envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE
}

// SaysGoodbye reports whether a message ends the service with its USN.
func SaysGoodbye(e *envelopev1.SsdpEvent) bool {
	return e.GetType() == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY &&
		e.GetNotifySubtype() == envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE
}

// Addr returns the address in a message's LOCATION. The service belongs to whoever holds it,
// and never to whoever sent the message. There's none if the location has a host name, or an
// address that can't be a device's. A link-local address has no zone.
func Addr(e *envelopev1.SsdpEvent) (netip.Addr, bool) {
	u, err := url.Parse(e.GetLocation())
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return netip.Addr{}, false
	}
	a = a.Unmap().WithZone("")
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return netip.Addr{}, false
	}
	return a, true
}

// Relayed returns the address that a message announces, if it isn't the sender's. That's
// evidence that the sender is a reflector, which repeats what it hears in other networks.
// Finding none isn't evidence of the opposite.
//
// The sender is known by the packet's source address. own says which other addresses are
// known to be the sender's, such as those bound to the same MAC address or device. It can be
// nil.
//
// The two addresses are only compared if they're of the same kind, and one that a host
// normally has a single address of on a link: IPv4, or link-local IPv6.
func Relayed(source netip.Addr, own func(netip.Addr) bool, e *envelopev1.SsdpEvent) (netip.Addr, bool) {
	a, ok := Addr(e)
	source = source.Unmap().WithZone("")
	if !ok || !Announces(e) || a == source || own != nil && own(a) {
		return netip.Addr{}, false
	}
	ipv4 := func(a netip.Addr) bool { return a.Is4() && !a.IsLinkLocalUnicast() && !a.IsUnspecified() }
	linkLocal6 := func(a netip.Addr) bool { return a.Is6() && a.IsLinkLocalUnicast() }
	if ipv4(a) && ipv4(source) || linkLocal6(a) && linkLocal6(source) {
		return a, true
	}
	return netip.Addr{}, false
}

// Type returns what a message announces: a device or service type, `upnp:rootdevice`, or a
// device's UUID. It's the same for an announcement and for a response to any search.
func Type(e *envelopev1.SsdpEvent) string {
	// The USN has the type after the device's UUID, or is only the UUID. Some devices repeat
	// the search in ST, even if it was for everything.
	if usn := e.GetUsn(); usn != "" {
		if _, typ, ok := strings.Cut(usn, "::"); ok && typ != "" {
			return typ
		}
		if e.NotificationType == nil {
			return usn
		}
	}
	if e.NotificationType != nil {
		return e.GetNotificationType()
	}
	return e.GetSearchTarget()
}

// MaxBanner is the most bytes that Banner returns.
const MaxBanner = 4096

// Banner describes the service in readable text, for the `data` field that free-text search
// reads. For example:
//
//	MediaRenderer
//	Type: urn:schemas-upnp-org:device:MediaRenderer:1
//	USN: uuid:00000000-0000-4000-8000-000000000001::urn:schemas-upnp-org:device:MediaRenderer:1
//	Server: ExampleOS/1.0 UPnP/1.1 ExamplePlayer/2.0
//	Description: /description.xml
//
// It only changes when the service does. An announcement and a response give the same text.
// The description's address and port are left out, because many devices pick a new port each
// time they start, and one with two addresses announces both in turn.
func Banner(e *envelopev1.SsdpEvent) string {
	var lines []string
	typ := Type(e)
	// urn:<domain>:device:<type>:<version>, and the same with service
	if f := strings.Split(typ, ":"); len(f) == 5 && strings.EqualFold(f[0], "urn") && f[3] != "" {
		lines = append(lines, clean(f[3]))
	}
	add := func(name, value string) {
		if value = clean(value); value != "" {
			lines = append(lines, name+": "+value)
		}
	}
	add("Type", typ)
	add("USN", e.GetUsn())
	add("Server", e.GetServer())
	if u, err := url.Parse(e.GetLocation()); err == nil && u.Host != "" {
		add("Description", u.EscapedPath())
	}
	return bound(strings.Join(lines, "\n"), MaxBanner)
}

// bound cuts valid UTF-8 to limit bytes. If something is lost, the text ends in an ellipsis.
func bound(s string, limit int) string {
	const more = "…"
	if len(s) <= limit {
		return s
	}
	s = s[:limit-len(more)]
	for !utf8.ValidString(s) { // at most three times: only the last character can be cut
		s = s[:len(s)-1]
	}
	return s + more
}
