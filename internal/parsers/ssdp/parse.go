// Package ssdp reads SSDP messages, the discovery part of UPnP, and works out how long what
// they announce lasts.
//
// Everything in it is a pure function or a state machine that's told the time. Nothing here
// opens a socket or reads a clock, and nothing ever connects to the address in a message. The
// input comes from strangers, so every size is bounded.
package ssdp

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"

	envelopev1 "github.com/melonsmasher/panoptes/gen/go/panoptes/envelope/v1"
)

// MaxPayload is the longest payload that Parse reads. A message is meant to fit in one
// packet, and this is the largest that common networks carry.
const MaxPayload = 9000

// Parse reads the UDP payload of an SSDP packet: an announcement (NOTIFY), a search
// (M-SEARCH), or a response to one. Any other message is an error.
//
// It's as forgiving as the devices are sloppy: header names in any case, bare line feeds, odd
// spaces, and no blank line at the end. If a header repeats, the first counts.
func Parse(payload []byte) (*envelopev1.SsdpEvent, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("ssdp: a payload of %d bytes is over the limit", len(payload))
	}
	start, rest, _ := strings.Cut(string(payload), "\n")
	typ, err := startLine(start)
	if err != nil {
		return nil, err
	}
	h := headers(rest)
	e := &envelopev1.SsdpEvent{
		Type:             typ,
		NotificationType: h["NT"],
		SearchTarget:     h["ST"],
		Usn:              h["USN"],
		Server:           h["SERVER"],
		Location:         h["LOCATION"],
	}
	if cc := h["CACHE-CONTROL"]; cc != nil {
		e.MaxAgeSeconds = maxAge(*cc)
	}
	if typ == envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY {
		switch nts := h["NTS"]; {
		case nts == nil:
			return nil, errors.New("ssdp: a NOTIFY without an NTS header")
		case strings.EqualFold(*nts, "ssdp:alive"):
			e.NotifySubtype = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_ALIVE.Enum()
		case strings.EqualFold(*nts, "ssdp:byebye"):
			e.NotifySubtype = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_BYEBYE.Enum()
		case strings.EqualFold(*nts, "ssdp:update"):
			e.NotifySubtype = envelopev1.SsdpNotifySubtype_SSDP_NOTIFY_SUBTYPE_UPDATE.Enum()
		default:
			return nil, errors.New("ssdp: a NOTIFY with an unknown NTS header")
		}
	}
	return e, nil
}

func startLine(line string) (envelopev1.SsdpMessageType, error) {
	f := strings.Fields(line)
	switch {
	case len(f) >= 2 && strings.EqualFold(f[0], "NOTIFY") && f[1] == "*":
		return envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_NOTIFY, nil
	case len(f) >= 2 && strings.EqualFold(f[0], "M-SEARCH") && f[1] == "*":
		return envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH, nil
	case len(f) >= 2 && len(f[0]) > 5 && strings.EqualFold(f[0][:5], "HTTP/"):
		if f[1] != "200" {
			return 0, errors.New("ssdp: a response that isn't a success")
		}
		return envelopev1.SsdpMessageType_SSDP_MESSAGE_TYPE_SEARCH_RESPONSE, nil
	}
	return 0, errors.New("ssdp: not an SSDP message")
}

// headers returns the values of the headers up to the first empty line, by their names in
// upper case.
func headers(text string) map[string]*string {
	h := map[string]*string{}
	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		// A line that starts with a space continues the one before. None of the headers we
		// read is long enough for that.
		if !ok || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name = strings.ToUpper(strings.TrimSpace(name))
		if h[name] == nil {
			value = clean(value)
			h[name] = &value
		}
	}
	return h
}

// clean makes a header's value fit for a string field: valid UTF-8, with a space for each
// control character (RFC 9110, section 5.5).
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s))
}

// maxAge finds max-age among a Cache-Control header's directives. One that's too large for the
// contract's field becomes the largest that fits.
func maxAge(directives string) *uint32 {
	for d := range strings.SplitSeq(directives, ",") {
		name, value, _ := strings.Cut(d, "=")
		if !strings.EqualFold(strings.TrimSpace(name), "max-age") {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"`)
		n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
		switch {
		case errors.Is(err, strconv.ErrRange):
			n = math.MaxUint32
		case err != nil:
			continue
		}
		age := uint32(n) // #nosec G115 -- it was parsed as 32 bits
		return &age
	}
	return nil
}
