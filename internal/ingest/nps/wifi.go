package nps

import (
	"cmp"
	"context"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// longestWifiName is how many bytes the name of a Wi-Fi has at most, by IEEE 802.11.
const longestWifiName = 32

// station is a Called-Station-Id as RFC 3580, 3.20 has it: the MAC address of the access point's radio, a colon, and the
// name of the Wi-Fi. The RFC writes the address with dashes. Some access points use what else is usual.
var station = regexp.MustCompile(`(?s)^(?:[0-9A-Fa-f]{12}|[0-9A-Fa-f]{2}(?:-[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}|[0-9A-Fa-f]{4}(?:\.[0-9A-Fa-f]{4}){2}):(.+)$`)

// wifi is the name of the Wi-Fi that a device has signed in to, or "" if the record doesn't say: it's about a cable, the
// sign-in was refused, or what's there isn't what the RFC says. Some access points can be told to put something else there.
func (r *Record) wifi() string {
	if r.Event != 6272 {
		return ""
	}
	return r.wifiName()
}

// wifiName is the same, also of a sign-in that was refused.
func (r *Record) wifiName() string {
	if r.Port != "Wi-Fi" {
		return ""
	}
	match := station.FindStringSubmatch(r.CalledStationID)
	if match == nil {
		return ""
	}
	name := match[1]
	// A name can have any bytes. Those that aren't text arrive as U+FFFD, and that's nobody's name.
	if len(name) > longestWifiName || !utf8.ValidString(name) || strings.TrimSpace(name) == "" ||
		strings.ContainsFunc(name, func(c rune) bool { return c == utf8.RuneError || !unicode.IsPrint(c) }) {
		return ""
	}
	return name
}

// joined is the newest sign-in of a MAC address to a Wi-Fi with a name.
type joined struct {
	Record
	name string
	// since is the first one to that Wi-Fi without another in between, and always says that there was no other in this batch.
	since  time.Time
	always bool
}

// joins finds them among records that arrived together, in whatever order, by MAC address.
func joins(records []Record) []joined {
	records = slices.Clone(records)
	slices.SortFunc(records, func(a, b Record) int {
		return cmp.Or(cmp.Compare(a.MAC, b.MAC), cmp.Compare(ticks(a.At), ticks(b.At)), cmp.Compare(a.Number, b.Number))
	})
	var out []joined
	for _, r := range records {
		name := r.wifi()
		if name == "" {
			continue
		}
		j := joined{Record: r, name: name, since: r.At, always: true}
		if n := len(out); n > 0 && out[n-1].MAC == r.MAC {
			last := out[n-1]
			if j.always = last.name == name && last.always; last.name == name {
				j.since = last.since
			}
			out[n-1] = j
			continue
		}
		out = append(out, j)
	}
	return out
}

// join keeps which Wi-Fi each device has signed in to last. That's one row for a MAC address, whichever server it's from, so
// no limit on the days applies to it. It's in the order of the addresses, or two servers could wait for each other.
func (w *writer) join(ctx context.Context, records []Record) error {
	list := joins(records)
	if len(list) == 0 {
		return nil
	}
	n := len(list)
	macs, names, since, always := make([]string, n), make([]string, n), make([]time.Time, n), make([]bool, n)
	last, numbers, tick, nas, addresses := make([]time.Time, n), make([]int64, n), make([]int64, n), make([]string, n), make([]*netip.Addr, n)
	for i, j := range list {
		macs[i], names[i], since[i], always[i] = j.MAC, j.name, j.since, j.always
		last[i], numbers[i], tick[i], nas[i] = j.At, j.Number, ticks(j.At), j.NAS
		if a, err := netip.ParseAddr(j.NASAddress); err == nil && a.Zone() == "" {
			a = a.Unmap()
			addresses[i] = &a
		}
	}
	// One that arrives late says nothing about now. told is what the search index has. If the device was elsewhere meanwhile, nobody knows.
	_, err := w.Exec(ctx, `INSERT INTO signin_wifi AS t (org_id, mac, server_id, name, since, last_at, number, ticks, nas, nas_address)
 SELECT $1, x.mac, $2, x.name, x.since, x.last_at, x.number, x.ticks, x.nas, x.nas_address
 FROM unnest($3::text[]::macaddr[], $4::text[], $5::timestamptz[], $6::boolean[], $7::timestamptz[], $8::bigint[], $9::bigint[], $10::text[], $11::inet[])
  x (mac, name, since, always, last_at, number, ticks, nas, nas_address) ORDER BY x.mac
 ON CONFLICT (org_id, mac) DO UPDATE SET server_id=excluded.server_id, name=excluded.name, last_at=excluded.last_at, number=excluded.number,
  ticks=excluded.ticks, nas=excluded.nas, nas_address=excluded.nas_address, 
  told=CASE WHEN t.name=excluded.name AND NOT EXISTS (SELECT 1 FROM locations l WHERE l.org_id=t.org_id AND l.mac=t.mac AND l.since>t.last_at) THEN t.told END,
  since=CASE WHEN t.name=excluded.name AND (SELECT a.always FROM unnest($3::text[]::macaddr[], $6::boolean[]) a (mac, always) WHERE a.mac=excluded.mac)
   THEN least(t.since, excluded.since) ELSE excluded.since END
 WHERE (excluded.ticks, excluded.number) > (t.ticks, t.number)`,
		w.org, w.server, macs, names, since, always, last, numbers, tick, nas, addresses)
	return err
}
