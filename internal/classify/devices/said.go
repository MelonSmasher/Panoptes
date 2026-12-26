package devices

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/identity"
)

// Said is something that a device said about itself. Which fields are set goes by the kind.
type Said struct {
	Hostname     string `json:"hostname,omitempty"`      // dhcp, netbios
	Class        string `json:"class,omitempty"`         // dhcp: option 60
	Options      string `json:"options,omitempty"`       // dhcp: option 55, such as 1,3,6,15
	V6Enterprise string `json:"v6_enterprise,omitempty"` // dhcpv6: option 16 enterprise number
	V6Class      string `json:"v6_class,omitempty"`      // dhcpv6: option 16 vendor class
	V6Options    string `json:"v6_options,omitempty"`    // dhcpv6: option 6 (ORO), such as 23,24,39,17

	Service string            `json:"service,omitempty"` // mdns: such as _ipp._tcp
	Label   string            `json:"label,omitempty"`   // mdns: the instance's own part of its name
	Text    map[string]string `json:"text,omitempty"`    // mdns: the TXT record

	Type   string `json:"type,omitempty"`   // upnp: such as urn:schemas-upnp-org:device:MediaRenderer:1
	Server string `json:"server,omitempty"` // upnp
}

// Announcement is what was heard. The sender of the packet has to be the MAC itself. If that isn't
// sure, it mustn't come here: somebody else could be saying it.
type Announcement struct {
	Space string
	MAC   identity.MAC
	// Kind is dhcp, mdns, upnp or netbios, and Name the mDNS instance or the USN. Requests over DHCP get theirs here.
	Kind, Name string
	Said
	At time.Time
}

const (
	// maxSaid is how many announcements are kept of each kind for an address. The newest stay.
	maxSaid = 100
	// maxAsked is the same for requests over DHCP that differ. A machine can get another system, and two laptops can
	// share a dock. DHCPv4 and DHCPv6 each keep up to maxAsked.
	maxAsked  = 2
	maxName   = 512
	maxLength = 512
	// rarely is how often an announcement is written that only says the same again.
	rarely = 24 * time.Hour
)

// requestName tells requests over DHCP apart that aren't the same. The migration that began with it has it in SQL.
func requestName(s Said) string { return s.Class + " " + s.Options }

// requestV6Name tells client DHCPv6 requests apart from DHCPv4 and from each other.
func requestV6Name(s Said) string {
	return "v6:" + s.V6Enterprise + "/" + s.V6Class + "/" + s.V6Options
}

func short(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// further is where another attribute begins in a text that has several of them.
var further = regexp.MustCompile(`,([A-Za-z][A-Za-z0-9_]*)=`)

// apart returns the attributes of a TXT record. By DNS-SD, each one is a text of its own. QNAP's storage puts all of them into one,
// with commas in between, and among them are a serial number and what its owner calls it. Taken apart, only what a rule asks
// for is kept.
func apart(text map[string]string) map[string]string {
	if len(text) != 1 {
		return text
	}
	out := map[string]string{}
	for key, v := range text {
		for {
			at := further.FindStringSubmatchIndex(v)
			end := len(v)
			if at != nil {
				end = at[0]
			}
			if _, known := out[key]; !known { // if one repeats, the first counts
				out[key] = v[:end]
			}
			if at == nil {
				break
			}
			key, v = strings.ToLower(v[at[2]:at[3]]), v[at[1]:]
		}
	}
	return out
}

// Note keeps announcements for the rules, as part of the caller's transaction. The devices have to
// be written by then.
func Note(ctx context.Context, tx pgx.Tx, org identity.OrgID, all []Announcement) error {
	type key struct{ space, mac, kind, name string }
	newest := map[key]Announcement{}
	for _, a := range all {
		if a.Kind == "dhcp" {
			switch {
			case a.V6Enterprise != "" || a.V6Class != "" || a.V6Options != "":
				a.Name = requestV6Name(a.Said)
			case a.Options != "":
				a.Name = requestName(a.Said)
			}
		}
		k := key{a.Space, a.MAC.String(), a.Kind, short(a.Name, maxName)}
		if old, ok := newest[k]; !a.MAC.IsZero() && (!ok || a.At.After(old.At)) {
			newest[k] = a
		}
	}
	keys := make([]key, 0, len(newest))
	for k := range newest {
		keys = append(keys, k)
	}
	// Always in the same order, so that two of these don't wait for each other.
	slices.SortFunc(keys, func(a, b key) int {
		return strings.Compare(strings.Join([]string{a.mac, a.space, a.kind, a.name}, "\x00"), strings.Join([]string{b.mac, b.space, b.kind, b.name}, "\x00"))
	})
	for _, k := range keys {
		a := newest[k]
		s := a.Said
		for _, f := range []*string{&s.Hostname, &s.Class, &s.Options, &s.V6Enterprise, &s.V6Class, &s.V6Options, &s.Service, &s.Label, &s.Type, &s.Server} {
			*f = short(*f, maxLength)
		}
		s.Text = nil
		for name, v := range apart(a.Text) {
			if classify.Default().AsksFor(name) {
				if s.Text == nil {
					s.Text = map[string]string{}
				}
				s.Text[name] = short(v, maxLength)
			}
		}
		said, err := json.Marshal(s)
		if err != nil {
			return fmt.Errorf("classify: %w", err)
		}
		// A packet needn't have everything: what it leaves out stays.
		done, err := tx.Exec(ctx, `
			INSERT INTO device_announcements AS o (org_id, mac, address_space_id, kind, name, said, heard_at) VALUES ($1, $2::text::macaddr, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id, mac, address_space_id, kind, name) DO UPDATE SET said = o.said || EXCLUDED.said, heard_at = EXCLUDED.heard_at
			WHERE o.heard_at < EXCLUDED.heard_at AND (o.said || EXCLUDED.said <> o.said OR o.heard_at < EXCLUDED.heard_at - $8::interval)`,
			org, k.mac, k.space, k.kind, k.name, said, a.At, rarely)
		if err != nil {
			return fmt.Errorf("classify: noting an announcement: %w", err)
		}
		if done.RowsAffected() == 0 || k.name == "" {
			continue
		}
		if k.kind == "dhcp" {
			v6 := a.V6Enterprise != "" || a.V6Class != "" || a.V6Options != ""
			if _, err := tx.Exec(ctx, `DELETE FROM device_announcements o WHERE (o.org_id, o.mac, o.address_space_id, o.kind) = ($1, $2::text::macaddr, $3, $4)
				AND o.name IN (SELECT n.name FROM device_announcements n WHERE (n.org_id, n.mac, n.address_space_id, n.kind) = ($1, $2::text::macaddr, $3, $4) AND n.name <> ''
					AND (n.said ?| ARRAY['v6_enterprise', 'v6_class', 'v6_options']) = $6
					ORDER BY n.heard_at DESC, n.name OFFSET $5)`, org, k.mac, k.space, k.kind, maxAsked, v6); err != nil {
				return fmt.Errorf("classify: forgetting announcements: %w", err)
			}
			continue
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_announcements o WHERE (o.org_id, o.mac, o.address_space_id, o.kind) = ($1, $2::text::macaddr, $3, $4)
			AND o.name IN (SELECT n.name FROM device_announcements n WHERE (n.org_id, n.mac, n.address_space_id, n.kind) = ($1, $2::text::macaddr, $3, $4) AND n.name <> ''
				ORDER BY n.heard_at DESC, n.name OFFSET $5)`, org, k.mac, k.space, k.kind, maxSaid); err != nil {
			return fmt.Errorf("classify: forgetting announcements: %w", err)
		}
	}
	return nil
}

// Chosen returns the type that a user chose for a device, or "" if nobody did.
func Chosen(ctx context.Context, q db.Querier, org identity.OrgID, id identity.DeviceID) (string, error) {
	var t string
	if err := q.QueryRow(ctx, `SELECT coalesce((SELECT type FROM device_types_now WHERE org_id = $1 AND device_id = $2 AND chosen), '')`, org, id).Scan(&t); err != nil {
		return "", fmt.Errorf("classify: reading a choice: %w", err)
	}
	return t, nil
}

// Choose sets the type of a device to a user's choice, one of classify.Types. "" leaves it to the
// rules again. It counts from the end of the transaction on. The caller gives the device a new
// version and an index trigger, as for any edit; the event device.classified follows by itself.
func Choose(ctx context.Context, tx pgx.Tx, org identity.OrgID, id identity.DeviceID, typ, user string, now time.Time) error {
	if typ != "" {
		if known, ok := classify.ParseType(typ); !ok || known != typ {
			return fmt.Errorf("classify: there's no type %q", typ)
		}
	}
	// Choices for devices that are a part of this one now would come back otherwise.
	if _, err := tx.Exec(ctx, `DELETE FROM device_type_choices WHERE org_id = $1 AND (device_id = $2 AND $3 = ''
		OR device_id IN (SELECT old_device_id FROM device_aliases WHERE org_id = $1 AND new_device_id = $2))`, org, id, typ); err != nil {
		return fmt.Errorf("classify: taking back a choice: %w", err)
	}
	if typ == "" {
		return UserEdit(ctx, tx, org, id)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_type_choices (org_id, device_id, type, chosen_by, chosen_at) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (org_id, device_id) DO UPDATE SET type = EXCLUDED.type, chosen_by = EXCLUDED.chosen_by, chosen_at = EXCLUDED.chosen_at`, org, id, typ, user, now); err != nil {
		return fmt.Errorf("classify: writing a choice: %w", err)
	}
	return UserEdit(ctx, tx, org, id)
}
