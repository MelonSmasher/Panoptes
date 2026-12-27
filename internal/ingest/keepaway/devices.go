package keepaway

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/chosen"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// deviceActions are those by which people decide about a single device.
var deviceActions = []string{"device.scans_changed", "device.vnc_pictures_on", "device.vnc_pictures_off", "device.camera_pictures_on", "device.camera_pictures_off"}

const (
	// pendingDevice marks a journal entry for unclaimed MACs.
	pendingDevice = "pending:"
	// partOf is the device that c is a part of by now, or itself.
	partOf = `coalesce((SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = c.device_id), c.device_id)`
	// hours is an interval, which is at least one of them.
	hours = `(extract(epoch FROM %s.every) / 3600)::integer`
)

func pictures(kind string) string {
	return `(SELECT jsonb_build_object('allowed', p.allowed, 'by', p.said_by, 'at', p.said_at) FROM picture_choices p WHERE p.org_id = $1 AND p.device_id = c.device_id AND p.waiting_revision IS DISTINCT FROM p.revision AND p.kind = '` + kind + `')`
}

// singleDevices is what people have decided about one of them. Each row of the database is one here, also for a device that's a part of another one by
// now: if somebody undoes that, each has its own again. A device that the backup doesn't know has its decision wait until it's found.
var singleDevices = kind{
	name: "single devices", rules: deviceRules, whole: wholeDevice, vanishes: true, says: deviceActions, takes: deviceActions, matters: []string{"off", "hours", "full", "vnc", "camera"},
	called: func(key string, is map[string]any) string {
		name := key
		if macs, _ := is["macs"].([]any); len(macs) > 0 {
			name = fmt.Sprint(macs[0])
		} else if places, _ := is["places"].([]any); len(places) > 0 {
			if place, _ := places[0].(map[string]any); place["ip"] != nil {
				name = fmt.Sprint(place["ip"])
			}
		}
		if is["off"] == true {
			return calledBy(name, "not scanned")
		}
		return name
	},
	replaced: hasItsMAC,
	// Once an owner has received its refusal it can make a different
	// choice. Journal the still unclaimed MACs separately, without either
	// that owner's new choice or its old addresses.
	read: `WITH c AS (SELECT device_id FROM enrichment_settings WHERE org_id = $1 AND (off AND NOT waiting_off OR every IS NOT NULL OR profile <> 'default') UNION SELECT device_id FROM picture_choices WHERE org_id = $1 AND waiting_revision IS DISTINCT FROM revision)
		SELECT c.device_id, jsonb_build_object('off', coalesce(e.off AND NOT e.waiting_off, false), 'hours', ` + fmt.Sprintf(hours, "e") + `, 'full', coalesce(e.profile = 'full', false), 'vnc', ` + pictures("vnc") + `, 'camera', ` + pictures("camera") + `,
			'macs', (SELECT coalesce(jsonb_agg(x.mac ORDER BY x.mac), '[]') FROM (SELECT m.mac FROM device_macs m WHERE m.org_id = $1 AND m.device_id = ` + partOf + ` UNION SELECT unnest(w.macs) WHERE NOT w.device_id = ANY(w.applied)) x),
			'places', (SELECT coalesce(jsonb_agg(jsonb_build_object('space', b.address_space_id, 'ip', host(b.ip)) ORDER BY b.address_space_id, b.ip), w.places, '[]') FROM bindings b WHERE b.org_id = $1 AND b.device_id = ` + partOf + ` AND b.closed_at IS NULL AND NOT b.contested))
			FROM c LEFT JOIN enrichment_settings e ON e.org_id = $1 AND e.device_id = c.device_id LEFT JOIN waiting_choices w ON w.org_id = $1 AND w.device_id = c.device_id
		UNION ALL SELECT w.device_id, jsonb_build_object('off', w.off, 'hours', ` + fmt.Sprintf(hours, "w") + `, 'full', w.profile = 'full', 'vnc', w.vnc, 'camera', w.camera, 'macs', to_jsonb(w.macs), 'places', w.places)
			FROM waiting_choices w WHERE w.org_id = $1 AND w.device_id NOT IN (SELECT device_id FROM c) AND NOT w.device_id = ANY(w.applied)
		UNION ALL SELECT '` + pendingDevice + `' || w.device_id, jsonb_build_object('off', w.off, 'hours', NULL, 'full', false,
			'vnc', w.vnc, 'camera', w.camera, 'macs', left_over.macs, 'places', '[]'::jsonb)
			FROM waiting_choices w CROSS JOIN LATERAL (
				SELECT jsonb_agg(m.mac ORDER BY m.mac) AS macs FROM unnest(w.macs) m(mac)
				WHERE NOT EXISTS (SELECT FROM device_macs d WHERE d.org_id = w.org_id AND d.mac = m.mac AND d.device_id = ANY(w.applied))
			) left_over
			WHERE w.org_id = $1 AND w.device_id = ANY(w.applied) AND left_over.macs IS NOT NULL`,
	reset: chosen.ResetScans,
	does:  decide,
}

// decision is what the file has about a device.
type decision struct {
	Off    bool           `json:"off"`
	Hours  *int           `json:"hours"`
	Full   bool           `json:"full"`
	VNC    *chosen.Word   `json:"vnc"`
	Camera *chosen.Word   `json:"camera"`
	MACs   []string       `json:"macs"`
	Places []chosen.Place `json:"places"`
}

// decide has what people have decided about a device count again.
func decide(ctx context.Context, tx pgx.Tx, org, key string, is json.RawMessage) (bool, error) {
	var o decision
	if err := json.Unmarshal(is, &o); err != nil {
		return false, fmt.Errorf("%w: %w", errNoSense, err)
	}
	c := chosen.Choice{Off: o.Off, Full: o.Full, VNC: o.VNC, Camera: o.Camera}
	if o.Hours != nil {
		c.Every = time.Duration(*o.Hours) * time.Hour
	}
	var there bool
	itself := key
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM devices WHERE org_id = $1 AND device_id = $2), coalesce((SELECT new_device_id FROM device_aliases WHERE org_id = $1 AND old_device_id = $2), $2)`,
		org, key).Scan(&there, &itself); err != nil {
		return false, err
	}
	if there {
		// A restore must not widen the permissions that either source gives this device.
		had, err := chosen.Of(ctx, tx, org, key)
		if err != nil {
			return false, err
		}
		c = c.And(had)
		if had.Every == 0 {
			c.Every = 0 // the installation's default interval isn't known here
		}
		if err := chosen.Set(ctx, tx, org, key, c); err != nil {
			return false, err
		}
		if err := withoutPictures(ctx, tx, org, itself, c); err != nil {
			return false, err
		}
	}
	// Those that have one of its MAC addresses in the backup, or its address if it never had any.
	rows, _ := tx.Query(ctx, `SELECT m.device_id, m.mac::text,
		EXISTS (SELECT FROM bindings b WHERE b.org_id = m.org_id AND b.device_id = m.device_id AND b.closed_at IS NULL)
		FROM device_macs m WHERE m.org_id = $1 AND m.mac = ANY ($2::text[]::macaddr[]) ORDER BY 1, 2`, org, append([]string{}, o.MACs...))
	left, others := slices.Clone(o.MACs), []string(nil)
	var id, mac string
	var bound bool
	if _, err := pgx.ForEachRow(rows, []any{&id, &mac, &bound}, func() error {
		// As in chosen.Found, hearing a MAC without a binding does
		// not rule out an unidentified device at its former address.
		if bound || len(o.Places) == 0 {
			left = slices.DeleteFunc(left, func(m string) bool { return strings.EqualFold(m, mac) })
		}
		if id != itself && !slices.Contains(others, id) {
			others = append(others, id)
		}
		return nil
	}); err != nil {
		return false, err
	}
	drop := func(id string, denied chosen.Choice) error { return withoutPictures(ctx, tx, org, id, denied) }
	for _, id := range others {
		if err := chosen.Add(ctx, tx, org, id, c, drop); err != nil {
			return false, err
		}
	}
	w := chosen.Waiting{Device: key, Choice: c, MACs: left, Applied: others}
	if there {
		w.Applied = append(w.Applied, key)
		if itself != key {
			w.Applied = append(w.Applied, itself)
		}
	}
	// Even the original ID can be known without any current binding.
	// Retain its old places until a binding establishes where it is.
	if len(left) == len(o.MACs) && (!there || len(left) > 0) {
		w.Places = o.Places
	}
	if err := chosen.Wait(ctx, tx, org, w, drop); err != nil {
		return false, err
	}
	return true, chosen.Seen(ctx, tx, org, nil, drop)
}

// withoutPictures takes away what refers to pictures of a device that nobody may take any more.
func withoutPictures(ctx context.Context, tx pgx.Tx, org, device string, c chosen.Choice) error {
	for protocol, w := range map[string]*chosen.Word{"vnc": c.VNC, "rtsp": c.Camera} {
		if w == nil || w.Allowed {
			continue
		}
		if err := inventory.DropPictures(ctx, tx, identity.OrgID(org), identity.DeviceID(device), protocol); err != nil {
			return err
		}
		if err := searchAgain(ctx, tx, org, []identity.DeviceID{identity.DeviceID(device)}); err != nil {
			return err
		}
	}
	return nil
}

// hasItsMAC says whether another device has one of the MAC addresses that this one had. Then they've been merged, or it was found again after a restore.
// Without any, it's the address.
func hasItsMAC(is json.RawMessage, now map[string]json.RawMessage) bool {
	var was decision
	if json.Unmarshal(is, &was) != nil {
		return false
	}
	for key, raw := range now {
		// A refusal retained for an unclaimed MAC has not replaced the
		// original device. Its owner may have reset that device's settings.
		if strings.HasPrefix(key, pendingDevice) {
			continue
		}
		var other decision
		if json.Unmarshal(raw, &other) != nil {
			continue
		}
		if slices.ContainsFunc(was.MACs, func(mac string) bool { return slices.Contains(other.MACs, mac) }) ||
			len(was.MACs) == 0 && slices.ContainsFunc(was.Places, func(p chosen.Place) bool { return slices.Contains(other.Places, p) }) {
			return true
		}
	}
	return false
}
