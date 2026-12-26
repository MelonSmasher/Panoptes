package ingest

import (
	"context"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	eventsv1 "github.com/melonsmasher/panoptes/gen/go/panoptes/events/v1"
	"github.com/melonsmasher/panoptes/internal/identity"
	"github.com/melonsmasher/panoptes/internal/ingest/inventory"
)

// dhcpClient is what a client said about itself.
type dhcpClient struct {
	heard
	mac identity.MAC
	// Each is empty if the message didn't have it.
	vendorClass, fingerprint, hostname string
}

// dhcpv6Client is what a DHCPv6 client said about itself directly on its link (never relayed or from a server).
type dhcpv6Client struct {
	heard
	enterprise, class, options string
}

// writeClient keeps the newest of each thing a client says.
func (c dhcpClient) write(ctx context.Context, tx *inventory.Tx) error {
	if c.vendorClass == "" && c.fingerprint == "" {
		return nil
	}
	at, _ := hold(c.at, c.received)
	timed := func(s string) (*string, *time.Time) {
		if s == "" {
			return nil, nil
		}
		s = limited(s, maxField)
		return &s, &at
	}
	class, classAt := timed(c.vendorClass)
	print, printAt := timed(c.fingerprint)
	var before, after [2]*string
	err := tx.QueryRow(ctx, `WITH old AS (SELECT vendor_class, fingerprint FROM dhcp_clients
				WHERE org_id = $1 AND mac = $2::text::macaddr AND address_space_id = $3),
		new AS (INSERT INTO dhcp_clients AS c (org_id, mac, address_space_id, vendor_class, vendor_class_at, fingerprint, fingerprint_at)
			VALUES ($1, $2::text::macaddr, $3, $4, $5, $6, $7)
			ON CONFLICT (org_id, mac, address_space_id) DO UPDATE SET
				vendor_class    = CASE WHEN EXCLUDED.vendor_class_at >= coalesce(c.vendor_class_at, '-infinity') THEN EXCLUDED.vendor_class ELSE c.vendor_class END,
				vendor_class_at = greatest(c.vendor_class_at, EXCLUDED.vendor_class_at),
				fingerprint     = CASE WHEN EXCLUDED.fingerprint_at >= coalesce(c.fingerprint_at, '-infinity') THEN EXCLUDED.fingerprint ELSE c.fingerprint END,
				fingerprint_at  = greatest(c.fingerprint_at, EXCLUDED.fingerprint_at)
			RETURNING vendor_class, fingerprint)
		SELECT old.vendor_class, old.fingerprint, new.vendor_class, new.fingerprint FROM new LEFT JOIN old ON true`,
		c.org, c.mac.String(), c.space, class, classAt, print, printAt).Scan(&before[0], &before[1], &after[0], &after[1])
	if err != nil {
		return fmt.Errorf("ingest: writing a DHCP client: %w", err)
	}
	same := func(a, b *string) bool { return (a == nil) == (b == nil) && (a == nil || *a == *b) }
	if same(before[0], after[0]) && same(before[1], after[1]) {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT device_id FROM device_macs WHERE org_id = $1 AND mac = $2::text::macaddr AND address_space_id IN ('', $3)
		ORDER BY address_space_id DESC LIMIT 1`, c.org, c.mac.String(), c.space)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("ingest: finding a DHCP client's device: %w", err)
	}
	for _, id := range ids {
		tx.Touch(identity.DeviceID(id))
	}
	return nil
}

// dhcpServer is a server that was heard of on a segment: from itself, or from a client that
// took its offer. It goes by its own identifier, never by the packet's sender, which can be a
// relay.
type dhcpServer struct {
	heard
	// One of these is set.
	ip   netip.Addr
	duid []byte
}

func (s dhcpServer) id() string {
	if s.ip.IsValid() {
		return s.ip.String()
	}
	return hex.EncodeToString(s.duid)
}

// maxServers is how many new servers a segment can have in a day. A client's message names the server
// that it means, so one device can make up any number, and each would be an alert. So that it doesn't
// take the room of one that's really there, no more than maxServersFrom of them can be from the same MAC.
const (
	maxServers     = 20
	maxServersFrom = 5
)

// alertAgainAfter is how long dhcp.rogue_server isn't repeated for a server that's still there.
const alertAgainAfter = 24 * time.Hour

// roguesKept is how long a server that isn't on the allowlist is remembered after it was last heard:
// as long as a DHCP declaration can remain valid.
const roguesKept = inventory.LookedKept

// write counts the server, and sends dhcp.rogue_server if it isn't supposed to be there. A
// segment's allowlist is every server heard before the first one had been heard often enough,
// and whatever people make of it: they can add one that nobody has heard yet, and take one away. An
// empty one never alerts.
func (s dhcpServer) write(ctx context.Context, tx *inventory.Tx, n *network, cfg *Config) error {
	at, _ := hold(s.at, s.received)
	wrap := func(err error) error { return fmt.Errorf("ingest: writing a DHCP server: %w", err) }
	if _, err := tx.Exec(ctx, `INSERT INTO dhcp_segments (org_id, eye_id, interface) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
		s.org, s.eye, s.iface); err != nil {
		return wrap(err)
	}
	var learning bool
	if err := tx.QueryRow(ctx, `SELECT learning FROM dhcp_segments WHERE org_id = $1 AND eye_id = $2 AND interface = $3 FOR UPDATE`,
		s.org, s.eye, s.iface).Scan(&learning); err != nil {
		return wrap(err)
	}
	var room bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(bool_or(server = $4), false) OR count(*) FILTER (WHERE new) < $6 AND count(*) FILTER (WHERE new AND named_by IS NOT DISTINCT FROM $8) < $7
		FROM (SELECT server, named_by, first_seen > $5::timestamptz - interval '1 day' AS new FROM dhcp_servers WHERE org_id = $1 AND eye_id = $2 AND interface = $3) d`,
		s.org, s.eye, s.iface, s.id(), at, maxServers, maxServersFrom, macArg(s.srcMAC)).Scan(&room); err != nil {
		return wrap(err)
	}
	if !room {
		if _, err := tx.Exec(ctx, `UPDATE dhcp_segments SET refused = refused + 1, last_refused_at = greatest(last_refused_at, $4) WHERE org_id = $1 AND eye_id = $2 AND interface = $3`,
			s.org, s.eye, s.iface, at); err != nil {
			return wrap(err)
		}
		return nil
	}
	var allowed, any bool
	var times int64
	var alerted *time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO dhcp_servers AS d (org_id, eye_id, interface, server, allowed, first_seen, last_seen, named_by)
		VALUES ($1, $2, $3, $4, $5, $6, $6, $7)
		ON CONFLICT (org_id, eye_id, interface, server) DO UPDATE SET first_seen = least(d.first_seen, EXCLUDED.first_seen),
			last_seen = greatest(d.last_seen, EXCLUDED.last_seen),
			times_seen = d.times_seen + CASE WHEN EXCLUDED.last_seen > coalesce(d.last_seen, '-infinity') THEN 1 ELSE 0 END
		RETURNING allowed, times_seen, alerted_at,
			EXISTS (SELECT 1 FROM dhcp_servers o WHERE o.org_id = $1 AND o.eye_id = $2 AND o.interface = $3 AND o.allowed)`,
		s.org, s.eye, s.iface, s.id(), learning, at, macArg(s.srcMAC)).Scan(&allowed, &times, &alerted, &any); err != nil {
		return wrap(err)
	}
	if learning {
		// Somebody may have taken it off the list already. Then there's still none to go by.
		if times < int64(cfg.DHCPSightings) || !allowed {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE dhcp_segments SET learning = false, learned_at = $4 WHERE org_id = $1 AND eye_id = $2 AND interface = $3`,
			s.org, s.eye, s.iface, at); err != nil {
			return wrap(err)
		}
		return nil
	}
	if allowed || !any || (alerted != nil && at.Before(alerted.Add(alertAgainAfter))) {
		return nil
	}
	if _, err := tx.Exec(ctx, `UPDATE dhcp_servers SET alerted_at = $5 WHERE org_id = $1 AND eye_id = $2 AND interface = $3 AND server = $4`,
		s.org, s.eye, s.iface, s.id(), at); err != nil {
		return wrap(err)
	}
	d := &eventsv1.DhcpRogueServer{EyeId: s.eye, Interface: s.iface}
	if i := slices.IndexFunc(n.ranges, func(r rangeRow) bool {
		return r.Attached && r.Eye == s.eye && r.Interface == s.iface && r.Prefix.Addr().Is4() == s.ip.Is4()
	}); i >= 0 {
		d.RangeId = proto.String(n.ranges[i].ID)
	}
	if s.ip.IsValid() {
		d.Server = &eventsv1.DhcpRogueServer_ServerIp{ServerIp: s.ip.AsSlice()}
	} else {
		d.Server = &eventsv1.DhcpRogueServer_ServerDuid{ServerDuid: s.duid}
	}
	tx.Event(&eventsv1.Event{OccurredAt: timestamppb.New(at), Detail: &eventsv1.Event_DhcpRogueServer{DhcpRogueServer: d}})
	return nil
}
