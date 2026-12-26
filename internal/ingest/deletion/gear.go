package deletion

import (
	"context"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/enroll/mayuse"
	"github.com/melonsmasher/panoptes/internal/identity"
	made "github.com/melonsmasher/panoptes/internal/ingest/hardware"
	"github.com/melonsmasher/panoptes/internal/oui"
)

// GearTypes are the types of devices that a login of a management network can go to.
var GearTypes = []string{"switch", "router", "WAP", "firewall", "broadband router", "bridge", "load balancer"}

// InSettingsNow is the condition that one of the devices $2 of the organization $1 is a network device in the settings. One that's read by itself
// is there from the moment on when a login has worked. Until its first reading is in the history, only its address and its ports say which device it is.
const InSettingsNow = `EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id = ANY ($2))
	OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.device_id IS NULL AND i.out_of_service_at IS NULL AND (
		i.displaced_at IS NULL AND (EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.address AND b.device_id = ANY ($2) AND (b.closed_at IS NULL OR b.closed_at >= i.created_at))
			OR EXISTS (SELECT 1 FROM binding_history b WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.address AND b.device_id = ANY ($2) AND b.closed_at >= i.created_at))
		OR EXISTS (SELECT 1 FROM infrastructure_hardware h JOIN device_macs m ON m.org_id = $1 AND m.mac = ANY (h.port_macs || h.part_ports) WHERE h.org_id = $1 AND h.infrastructure_device_id = i.infrastructure_device_id AND m.device_id = ANY ($2))))`

// LetGo has no login of a management network go any more to a device that a person deletes, or has deleted before a restore. Otherwise it would be
// back within a minute. Whoever wants it read all the same can still tick it in the list. It returns the eyes that had a login for it: their configs
// still have that. told says that the caller tells them in this transaction. Otherwise, whoever tends the tries does within half a minute.
//
// It takes the lock of the settings, so nobody begins or ends anything about it meanwhile, and then those of Delete. One of them is that of the
// pictures, which everybody takes before the settings', so the caller has to hold it already. ok is false if the device is in the settings. Call it
// before Delete, in the same transaction, and take both back if that refuses.
func LetGo(ctx context.Context, tx pgx.Tx, org, id, by string, now time.Time, told bool) (eyes []string, ok bool, err error) {
	if err := db.LockSettings(ctx, tx, org); err != nil {
		return nil, false, fmt.Errorf("deletion: having a device left alone that's deleted: %w", err)
	}
	if err := lock(ctx, tx, org); err != nil {
		return nil, false, err
	}
	h := hardware{org: org}
	var there bool
	if err := tx.QueryRow(ctx, `SELECT device_parts($1, $2)`, org, id).Scan(&h.devices); err != nil {
		return nil, false, fmt.Errorf("deletion: reading the parts of a device: %w", err)
	}
	if err := tx.QueryRow(ctx, `SELECT `+InSettingsNow, org, h.devices).Scan(&there); err != nil {
		return nil, false, fmt.Errorf("deletion: looking whether a device is in the settings: %w", err)
	} else if there {
		return nil, false, nil
	}
	if err := h.learn(ctx, tx); err != nil {
		return nil, false, err
	}
	// A laptop in the same network is nothing to be left alone, and nothing of it is kept.
	if is, err := h.isGear(ctx, tx); err != nil || !is {
		return nil, true, err
	}
	eyes, err = h.letGo(ctx, tx, by, now, true, told)
	return eyes, true, err
}

// LetGoOf is LetGo for a network device that somebody takes out of the settings. Its history stays. The caller holds the locks of the settings and
// of the switches, and calls it before the device goes from there. If nobody knows which device it is, its approved MAC addresses say so. Without any,
// it's whoever had its address while it was in service there, but only if it has never answered: somebody else can have got the address since. One
// that's displaced had lost it to somebody else by then.
func LetGoOf(ctx context.Context, tx pgx.Tx, org, record, by string, now time.Time, told bool) (eyes []string, err error) {
	h := hardware{org: org}
	var part bool
	if err := tx.QueryRow(ctx, `SELECT coalesce(
			CASE WHEN i.device_id IS NOT NULL THEN device_parts($1, i.device_id) END,
			(SELECT device_parts($1, b.device_id) FROM (
				SELECT m.device_id, NULL::timestamptz AS closed_at, NULL::timestamptz AS last_held, 0 AS ord
				FROM infrastructure_hardware hw
				JOIN device_macs m ON m.org_id = $1 AND m.mac = ANY (hw.port_macs || hw.part_ports)
				WHERE hw.org_id = $1 AND hw.infrastructure_device_id = i.infrastructure_device_id
				UNION ALL
				SELECT b.device_id, b.closed_at, b.last_held, 1 AS ord FROM bindings b
				WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.address AND NOT b.contested
					AND CASE WHEN cardinality(s.approved_macs) > 0 THEN b.mac = ANY (s.approved_macs) ELSE NOT x.answered END
					AND i.displaced_at IS NULL AND (b.closed_at IS NULL OR b.closed_at >= i.created_at) AND b.opened_at <= coalesce(i.out_of_service_at, 'infinity')
				UNION ALL
				SELECT b.device_id, b.closed_at, b.closed_at AS last_held, 2 AS ord FROM binding_history b
				WHERE b.org_id = $1 AND b.address_space_id = i.address_space_id AND b.ip = i.address
					AND CASE WHEN cardinality(s.approved_macs) > 0 THEN b.mac = ANY (s.approved_macs) ELSE NOT x.answered END
					AND i.displaced_at IS NULL AND b.closed_at >= i.created_at AND b.opened_at <= coalesce(i.out_of_service_at, 'infinity')
			) b ORDER BY b.ord, b.closed_at DESC NULLS FIRST, b.last_held DESC NULLS LAST LIMIT 1),
			'{}'::text[]), i.same_as IS NOT NULL,
			ARRAY(SELECT p.infrastructure_device_id FROM infrastructure_devices p WHERE p.org_id = $1 AND (p.infrastructure_device_id = $2 OR p.same_as = $2))
		FROM infrastructure_devices i LEFT JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
			CROSS JOIN (SELECT EXISTS (SELECT 1 FROM infrastructure_state WHERE org_id = $1 AND infrastructure_device_id = $2 AND answered_at IS NOT NULL) AS answered) x
		WHERE i.org_id = $1 AND i.infrastructure_device_id = $2`, org, record).Scan(&h.devices, &part, &h.records); err != nil {
		return nil, fmt.Errorf("deletion: reading which device it is: %w", err)
	}
	if part {
		return nil, nil // the device goes on under another name
	}
	if err := h.learn(ctx, tx); err != nil {
		return nil, err
	}
	return h.letGo(ctx, tx, by, now, false, told)
}

// hardware is all that's known of one switch, router or access point, wherever that's written down.
type hardware struct {
	org string
	// devices are its parts in the inventory, and records what it's called in the settings.
	devices, records []string
	// macs are its burned-in MAC addresses only (filtered with Tells). madeUp are its locally-administered unicast MACs.
	macs, madeUp []string
	engines      [][]byte
	serials      []string
	// addresses are where it is now or was last (when nobody else holds the address): "<space> <ip>".
	// pastAddresses includes former/reassigned addresses, used only for deciding whether it was gear and for its own engine_answers window.
	addresses, pastAddresses []string
}

// Tells says whether a MAC address says which hardware it is. Software makes up some, and many devices have the same, and a virtual gateway's moves
// from one router to another.
func Tells(mac string) bool {
	m, err := identity.ParseMAC(mac)
	if err != nil || m.IsZero() || m[0]&3 != 0 {
		return false
	}
	_, virtual := identity.ParseVirtualGateway(m)
	return !virtual
}

// isMadeUp reports whether mac is a locally-administered unicast MAC that isn't a virtual gateway MAC.
func isMadeUp(mac string) bool {
	m, err := identity.ParseMAC(mac)
	if err != nil || m.IsZero() || m[0]&3 != 2 {
		return false
	}
	_, virtual := identity.ParseVirtualGateway(m)
	return !virtual
}

// learn finds out what's known. What another device in the settings has too says nothing: a part of a stack that has split is still read, say.
func (h *hardware) learn(ctx context.Context, tx pgx.Tx) error {
	fail := func(err error) error { return fmt.Errorf("deletion: reading what's known of a device: %w", err) }
	if h.records == nil {
		h.records = []string{}
	}
	// Another in-service device in the settings, excluding displaced entries.
	const others = `SELECT 1 FROM infrastructure_devices o WHERE o.org_id = $1 AND o.infrastructure_device_id <> ALL ($3::text[]) AND o.out_of_service_at IS NULL AND o.displaced_at IS NULL AND (o.split_into IS NULL OR o.split_into <> ALL ($3::text[])) AND `
	// Only the newest infrastructure_hardware row of each other device counts: old hardware can have been reused elsewhere.
	const newestOtherHW = `EXISTS (SELECT 1 FROM (SELECT w.port_macs, w.part_ports, w.engine_id, w.serial_numbers, w.part_serials FROM infrastructure_hardware w WHERE w.org_id = $1 AND w.infrastructure_device_id = o.infrastructure_device_id ORDER BY w.first_at DESC LIMIT 1) w WHERE `
	const ofOthers = others + `(EXISTS (SELECT 1 FROM infrastructure_interfaces i WHERE i.org_id = $1 AND i.infrastructure_device_id = o.infrastructure_device_id AND i.mac = k.mac) OR ` + newestOtherHW + `k.mac = ANY (w.port_macs || w.part_ports)))`
	// Software makes up the others of its interfaces and ports, and many devices have the same.
	const burnedIn = `k.mac & '03:00:00:00:00:00'::macaddr = '00:00:00:00:00:00'::macaddr`
	// Another registration's answer at this routed address doesn't belong to the one being removed.
	const nonBurnedTry = `(t.mac IS NULL OR t.mac & '03:00:00:00:00:00'::macaddr <> '00:00:00:00:00:00'::macaddr)
		AND (cardinality($3::text[]) = 0 OR t.looks_like IS NULL OR t.looks_like = ANY ($3))`
	const notSharedMAC = `NOT EXISTS (SELECT 1 FROM virtual_gateways v WHERE v.org_id = $1 AND v.mac = k.mac)
		AND NOT EXISTS (SELECT 1 FROM responders r WHERE r.org_id = $1 AND r.kind = 'proxy_arp' AND r.mac = k.mac)`
	rows, _ := tx.Query(ctx, `SELECT DISTINCT k.mac::text FROM (
			SELECT mac, true AS its FROM device_macs WHERE org_id = $1 AND device_id = ANY ($2)
			-- A new switch in place of a broken one counts as that one at first, so its MAC address can be in the bindings of that one. Besides what a
			-- device lists, only those are its own that somebody has approved, or that an eye saw at its address before it answered there last, and that no
			-- other device lists. If it has never answered, whoever is there is the one that somebody has added.
			UNION SELECT o.mac, true FROM infrastructure_devices i
				LEFT JOIN infrastructure_snmp s ON s.org_id = $1 AND s.infrastructure_device_id = i.infrastructure_device_id
				LEFT JOIN infrastructure_state t ON t.org_id = $1 AND t.infrastructure_device_id = i.infrastructure_device_id
				CROSS JOIN LATERAL (SELECT mac, earlier_macs, opened_at, closed_at, contested FROM bindings WHERE org_id = $1 AND device_id = ANY ($2) AND address_space_id = i.address_space_id AND ip = i.address AND close_reason IS DISTINCT FROM 'contested'
					UNION ALL SELECT mac, earlier_macs, opened_at, closed_at, false FROM binding_history WHERE org_id = $1 AND device_id = ANY ($2) AND address_space_id = i.address_space_id AND ip = i.address AND close_reason <> 'contested') b
				CROSS JOIN LATERAL unnest(array_append(b.earlier_macs, b.mac)) o (mac)
				WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($3) AND o.mac IS NOT NULL AND (o.mac = ANY (s.approved_macs)
					OR i.device_id IS NULL AND t.answered_at IS NULL AND coalesce(cardinality(s.approved_macs), 0) = 0 AND o.mac = b.mac AND NOT b.contested AND (b.closed_at IS NULL OR b.closed_at >= i.created_at)
					OR NOT b.contested AND EXISTS (SELECT 1 FROM sightings g WHERE g.org_id = $1 AND g.address_space_id = i.address_space_id AND g.ip = i.address AND g.mac = o.mac AND g.seen_at >= b.opened_at AND g.seen_at < t.answered_at)
						AND NOT EXISTS (SELECT 1 FROM device_macs v WHERE v.org_id = $1 AND v.mac = o.mac AND v.device_id <> ALL ($2) AND v.address_space_id IN ('', i.address_space_id)))
			-- Before an entry is linked, its approved MAC can be all we know. Its address can be somebody else's already.
			UNION SELECT unnest(s.approved_macs), false FROM infrastructure_snmp s JOIN infrastructure_devices i USING (org_id, infrastructure_device_id)
				WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($3) AND i.device_id IS NULL
			UNION SELECT mac, false FROM infrastructure_interfaces WHERE org_id = $1 AND infrastructure_device_id = ANY ($3)
			UNION SELECT unnest(w.port_macs || w.part_ports), false FROM (SELECT DISTINCT ON (infrastructure_device_id) port_macs, part_ports FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) ORDER BY infrastructure_device_id, first_at DESC) w
			UNION SELECT mac, true FROM gear_tries WHERE org_id = $1 AND hand_over = ANY ($3) AND state = 'done' AND mac IS NOT NULL) k
		WHERE k.mac <> '00:00:00:00:00:00'
			-- One that software has made up only counts together with its address, so it's no matter who else has it.
			AND CASE WHEN `+burnedIn+` THEN NOT EXISTS (`+ofOthers+`) AND (NOT k.its OR NOT EXISTS (SELECT 1 FROM device_macs dm WHERE dm.org_id = $1 AND dm.mac = k.mac AND dm.device_id <> ALL ($2))) ELSE k.its END
			AND `+notSharedMAC, h.org, h.devices, h.records)
	rawMACs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	// Filter with Tells immediately so made-up MACs never match another device's tries, neighbors or choices across the org.
	for _, m := range rawMACs {
		switch {
		case Tells(m):
			h.macs = append(h.macs, m)
		case isMadeUp(m):
			h.madeUp = append(h.madeUp, m)
		}
	}
	slices.Sort(h.macs)
	slices.Sort(h.madeUp)

	// Addresses it currently has (open bindings or non-displaced settings record), or the single address it had last if none is open. What tries and
	// engines say there is taken for its own, so none counts that somebody else has by now, or where a MAC address is seen that isn't its own.
	own := slices.Concat(h.macs, h.madeUp)
	rows, _ = tx.Query(ctx, `WITH now_at AS (
			SELECT b.address_space_id, b.ip FROM bindings b WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND b.closed_at IS NULL AND family(b.ip) = 4
				AND NOT EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = $1 AND i.infrastructure_device_id = ANY ($3) AND i.address_space_id = b.address_space_id AND i.address = b.ip AND i.displaced_at IS NOT NULL)
			UNION
			SELECT address_space_id, address FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) AND displaced_at IS NULL AND family(address) = 4
		), last_at AS (
			SELECT address_space_id, ip FROM (
				SELECT address_space_id, ip, closed_at, last_held FROM bindings WHERE org_id = $1 AND device_id = ANY ($2) AND closed_at IS NOT NULL AND family(ip) = 4
				UNION ALL
				SELECT address_space_id, ip, closed_at, closed_at AS last_held FROM binding_history WHERE org_id = $1 AND device_id = ANY ($2) AND family(ip) = 4
			) h ORDER BY h.closed_at DESC, h.last_held DESC NULLS LAST LIMIT 1
		), chosen AS (
			SELECT address_space_id, ip FROM now_at
			UNION
			SELECT address_space_id, ip FROM last_at WHERE NOT EXISTS (SELECT 1 FROM now_at)
		)
		SELECT DISTINCT a.address_space_id || ' ' || host(a.ip), coalesce((SELECT k.mac::text FROM bindings k WHERE k.org_id = $1 AND k.address_space_id = a.address_space_id AND k.ip = a.ip AND k.closed_at IS NULL AND NOT k.contested AND k.mac IS NOT NULL
				AND `+notSharedMAC+` LIMIT 1), '') FROM chosen a
		WHERE NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.closed_at IS NULL AND NOT b.contested AND b.device_id <> ALL ($2))
		ORDER BY 1`, h.org, h.devices, h.records)
	var at, seen string
	h.addresses = []string{}
	if _, err = pgx.ForEachRow(rows, []any{&at, &seen}, func() error {
		if !Tells(seen) && !isMadeUp(seen) || slices.Contains(own, seen) {
			h.addresses = append(h.addresses, at)
		}
		return nil
	}); err != nil {
		return fail(err)
	}

	// All addresses it ever had (including reassigned ones), used only for isGear() checks.
	rows, _ = tx.Query(ctx, `SELECT DISTINCT a.address_space_id || ' ' || host(a.ip) FROM (
			SELECT address_space_id, ip FROM bindings WHERE org_id = $1 AND device_id = ANY ($2)
			UNION SELECT address_space_id, ip FROM binding_history WHERE org_id = $1 AND device_id = ANY ($2)
			UNION SELECT address_space_id, address FROM infrastructure_devices WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) AND displaced_at IS NULL
		) a WHERE family(a.ip) = 4 ORDER BY 1`, h.org, h.devices, h.records)
	if h.pastAddresses, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail(err)
	}

	// What it has said to a login that was tried on it, before it was in the settings (including routed tries without a MAC).
	rows, _ = tx.Query(ctx, `SELECT DISTINCT k.mac::text FROM gear_tries t, unnest(t.port_macs) k (mac)
		WHERE t.org_id = $1 AND (t.mac = ANY ($4::text[]::macaddr[]) AND t.trace_of IS NULL
			OR t.looks_like = ANY ($3) AND t.state IN ('done', 'joined')
			OR `+nonBurnedTry+` AND t.address_space_id || ' ' || host(t.ip) = ANY ($5))
			-- A routed device can have no known MACs until this answer.
			AND k.mac <> ALL (coalesce($4::text[]::macaddr[], '{}')) AND `+burnedIn+` AND $2::text[] IS NOT NULL
			AND NOT EXISTS (`+ofOthers+`) AND `+notSharedMAC, h.org, h.devices, h.records, h.macs, h.addresses)
	ports, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fail(err)
	}
	for _, m := range ports {
		if Tells(m) {
			h.macs = append(h.macs, m)
		}
	}
	slices.Sort(h.macs)

	rows, _ = tx.Query(ctx, `SELECT DISTINCT e.engine_id FROM (
			SELECT engine_id FROM (SELECT DISTINCT ON (infrastructure_device_id) engine_id FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) ORDER BY infrastructure_device_id, first_at DESC) w
			UNION SELECT engine_id FROM infrastructure_snmp WHERE org_id = $1 AND infrastructure_device_id = ANY ($3)
			UNION SELECT engine_id FROM gear_tries t WHERE t.org_id = $1 AND t.trace_of IS NULL AND (t.mac = ANY ($4::text[]::macaddr[]) OR t.looks_like = ANY ($3) AND t.state IN ('done', 'joined') OR `+nonBurnedTry+` AND t.address_space_id || ' ' || host(t.ip) = ANY ($5))
			-- Whoever answers there after it has answered last can be another one.
			UNION SELECT a.engine_id FROM engine_answers a WHERE a.org_id = $1 AND NOT EXISTS (SELECT 1 FROM infrastructure_state t WHERE t.org_id = $1 AND t.infrastructure_device_id = ANY ($3) AND t.answered_at < a.answered_at)
				AND (a.address_space_id || ' ' || host(a.ip) = ANY ($5)
				OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.opened_at <= a.answered_at AND coalesce(b.closed_at, 'infinity') >= a.answered_at AND (b.mac IS NULL OR b.mac = ANY ($6::text[]::macaddr[])))
				OR EXISTS (SELECT 1 FROM binding_history b WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.opened_at <= a.answered_at AND b.closed_at >= a.answered_at AND (b.mac IS NULL OR b.mac = ANY ($6::text[]::macaddr[]))))) e
		WHERE length(e.engine_id) > 0 AND $2::text[] IS NOT NULL AND NOT EXISTS (`+others+newestOtherHW+`w.engine_id = e.engine_id))
		ORDER BY 1`, h.org, h.devices, h.records, h.macs, h.addresses, own)
	if h.engines, err = pgx.CollectRows(rows, pgx.RowTo[[]byte]); err != nil {
		return fail(err)
	}

	rows, _ = tx.Query(ctx, `SELECT DISTINCT s.serial FROM (
			SELECT unnest(w.serial_numbers || w.part_serials) AS serial FROM (SELECT DISTINCT ON (infrastructure_device_id) serial_numbers, part_serials FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = ANY ($3) ORDER BY infrastructure_device_id, first_at DESC) w
			UNION SELECT unnest(t.serial_numbers) FROM gear_tries t WHERE t.org_id = $1 AND t.trace_of IS NULL AND (t.mac = ANY ($4::text[]::macaddr[]) OR t.looks_like = ANY ($3) AND t.state IN ('done', 'joined') OR `+nonBurnedTry+` AND t.address_space_id || ' ' || host(t.ip) = ANY ($5))) s
		WHERE s.serial <> '' AND $2::text[] IS NOT NULL AND NOT EXISTS (`+others+newestOtherHW+`s.serial = ANY (w.serial_numbers || w.part_serials)))
		ORDER BY 1`, h.org, h.devices, h.records, h.macs, h.addresses)
	if h.serials, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail(err)
	}
	return nil
}

// theTries is the condition that a try t is about the hardware: $1 is the organization, $2 what it's called in the settings, and $3 to $5 its burned-in MAC
// addresses, engines and current/last addresses.
const theTries = `t.org_id = $1 AND (t.mac = ANY ($3::text[]::macaddr[]) OR t.port_macs && $3::text[]::macaddr[] OR t.hand_over = ANY ($2) OR t.looks_like = ANY ($2) OR t.trace_of = ANY ($2)
	OR (t.mac IS NULL OR t.mac & '03:00:00:00:00:00'::macaddr <> '00:00:00:00:00:00'::macaddr) AND (t.engine_id = ANY ($4) OR t.address_space_id || ' ' || host(t.ip) = ANY ($5)))`

// isGear says whether anything has ever said that it's gear, or whether a login was tried on it.
func (h *hardware) isGear(ctx context.Context, tx pgx.Tx) (is bool, err error) {
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM gear_tries t WHERE `+theTries+`)
			OR EXISTS (SELECT 1 FROM deleted_gear g WHERE g.org_id = $1 AND (g.macs && $3::text[]::macaddr[] OR g.serial_numbers && $8::text[]))
			OR EXISTS (SELECT 1 FROM engine_answers a WHERE a.org_id = $1 AND (a.address_space_id || ' ' || host(a.ip) = ANY ($5)
				OR EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = $1 AND b.device_id = ANY ($6) AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.opened_at <= a.answered_at AND coalesce(b.closed_at, 'infinity') >= a.answered_at)
				OR EXISTS (SELECT 1 FROM binding_history b WHERE b.org_id = $1 AND b.device_id = ANY ($6) AND b.address_space_id = a.address_space_id AND b.ip = a.ip AND b.opened_at <= a.answered_at AND b.closed_at >= a.answered_at)))
			OR EXISTS (SELECT 1 FROM device_types y WHERE y.org_id = $1 AND y.device_id = ANY ($6) AND y.network_type = ANY ($7))
			OR EXISTS (SELECT 1 FROM device_types_now y WHERE y.org_id = $1 AND y.device_id = ANY ($6) AND y.type = ANY ($7))
			OR EXISTS (SELECT 1 FROM (SELECT mac, addresses, capabilities FROM eye_neighbors WHERE org_id = $1 UNION ALL SELECT mac, addresses, capabilities FROM infrastructure_neighbors WHERE org_id = $1) n
				WHERE n.capabilities && '{bridge,router,wlan_access_point}' AND (n.mac = ANY ($3::text[]::macaddr[]) OR EXISTS (SELECT 1 FROM unnest(n.addresses) o (ip), unnest($5::text[]) a (at) WHERE split_part(a.at, ' ', 2) = host(o.ip))))`,
		h.org, h.records, h.macs, h.engines, h.addresses, h.devices, GearTypes, h.serials).Scan(&is); err != nil {
		return false, fmt.Errorf("deletion: looking whether a device is gear: %w", err)
	}
	if is {
		return true, nil
	}
	// Its maker alone is a weak mark: they make other things too. It counts for what's in a network where gear is read.
	if !slices.ContainsFunc(h.macs, func(text string) bool {
		m, err := identity.ParseMAC(text)
		return err == nil && classify.MakesNetworkGear(oui.Embedded().Lookup(m).Registered)
	}) {
		return false, nil
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM management_networks n, unnest($2::text[]) a (at) WHERE n.org_id = $1 AND n.address_space_id = split_part(a.at, ' ', 1) AND n.cidr >>= split_part(a.at, ' ', 2)::inet)`, h.org, h.pastAddresses).Scan(&is); err != nil {
		return false, fmt.Errorf("deletion: looking whether a device is where gear is read: %w", err)
	}
	return is, nil
}

// letGo ends what's being tried on it, and notes that it's deleted. forget: what it has said about itself goes too.
func (h *hardware) letGo(ctx context.Context, tx pgx.Tx, by string, now time.Time, forget, told bool) (eyes []string, err error) {
	fail := func(err error) ([]string, error) {
		return nil, fmt.Errorf("deletion: having gear left alone that's deleted: %w", err)
	}
	// One that has just ended by itself can still be in its eye's config.
	rows, _ := tx.Query(ctx, `UPDATE gear_tries t SET state = CASE WHEN t.state IN ('trying', 'unclear') THEN 'dropped' ELSE t.state END, why = CASE WHEN t.state IN ('trying', 'unclear') THEN 'somebody has deleted the device' ELSE t.why END,
			ended_at = coalesce(t.ended_at, $6), put_away = $7
		WHERE `+theTries+` AND (t.state IN ('trying', 'unclear') OR NOT t.put_away) RETURNING t.eye_id`, h.org, h.records, h.macs, h.engines, h.addresses, now, told)
	if eyes, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return fail(err)
	}
	if forget {
		// Scrub every matching try (including those with a MAC not in device_macs or matched via port_macs).
		if _, err := tx.Exec(ctx, `UPDATE gear_tries t SET system_name = '', serial_numbers = '{}', port_macs = '{}', own_addresses = '{}', engine_id = '', why = '' WHERE `+theTries,
			h.org, h.records, h.macs, h.engines, h.addresses); err != nil {
			return fail(err)
		}
	}
	// So is what people were asked about it.
	if _, err := tx.Exec(ctx, `DELETE FROM gear_told g USING management_networks n WHERE g.org_id = $1 AND n.org_id = $1 AND n.management_network_id = g.management_network_id
			AND (g.about = ANY ($2) OR n.address_space_id || ' ' || g.about = ANY ($3))`, h.org, h.macs, h.addresses); err != nil {
		return fail(err)
	}
	// Whatever was said about it before is over with this.
	if _, err := tx.Exec(ctx, `DELETE FROM gear_choices c USING management_networks n WHERE c.org_id = $1 AND n.org_id = $1 AND n.management_network_id = c.management_network_id
			AND (c.mac = ANY ($2::text[]::macaddr[]) OR (c.mac IS NULL OR c.mac & '03:00:00:00:00:00'::macaddr <> '00:00:00:00:00:00'::macaddr) AND n.address_space_id || ' ' || host(c.ip) = ANY ($3))`, h.org, h.macs, h.addresses); err != nil {
		return fail(err)
	}
	// Build the address keys to store if no burned-in MAC is known: pair with made-up MAC(s) if any exist.
	storedAddrs := h.addresses
	if len(h.macs) == 0 && len(h.madeUp) > 0 {
		storedAddrs = make([]string, 0, len(h.addresses)*len(h.madeUp))
		for _, a := range h.addresses {
			for _, m := range h.madeUp {
				storedAddrs = append(storedAddrs, a+" "+m)
			}
		}
	}
	// It can have been deleted in the settings first. More was known of it then.
	rows, _ = tx.Query(ctx, `DELETE FROM deleted_gear WHERE org_id = $1 AND EXISTS (SELECT 1 FROM management_networks WHERE org_id = $1)
		AND (records && $5::text[] OR deleted_gear_id IN (SELECT * FROM gear_by_hardware($1, $3, $2::text[]::macaddr[], $4)))
		RETURNING deleted_gear_id, macs, engine_ids, serial_numbers, addresses, records`, h.org, h.macs, h.engines, h.serials, h.records)
	var id, previous string
	var gone []string
	var macs []net.HardwareAddr
	var engines [][]byte
	var serials, addresses, records []string
	if _, err := pgx.ForEachRow(rows, []any{&previous, &macs, &engines, &serials, &addresses, &records}, func() error {
		gone = append(gone, previous)
		if id == "" || previous < id {
			id = previous
		}
		for _, m := range macs {
			h.macs = append(h.macs, m.String())
		}
		h.engines, h.serials, storedAddrs, h.records = append(h.engines, engines...), append(h.serials, serials...), append(storedAddrs, addresses...), append(h.records, records...)
		macs, engines, serials, addresses, records = nil, nil, nil, nil, nil
		return nil
	}); err != nil {
		return fail(err)
	}
	if id == "" {
		id = db.NewID()
	}
	// All of them are one from now on. An older backup would bring back the others by themselves, also after somebody has chosen this one again.
	if _, err := tx.Exec(ctx, `INSERT INTO gear_chosen_again SELECT $1, u FROM unnest($2::text[]) u WHERE u <> $3 ON CONFLICT DO NOTHING`, h.org, gone, id); err != nil {
		return fail(err)
	}
	h.macs = slices.DeleteFunc(h.macs, func(m string) bool { return !Tells(m) })
	if len(h.macs) > 0 {
		storedAddrs = nil // somebody else can have those later
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deleted_gear (org_id, deleted_gear_id, macs, engine_ids, serial_numbers, addresses, records, deleted_at, deleted_by)
		SELECT $1, $2, m, e, s, a, r, $8, $9
		FROM (SELECT ARRAY(SELECT DISTINCT unnest($3::text[]::macaddr[]) ORDER BY 1) AS m,
			ARRAY(SELECT DISTINCT unnest($4::bytea[]) ORDER BY 1) AS e,
			ARRAY(SELECT DISTINCT unnest($5::text[]) ORDER BY 1) AS s,
			ARRAY(SELECT DISTINCT unnest($6::text[]) ORDER BY 1) AS a,
			ARRAY(SELECT DISTINCT unnest($7::text[]) ORDER BY 1) AS r) x
		WHERE cardinality(m) + cardinality(e) + cardinality(s) + cardinality(a) + cardinality(r) > 0 AND EXISTS (SELECT 1 FROM management_networks WHERE org_id = $1)`,
		h.org, id, h.macs, h.engines, h.serials, storedAddrs, h.records, now, by); err != nil {
		return fail(err)
	}
	return eyes, nil
}

// Heard is what something has said about itself.
type Heard struct {
	Engine         []byte
	Ports, Serials []string
	// More says that it hasn't said everything yet. An engine comes along with a copied configuration, and some makers give all of a model the
	// same serial number. So neither says anything before its ports are known, and the engine not before all of it is.
	More bool
}

// NoteAnswer says whether something that has answered is gear that somebody has deleted, and remembers what that calls itself now. record is what the
// answer is about in the settings, if it's from that very device. A try has none yet.
// Only the hardware in the answer identifies it. An address or a single card doesn't merge two switches.
func NoteAnswer(ctx context.Context, tx pgx.Tx, org, record string, is Heard, mac string) (bool, error) {
	is.Ports = slices.DeleteFunc(slices.Clone(is.Ports), func(m string) bool { return !Tells(m) })
	if is.More && len(is.Ports) == 0 {
		return false, nil
	}
	engines := [][]byte{}
	if !is.More {
		engines = append(engines, is.Engine)
	}
	rows, _ := tx.Query(ctx, `SELECT id FROM gear_by_hardware($1, $2, coalesce($3::text[], '{}')::macaddr[], coalesce($4::text[], '{}')) id ORDER BY id`, org, engines, is.Ports, is.Serials)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return false, fmt.Errorf("deletion: comparing an answer with deleted gear: %w", err)
	}
	if len(ids) == 0 {
		return false, nil
	}
	if ids, err = withoutParts(ctx, tx, org, record, ids, is); err != nil || len(ids) == 0 {
		return false, err
	}
	if record != "" {
		// The eye checked this MAC immediately before sending the community string.
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT s.approved_macs[1]::text FROM infrastructure_snmp s
			WHERE s.org_id = $1 AND s.infrastructure_device_id = $2 AND (`+mayuse.VersionInUse("s")+`) <> 'v3' AND s.pressed_attached), '')`, org, record).Scan(&mac); err != nil {
			return false, fmt.Errorf("deletion: reading who answered a community string: %w", err)
		}
	}
	return true, noteGear(ctx, tx, org, ids[0], record, is.Engine, is.Ports, is.Serials, mac)
}

// withoutParts leaves out the deletions that an answer only matches because a part of that gear is in something now that's still read: a line card,
// or a switch in its stack. That one had hardware of its own before, and none of it was deleted. It's read on, and those parts are its own from now on.
func withoutParts(ctx context.Context, tx pgx.Tx, org, record string, ids []string, is Heard) ([]string, error) {
	fail := func(err error) ([]string, error) {
		return nil, fmt.Errorf("deletion: looking whether gear that's read has a part of deleted gear: %w", err)
	}
	type known struct {
		id     string
		engine []byte
		made.Facts
		ports []string
	}
	rows, _ := tx.Query(ctx, `SELECT d.infrastructure_device_id, h.engine_id, h.port_macs::text[], h.serial_numbers FROM infrastructure_devices d
		CROSS JOIN LATERAL (SELECT engine_id, port_macs, serial_numbers FROM infrastructure_hardware WHERE org_id = $1 AND infrastructure_device_id = d.infrastructure_device_id ORDER BY first_at DESC LIMIT 1) h
		WHERE d.org_id = $1 AND d.out_of_service_at IS NULL AND (d.infrastructure_device_id = $2 OR h.port_macs && coalesce($3::text[], '{}')::macaddr[] OR h.serial_numbers && coalesce($4::text[], '{}'))
		ORDER BY 1`, org, record, is.Ports, is.Serials)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (k known, err error) {
		err = row.Scan(&k.id, &k.engine, &k.ports, &k.Serials)
		k.ports = slices.DeleteFunc(k.ports, func(m string) bool { return !Tells(m) })
		k.Ports = macsOf(k.ports)
		return k, err
	})
	if err != nil {
		return fail(err)
	}
	now := made.Facts{Serials: is.Serials, Ports: macsOf(is.Ports)}
	for _, k := range all {
		if k.id != record && made.Compare(k.Facts, now) != made.Same {
			continue // it only has a card in common with that one
		}
		rows, _ := tx.Query(ctx, `SELECT g.deleted_gear_id FROM deleted_gear g WHERE g.org_id = $1 AND g.deleted_gear_id = ANY ($2)
				AND (EXISTS (SELECT unnest($5::text[]) EXCEPT SELECT unnest(g.serial_numbers))
					OR (SELECT count(*) >= 2 FROM (SELECT unnest($4::text[]::macaddr[]) EXCEPT SELECT unnest(g.macs)) o))
				AND g.deleted_gear_id NOT IN (SELECT * FROM gear_by_hardware($1, ARRAY[$3::bytea], $4::text[]::macaddr[], $5))`, org, ids, k.engine, k.ports, k.Serials)
		parts, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return fail(err)
		}
		if len(parts) == 0 {
			continue
		}
		// If nothing is left of one, there's nothing to look for any more.
		if _, err := tx.Exec(ctx, `WITH rest AS (SELECT g.deleted_gear_id AS id, cardinality(g.addresses) + cardinality(g.records) AS others,
					ARRAY(SELECT unnest(g.macs) EXCEPT SELECT unnest(coalesce($3::text[], '{}')::macaddr[]) ORDER BY 1) AS m,
					ARRAY(SELECT unnest(g.serial_numbers) EXCEPT SELECT unnest(coalesce($4::text[], '{}')) ORDER BY 1) AS s,
					ARRAY(SELECT unnest(g.engine_ids) EXCEPT SELECT $5::bytea ORDER BY 1) AS e
				FROM deleted_gear g WHERE g.org_id = $1 AND g.deleted_gear_id = ANY ($2)),
			kept AS (UPDATE deleted_gear g SET macs = m, serial_numbers = s, engine_ids = e FROM rest
				WHERE g.org_id = $1 AND g.deleted_gear_id = rest.id AND cardinality(m) + cardinality(s) + cardinality(e) + others <> 0),
			gone AS (DELETE FROM deleted_gear g USING rest
				WHERE g.org_id = $1 AND g.deleted_gear_id = rest.id AND cardinality(m) + cardinality(s) + cardinality(e) + others = 0 RETURNING g.org_id, g.deleted_gear_id)
			INSERT INTO gear_chosen_again SELECT * FROM gone ON CONFLICT DO NOTHING`, org, parts, is.Ports, is.Serials, is.Engine); err != nil {
			return fail(err)
		}
		ids = slices.DeleteFunc(ids, func(id string) bool { return slices.Contains(parts, id) })
	}
	return ids, nil
}

func macsOf(texts []string) (macs []identity.MAC) {
	for _, text := range texts {
		if m, err := identity.ParseMAC(text); err == nil {
			macs = append(macs, m)
		}
	}
	return macs
}

func noteGear(ctx context.Context, tx pgx.Tx, org, id, record string, engine []byte, ports, serials []string, mac string) error {
	if Tells(mac) {
		ports = append(ports, mac)
	}
	if _, err := tx.Exec(ctx, `UPDATE deleted_gear g SET
		addresses = CASE WHEN cardinality($3::text[]) > 0 THEN '{}' ELSE g.addresses END,
		macs = ARRAY(SELECT DISTINCT unnest(g.macs || $3::text[]::macaddr[]) ORDER BY 1),
		engine_ids = ARRAY(SELECT DISTINCT e FROM unnest(g.engine_ids || ARRAY[$4::bytea]) e WHERE length(e) > 0 ORDER BY 1),
		serial_numbers = ARRAY(SELECT DISTINCT s FROM unnest(g.serial_numbers || $5::text[]) s WHERE s <> '' ORDER BY 1),
		records = ARRAY(SELECT DISTINCT r FROM unnest(g.records || ARRAY[$6::text]) r WHERE r <> '' ORDER BY 1)
		WHERE g.org_id = $1 AND g.deleted_gear_id = $2`, org, id, ports, engine, serials, record); err != nil {
		return fmt.Errorf("deletion: noting what deleted gear has answered: %w", err)
	}
	return nil
}

// RecognizeGear also checks answers already in the database. They can come from an earlier registration in a backup,
// or from a version that didn't yet know about deleted gear. Do this before moving or promoting any first looks.
// The caller holds the switches lock and tells the eyes whose configs still have a login for that hardware.
func RecognizeGear(ctx context.Context, tx pgx.Tx, org string) ([]string, error) {
	type match struct {
		id, record, eye, mac string
		engine               []byte
		ports, serials       []string
	}
	rows, _ := tx.Query(ctx, `SELECT DISTINCT ON (d.infrastructure_device_id) g.id, d.infrastructure_device_id, coalesce(d.poller_eye_id, ''),
			coalesce(CASE WHEN (`+mayuse.VersionInUse("s")+`) <> 'v3' AND s.pressed_attached THEN s.approved_macs[1]::text END, ''), h.engine_id, h.port_macs::text[], h.serial_numbers
		FROM infrastructure_devices d JOIN infrastructure_snmp s USING (org_id, infrastructure_device_id)
		CROSS JOIN LATERAL (SELECT engine_id, port_macs, serial_numbers FROM infrastructure_hardware
			WHERE org_id = $1 AND infrastructure_device_id = d.infrastructure_device_id ORDER BY first_at DESC LIMIT 1) h
		CROSS JOIN LATERAL gear_by_hardware($1, ARRAY[h.engine_id], h.port_macs, h.serial_numbers) g(id)
		WHERE d.org_id = $1 AND d.by_network AND d.out_of_service_at IS NULL AND d.displaced_at IS NULL
			AND EXISTS (SELECT 1 FROM deleted_gear WHERE org_id = $1)
			AND NOT EXISTS (SELECT 1 FROM deleted_gear x WHERE x.org_id = $1 AND x.records && ARRAY[d.infrastructure_device_id])
		ORDER BY d.infrastructure_device_id, g.id`, org)
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (m match, err error) {
		err = row.Scan(&m.id, &m.record, &m.eye, &m.mac, &m.engine, &m.ports, &m.serials)
		return m, err
	})
	if err != nil {
		return nil, fmt.Errorf("deletion: looking for deleted gear in the settings: %w", err)
	}
	var eyes []string
	for _, m := range all {
		ports := slices.DeleteFunc(m.ports, func(p string) bool { return !Tells(p) })
		if err := noteGear(ctx, tx, org, m.id, m.record, m.engine, ports, m.serials, m.mac); err != nil {
			return nil, err
		}
		eyes = append(eyes, m.eye)
	}
	// Ingest can have made the match already, including on an answer that didn't belong in the previous device's history.
	rows, _ = tx.Query(ctx, `WITH stopped AS (
		UPDATE infrastructure_snmp s SET first_look = false FROM infrastructure_devices d
		WHERE d.org_id = $1 AND d.by_network AND d.out_of_service_at IS NULL AND d.poller_eye_id IS NOT NULL
			AND s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id
			AND (s.first_look OR s.withheld = '') AND d.infrastructure_device_id IN (SELECT unnest(records) FROM deleted_gear WHERE org_id = $1)
		RETURNING d.poller_eye_id)
		SELECT DISTINCT poller_eye_id FROM stopped`, org)
	stopped, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("deletion: stopping first looks at deleted gear: %w", err)
	}
	return append(eyes, stopped...), nil
}
