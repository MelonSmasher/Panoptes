package inventory

import (
	"strconv"

	"github.com/melonsmasher/panoptes/internal/absence"
)

// SeenItself is an SQL expression for the device d: when anybody but a router noticed it last. A router's cache only says
// who had an address last. NULL if nobody else ever has.
//
// Everything else counts: an answer, whatever an eye overheard, and a switch that has it on a port.
const SeenItself = `(SELECT max((x.s ->> 'last')::timestamptz) FROM (
		SELECT s FROM bindings k CROSS JOIN jsonb_array_elements(k.sources) s WHERE k.org_id = d.org_id AND k.device_id = d.device_id
		UNION ALL SELECT s FROM device_macs k CROSS JOIN jsonb_array_elements(k.presence) p CROSS JOIN jsonb_array_elements(p -> 'sources') s
			WHERE k.org_id = d.org_id AND k.device_id = d.device_id) x
	WHERE x.s ->> 'method' <> 'snmp_neighbors' AND NOT x.s ->> 'method' LIKE '%\_name')`

// stillRead is an SQL condition for a router's listing: the router is in service and at its address, and so is the VRF, if it's of one. What the others
// listed last stays open, but they'll never say anything about it again.
func stillRead(listing string) string {
	return `EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = ` + listing + `.org_id AND i.infrastructure_device_id = ` + listing + `.infrastructure_device_id AND ` + InService("i") + `)
			AND (` + listing + `.context NOT LIKE 'vrf %' OR EXISTS (SELECT 1 FROM infrastructure_vrfs v WHERE v.org_id = ` + listing + `.org_id
				AND v.infrastructure_device_id = ` + listing + `.infrastructure_device_id AND v.vrf = substr(` + listing + `.context, 5)))`
}

// LastWord is an SQL expression for a router's listing l that's over, or that the router isn't read for any more: until when it kept its
// host. It's NULL if it's neither, if the same router lists the host again, or if it had told for long enough by then whom it reaches,
// and had reached anybody at all in that time: then that's what counts.
var LastWord = `(SELECT w.at FROM (SELECT coalesce(l.end_at, CASE WHEN NOT (` + stillRead("l") + `) THEN (SELECT max(p.polled_at) FROM router_polls p
			WHERE p.org_id = l.org_id AND p.infrastructure_device_id = l.infrastructure_device_id AND p.context = l.context) END) AS at) w
	WHERE NOT EXISTS (SELECT 1 FROM router_states t WHERE t.org_id = l.org_id AND t.infrastructure_device_id = l.infrastructure_device_id AND t.context = l.context
		AND greatest(t.told_from, l.stated_from) <= w.at - interval '` + strconv.Itoa(int(absence.StillThere.Seconds())) + ` seconds' AND t.told_from IS NOT NULL AND l.stated_from IS NOT NULL
		-- If it reached somebody later, after a longer time without, told_from is from then.
		AND t.reached_at > w.at - interval '` + strconv.Itoa(int(absence.StillThere.Seconds())) + ` seconds')
	AND NOT EXISTS (SELECT 1 FROM router_listings o WHERE o.org_id = l.org_id AND o.address_space_id = l.address_space_id AND o.ip = l.ip AND o.mac = l.mac AND o.listing_id <> l.listing_id
		AND o.infrastructure_device_id = l.infrastructure_device_id AND o.context = l.context AND o.end_at IS NULL AND ` + stillRead("o") + `))`

// LastSign is an SQL expression for the device d: when there was a sign of it last, by anybody. A router's cache is one as well if
// the router says that it had just reached the device, unless it says that of every entry, and so is that one that doesn't say so kept
// the device until then. NULL if there's nothing to go by.
var LastSign = `greatest(` + SeenItself + `, (SELECT max(r.last_at) FROM device_macs k JOIN router_reached r ON r.org_id = k.org_id AND r.mac = k.mac
		-- Another device can have the same MAC address in another address space.
		AND (k.address_space_id = r.address_space_id OR k.address_space_id = ''
			AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = k.org_id AND o.mac = k.mac AND o.address_space_id = r.address_space_id))
	JOIN router_states t ON t.org_id = r.org_id AND t.infrastructure_device_id = r.infrastructure_device_id AND t.context = r.context AND t.shown
	WHERE k.org_id = d.org_id AND k.device_id = d.device_id),
	(SELECT max(` + LastWord + `) FROM device_macs k JOIN router_listings l ON l.org_id = k.org_id AND l.mac = k.mac AND (k.address_space_id = l.address_space_id OR k.address_space_id = ''
			AND NOT EXISTS (SELECT 1 FROM device_macs o WHERE o.org_id = k.org_id AND o.mac = k.mac AND o.address_space_id = l.address_space_id))
		WHERE k.org_id = d.org_id AND k.device_id = d.device_id
			-- Only where another router can tell. Otherwise that it's forgotten is all there is to know.
			AND EXISTS (SELECT 1 FROM router_listings x JOIN router_states y USING (org_id, infrastructure_device_id, context) WHERE x.org_id = l.org_id AND x.address_space_id = l.address_space_id
				AND x.ip = l.ip AND x.mac = l.mac AND (x.infrastructure_device_id, x.context) <> (l.infrastructure_device_id, l.context) AND x.stated_from IS NOT NULL AND y.shown)))`

// Remembered is an SQL expression for the device d and its binding b, for one that's only thought to be there because a
// router still has the address in its cache: when there was a sign of the device last. That's more than an hour before the
// router's last word, and two rounds of whoever looks there. Otherwise it's NULL, also if only routers have ever known it and
// none of them says whom it reaches: then there's nothing to compare with.
//
// Such a device may well be there. But it's no reason to say that it is, and none to say that its address is free.
var Remembered = `(CASE WHEN b.closed_at IS NULL AND d.kind <> 'infrastructure' AND d.status = 'active' THEN (
	SELECT seen.at FROM (SELECT greatest(` + LastSign + `, CASE WHEN EXISTS (SELECT 1 FROM router_listings l
			JOIN router_states t ON t.org_id = l.org_id AND t.infrastructure_device_id = l.infrastructure_device_id AND t.context = l.context AND t.shown
			WHERE l.org_id = b.org_id AND l.address_space_id = b.address_space_id AND l.ip = b.ip AND l.mac = b.mac AND l.end_at IS NULL AND l.stated_from IS NOT NULL)
		THEN b.opened_at END) AS at) seen
	WHERE seen.at + greatest(interval '1 hour', 2 * b.source_interval) <
		(SELECT max((r ->> 'last')::timestamptz) FROM jsonb_array_elements(b.sources) r WHERE r ->> 'method' = 'snmp_neighbors')) END)`

// GoneSince is an SQL expression for the device d, for one that's gone although a router went on listing it: when there was a sign
// of it last, or if there never was any, when a router that says whom it reaches listed it first. It's NULL if that's when it was
// last observed.
var GoneSince = `(CASE WHEN d.status = 'stale' AND d.kind <> 'infrastructure' THEN (
	SELECT seen.at FROM (SELECT coalesce(` + LastSign + `, (SELECT max(b.opened_at) FROM (SELECT address_space_id, ip, mac, opened_at FROM bindings WHERE org_id = d.org_id AND device_id = d.device_id
			UNION ALL SELECT address_space_id, ip, mac, opened_at FROM binding_history WHERE org_id = d.org_id AND device_id = d.device_id) b
		WHERE EXISTS (SELECT 1 FROM router_listings l JOIN router_states t USING (org_id, infrastructure_device_id, context)
			WHERE l.org_id = d.org_id AND l.address_space_id = b.address_space_id AND l.ip = b.ip AND l.mac = b.mac AND l.stated_from IS NOT NULL AND t.shown))) AS at) seen
	WHERE seen.at + interval '1 hour' < d.last_seen) END)`
