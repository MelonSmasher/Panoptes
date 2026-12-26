package inventory

import (
	"fmt"
	"time"
)

// TraceKept is for how long after an eye has last seen it a trace counts, see Traces.
const TraceKept = 24 * time.Hour

// Owns is an SQL condition: the device d of infrastructure_devices is read at an address, or lists it as its own. As long
// as it hasn't said which ones it has, nobody knows, and then it's true as well. What isn't where it was owns nothing: its
// MAC address can turn up anywhere, also at the address of another one that's looked for, or back at its own.
func Owns(d, space, ip, now string) string {
	return `(` + d + `.displaced_at IS NULL AND (` + d + `.address_space_id = ` + space + ` AND ` + d + `.address = ` + ip + `
		OR EXISTS (SELECT 1 FROM infrastructure_addresses oa WHERE oa.org_id = ` + d + `.org_id AND oa.infrastructure_device_id = ` + d + `.infrastructure_device_id AND oa.address_space_id = ` + space + ` AND oa.ip = ` + ip + `)
		OR NOT EXISTS (SELECT 1 FROM infrastructure_state os WHERE os.org_id = ` + d + `.org_id AND os.infrastructure_device_id = ` + d + `.infrastructure_device_id
			AND (os.addresses_at IS NOT NULL OR os.interfaces_first_at < ` + now + `::timestamptz - interval '1 hour'))))`
}

// AnswersNow is an SQL condition: the device d of infrastructure_devices still answers where it's read.
func AnswersNow(d, now string) string {
	return `(` + d + `.displaced_at IS NULL AND EXISTS (SELECT 1 FROM infrastructure_state ns WHERE ns.org_id = ` + d + `.org_id AND ns.infrastructure_device_id = ` + d + `.infrastructure_device_id AND ns.answered_at > ` + now + `::timestamptz - interval '20 minutes'))`
}

// AskedInVain is an SQL condition: the device d of infrastructure_devices, which is read over SNMPv2c, isn't where it's read. Something
// else is there, or it has been asked within the last hour and hasn't answered. One that nobody has asked, because its eye is off or
// it has only just been given one again, can still be there.
func AskedInVain(d, now string) string {
	return `(` + d + `.displaced_at IS NOT NULL OR NOT ` + AnswersNow(d, now) + ` AND EXISTS (SELECT 1 FROM infrastructure_unanswered_days nu WHERE nu.org_id = ` + d + `.org_id AND nu.infrastructure_device_id = ` + d + `.infrastructure_device_id AND nu.at > ` + now + `::timestamptz - interval '1 hour'))`
}

// Traces is an SQL query for where eyes have seen the MAC addresses of known devices, at addresses that aren't theirs. Ingest
// makes no devices of those, and only keeps where it was. $1 is the organization, and space, within and now are SQL
// expressions of an address space, a network in it and the time. It takes no other parameters, and the aliases d, f, g, i,
// j, o and t are taken in it, so the expressions mustn't use those.
//
// That's no proof of anything: anybody can show a MAC address. It says that gear is probably there, and that somebody should
// ask who it is. Its columns:
//
//	address_space_id, ip, mac       what was seen where
//	first_at, last_at               when, to the hour
//	since                           since when it's worth asking. If the device has gone silent, that's when it did, or it could
//	                                have been there before and have come back
//	infrastructure_device_id, name  whose MAC address it is
//	alive                           whether that one still answers where it's read
//
// There can be several rows for an address. Virtual gateways aren't in there, because ingest doesn't note them.
func Traces(space, within, now string) string {
	return `SELECT t.address_space_id, t.ip, t.mac, t.first_at, t.last_at, d.infrastructure_device_id, d.name, ` + AnswersNow("d", now) + ` AS alive,
			CASE WHEN ` + AnswersNow("d", now) + ` THEN t.first_at ELSE greatest(t.first_at, (SELECT s.answered_at FROM infrastructure_state s WHERE s.org_id = d.org_id AND s.infrastructure_device_id = d.infrastructure_device_id)) END AS since
		FROM interface_sightings t JOIN infrastructure_interfaces i ON i.org_id = t.org_id AND i.mac = t.mac JOIN infrastructure_devices d ON d.org_id = i.org_id AND d.infrastructure_device_id = i.infrastructure_device_id
		WHERE t.org_id = $1 AND t.address_space_id = ` + space + ` AND t.ip <<= ` + within + ` AND t.last_at > ` + now + ` - ` + fmt.Sprintf("interval '%d seconds'", int(TraceKept.Seconds())) + ` AND d.out_of_service_at IS NULL
			-- Where it was seen before it was gone from its address says nothing.
			AND t.last_at > coalesce(d.displaced_at, '-infinity') - interval '1 hour'
			-- At its own address, it was there all the while before. So it has to have been seen since, and nobody else can be there now.
			AND (d.displaced_at IS NULL OR (t.address_space_id, t.ip) IS DISTINCT FROM (d.address_space_id, d.address) OR t.last_at >= d.displaced_at
				AND NOT EXISTS (SELECT 1 FROM bindings f WHERE f.org_id = $1 AND f.address_space_id = t.address_space_id AND f.ip = t.ip AND f.closed_at IS NULL AND f.mac IS NOT NULL
					AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces g WHERE g.org_id = $1 AND g.infrastructure_device_id = d.infrastructure_device_id AND g.mac = f.mac)))
			-- Two devices can list one MAC address. If it's an address of either, there's nothing to it.
			AND NOT EXISTS (SELECT 1 FROM infrastructure_interfaces j JOIN infrastructure_devices o ON o.org_id = j.org_id AND o.infrastructure_device_id = j.infrastructure_device_id
				WHERE j.org_id = $1 AND j.mac = t.mac AND o.out_of_service_at IS NULL AND ` + Owns("o", "t.address_space_id", "t.ip", now) + `)`
}
