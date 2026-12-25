// Package arrivals knows which devices are new.
//
// A device is new if it was first seen less than 24 hours ago, and its arrival was news. It wasn't if
// the device was just there when a network, or a new eye, was first looked at: on the first day of an
// installation, every device was first seen less than 24 hours ago, and none of them is new.
//
// Of a device that others have been merged into, the newest arrival of them all says whether it was
// news. It was first seen when the first of them was, so an old device isn't new because of one that
// turned out to be the same.
package arrivals

import "time"

// NewFor is how long a device is new.
const NewFor = 24 * time.Hour

// Newest is a query for the newest arrivals: device_id is the device that whoever arrived is part of
// now, and news says whether it was news. org is an SQL expression, and condition is one about the
// events e and the devices a that they were merged into.
//
// All arrivals of a new device are as new as it is, so for finding new ones, those of the last 24
// hours are enough.
func Newest(org, condition string) string {
	return `SELECT DISTINCT ON (coalesce(a.new_device_id, e.device_id)) coalesce(a.new_device_id, e.device_id) AS device_id, NOT e.baseline AS news
		FROM events e LEFT JOIN device_aliases a ON a.org_id = e.org_id AND a.old_device_id = e.device_id
		WHERE e.org_id = ` + org + ` AND e.type = 'device.new' AND ` + condition + `
		ORDER BY coalesce(a.new_device_id, e.device_id), e.occurred_at DESC, e.event_id DESC`
}

// WasNews is an SQL expression: whether the arrival of one device was news. Both arguments are
// expressions, too.
func WasNews(org, device string) string { return wasNews(org, device, "true") }

// wasNews says the same as Newest does for one device, and looks at nothing but the few events of that
// one. If Postgres knew from the start that only arrivals matter, it would go through those of everybody
// else in that time.
func wasNews(org, device, condition string) string {
	return `coalesce((SELECT NOT e.baseline
		FROM (SELECT ` + device + ` AS id UNION ALL SELECT o.old_device_id FROM device_aliases o WHERE o.org_id = ` + org + ` AND o.new_device_id = ` + device + `) i
		CROSS JOIN LATERAL (SELECT e.type, e.baseline, e.occurred_at, e.event_id FROM events e WHERE e.org_id = ` + org + ` AND e.device_id = i.id AND ` + condition + ` OFFSET 0) e
		WHERE e.type = 'device.new' AND NOT EXISTS (SELECT 1 FROM device_aliases a WHERE a.org_id = ` + org + ` AND a.old_device_id = ` + device + `)
		ORDER BY e.occurred_at DESC, e.event_id DESC LIMIT 1), false)`
}

// Arrived is an SQL expression for when a device arrived: when it was first seen, or NULL if that
// wasn't news. A device is new if this is less than NewFor ago, and so nothing has to change about it
// when it isn't new any more. All of the arguments are expressions.
//
// Only arrivals within two days of the first one count. So this stays the same from then on, whoever
// turns out to be the same device later, and there are few events to look at. An event can be a little
// older than the device, if eyes disagree about the time. Once the event is removed, for its age, this
// is NULL.
func Arrived(org, device, firstSeen string) string {
	return `CASE WHEN ` + wasNews(org, device,
		`e.occurred_at BETWEEN `+firstSeen+` - interval '1 day' AND `+firstSeen+` + interval '48 hours'`) + ` THEN ` + firstSeen + ` END`
}
