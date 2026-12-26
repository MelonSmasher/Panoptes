package inventory

import "strconv"

// PortRuns is a subquery with how a port of a polled device runs, and what somebody has written on it. port is the SQL
// for a row with org_id, infrastructure_device_id and port, as in locations. It can't be called iface, part or state, which are
// names in here. A port that isn't there has no row.
//
//   - speed is in bit/s. It's 0 for a port that's down, and for one that doesn't say.
//   - duplex is half, full or empty.
//   - description is what the administrator typed in. Many only do that on the members of a LAG, so it's theirs then.
//   - up_by is the moment by which its link had come up, for as long as it's been up. It's NULL if nobody knows.
//   - leads_on says that there's a switch at the other end that nobody reads, so it isn't about the devices behind that.
//
// For a LAG that doesn't say it itself, its members do: together they're as fast as the sum of them, and one that runs in
// half-duplex mode is enough.
func PortRuns(port string) string {
	// Each finds its rows by an index of its own. With OR, Postgres can read all interfaces of the switch for each port.
	interfaces := func(by string) string {
		return `SELECT iface.name, iface.name = ` + port + `.port AS itself, ` + PortUp("iface") + ` AS up, iface.speed_bps, iface.leads_on, nullif(nullif(iface.duplex, ''), 'unknown') AS duplex, nullif(iface.alias, '') AS alias
			FROM infrastructure_interfaces iface WHERE iface.org_id = ` + port + `.org_id AND iface.infrastructure_device_id = ` + port + `.infrastructure_device_id AND iface.` + by + ` = ` + port + `.port`
	}
	return `SELECT CASE WHEN bool_or(part.itself AND part.up) THEN coalesce(nullif(max(part.speed_bps) FILTER (WHERE part.itself), 0), sum(part.speed_bps) FILTER (WHERE part.up), 0) ELSE 0 END AS speed,
		CASE WHEN bool_or(part.itself AND part.up) THEN coalesce(max(part.duplex) FILTER (WHERE part.itself), max(part.duplex) FILTER (WHERE part.up), '') ELSE '' END AS duplex,
		coalesce(max(part.alias) FILTER (WHERE part.itself), string_agg(DISTINCT part.alias, ', '), '') AS description,
		min(state.link_by) FILTER (WHERE state.link = 'up') AS up_by, bool_or(part.leads_on) FILTER (WHERE part.itself) AS leads_on
	FROM (` + interfaces("name") + ` UNION ALL ` + interfaces("lag") + `) part
	LEFT JOIN port_states state ON state.org_id = ` + port + `.org_id AND state.infrastructure_device_id = ` + port + `.infrastructure_device_id AND state.port = part.name
	HAVING bool_or(part.itself)`
}

// ErrorDays is for how many days, with today, a search counts the errors of a port. A cable that's only bad on workdays is still found on a
// Monday.
const ErrorDays = 7

// PortErrors is a subquery with how many frames went wrong on such a port in the last days. It has one row. The bad cable of a LAG can be
// that of any member, so it's all of them together.
func PortErrors(port string) string {
	of := ` WHERE iface.org_id = ` + port + `.org_id AND iface.infrastructure_device_id = ` + port + `.infrastructure_device_id AND iface.lag = ` + port + `.port`
	return `SELECT coalesce(sum(bad.errors), 0)::bigint AS errors FROM port_errors bad
		WHERE bad.org_id = ` + port + `.org_id AND bad.infrastructure_device_id = ` + port + `.infrastructure_device_id
			AND bad.port = ANY (ARRAY(SELECT ` + port + `.port UNION ALL SELECT iface.name FROM infrastructure_interfaces iface` + of + `))
			AND bad.day > (now() AT TIME ZONE 'UTC')::date - ` + strconv.Itoa(ErrorDays)
}

// PortUp is an SQL condition: that something is connected to a port of infrastructure_interfaces. A dormant one waits for
// whoever is there to sign in.
func PortUp(port string) string { return port + `.oper_status IN ('up', 'dormant')` }

// SeenSinceUp is an SQL condition: that a row l of locations is about whoever is connected to its port right now, by what
// PortRuns says of that. A location stays when its host is unplugged, and the port can be somebody else's by then. But one
// that a switch doesn't have at the moment is mostly just quiet, and is there again a minute later.
func SeenSinceUp(l, runs string) string {
	return `(` + l + `.current OR ` + runs + `.up_by IS NULL OR ` + l + `.last_seen >= ` + runs + `.up_by)`
}
