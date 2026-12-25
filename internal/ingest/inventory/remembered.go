package inventory

// SeenItself is an SQL expression for the device d: when anybody but a router noticed it last. A router's cache only says
// who had an address last. NULL if nobody else ever has.
//
// Everything else counts: an answer, whatever an eye overheard, and a switch that has it on a port.
const SeenItself = `(SELECT max((x.s ->> 'last')::timestamptz) FROM (
		SELECT s FROM bindings k CROSS JOIN jsonb_array_elements(k.sources) s WHERE k.org_id = d.org_id AND k.device_id = d.device_id
		UNION ALL SELECT s FROM device_macs k CROSS JOIN jsonb_array_elements(k.presence) p CROSS JOIN jsonb_array_elements(p -> 'sources') s
			WHERE k.org_id = d.org_id AND k.device_id = d.device_id) x
	WHERE x.s ->> 'method' <> 'snmp_neighbors' AND NOT x.s ->> 'method' LIKE '%\_name')`

// Remembered is an SQL expression for the device d and its binding b, for one that's only thought to be there because a
// router still has the address in its cache: when somebody else noticed the device last. That's more than an hour before the
// router's last word, and two rounds of whoever looks there. Otherwise it's NULL, also if only routers have ever known it: then
// there's nothing to compare with.
//
// Such a device may well be there. But it's no reason to say that it is, and none to say that its address is free.
const Remembered = `(CASE WHEN b.closed_at IS NULL AND d.kind <> 'infrastructure' AND d.status = 'active' THEN (
	SELECT seen.at FROM (SELECT ` + SeenItself + ` AS at) seen WHERE seen.at + greatest(interval '1 hour', 2 * b.source_interval) <
		(SELECT max((r ->> 'last')::timestamptz) FROM jsonb_array_elements(b.sources) r WHERE r ->> 'method' = 'snmp_neighbors')) END)`
