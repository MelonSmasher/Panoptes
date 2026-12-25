package inventory

// maybeKept is an SQL query for the devices of the organization $1 that is_kept can be true for, besides those whose own row says
// so already: known, with notes, or a network device. is_kept looks at one device, and asking it about each of the hundred
// thousand visitors that can be hidden takes far too long. So whoever goes through many of them asks it only about these.
//
// It has to have every table that is_kept reads. TestIntegrationMaybeKept notices one that's missing.
const maybeKept = `(
	SELECT device_id FROM device_tags WHERE org_id = $1
	UNION ALL SELECT device_id FROM single_approvals WHERE org_id = $1
	UNION ALL SELECT device_id FROM device_names WHERE org_id = $1 AND source = 'user'
	UNION ALL SELECT device_id FROM device_macs WHERE org_id = $1 AND by_hand
	UNION ALL SELECT device_id FROM infrastructure_devices WHERE org_id = $1 AND device_id IS NOT NULL
	UNION ALL SELECT b.device_id FROM infrastructure_devices i JOIN bindings b ON b.org_id = i.org_id AND b.address_space_id = i.address_space_id AND b.ip = i.address
		WHERE i.org_id = $1 AND i.device_id IS NULL AND b.closed_at IS NULL AND b.device_id IS NOT NULL
	-- is_kept may or may not count this one. One too many here costs nothing.
	UNION ALL SELECT unnest(ARRAY[device_id, other_device_id]) FROM device_decisions WHERE org_id = $1 AND kind = 'apart' AND undone_at IS NULL
	-- What was decided about one that's a part of another now counts for the whole.
	UNION ALL SELECT p.id FROM (
		SELECT device_id FROM device_type_choices WHERE org_id = $1
		UNION ALL SELECT device_id FROM device_fact_choices WHERE org_id = $1
		UNION ALL SELECT device_id FROM device_whose_choices WHERE org_id = $1
		UNION ALL SELECT device_id FROM enrichment_settings WHERE org_id = $1
		UNION ALL SELECT device_id FROM own_ports WHERE org_id = $1
		UNION ALL SELECT device_id FROM picture_choices WHERE org_id = $1
		UNION ALL SELECT device_id FROM tag_rule_exceptions WHERE org_id = $1
		UNION ALL SELECT device_id FROM vuln_suppressions WHERE org_id = $1 AND ended_at IS NULL) x
	CROSS JOIN LATERAL (SELECT x.device_id UNION ALL SELECT a.new_device_id FROM device_aliases a WHERE a.org_id = $1 AND a.old_device_id = x.device_id) p (id))`

// IsVisitor is an SQL condition for a device d of the organization $1: what is_visitor says about it, for a query that goes through
// very many devices.
const IsVisitor = `(d.visitor_since IS NOT NULL AND CASE WHEN d.known OR d.notes <> '' OR d.kind = 'infrastructure' OR d.alerted_until IS NOT NULL OR d.device_id IN ` + maybeKept + `
	THEN is_visitor(d.org_id, d.device_id) ELSE true END)`
