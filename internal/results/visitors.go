package results

// invited is an SQL condition: that nobody minds if the device of the binding b is scanned at that address. In a network
// for visitors, that's only so for the organization's own switches, routers and access points, and for what somebody
// has marked as known, unless visitors are to be scanned there. It isn't the device that counts, but where it is:
// one of the organization's own laptops isn't scanned there either.
//
// It's decided each time that a job is made, and not by leaving the whole network out: the network's gateway has to
// be scanned like any other. An address that's in no network that anybody has configured, as with IPv6, is where the
// device was last seen with it. If nobody knows that either, a visitor isn't scanned there, and neither is a new device
// that could be one.
const invited = `(NOT EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = b.org_id AND v.removed_at IS NULL AND NOT v.scan
			AND v.visitor_network_id = coalesce(visitor_network(b.org_id, b.address_space_id, b.ip), b.visitor_network_id))
		AND (EXISTS (SELECT 1 FROM visitor_networks v WHERE v.org_id = b.org_id AND v.removed_at IS NULL AND v.scan
				AND v.visitor_network_id = coalesce(visitor_network(b.org_id, b.address_space_id, b.ip), b.visitor_network_id))
			OR NOT EXISTS (SELECT 1 FROM devices u WHERE u.org_id = b.org_id AND u.device_id = b.device_id AND (u.untold OR u.visitor_since IS NOT NULL AND is_visitor(u.org_id, u.device_id))))
	OR EXISTS (SELECT 1 FROM devices k WHERE k.org_id = b.org_id AND k.device_id = b.device_id AND (k.known OR k.kind = 'infrastructure'))
	OR EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = b.org_id AND (i.device_id = b.device_id OR i.address_space_id = b.address_space_id AND i.address = b.ip)))`
