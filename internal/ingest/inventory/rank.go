package inventory

// AddressRank is an SQL expression for the open binding b: which of a device's addresses to show first, with
// the lowest number for the first. A router has an address in each of its networks, and people know it by one of
// them: the one that it's polled at, or else one in a network that somebody has set up, or that an eye is in.
// The ones on the internet, which often change, come later, and those for a single link come last.
var AddressRank = `(CASE
	WHEN EXISTS (SELECT 1 FROM infrastructure_devices i WHERE i.org_id = b.org_id AND i.device_id = b.device_id AND i.address_space_id = b.address_space_id AND i.address = b.ip AND ` + InService("i") + `) THEN 0
	WHEN b.ip <<= 'fe80::/10' THEN 9
	WHEN EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = b.org_id AND r.address_space_id = b.address_space_id AND r.cidr >>= b.ip) THEN 1
	WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s WHERE s ->> 'method' NOT IN ('snmp_neighbors', 'snmp_addresses')) THEN 2
	WHEN ` + ofOurs("b") + ` THEN 3 ELSE 4 END + CASE family(b.ip) WHEN 6 THEN 5 ELSE 0 END)`
