package inventory

// ofOurs is an SQL condition: that the address in a row can't be a stranger's, because it's private, or
// because somebody has said that it's the organization's own. The addresses that internet providers
// share among their customers (100.64.0.0/10) don't count as private: behind a router, they're just as
// well the provider's.
func ofOurs(row string) string {
	return `(` + row + `.ip <<= ANY ('{10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16,fc00::/7,fe80::/10}'::inet[])
		OR EXISTS (SELECT 1 FROM ranges r WHERE r.org_id = ` + row + `.org_id AND r.address_space_id = ` + row + `.address_space_id AND r.cidr >>= ` + row + `.ip)
		OR EXISTS (SELECT 1 FROM owned_networks o WHERE o.org_id = ` + row + `.org_id AND o.cidr >>= ` + row + `.ip))`
}

// Ours is an SQL condition: that the address of the binding b is in a network of the organization, so
// that a connection to it can't end up with a stranger. That has to be known. A router also knows who's
// on its other side, such as the internet provider's router, and anyone on a network can claim to have an
// address from the internet.
//
//   - Private addresses are ours, and so is what's in a range or in an owned network.
//   - An IPv6 address also is if a polled device has an address in the same network, on an interface with an
//     IPv4 address of ours. Many networks have IPv6 addresses from the internet, and nobody declares those.
//
// That an eye has met it on its own network isn't enough: any device there can say that it has any
// address. Nor is it that a router announces its network, because any device can say that too.
//
// The address that a polled router itself has on the internet isn't, unless it's declared: the provider
// can give it to somebody else any day.
var Ours = `(` + ofOurs("b") + ` OR family(b.ip) = 6 AND EXISTS (
	SELECT 1 FROM infrastructure_addresses n JOIN infrastructure_addresses i USING (org_id, infrastructure_device_id, address_space_id, if_index)
	WHERE n.org_id = b.org_id AND n.address_space_id = b.address_space_id AND family(n.ip) = 6 AND n.prefix_length BETWEEN 1 AND 127
		AND network(set_masklen(n.ip, n.prefix_length)) >>= b.ip AND family(i.ip) = 4 AND ` + ofOurs("i") + `))`

// Near is an SQL condition: that an eye has met the binding b's IPv6 address on its own network. If it isn't
// one of Ours too, a stranger could have it just as well. So it may only be connected to from a network that
// it's on itself, in a way that no router passes on.
const Near = `(family(b.ip) = 6 AND EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s WHERE s ->> 'method' IN ('nd', 'neighbor_table', 'ipv6_probe')))`

// Stranger is an SQL condition: that the device d isn't the organization's, going by all that's known. Only
// routers have ever said that it's there, and at none of its addresses it was in one of our networks. That's
// the internet provider's router, and with some providers, other customers. Somebody that an eye has heard is
// on our network, whatever address it uses there.
var Stranger = `(d.kind <> 'infrastructure' AND EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id)
	AND NOT EXISTS (SELECT 1 FROM bindings b WHERE b.org_id = d.org_id AND b.device_id = d.device_id
		AND (EXISTS (SELECT 1 FROM jsonb_array_elements(b.sources) s WHERE s ->> 'method' <> 'snmp_neighbors') OR ` + Ours + `)))`
