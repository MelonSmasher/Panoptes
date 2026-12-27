package inventory

// InService is an SQL condition for the row d of infrastructure_devices: it's in use, and at its address. Everything that's
// about how things are now asks this: how switches are wired, whose an address is, and what's on the map.
//
// One that's out of service isn't in use. One that's displaced is, but something else answers at its address, and it's
// being looked for. What's kept of both is history. Where that matters, such as for names and for what somebody has set,
// a displaced one still counts, so those places ask for out_of_service_at alone, and say why.
func InService(d string) string {
	return "(" + d + ".out_of_service_at IS NULL AND " + d + ".displaced_at IS NULL)"
}

// GivenWay is an SQL condition for the row d of infrastructure_devices: it went out of service by itself, because other hardware is at the address where
// somebody has set it. No person has taken it out, so it goes on if it's back there. See succeed in internal/api/gear_successors.go.
func GivenWay(d string) string {
	return "(" + d + ".out_of_service_at IS NOT NULL AND " + d + ".other_at IS NOT NULL AND NOT " + d + ".by_network AND " + d + ".same_as IS NULL)"
}
