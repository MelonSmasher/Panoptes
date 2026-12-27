package api

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/melonsmasher/panoptes/internal/classify"
	"github.com/melonsmasher/panoptes/internal/db"
	"github.com/melonsmasher/panoptes/internal/ingest/leases"
	"github.com/melonsmasher/panoptes/internal/ingest/senders"
	"github.com/melonsmasher/panoptes/internal/results/databases"
)

// This is what the devices that lose a VLAN are to others: who gives out addresses in other networks, whom the network's sign-ins go through, and so
// on. Only what's stored counts, nobody is asked. It knows nothing of ports and cables: whoever calls it says who loses the VLAN.

// lostAt is what one device loses with a VLAN.
type lostAt struct {
	// all says that it keeps nothing else, so whatever it offers is gone. Otherwise that's only what it offers in the networks that are gone.
	all bool
}

// vlanNeeds is what whoNeeds found.
type vlanNeeds struct {
	// first are the devices to name by themselves, the most important first: critical ones, those that others need, those with a service.
	first []neededDevice
	// othersUnknown says that somebody has a service, is a computer or is of a kind that isn't known. Others may use them, and nobody can say who.
	othersUnknown bool
	// withoutPlace are the names that people gave to DHCP and sign-in servers of which it isn't known which device they are, and that could be in the
	// VLAN.
	withoutPlace []string
}

// neededDevice is a device that's something to others.
type neededDevice struct {
	id       string
	critical bool
	services []offered
	needs    []need
}

// offered is a kind of service. They're in the order in which they matter.
type offered int

const (
	offersDHCP offered = iota + 1
	offersDNS
	offersDirectory
	offersSignIn
	offersFiles
	offersDatabase
	offersWeb
)

// need is one reason why others need a device, and how that's known.
type need struct {
	from needFrom
	// probably says that it isn't certain that the device is that server, or that others reach it at an address that's gone.
	probably bool
	// number is how many other networks need it. For sign-ins, it's how many devices have signed in through it.
	number   int
	networks []neededIn // the largest first, up to needNetworks
	shared   needShared
}

type needFrom int

const (
	fromScopes  needFrom = iota + 1 // it says itself which networks it gives out addresses in
	fromHeard                       // an eye has heard it do that
	fromSignIns                     // it has sent the sign-ins that went through it
	fromDNS                         // DHCP hands it out as a DNS server
)

// needShared says who else the networks have that need a server.
type needShared int

const (
	theOnlyOne     needShared = iota + 1 // nobody else is known there
	oneOfTwo                             // somebody else is, and stays
	bothLost                             // others are, and all of them are gone too
	partnerUnknown                       // it has a partner, and where that is isn't known
)

// neededIn is a network that needs a server, and how many addresses the server has given out there.
type neededIn struct {
	net    netip.Prefix
	number int
}

const (
	// needNetworks is how many networks of a need are listed.
	needNetworks = 20
	// signedInFor is for how long it counts that somebody has signed in through a server.
	signedInFor = 7 * 24 * time.Hour
	// staysFor is how long ago another DHCP server can have said something to count as one that's still there. A lost one counts for longer, as
	// long as an eye's word does: it's better to name one that was replaced than to miss one whose script stopped.
	staysFor = 7 * 24 * time.Hour
)

// needsInput is all that's read for it.
type needsInput struct {
	lost map[string]lostAt
	gone []spaceNet
	now  time.Time
	// devices are those of lost.
	devices map[string]*lostDevice
	senders []senders.Server
	// scopes are the networks in which DHCP servers say they give out addresses, each with all of those.
	scopes  map[spaceNet][]servedNet
	heard   []heardServer
	given   map[string][]leases.Given // by address space
	signIns map[string]int            // by the server's ID
	// owners are the devices whose addresses are gone, by those.
	owners map[spaceIP]goneAddress
}

type spaceIP struct {
	space string
	ip    netip.Addr
}

type goneAddress struct {
	device string
	since  time.Time
}

// lostDevice is a device that loses the VLAN.
type lostDevice struct {
	critical bool
	kind     string // its type, or ""
	// desktop says that its system is one that people sit at, such as Windows 11.
	desktop bool
	// controller says that a directory has it among its domain controllers.
	controller bool
	at         []lostAddress
	open       []neededPort
}

// lostAddress is an address that a device has now, since then. Nobody else has it, as far as is known.
type lostAddress struct {
	space string
	ip    netip.Addr
	since time.Time // zero if it's a switch or a router that says so itself
}

// neededPort is a service of a device.
type neededPort struct {
	space             string
	ip                netip.Addr
	port              int
	protocol, product string
}

// servedNet is a network that a DHCP server says it gives out addresses in.
type servedNet struct {
	server string
	// paired says that it shares the network with a failover partner.
	paired bool
	inUse  int
	read   time.Time
}

// heardServer is a DHCP server that an eye has heard in a network.
type heardServer struct {
	space string
	net   netip.Prefix
	ip    netip.Addr
	last  time.Time
}

// whoNeeds says what the devices that lose a VLAN are to others. lost has all of them by their IDs, whatever becomes of them, and gone are the VLAN's
// own networks: whoever needs a server only there isn't somebody else. isProxy says which addresses are those of the configured proxies.
func whoNeeds(ctx context.Context, q db.Querier, org string, lost map[string]lostAt, gone []spaceNet, isProxy func(netip.Addr) bool, now time.Time) (*vlanNeeds, error) {
	in := &needsInput{lost: lost, gone: gone, now: now, devices: map[string]*lostDevice{}, scopes: map[spaceNet][]servedNet{}, given: map[string][]leases.Given{}, signIns: map[string]int{}}
	if err := in.load(ctx, q, org, isProxy); err != nil {
		return nil, fmt.Errorf("reading who needs the devices of a VLAN: %w", err)
	}
	return in.work(), nil
}

// goes says whether a device's address is gone.
func (in *needsInput) goes(device, space string, ip netip.Addr) bool {
	l, ok := in.lost[device]
	return ok && (l.all || in.within(space, ip))
}

// within says whether an address is in one of the networks that are gone. If the address space isn't known, any will do.
func (in *needsInput) within(space string, ip netip.Addr) bool {
	return slices.ContainsFunc(in.gone, func(n spaceNet) bool { return (space == "" || n.space == space) && n.net.Contains(ip) })
}

// others says whether a network is somebody else's.
func (in *needsInput) others(space string, net netip.Prefix) bool {
	return !slices.ContainsFunc(in.gone, func(n spaceNet) bool { return n.space == space && n.net.Overlaps(net) })
}

func (in *needsInput) work() *vlanNeeds {
	out := &vlanNeeds{}
	in.owners = map[spaceIP]goneAddress{}
	for id, d := range in.devices {
		for _, a := range d.at {
			if in.goes(id, a.space, a.ip) {
				in.owners[spaceIP{a.space, a.ip}] = goneAddress{id, a.since}
			}
		}
	}
	needs := map[string][]need{}
	offers := map[string]map[offered]bool{}
	offering := func(device string, o offered) {
		if offers[device] == nil {
			offers[device] = map[offered]bool{}
		}
		offers[device][o] = true
	}
	for _, s := range in.senders {
		if s.Device == "" {
			if anywhere(s) || in.within(s.Space, s.From) {
				out.withoutPlace = append(out.withoutPlace, s.Name)
			}
			continue
		}
		if _, ok := in.lost[s.Device]; !ok {
			continue
		}
		// It can still reach Panoptes. Whether others reach it there too, nobody can say.
		stays := !in.goes(s.Device, s.Space, s.From)
		if s.Kind == senders.SignIn {
			offering(s.Device, offersSignIn)
			if n := in.signIns[s.ID]; n > 0 {
				needs[s.Device] = append(needs[s.Device], need{from: fromSignIns, probably: stays || !s.Confirmed, number: n})
			}
			continue
		}
		offering(s.Device, offersDHCP)
		needs[s.Device] = append(needs[s.Device], in.givesOut(s, stays || !s.Confirmed)...)
	}
	for id, nets := range in.heardGiving() {
		offering(id, offersDHCP)
		// What it says itself goes before what eyes hear.
		if len(nets) > 0 && !slices.ContainsFunc(needs[id], func(o need) bool { return o.from == fromScopes }) {
			needs[id] = append(needs[id], need{from: fromHeard, number: len(nets), networks: largest(nets)})
		}
	}
	for id, more := range in.handedOut() {
		offering(id, offersDNS)
		needs[id] = append(needs[id], more...)
	}
	for id, d := range in.devices {
		for _, o := range in.offers(id, d) {
			offering(id, o)
		}
		out.othersUnknown = out.othersUnknown || len(offers[id]) > 0 || d.kind == computer || d.kind == ""
		if d.critical || len(offers[id]) > 0 {
			one := neededDevice{id: id, critical: d.critical, needs: needs[id]}
			for o := range offers[id] {
				one.services = append(one.services, o)
			}
			slices.Sort(one.services)
			slices.SortStableFunc(one.needs, func(a, b need) int {
				return cmp.Or(cmp.Compare(a.from, b.from), cmp.Compare(weight(b.shared), weight(a.shared)), cmp.Compare(b.number, a.number))
			})
			out.first = append(out.first, one)
		}
	}
	slices.SortFunc(out.first, func(a, b neededDevice) int {
		return cmp.Or(a.by(b), cmp.Compare(a.id, b.id))
	})
	slices.Sort(out.withoutPlace)
	return out
}

// by orders two devices: critical ones come first, then whom the most others can't do without, and then the kind of service.
func (d neededDevice) by(o neededDevice) int {
	most := func(d neededDevice) (critical, weighs, number int) {
		if d.critical {
			critical = 1
		}
		for _, n := range d.needs {
			if w := weight(n.shared); w > weighs || w == weighs && n.number > number {
				weighs, number = w, n.number
			}
		}
		return critical, weighs, number
	}
	c1, w1, n1 := most(d)
	c2, w2, n2 := most(o)
	return cmp.Or(cmp.Compare(c2, c1), cmp.Compare(w2, w1), cmp.Compare(n2, n1), slices.Compare(d.services, o.services))
}

// weight says how much it matters to others that a server is gone.
func weight(s needShared) int {
	switch s {
	case theOnlyOne, bothLost:
		return 3
	case partnerUnknown:
		return 2
	case oneOfTwo:
		return 0
	}
	return 1 // it isn't known whether there's another one
}

// givesOut says which other networks a DHCP server gives out addresses in, and who else does that there.
func (in *needsInput) givesOut(s senders.Server, probably bool) []need {
	by := map[needShared][]neededIn{}
	for at, all := range in.scopes {
		i := slices.IndexFunc(all, func(n servedNet) bool { return n.server == s.ID })
		if i >= 0 && in.others(at.space, at.net) && in.now.Sub(all[i].read) < leases.HeardFor {
			shared := in.whoElse(at, all, i)
			by[shared] = append(by[shared], neededIn{at.net, all[i].inUse})
		}
	}
	return needsBy(by, fromScopes, probably)
}

// needsBy makes one need of all networks that have the same others.
func needsBy(by map[needShared][]neededIn, from needFrom, probably bool) (list []need) {
	for shared, nets := range by {
		list = append(list, need{from: from, probably: probably, shared: shared, number: len(nets), networks: largest(nets)})
	}
	return list
}

// anywhere says that nothing is known of where a server is that's no known device: it has never said, or its address is somebody's that only passes
// on what it sends.
func anywhere(s senders.Server) bool {
	return !s.From.IsValid() || s.Why == senders.Proxy || s.Why == senders.PassesOn
}

// largest are the networks with the most addresses given out.
func largest(all []neededIn) []neededIn {
	slices.SortFunc(all, func(a, b neededIn) int {
		return cmp.Or(cmp.Compare(b.number, a.number), a.net.Addr().Compare(b.net.Addr()), cmp.Compare(a.net.Bits(), b.net.Bits()))
	})
	return all[:min(len(all), needNetworks)]
}

// whoElse says who else gives out addresses in a network. all are the servers that say they do, and the one at own is gone.
func (in *needsInput) whoElse(net spaceNet, all []servedNet, own int) needShared {
	another, stays, unknown := len(all) > 1, false, false
	for i, o := range all {
		if i == own {
			continue
		}
		at := in.senders[slices.IndexFunc(in.senders, func(s senders.Server) bool { return s.Kind == senders.DHCP && s.ID == o.server })]
		switch {
		case at.Device == "" && anywhere(at):
			unknown = true
		case at.Device != "" && in.goes(at.Device, at.Space, at.From), at.From.IsValid() && in.within(at.Space, at.From):
			// It's gone too.
		case in.now.Sub(o.read) > staysFor:
			unknown = true
		default:
			stays = true
		}
	}
	for _, h := range in.heard {
		if h.space == net.space && h.net == net.net && in.now.Sub(h.last) < staysFor && !in.lostAddress(h.space, h.ip) {
			stays = true
		}
	}
	switch {
	case stays:
		return oneOfTwo
	case unknown, all[own].paired && !another:
		return partnerUnknown
	case another:
		return bothLost
	}
	return theOnlyOne
}

// lostAddress says whether an address is gone, whoever has it.
func (in *needsInput) lostAddress(space string, ip netip.Addr) bool {
	_, ok := in.owners[spaceIP{space, ip}]
	return ok || in.within(space, ip)
}

// heardGiving returns the devices that eyes have heard give out addresses, since they have theirs, and in which other networks.
func (in *needsInput) heardGiving() map[string][]neededIn {
	out := map[string][]neededIn{}
	for _, h := range in.heard {
		at, ok := in.owners[spaceIP{h.space, h.ip}]
		if !ok || h.last.Before(at.since) {
			continue
		}
		nets := out[at.device]
		if in.others(h.space, h.net) && !slices.ContainsFunc(nets, func(n neededIn) bool { return n.net == h.net }) {
			nets = append(nets, neededIn{net: h.net})
		}
		out[at.device] = nets
	}
	return out
}

// handedOut returns the devices that are handed out as DNS servers in other networks, and whether those are given others too.
func (in *needsInput) handedOut() map[string][]need {
	by := map[string]map[needShared][]neededIn{}
	for space, given := range in.given {
		// Two servers can say different things about one network.
		all := map[netip.Prefix][]netip.Addr{}
		for _, g := range given {
			if in.others(space, g.Network) {
				all[g.Network] = append(all[g.Network], g.DNS...)
			}
		}
		for net, dns := range all {
			devices := map[string]bool{}
			for _, ip := range dns {
				if at, ok := in.owners[spaceIP{space, ip}]; ok {
					devices[at.device] = true
				}
			}
			for id := range devices {
				shared := theOnlyOne
				for _, ip := range dns {
					if in.owners[spaceIP{space, ip}].device == id {
						continue
					}
					if shared = bothLost; !in.lostAddress(space, ip) {
						shared = oneOfTwo
						break
					}
				}
				if by[id] == nil {
					by[id] = map[needShared][]neededIn{}
				}
				by[id][shared] = append(by[id][shared], neededIn{net: net})
			}
		}
	}
	out := map[string][]need{}
	for id, nets := range by {
		out[id] = needsBy(nets, fromDNS, false)
	}
	return out
}

// computer is the type of anything that people can install software on.
const computer = "general purpose"

// offers says which services a device has for others, at addresses that are gone.
func (in *needsInput) offers(id string, d *lostDevice) (list []offered) {
	// Printers, cameras, phones and gear have web pages and shares too, and nobody works with those.
	if d.kind != "" && d.kind != computer && d.kind != "storage-misc" && d.kind != "proxy server" && d.kind != "load balancer" {
		return nil
	}
	if d.controller {
		list = append(list, offersDirectory)
	}
	at := map[int]bool{}
	for _, s := range d.open {
		if !in.goes(id, s.space, s.ip) {
			continue
		}
		at[s.port] = true
		switch {
		case s.protocol == "dns" || s.port == 53:
			list = append(list, offersDNS)
		// People share files and try things out on the computers that they sit at, and others seldom need that.
		case d.desktop:
		case databases.Kind(s.protocol, s.product) != "":
			list = append(list, offersDatabase)
		case s.protocol == "smb" || s.port == 445 || s.port == 2049:
			list = append(list, offersFiles)
		// Of something that nobody knows, a web page is mostly its settings.
		case d.kind != "" && s.protocol == "http" && (s.port == 80 || s.port == 443):
			list = append(list, offersWeb)
		}
	}
	// Only a domain controller has both.
	if at[88] && at[389] {
		list = append(list, offersDirectory)
	}
	return list
}

// load reads everything, with a few queries for all devices together.
func (in *needsInput) load(ctx context.Context, q db.Querier, org string, isProxy func(netip.Addr) bool) (err error) {
	if in.senders, err = senders.Find(ctx, q, org, isProxy); err != nil {
		return err
	}
	ids := make([]string, 0, len(in.lost))
	for id := range in.lost {
		ids, in.devices[id] = append(ids, id), &lostDevice{}
	}
	if err := in.loadDevices(ctx, q, org, ids); err != nil {
		return err
	}
	spaces := map[string]bool{}
	for id, d := range in.devices {
		for _, a := range d.at {
			if in.goes(id, a.space, a.ip) {
				spaces[a.space] = true
			}
		}
	}
	for space := range spaces {
		if in.given[space], err = leases.ReadGiven(ctx, q, org, space, netip.Prefix{}, in.now); err != nil {
			return err
		}
	}
	return in.loadServers(ctx, q, org)
}

// desktops are the systems of what people carry or sit at.
var desktops = []string{"android", "chromeos", "ios", "ipados", "macos"}

func (in *needsInput) loadDevices(ctx context.Context, q db.Querier, org string, ids []string) error {
	var id string
	var one lostDevice
	var system, version string
	rows, _ := q.Query(ctx, `SELECT d.device_id, EXISTS (SELECT 1 FROM device_tags g WHERE g.org_id = $1 AND g.device_id = d.device_id AND lower(g.tag) = $3), coalesce(t.type, ''), coalesce(f.value, ''), coalesce(f.version, ''),
			EXISTS (SELECT 1 FROM device_macs m JOIN directory_computer_places p ON p.org_id = $1 AND p.mac = m.mac AND p.ended_at IS NULL JOIN directory_computers c ON c.org_id = $1 AND c.object_id = p.object_id
				WHERE m.org_id = $1 AND m.device_id = d.device_id AND c.gone_at IS NULL AND c.dn ILIKE '%,OU=Domain Controllers,%')
		FROM devices d LEFT JOIN device_types_now t USING (org_id, device_id) LEFT JOIN device_facts_now f ON f.org_id = d.org_id AND f.device_id = d.device_id AND f.fact = $4
		WHERE d.org_id = $1 AND d.device_id = ANY ($2)`, org, ids, criticalTag, classify.OS)
	if _, err := pgx.ForEachRow(rows, []any{&id, &one.critical, &one.kind, &system, &version, &one.controller}, func() error {
		d := in.devices[id]
		d.critical, d.kind, d.controller = one.critical, one.kind, one.controller
		d.desktop = slices.Contains(desktops, system) || system == "windows" && !strings.Contains(version, "Server")
		return nil
	}); err != nil {
		return fmt.Errorf("reading what they are: %w", err)
	}

	var at lostAddress
	var since *time.Time
	rows, _ = q.Query(ctx, `SELECT device_id, address_space_id, ip, opened_at FROM bindings WHERE org_id = $1 AND device_id = ANY ($2) AND closed_at IS NULL AND NOT contested
		UNION ALL SELECT i.device_id, a.address_space_id, a.ip, NULL FROM infrastructure_devices i JOIN infrastructure_addresses a USING (org_id, infrastructure_device_id) WHERE i.org_id = $1 AND i.device_id = ANY ($2)`, org, ids)
	if _, err := pgx.ForEachRow(rows, []any{&id, &at.space, &at.ip, &since}, func() error {
		one := at
		if since != nil {
			one.since = *since
		}
		in.devices[id].at = append(in.devices[id].at, one)
		return nil
	}); err != nil {
		return fmt.Errorf("reading their addresses: %w", err)
	}

	var s neededPort
	rows, _ = q.Query(ctx, `SELECT b.device_id, s.address_space_id, s.ip, s.port, s.protocol, s.product FROM bindings b JOIN active_services s USING (org_id, address_space_id, ip, generation)
		WHERE b.org_id = $1 AND b.device_id = ANY ($2) AND b.closed_at IS NULL AND NOT b.contested`, org, ids)
	if _, err := pgx.ForEachRow(rows, []any{&id, &s.space, &s.ip, &s.port, &s.protocol, &s.product}, func() error {
		in.devices[id].open = append(in.devices[id].open, s)
		return nil
	}); err != nil {
		return fmt.Errorf("reading their services: %w", err)
	}
	return nil
}

func (in *needsInput) loadServers(ctx context.Context, q db.Querier, org string) error {
	var dhcp, signIn []string
	for _, s := range in.senders {
		if _, ok := in.lost[s.Device]; !ok {
			continue
		}
		if s.Kind == senders.DHCP {
			dhcp = append(dhcp, s.ID)
		} else {
			signIn = append(signIn, s.ID)
		}
	}
	if len(dhcp) > 0 {
		// Who else has the same networks matters too, so it's all networks in the address spaces of those that are lost.
		rows, _ := q.Query(ctx, `SELECT s.address_space_id, c.network, s.server_id, c.paired, c.in_use, c.read_at FROM dhcp_scopes c JOIN lease_servers s USING (org_id, server_id)
			WHERE c.org_id = $1 AND c.active AND s.removed_at IS NULL AND s.key_hash IS NOT NULL AND s.address_space_id IN (SELECT address_space_id FROM lease_servers WHERE org_id = $1 AND server_id = ANY ($2))`, org, dhcp)
		var at spaceNet
		var n servedNet
		if _, err := pgx.ForEachRow(rows, []any{&at.space, &at.net, &n.server, &n.paired, &n.inUse, &n.read}, func() error {
			in.scopes[at] = append(in.scopes[at], n)
			return nil
		}); err != nil {
			return fmt.Errorf("reading the networks of the DHCP servers: %w", err)
		}
	}
	rows, _ := q.Query(ctx, `SELECT DISTINCT r.address_space_id, r.cidr, h.server, h.last_seen FROM dhcp_servers h JOIN dhcp_segments g USING (org_id, eye_id, interface)
		JOIN ranges r ON r.org_id = h.org_id AND r.eye_id = h.eye_id AND r.interface = h.interface AND r.kind = 'attached' WHERE h.org_id = $1 AND h.allowed AND NOT g.learning AND h.last_seen > $2`, org, in.now.Add(-leases.HeardFor))
	var h heardServer
	var server string
	if _, err := pgx.ForEachRow(rows, []any{&h.space, &h.net, &server, &h.last}, func() error {
		if ip, err := netip.ParseAddr(server); err == nil { // a DHCPv6 server has a DUID
			one := h
			one.ip = ip
			in.heard = append(in.heard, one)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("reading which DHCP servers eyes hear: %w", err)
	}
	if len(signIn) > 0 {
		var id string
		var n int
		// signin_seen has each person and computer on a device once, and is an hour behind at most.
		rows, _ := q.Query(ctx, `SELECT server_id, count(*) FROM (SELECT DISTINCT s.server_id, coalesce(m.device_id, s.mac::text)
				FROM (SELECT DISTINCT server_id, mac FROM signin_seen WHERE org_id = $1 AND server_id = ANY ($2) AND kind <> 'hint' AND last_at > $3) s LEFT JOIN device_macs m ON m.org_id = $1 AND m.mac = s.mac) x
			GROUP BY 1`, org, signIn, in.now.Add(-signedInFor))
		if _, err := pgx.ForEachRow(rows, []any{&id, &n}, func() error { in.signIns[id] = n; return nil }); err != nil {
			return fmt.Errorf("counting who has signed in: %w", err)
		}
	}
	return nil
}
